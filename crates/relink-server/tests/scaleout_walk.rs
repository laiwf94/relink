//! Week 8 end to end (docs/DESIGN.md, "Scale-out, start to finish"): a
//! primary region and a second region on one real Postgres primary with a
//! synchronous streaming standby, archived for point-in-time recovery.
//!
//! - Origin A is in the primary's region and reaches the primary through
//!   a transaction-mode PgBouncer (when one is installed; CI installs it),
//!   and around it for migrations and the change listener.
//! - Origin B is a regional origin: its API writes are forwarded to A, and
//!   its misses and API reads go to the standby.
//! - Both reach "the primary" through an address that moves to the standby
//!   when it is promoted, as a virtual IP would.
//!
//! The walk: writes made at B while the standby's replay is paused are read
//! back at B and redirect there, while someone who wrote nothing is served
//! by the standby; made-up codes are answered from the code filter without
//! a lookup, and a code made through B is never 404 at A or B; an
//! accidental delete and change are undone by restoring the archive to the
//! second before them with examples/pitr; then the primary crashes under
//! traffic through B, the standby is promoted, and every write B
//! acknowledged is on the new primary.
//!
//! Needs the Postgres server binaries and a user other than root, like
//! tests/failover.rs; skipped without them except under CI.

mod common;
#[path = "common/pg_pair.rs"]
mod pg_pair;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{ChaosProxy, config, eventually};
use pg_pair::{Cluster, Pair, free_port, usable_pg_bin};
use relink_server::auth::{generate_key, hash_key};
use relink_server::metrics::{CacheResult, ForwardOutcome};
use relink_server::server::{Running, migrate_with_retry, open_db, start};
use relink_server::store::{Db, Lsn};
use serde_json::{Value, json};
use sqlx::Connection;

/// examples/pitr, where the archive and restore scripts are.
fn pitr_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/pitr")
}

/// The PgBouncer binary, if there is one. Under CI there must be.
fn pgbouncer_bin() -> Option<PathBuf> {
    let on_path = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .unwrap_or_default();
    let found = on_path
        .into_iter()
        .chain([PathBuf::from("/usr/sbin")])
        .map(|d| d.join("pgbouncer"))
        .find(|b| b.is_file());
    if found.is_none() {
        assert!(
            std::env::var_os("CI").is_none(),
            "CI must have pgbouncer for the scale-out walk"
        );
        eprintln!("no pgbouncer: origin A connects to the primary directly");
    }
    found
}

/// A PgBouncer in transaction mode in front of `target`, with four server
/// connections; stopped on drop.
struct Bouncer {
    port: u16,
    child: Child,
}

impl Bouncer {
    async fn start(bin: &Path, dir: &Path, target: std::net::SocketAddr) -> Bouncer {
        let dir = dir.join("pgbouncer");
        std::fs::create_dir_all(&dir).unwrap();
        let port = free_port();
        std::fs::write(dir.join("userlist.txt"), "\"postgres\" \"\"\n").unwrap();
        // server_login_retry: after the failover, try the moved address
        // again within a second rather than the default 15.
        let ini = format!(
            "[databases]\nrelink = host={} port={} dbname=relink\n\
             [pgbouncer]\nlisten_addr = 127.0.0.1\nlisten_port = {port}\n\
             unix_socket_dir =\nauth_type = trust\nauth_file = {}\n\
             pool_mode = transaction\nmax_prepared_statements = 200\n\
             default_pool_size = 4\nmax_client_conn = 500\nserver_login_retry = 1\n\
             logfile = {}\n",
            target.ip(),
            target.port(),
            dir.join("userlist.txt").display(),
            dir.join("pgbouncer.log").display(),
        );
        let ini_path = dir.join("pgbouncer.ini");
        std::fs::write(&ini_path, ini).unwrap();
        let child = Command::new(bin)
            .arg(&ini_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut bouncer = Bouncer { port, child };
        let url = bouncer.url();
        let up = eventually(Duration::from_secs(10), || {
            let url = url.clone();
            async move {
                let opts: sqlx::postgres::PgConnectOptions = url.parse().unwrap();
                sqlx::PgConnection::connect_with(&opts.extra_float_digits(None))
                    .await
                    .is_ok()
            }
        })
        .await;
        if !up {
            let _ = bouncer.child.kill();
            panic!(
                "pgbouncer did not start:\n{}",
                std::fs::read_to_string(dir.join("pgbouncer.log")).unwrap_or_default()
            );
        }
        bouncer
    }

    fn url(&self) -> String {
        format!("postgres://postgres@127.0.0.1:{}/relink", self.port)
    }
}

impl Drop for Bouncer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Runs a script from examples/pitr with the test's Postgres binaries.
async fn pitr(bin: &Path, script: &str, args: Vec<String>) -> String {
    let path = pitr_dir().join(script);
    let bin = bin.to_owned();
    let shown = format!("{script} {}", args.join(" "));
    let out = tokio::task::spawn_blocking(move || {
        Command::new("bash")
            .arg(&path)
            .args(&args)
            .env("PG_BIN", &bin)
            .output()
    })
    .await
    .unwrap()
    .unwrap();
    assert!(
        out.status.success(),
        "{shown} failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

async fn start_origin(cfg: relink_server::config::Config) -> Running {
    let running = start(cfg.clone(), open_db(&cfg).unwrap()).await.unwrap();
    let app = running.app.clone();
    assert!(
        eventually(Duration::from_secs(10), || {
            let app = app.clone();
            async move { app.change_feed.load(Ordering::Acquire) }
        })
        .await,
        "change feed did not connect"
    );
    running
}

async fn filter_ready(r: &Running) -> bool {
    let app = r.app.clone();
    eventually(Duration::from_secs(20), || {
        let app = app.clone();
        async move { app.resolver.filter().is_some_and(|f| f.is_ready()) }
    })
    .await
}

fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap()
}

/// (status, Location) of `GET base/code`; status 0 when nothing answered.
async fn follow(http: &reqwest::Client, base: &str, code: &str) -> (u16, String) {
    match http.get(format!("{base}/{code}")).send().await {
        Ok(r) => (
            r.status().as_u16(),
            r.headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned(),
        ),
        Err(_) => (0, String::new()),
    }
}

/// An API call: (status, Relink-Read-After, body).
async fn call(
    http: &reqwest::Client,
    method: reqwest::Method,
    url: String,
    key: &str,
    body: Option<Value>,
) -> (u16, Option<String>, Value) {
    let mut req = http.request(method, url).bearer_auth(key);
    if let Some(b) = body {
        req = req
            .header("content-type", "application/json")
            .body(b.to_string());
    }
    let Ok(resp) = req.send().await else {
        return (0, None, Value::Null);
    };
    let status = resp.status().as_u16();
    let after = resp
        .headers()
        .get("relink-read-after")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let text = resp.text().await.unwrap_or_default();
    let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, after, body)
}

async fn scalar_on<T>(url: &str, sql: &str) -> T
where
    T: for<'r> sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres> + Send + Unpin,
{
    let mut c = sqlx::PgConnection::connect(url).await.unwrap();
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_one(&mut c)
        .await
        .unwrap()
}

async fn has_code(url: &str, code: &str) -> bool {
    let mut c = sqlx::PgConnection::connect(url).await.unwrap();
    sqlx::query_scalar::<_, i64>("SELECT id FROM links WHERE code = $1")
        .bind(code)
        .fetch_optional(&mut c)
        .await
        .unwrap()
        .is_some()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_regions_a_paused_standby_a_restore_and_a_promotion() {
    let Some(bin) = usable_pg_bin() else { return };
    let bouncer_bin = pgbouncer_bin();
    // The primary archives every finished WAL file through archive-wal.sh.
    let archive_conf_dir = std::env::temp_dir().join(format!(
        "relink-archive-{}",
        relink_server::util::hex_encode(&rand_bytes())
    ));
    let archive = ArchiveDir(archive_conf_dir.clone());
    let pair = Pair::start_with(
        &bin,
        &format!(
            "wal_level = replica\narchive_mode = on\n\
             archive_command = '{} {} %p %f'\n",
            pitr_dir()
                .canonicalize()
                .unwrap()
                .join("archive-wal.sh")
                .display(),
            archive.0.display()
        ),
    )
    .await;
    let socket = pair.dir.display().to_string();

    // "The primary" is an address that moves; the standby is read directly.
    let vip = ChaosProxy::start(pair.primary.addr()).await;
    let direct = format!("postgres://postgres@{}/relink", vip.addr);
    let standby = pair.standby.url("relink");
    let bouncer = match &bouncer_bin {
        Some(b) => Some(Bouncer::start(b, &pair.dir, vip.addr).await),
        None => None,
    };
    let client_ip = ("RELINK_CLIENT_IP_HEADER", "x-forwarded-for");
    let replica_reads = ("RELINK_REPLICA_API_READS", "true");
    let mut a_vars = vec![
        client_ip,
        replica_reads,
        ("RELINK_DATABASE_REPLICA_URLS", standby.as_str()),
    ];
    let pooled = bouncer.as_ref().map(Bouncer::url);
    let a_url = match &pooled {
        Some(p) => {
            a_vars.push(("RELINK_DATABASE_POOLER", "transaction"));
            a_vars.push(("RELINK_DATABASE_DIRECT_URL", direct.as_str()));
            p.clone()
        }
        None => direct.clone(),
    };
    let a_cfg = config(&a_url, &a_vars);
    let store: Db = open_db(&a_cfg).unwrap();
    migrate_with_retry(&store, Duration::from_secs(20))
        .await
        .unwrap();
    assert_eq!(store.pooled(), pooled.is_some());
    let (alice, bob) = (generate_key(), generate_key());
    for (who, key) in [("alice", &alice), ("bob", &bob)] {
        store
            .insert_api_key(who, "test", &hash_key(key))
            .await
            .unwrap();
    }
    store.close().await;
    // Base backup B1, from which any second after it can be restored.
    pitr(
        &bin,
        "base-backup.sh",
        vec![
            archive.0.display().to_string(),
            format!(
                "host={socket} port={} user=postgres dbname=postgres",
                pair.primary.port
            ),
        ],
    )
    .await;

    let a = start_origin(a_cfg).await;
    let base_a = format!("http://{}", a.addr);
    let b = start_origin(config(
        &direct,
        &[
            client_ip,
            replica_reads,
            ("RELINK_PRIMARY_ORIGIN", &base_a),
            ("RELINK_DATABASE_REPLICA_URLS", &standby),
        ],
    ))
    .await;
    let base_b = format!("http://{}", b.addr);
    let http = http();
    use reqwest::Method;

    // 1. Writes in the region while the standby has stopped replaying.
    scalar_on::<String>(
        &pair.standby.url("postgres"),
        "SELECT pg_wal_replay_pause()::text",
    )
    .await;
    let a_api = a.app.metrics.api_requests.get();
    let mut links: Vec<(String, String)> = Vec::new();
    for i in 0..10 {
        let dest = format!("https://example.com/region/{i}");
        let (status, after, body) = call(
            &http,
            Method::POST,
            format!("{base_b}/v1/links"),
            &alice,
            Some(json!({ "url": dest })),
        )
        .await;
        assert_eq!(status, 201, "{body}");
        assert!(Lsn::parse(&after.unwrap()).is_some());
        links.push((body["code"].as_str().unwrap().to_owned(), dest));
    }
    assert_eq!(b.app.metrics.forwarded_count(ForwardOutcome::Answered), 10);
    assert_eq!(a.app.metrics.api_requests.get(), a_api + 10);
    for (code, _) in &links {
        assert!(has_code(&direct, code).await);
        assert!(!has_code(&standby, code).await, "replay was not paused");
    }
    // alice reads each one back at B, and each redirects at B, although
    // the standby B reads from has none of them: the primary answers.
    let before = b.app.db.replica_stats();
    for (code, dest) in &links {
        let (status, _, body) = call(
            &http,
            Method::GET,
            format!("{base_b}/v1/links/{code}"),
            &alice,
            None,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["destinations"][0]["url"], dest.as_str());
        assert_eq!(follow(&http, &base_b, code).await, (302, dest.clone()));
    }
    let after = b.app.db.replica_stats();
    assert_eq!(after.replica - before.replica, 0, "read past the standby");
    assert_eq!(after.errors - before.errors, 0);
    assert!(after.primary - before.primary >= 20);
    // bob wrote nothing: the standby answers him, as it is.
    let (status, _, body) =
        call(&http, Method::GET, format!("{base_b}/v1/links"), &bob, None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(b.app.db.replica_stats().replica, after.replica + 1);

    // 2. Made-up codes, at both origins, without a lookup.
    for r in [&a, &b] {
        assert!(filter_ready(r).await, "a code filter was not built");
    }
    for (r, base) in [(&a, &base_a), (&b, &base_b)] {
        let m = &r.app.metrics;
        let (misses, filtered) = (
            m.cache_count(CacheResult::Miss),
            m.cache_count(CacheResult::Filtered),
        );
        // 300 of them, 50 at a time.
        let mut answers = Vec::new();
        for batch in 0..6 {
            answers.extend(
                futures_util::future::join_all((0..50).map(|i| {
                    let (http, base) = (http.clone(), base.clone());
                    async move { follow(&http, &base, &format!("nosuch{batch}x{i}")).await.0 }
                }))
                .await,
            );
        }
        assert!(answers.iter().all(|s| *s == 404), "{answers:?}");
        let looked_up = m.cache_count(CacheResult::Miss) - misses;
        assert!(looked_up <= 2, "{looked_up} lookups for made-up codes");
        assert!(m.cache_count(CacheResult::Filtered) - filtered >= 298);
    }
    // A code made through B is found at once by both filters.
    for i in 0..10 {
        let dest = format!("https://example.com/fresh/{i}");
        let (status, _, body) = call(
            &http,
            Method::POST,
            format!("{base_b}/v1/links"),
            &alice,
            Some(json!({ "url": dest })),
        )
        .await;
        assert_eq!(status, 201, "{body}");
        let code = body["code"].as_str().unwrap();
        assert_eq!(follow(&http, &base_b, code).await, (302, dest.clone()));
        assert_eq!(follow(&http, &base_a, code).await, (302, dest.clone()));
    }

    // 3. Replay resumes, and B's reads for alice go to the standby again.
    scalar_on::<String>(
        &pair.standby.url("postgres"),
        "SELECT pg_wal_replay_resume()::text",
    )
    .await;
    let (code0, dest0) = links[0].clone();
    assert!(
        eventually(Duration::from_secs(10), || async {
            let before = b.app.db.replica_stats().replica;
            let (status, _, _) = call(
                &http,
                Method::GET,
                format!("{base_b}/v1/links/{code0}"),
                &alice,
                None,
            )
            .await;
            status == 200 && b.app.db.replica_stats().replica > before
        })
        .await,
        "the standby was not read again once it caught up"
    );

    // 4. An accident, undone by restoring to the second before it.
    let (code1, dest1) = links[1].clone();
    // The primary's clock and log position between the last write before
    // the accident and the first one of it, with a second on each side,
    // as examples/pitr/check-restore.sh marks its targets.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (target, before): (String, String) = {
        let mut c = sqlx::PgConnection::connect(&pair.primary.url("postgres"))
            .await
            .unwrap();
        sqlx::query_as(
            "SELECT extract(epoch FROM clock_timestamp())::numeric(20,6)::text, \
             pg_current_wal_lsn()::text",
        )
        .fetch_one(&mut c)
        .await
        .unwrap()
    };
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (status, _, _) = call(
        &http,
        Method::DELETE,
        format!("{base_b}/v1/links/{code0}"),
        &alice,
        None,
    )
    .await;
    assert_eq!(status, 204);
    let (status, _, _) = call(
        &http,
        Method::PATCH,
        format!("{base_b}/v1/links/{code1}"),
        &alice,
        Some(json!({"url": "https://example.com/oops"})),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _, late) = call(
        &http,
        Method::POST,
        format!("{base_b}/v1/links"),
        &alice,
        Some(json!({"url": "https://example.com/late"})),
    )
    .await;
    assert_eq!(status, 201);
    let late = late["code"].as_str().unwrap().to_owned();
    assert!(
        eventually(Duration::from_secs(5), || async {
            follow(&http, &base_b, &code0).await.0 == 404
                && follow(&http, &base_b, &code1).await.1 == "https://example.com/oops"
        })
        .await,
        "the accident did not reach the regional origin"
    );
    // Everything up to now reaches the archive: the segment the accident
    // was written to is finished and archived.
    let (after, segment): (String, String) = {
        let mut c = sqlx::PgConnection::connect(&pair.primary.url("postgres"))
            .await
            .unwrap();
        let at: (String, String) = sqlx::query_as(
            "SELECT pg_current_wal_lsn()::text, pg_walfile_name(pg_current_wal_lsn())",
        )
        .fetch_one(&mut c)
        .await
        .unwrap();
        sqlx::query("SELECT pg_switch_wal()")
            .execute(&mut c)
            .await
            .unwrap();
        at
    };
    eprintln!(
        "scale-out walk: restoring to {target}, between WAL {before} and the accident, \
         which ended by {after} in segment {segment}"
    );
    assert!(
        eventually(Duration::from_secs(20), || {
            let (url, segment) = (pair.primary.url("postgres"), segment.clone());
            async move {
                scalar_on::<bool>(
                    &url,
                    &format!(
                        "SELECT coalesce(last_archived_wal >= '{segment}', false) \
                         FROM pg_stat_archiver"
                    ),
                )
                .await
            }
        })
        .await,
        "segment {segment} was not archived"
    );
    let restored = Cluster {
        bin: bin.clone(),
        data: pair.dir.join("restored"),
        port: free_port(),
    };
    let said = pitr(
        &bin,
        "restore.sh",
        vec![
            archive.0.display().to_string(),
            restored.data.display().to_string(),
            format!("@{target}"),
            "--port".into(),
            restored.port.to_string(),
            "--socket-dir".into(),
            socket.clone(),
        ],
    )
    .await;
    assert!(said.contains("from base backup"), "{said}");
    // The backup carries the primary's settings: no standby waits on it.
    pg_pair::append(
        &restored.data.join("postgresql.auto.conf"),
        "synchronous_standby_names = ''\n",
    );
    restored.start().await;
    assert!(
        eventually(Duration::from_secs(60), || {
            let url = restored.url("postgres");
            async move {
                match sqlx::PgConnection::connect(&url).await {
                    Ok(mut c) => !sqlx::query_scalar::<_, bool>("SELECT pg_is_in_recovery()")
                        .fetch_one(&mut c)
                        .await
                        .unwrap_or(true),
                    Err(_) => false,
                }
            }
        })
        .await,
        "the restore did not finish:\n{}",
        restored.log()
    );
    let r = start_origin(config(&restored.url("relink"), &[])).await;
    let base_r = format!("http://{}", r.addr);
    assert_eq!(follow(&http, &base_r, &code0).await, (302, dest0.clone()));
    assert_eq!(follow(&http, &base_r, &code1).await, (302, dest1.clone()));
    assert_eq!(follow(&http, &base_r, &late).await.0, 404);
    for (code, dest) in &links[2..] {
        assert_eq!(follow(&http, &base_r, code).await, (302, dest.clone()));
    }
    r.shutdown().await;
    restored.pg_ctl(&["-m", "fast", "-w", "stop"]).await;

    // 5. The primary crashes under traffic through B; the standby is
    // promoted and the address moves to it.
    let created: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let refused = Arc::new(Mutex::new(Vec::<u16>::new()));
    // When each write was sent and when it was answered, whatever the answer.
    let spans = Arc::new(Mutex::new(Vec::<(Instant, Instant)>::new()));
    let bad_redirects = Arc::new(Mutex::new(Vec::<(u16, String)>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut traffic = Vec::new();
    for w in 0..2 {
        let (http, base_b, alice) = (http.clone(), base_b.clone(), alice.clone());
        let (created, refused, stop) = (created.clone(), refused.clone(), stop.clone());
        let spans = spans.clone();
        traffic.push(tokio::spawn(async move {
            let mut i = 0;
            while !stop.load(Ordering::Acquire) {
                let dest = format!("https://example.com/during/{w}/{i}");
                i += 1;
                let sent = Instant::now();
                let (status, _, body) = call(
                    &http,
                    Method::POST,
                    format!("{base_b}/v1/links"),
                    &alice,
                    Some(json!({ "url": dest })),
                )
                .await;
                spans.lock().unwrap().push((sent, Instant::now()));
                if status == 201 {
                    let code = body["code"].as_str().unwrap().to_owned();
                    created.lock().unwrap().push((code, dest));
                } else {
                    refused.lock().unwrap().push(status);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }));
    }
    {
        let (http, base_b, stop) = (http.clone(), base_b.clone(), stop.clone());
        let cached = links[2..].to_vec();
        let bad = bad_redirects.clone();
        traffic.push(tokio::spawn(async move {
            let mut i = 0;
            while !stop.load(Ordering::Acquire) {
                let (code, dest) = &cached[i % cached.len()];
                let got = follow(&http, &base_b, code).await;
                if got != (302, dest.clone()) {
                    bad.lock().unwrap().push(got);
                }
                i += 1;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }));
    }
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let before_crash = created.lock().unwrap().len();
    assert!(before_crash > 0, "no write through B before the crash");
    let crash = Instant::now();
    pair.primary
        .pg_ctl(&["-m", "immediate", "-w", "stop"])
        .await;
    tokio::time::sleep(Duration::from_millis(1000)).await;
    pair.standby.pg_ctl(&["-w", "-t", "60", "promote"]).await;
    vip.retarget(pair.standby.addr());
    let promoted = Instant::now();
    assert!(
        eventually(Duration::from_secs(30), || async {
            created.lock().unwrap().len() > before_crash + 5
        })
        .await,
        "writes through B did not resume after the promotion"
    );
    let resumed = promoted.elapsed();
    stop.store(true, Ordering::Release);
    for t in traffic {
        t.await.unwrap();
    }
    let created = std::mem::take(&mut *created.lock().unwrap());
    let refused = std::mem::take(&mut *refused.lock().unwrap());
    // Writes were in flight while there was no primary: sent before the
    // promotion and answered after the crash. Behind PgBouncer they wait
    // for a server connection and mostly succeed; without it they are
    // refused.
    let spans = std::mem::take(&mut *spans.lock().unwrap());
    let in_flight: Vec<Duration> = spans
        .iter()
        .filter(|(sent, answered)| *sent <= promoted && *answered >= crash)
        .map(|(sent, answered)| *answered - *sent)
        .collect();
    eprintln!(
        "scale-out walk: {} links created through B across the failover, {} refused \
         ({:?}), {} writes in flight through the outage (longest {:?}), writes back \
         within {resumed:?} of the promotion",
        created.len(),
        refused.len(),
        &refused[..refused.len().min(8)],
        in_flight.len(),
        in_flight.iter().max(),
    );
    assert!(
        !in_flight.is_empty(),
        "the crash did not happen under traffic"
    );
    // A write the primary origin could not run is refused, never half-done:
    // 503 from A, or 502 and 504 from B when A cannot answer.
    assert!(
        refused.iter().all(|s| matches!(s, 502..=504)),
        "{refused:?}"
    );
    let bad = bad_redirects.lock().unwrap().clone();
    assert!(bad.is_empty(), "cached redirects failed at B: {bad:?}");

    // Every write B acknowledged is on the new primary and redirects at
    // both origins once their listeners have followed the address.
    for r in [&a, &b] {
        let app = r.app.clone();
        assert!(
            eventually(Duration::from_secs(20), || {
                let app = app.clone();
                async move { app.change_feed.load(Ordering::Acquire) }
            })
            .await,
            "a change listener did not reconnect"
        );
    }
    let new_primary = pair.standby.url("relink");
    assert!(!scalar_on::<bool>(&new_primary, "SELECT pg_is_in_recovery()").await);
    for (code, dest) in &created {
        assert!(
            has_code(&new_primary, code).await,
            "acknowledged {code} lost"
        );
        for base in [&base_a, &base_b] {
            assert_eq!(follow(&http, base, code).await, (302, dest.clone()));
        }
    }
    // The filters were rebuilt from the new primary and answer again.
    for (r, base) in [(&a, &base_a), (&b, &base_b)] {
        assert!(filter_ready(r).await, "a code filter was not rebuilt");
        let filtered = r.app.metrics.cache_count(CacheResult::Filtered);
        assert!(
            eventually(Duration::from_secs(5), || async {
                follow(&http, base, "madeupafter").await.0 == 404
                    && r.app.metrics.cache_count(CacheResult::Filtered) > filtered
            })
            .await
        );
    }

    a.shutdown().await;
    b.shutdown().await;
    drop(bouncer);
    drop(pair);
}

fn rand_bytes() -> [u8; 6] {
    let mut b = [0u8; 6];
    getrandom::fill(&mut b).unwrap();
    b
}

/// The WAL archive, removed with the test.
struct ArchiveDir(PathBuf);

impl Drop for ArchiveDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
