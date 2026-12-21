//! Failover (docs/DESIGN.md, "Failover"): the primary crashes while
//! redirects, writes and reads run, its synchronous standby is promoted,
//! and the address the instances reach the primary by moves to it.
//!
//! The test starts its own two clusters with the Postgres server binaries
//! (`initdb`, `pg_ctl`, `pg_basebackup`): from RELINK_TEST_PG_BIN, else
//! `pg_config --bindir`, else the newest /usr/lib/postgresql/*/bin. Postgres
//! will not run as root, so as root (or without binaries) the test is
//! skipped, except under CI, where that is a failure.

mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{ChaosProxy, config, eventually};
use relink_server::auth::{generate_key, hash_key};
use relink_server::server::{Running, migrate_with_retry, open_db, start};
use serde_json::{Value, json};
use sqlx::Connection;

/// The directory holding the Postgres server binaries, or why there is none.
fn pg_bin() -> Result<PathBuf, String> {
    let has = |d: &Path| d.join("pg_ctl").is_file() && d.join("initdb").is_file();
    if let Some(d) = std::env::var_os("RELINK_TEST_PG_BIN").filter(|d| !d.is_empty()) {
        let d = PathBuf::from(d);
        return if has(&d) {
            Ok(d)
        } else {
            Err(format!("RELINK_TEST_PG_BIN={} has no pg_ctl", d.display()))
        };
    }
    if let Ok(out) = Command::new("pg_config").arg("--bindir").output() {
        let d = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if out.status.success() && has(&d) {
            return Ok(d);
        }
    }
    let mut found: Vec<(u32, PathBuf)> = std::fs::read_dir("/usr/lib/postgresql")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let version = e.file_name().to_str()?.parse().ok()?;
            let bin = e.path().join("bin");
            has(&bin).then_some((version, bin))
        })
        .collect();
    found.sort();
    found
        .pop()
        .map(|(_, d)| d)
        .ok_or_else(|| "no Postgres server binaries; set RELINK_TEST_PG_BIN".into())
}

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
}

/// The binaries to run with, or `None` (with a message) to skip.
fn usable_pg_bin() -> Option<PathBuf> {
    let why = match pg_bin() {
        Ok(_) if is_root() => "Postgres does not run as root".to_owned(),
        Ok(d) => return Some(d),
        Err(why) => why,
    };
    if std::env::var_os("CI").is_some() {
        panic!("the failover test must run in CI: {why}");
    }
    eprintln!("skipping: {why}");
    None
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Runs a Postgres binary to completion, off the async threads.
async fn run(bin: PathBuf, args: Vec<String>) {
    let shown = format!("{} {}", bin.display(), args.join(" "));
    let out = tokio::task::spawn_blocking(move || Command::new(&bin).args(&args).output())
        .await
        .unwrap()
        .unwrap_or_else(|e| panic!("{shown}: {e}"));
    assert!(
        out.status.success(),
        "{shown} failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// One Postgres cluster of the pair.
struct Cluster {
    bin: PathBuf,
    data: PathBuf,
    port: u16,
}

impl Cluster {
    fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    fn url(&self, db: &str) -> String {
        format!("postgres://postgres@127.0.0.1:{}/{db}", self.port)
    }

    async fn pg_ctl(&self, args: &[&str]) {
        let mut all = vec!["-D".to_owned(), self.data.display().to_string()];
        all.extend(args.iter().map(|a| a.to_string()));
        run(self.bin.join("pg_ctl"), all).await;
    }

    async fn start(&self) {
        let log = self.data.with_extension("log").display().to_string();
        self.pg_ctl(&["-w", "-t", "60", "-l", &log, "start"]).await;
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.data.with_extension("log")).unwrap_or_default()
    }
}

/// A primary and a streaming standby it replicates to synchronously, in a
/// directory of their own, stopped and removed on drop.
struct Pair {
    dir: PathBuf,
    primary: Cluster,
    standby: Cluster,
}

impl Pair {
    async fn start(bin: &Path) -> Pair {
        let mut suffix = [0u8; 6];
        getrandom::fill(&mut suffix).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "relink-failover-{}",
            relink_server::util::hex_encode(&suffix)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let primary = Cluster {
            bin: bin.to_owned(),
            data: dir.join("primary"),
            port: free_port(),
        };
        let standby = Cluster {
            bin: bin.to_owned(),
            data: dir.join("standby"),
            port: free_port(),
        };
        let pair = Pair {
            dir,
            primary,
            standby,
        };
        run(
            bin.join("initdb"),
            [
                "-D",
                &pair.primary.data.display().to_string(),
                "-U",
                "postgres",
                "-A",
                "trust",
                "--no-sync",
            ]
            .map(String::from)
            .to_vec(),
        )
        .await;
        // Every commit waits until the standby has flushed it, so the
        // standby has everything a client was told is committed.
        let conf = format!(
            "\nlisten_addresses = '127.0.0.1'\nport = {}\nunix_socket_directories = '{}'\n\
             synchronous_standby_names = '*'\nfsync = off\nmax_connections = 200\n\
             wal_keep_size = '256MB'\n",
            pair.primary.port,
            pair.dir.display()
        );
        append(&pair.primary.data.join("postgresql.conf"), &conf);
        pair.primary.start().await;
        run(
            bin.join("pg_basebackup"),
            [
                "-h",
                "127.0.0.1",
                "-p",
                &pair.primary.port.to_string(),
                "-U",
                "postgres",
                "-D",
                &pair.standby.data.display().to_string(),
                "-X",
                "stream",
                "-R",
                "--no-sync",
            ]
            .map(String::from)
            .to_vec(),
        )
        .await;
        // A standby gets its own port, and once promoted waits for no one.
        append(
            &pair.standby.data.join("postgresql.conf"),
            &format!(
                "\nport = {}\nsynchronous_standby_names = ''\n",
                pair.standby.port
            ),
        );
        pair.standby.start().await;
        let mut c = sqlx::PgConnection::connect(&pair.primary.url("postgres"))
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let state: Option<String> =
                sqlx::query_scalar("SELECT sync_state FROM pg_stat_replication")
                    .fetch_optional(&mut c)
                    .await
                    .unwrap();
            if state.as_deref() == Some("sync") {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the standby did not become synchronous:\n{}",
                pair.standby.log()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        sqlx::query("CREATE DATABASE relink")
            .execute(&mut c)
            .await
            .unwrap();
        pair
    }
}

impl Drop for Pair {
    fn drop(&mut self) {
        for c in [&self.primary, &self.standby] {
            let _ = Command::new(c.bin.join("pg_ctl"))
                .args([
                    "-D",
                    &c.data.display().to_string(),
                    "-m",
                    "immediate",
                    "stop",
                ])
                .output();
        }
        if std::thread::panicking() {
            eprintln!(
                "primary log:\n{}\nstandby log:\n{}",
                self.primary.log(),
                self.standby.log()
            );
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn append(path: &Path, text: &str) {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    f.write_all(text.as_bytes()).unwrap();
}

/// What the traffic saw, for the checks once it has stopped.
#[derive(Default)]
struct Seen {
    /// Redirects of the links made before the crash: (status, location).
    redirects: Vec<(u16, String)>,
    /// Links whose creation was answered 201: (code, url).
    created: Vec<(String, String)>,
    /// Statuses of failed creations.
    failed_writes: Vec<u16>,
    /// Reads of a link right after its creation was answered, with the
    /// position that answer carried: statuses.
    own_reads: Vec<u16>,
    /// When a creation was first answered 201 after the crash.
    first_write_after: Option<Instant>,
}

async fn post_link(http: &reqwest::Client, base: &str, key: &str, url: &str) -> reqwest::Response {
    http.post(format!("{base}/v1/links"))
        .bearer_auth(key)
        .header("content-type", "application/json")
        .body(json!({ "url": url }).to_string())
        .send()
        .await
        .unwrap()
}

async fn redirect_of(http: &reqwest::Client, base: &str, code: &str) -> (u16, String) {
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

async fn start_instance(url: &str, replica: &str) -> Running {
    let cfg = config(
        url,
        &[
            ("RELINK_DATABASE_REPLICA_URLS", replica),
            ("RELINK_REPLICA_API_READS", "true"),
        ],
    );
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn promoting_the_standby_under_traffic_loses_no_acknowledged_write() {
    let Some(bin) = usable_pg_bin() else { return };
    let pair = Pair::start(&bin).await;
    // The instances reach "the primary" through an address that moves to
    // the promoted standby; they read from the standby directly.
    let vip = ChaosProxy::start(pair.primary.addr()).await;
    let url = format!("postgres://postgres@{}/relink", vip.addr);
    let replica = pair.standby.url("relink");

    let cfg = config(&url, &[]);
    let store = open_db(&cfg).unwrap();
    migrate_with_retry(&store, Duration::from_secs(20))
        .await
        .unwrap();
    let alice = generate_key();
    store
        .insert_api_key("alice", "test", &hash_key(&alice))
        .await
        .unwrap();
    store.close().await;

    let one = start_instance(&url, &replica).await;
    let two = start_instance(&url, &replica).await;
    let (base1, base2) = (
        format!("http://{}", one.addr),
        format!("http://{}", two.addr),
    );
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();

    // Links made before the crash, in both instances' caches.
    let mut old = Vec::new();
    for i in 0..20 {
        let dest = format!("https://example.com/old/{i}");
        let resp = post_link(&http, &base1, &alice, &dest).await;
        assert_eq!(resp.status().as_u16(), 201);
        let body: Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
        old.push((body["code"].as_str().unwrap().to_owned(), dest));
    }
    for base in [&base1, &base2] {
        for (code, dest) in &old {
            assert_eq!(redirect_of(&http, base, code).await, (302, dest.clone()));
        }
    }

    let seen = Arc::new(Mutex::new(Seen::default()));
    let stop = Arc::new(AtomicBool::new(false));
    let crashed: Arc<Mutex<Option<Instant>>> = Arc::default();
    let mut traffic = Vec::new();
    // Redirects on both instances.
    for base in [base1.clone(), base2.clone()] {
        let (http, old, seen, stop) = (http.clone(), old.clone(), seen.clone(), stop.clone());
        traffic.push(tokio::spawn(async move {
            let mut i = 0;
            while !stop.load(Ordering::Acquire) {
                let (code, dest) = &old[i % old.len()];
                let (status, location) = redirect_of(&http, &base, code).await;
                let ok = status == 302 && &location == dest;
                seen.lock().unwrap().redirects.push((status, location));
                assert!(ok || status != 302, "{code} redirected to the wrong place");
                i += 1;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }));
    }
    // Writers on both instances, each reading its link back at once.
    for (w, base) in [base1.clone(), base2.clone(), base1.clone(), base2.clone()]
        .into_iter()
        .enumerate()
    {
        let (http, alice, seen, stop, crashed) = (
            http.clone(),
            alice.clone(),
            seen.clone(),
            stop.clone(),
            crashed.clone(),
        );
        traffic.push(tokio::spawn(async move {
            let mut i = 0;
            while !stop.load(Ordering::Acquire) {
                let dest = format!("https://example.com/new/{w}/{i}");
                i += 1;
                let sent = Instant::now();
                let resp = match http
                    .post(format!("{base}/v1/links"))
                    .bearer_auth(&alice)
                    .header("content-type", "application/json")
                    .body(json!({ "url": dest }).to_string())
                    .send()
                    .await
                {
                    Ok(r) => r,
                    Err(_) => {
                        seen.lock().unwrap().failed_writes.push(0);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let status = resp.status().as_u16();
                if status != 201 {
                    seen.lock().unwrap().failed_writes.push(status);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
                let after = resp
                    .headers()
                    .get("relink-read-after")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let body: Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
                let code = body["code"].as_str().unwrap().to_owned();
                {
                    let mut s = seen.lock().unwrap();
                    s.created.push((code.clone(), dest));
                    let crash = *crashed.lock().unwrap();
                    if crash.is_some_and(|c| sent > c) && s.first_write_after.is_none() {
                        s.first_write_after = Some(Instant::now());
                    }
                }
                let mut read = http
                    .get(format!("{base}/v1/links/{code}"))
                    .bearer_auth(&alice);
                if let Some(after) = after {
                    read = read.header("relink-read-after", after);
                }
                let status = read.send().await.map_or(0, |r| r.status().as_u16());
                seen.lock().unwrap().own_reads.push(status);
            }
        }));
    }

    // Traffic against the healthy pair.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let before = seen.lock().unwrap().created.len();
    assert!(before > 0, "no write went through before the crash");

    // The primary crashes; nothing answers at its address for a while.
    pair.primary
        .pg_ctl(&["-m", "immediate", "-w", "stop"])
        .await;
    let crash = Instant::now();
    *crashed.lock().unwrap() = Some(crash);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    // The standby is promoted, and the address moves to it.
    pair.standby.pg_ctl(&["-w", "-t", "60", "promote"]).await;
    vip.retarget(pair.standby.addr());
    let promoted = Instant::now();

    // Writes resume on the new primary.
    assert!(
        eventually(Duration::from_secs(30), || {
            let seen = seen.clone();
            async move { seen.lock().unwrap().first_write_after.is_some() }
        })
        .await,
        "no write went through after the promotion"
    );
    // Both change listeners follow the address to the new primary.
    for app in [&one.app, &two.app] {
        assert!(
            eventually(Duration::from_secs(20), || {
                let app = app.clone();
                async move { app.change_feed.load(Ordering::Acquire) }
            })
            .await,
            "a change listener did not reconnect"
        );
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    stop.store(true, Ordering::Release);
    for t in traffic {
        t.await.unwrap();
    }

    let seen = std::mem::take(&mut *seen.lock().unwrap());
    let window = seen.first_write_after.unwrap() - crash;
    eprintln!(
        "failover: writes resumed {:?} after the crash ({:?} after the promotion); \
         {} links created, {} creations failed, {} redirects",
        window,
        seen.first_write_after
            .unwrap()
            .saturating_duration_since(promoted),
        seen.created.len(),
        seen.failed_writes.len(),
        seen.redirects.len()
    );
    assert!(seen.created.len() > before, "no write after the crash");
    assert!(
        !seen.failed_writes.is_empty(),
        "no write failed: the crash did not happen under traffic"
    );

    // Every redirect of a cached link was answered, and correctly, through
    // the whole failover: from the cache while nothing could be asked.
    let wrong: Vec<_> = seen.redirects.iter().filter(|(s, _)| *s != 302).collect();
    assert!(
        wrong.is_empty(),
        "{} of {} redirects failed: {:?}",
        wrong.len(),
        seen.redirects.len(),
        &wrong[..wrong.len().min(10)]
    );
    // A writer never failed to find what it had just been told was
    // created: unavailable while the primary was gone, never missing.
    assert!(
        !seen.own_reads.contains(&404),
        "a link was missing right after its creation: {:?}",
        seen.own_reads
    );
    assert!(seen.own_reads.contains(&200));

    // No acknowledged write was lost: every link whose creation was
    // answered 201 exists on the new primary, and redirects on both.
    let mut c = sqlx::PgConnection::connect(&pair.standby.url("relink"))
        .await
        .unwrap();
    let in_recovery: bool = sqlx::query_scalar("SELECT pg_is_in_recovery()")
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert!(!in_recovery);
    for (code, dest) in &seen.created {
        let there: Option<String> = sqlx::query_scalar("SELECT code FROM links WHERE code = $1")
            .bind(code)
            .fetch_optional(&mut c)
            .await
            .unwrap();
        assert!(there.is_some(), "acknowledged link {code} was lost");
        for base in [&base1, &base2] {
            assert_eq!(
                redirect_of(&http, base, code).await,
                (302, dest.clone()),
                "{code} on {base}"
            );
        }
    }

    // Changes on the new primary reach the other instance: an edit made
    // through one is followed by the other, and a link created through
    // one is found by the other's code filter at once.
    let (code, _) = &old[0];
    let resp = http
        .patch(format!("{base1}/v1/links/{code}"))
        .bearer_auth(&alice)
        .header("content-type", "application/json")
        .body(json!({ "url": "https://example.com/edited" }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert!(
        eventually(Duration::from_secs(5), || {
            let (http, base2) = (http.clone(), base2.clone());
            async move {
                redirect_of(&http, &base2, code).await
                    == (302, "https://example.com/edited".to_owned())
            }
        })
        .await,
        "the other instance kept serving the old destination"
    );
    let resp = post_link(&http, &base1, &alice, "https://example.com/after").await;
    assert_eq!(resp.status().as_u16(), 201);
    let body: Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
    let fresh = body["code"].as_str().unwrap();
    assert_eq!(
        redirect_of(&http, &base2, fresh).await,
        (302, "https://example.com/after".to_owned())
    );
    assert_eq!(redirect_of(&http, &base2, "nosuchcodeatall").await.0, 404);

    // Reads go to the promoted server, which reports its own position.
    let before = two.app.db.replica_stats();
    let resp = http
        .get(format!("{base2}/v1/links"))
        .bearer_auth(&alice)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert!(two.app.db.replica_stats().replica > before.replica);

    one.shutdown().await;
    two.shutdown().await;
}
