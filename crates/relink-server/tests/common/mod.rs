//! Shared test harness: a throwaway database per test, a TCP proxy that can
//! cut the database off, and a running server with API keys.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use relink_server::auth::{generate_key, hash_key};
use relink_server::config::Config;
use relink_server::server::{Running, migrate_with_retry, open_db, start};
use relink_server::store::Db;
use sqlx::Connection;
use sqlx::postgres::{PgConnectOptions, PgConnection};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// Admin connection URL for the test Postgres, from RELINK_TEST_DATABASE_URL.
/// Returns None (and the test is skipped with a message) when it is unset,
/// except under CI, where a missing database is a failure.
pub fn admin_url() -> Option<String> {
    match std::env::var("RELINK_TEST_DATABASE_URL") {
        Ok(u) if !u.is_empty() => Some(u),
        _ => {
            if std::env::var("CI").is_ok() {
                panic!("RELINK_TEST_DATABASE_URL must be set in CI");
            }
            eprintln!("skipping: set RELINK_TEST_DATABASE_URL to run database tests");
            None
        }
    }
}

/// A fresh, empty database. Dropped (best effort) when the guard is dropped.
pub struct TestDb {
    pub url: String,
    pub name: String,
    admin: String,
}

impl TestDb {
    pub async fn create(admin: &str) -> TestDb {
        let mut suffix = [0u8; 6];
        getrandom::fill(&mut suffix).unwrap();
        let name = format!("relink_test_{}", relink_server::util::hex_encode(&suffix));
        let mut conn = PgConnection::connect(admin)
            .await
            .expect("connect to test postgres");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&mut conn)
            .await
            .expect("create test database");
        let opts = PgConnectOptions::from_str(admin).unwrap().database(&name);
        let url = format!(
            "postgres://{}:{}@{}:{}/{}",
            opts.get_username(),
            password(admin),
            opts.get_host(),
            opts.get_port(),
            name
        );
        TestDb {
            url,
            name,
            admin: admin.to_owned(),
        }
    }

    /// The same database reached through `proxy`.
    pub fn url_via(&self, proxy: SocketAddr) -> String {
        let opts = PgConnectOptions::from_str(&self.url).unwrap();
        format!(
            "postgres://{}:{}@{}/{}",
            opts.get_username(),
            password(&self.url),
            proxy,
            self.name
        )
    }
}

fn password(url: &str) -> String {
    url::Url::parse(url)
        .unwrap()
        .password()
        .unwrap_or_default()
        .to_owned()
}

impl Drop for TestDb {
    fn drop(&mut self) {
        // DROP DATABASE forces an immediate checkpoint, which writes out every
        // dirty buffer on the server, the other tests' included. With about
        // 150 tests that is about 150 I/O bursts, landing on whichever tests
        // are still running; on a CI runner's disk one burst held a click
        // flush past its 2 s timeout (#83). CI's Postgres is discarded with
        // the job, so there the databases (about 10 MB each) are left in
        // place instead.
        if std::env::var_os("CI").is_some() {
            return;
        }
        let admin = self.admin.clone();
        let name = self.name.clone();
        // A dedicated runtime: Drop may run inside or outside one.
        let _ = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                if let Ok(mut conn) = PgConnection::connect(&admin).await {
                    let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
                    )))
                    .execute(&mut conn)
                    .await;
                }
            });
        })
        .join();
    }
}

/// A TCP proxy in front of Postgres. `cut()` drops every connection and
/// refuses new ones (accepts and immediately closes them), as if the database
/// had stopped; `restore()` brings it back. `retarget()` moves it to another
/// server, as a virtual IP or DNS name moves in a failover.
pub struct ChaosProxy {
    pub addr: SocketAddr,
    target: Arc<Mutex<SocketAddr>>,
    down: Arc<AtomicBool>,
    conns: Arc<Mutex<Vec<JoinHandle<()>>>>,
    accept: JoinHandle<()>,
}

impl ChaosProxy {
    pub async fn start(target: SocketAddr) -> ChaosProxy {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let down = Arc::new(AtomicBool::new(false));
        let conns: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::default();
        let target = Arc::new(Mutex::new(target));
        let (d, c, t) = (down.clone(), conns.clone(), target.clone());
        let accept = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    continue;
                };
                if d.load(Ordering::SeqCst) {
                    drop(client);
                    continue;
                }
                let to = *t.lock().unwrap();
                let task = tokio::spawn(async move {
                    if let Ok(mut server) = TcpStream::connect(to).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                    }
                });
                c.lock().unwrap().push(task);
            }
        });
        ChaosProxy {
            addr,
            target,
            down,
            conns,
            accept,
        }
    }

    pub fn cut(&self) {
        self.down.store(true, Ordering::SeqCst);
        for t in self.conns.lock().unwrap().drain(..) {
            t.abort();
        }
    }

    pub fn restore(&self) {
        self.down.store(false, Ordering::SeqCst);
    }

    /// Drops every connection and sends new ones to `to`.
    pub fn retarget(&self, to: SocketAddr) {
        *self.target.lock().unwrap() = to;
        for t in self.conns.lock().unwrap().drain(..) {
            t.abort();
        }
    }
}

impl Drop for ChaosProxy {
    fn drop(&mut self) {
        self.accept.abort();
        self.cut();
    }
}

/// Where the test Postgres listens (host:port from the admin URL).
pub fn pg_addr(admin: &str) -> SocketAddr {
    let opts = PgConnectOptions::from_str(admin).unwrap();
    let host = match opts.get_host() {
        "localhost" => "127.0.0.1",
        h => h,
    };
    format!("{host}:{}", opts.get_port()).parse().unwrap()
}

/// The key encryption key every test server runs with.
pub const TEST_KEK: &str = "6b656b206f662074686520746573742073657276657273206f6e6c7921212121";

/// Base configuration for tests; `extra` overrides any variable.
pub fn config(database_url: &str, extra: &[(&str, &str)]) -> Config {
    let mut vars: HashMap<String, String> = [
        ("RELINK_DATABASE_URL", database_url),
        ("RELINK_ADDR", "127.0.0.1:0"),
        ("RELINK_ADMIN_ADDR", "127.0.0.1:0"),
        ("RELINK_COOKIE_KEY", &"5a".repeat(32)),
        ("RELINK_COOKIE_SECURE", "false"),
        ("RELINK_HEALTH_ENABLED", "false"),
        // The daily recheck would take down links that tests list after
        // writing them, racing what those tests check (a report's own
        // takedown, a redirect before it). Its tests turn it on.
        ("RELINK_REPUTATION_RECHECK_S", "0"),
        // Tests play the CDN from loopback.
        ("RELINK_TRUSTED_PROXIES", "127.0.0.1,::1"),
        ("RELINK_COUNTRY_HEADER", "cf-ipcountry"),
        ("RELINK_CLICK_FLUSH_MS", "50"),
        // Generous: connection set-up (SCRAM) is slow in instrumented builds.
        ("RELINK_DB_TIMEOUT_MS", "5000"),
        ("RELINK_API_RATE", "1000"),
        ("RELINK_API_BURST", "1000"),
        ("RELINK_SHUTDOWN_TIMEOUT_S", "5"),
        // Domain verification never leaves the machine: nothing listens
        // here, so lookups fail at once. Tests that verify domains run a
        // FakeDns and point RELINK_DNS_SERVERS at it.
        ("RELINK_DNS_SERVERS", "127.0.0.1:1"),
        // Redirect chains are followed through this server's own links
        // only, so creating a link to example.com asks nobody. Tests of
        // other sites' redirects serve them on loopback and set `all`.
        ("RELINK_CHAIN_FOLLOW", "links"),
        // Certificate and ACME account keys are sealed under this.
        ("RELINK_KEY_ENCRYPTION_KEY", TEST_KEK),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    for (k, v) in extra {
        vars.insert(k.to_string(), v.to_string());
    }
    Config::from_vars(&move |k| vars.get(k).cloned()).expect("test config")
}

/// A running server on a fresh database, optionally behind a chaos proxy,
/// with API keys for alice and bob.
pub struct Harness {
    pub db: TestDb,
    pub proxy: ChaosProxy,
    pub server: Option<Running>,
    pub store: Db,
    pub http: reqwest::Client,
    pub alice: String,
    pub bob: String,
    pub base: String,
    pub admin: String,
}

impl Harness {
    /// `{db}` in a value of `extra` is replaced with the new database's
    /// name (for replica URLs).
    pub async fn start(admin: &str, extra: &[(&str, &str)]) -> Harness {
        let db = TestDb::create(admin).await;
        let proxy = ChaosProxy::start(pg_addr(admin)).await;
        let extra: Vec<(&str, String)> = extra
            .iter()
            .map(|(k, v)| (*k, v.replace("{db}", &db.name)))
            .collect();
        let extra: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let cfg = config(&db.url_via(proxy.addr), &extra);
        let store = open_db(&cfg).unwrap();
        migrate_with_retry(&store, Duration::from_secs(10))
            .await
            .unwrap();
        let alice = generate_key();
        let bob = generate_key();
        store
            .insert_api_key("alice", "test", &hash_key(&alice))
            .await
            .unwrap();
        store
            .insert_api_key("bob", "test", &hash_key(&bob))
            .await
            .unwrap();
        // The server gets its own pool; shutting it down must not close ours.
        let server = start(cfg.clone(), open_db(&cfg).unwrap()).await.unwrap();
        let app = server.app.clone();
        assert!(
            eventually(Duration::from_secs(5), || {
                let app = app.clone();
                async move { app.change_feed.load(Ordering::Acquire) }
            })
            .await,
            "change feed did not connect"
        );
        let base = format!("http://{}", server.addr);
        let admin = format!("http://{}", server.admin_addr);
        Harness {
            db,
            proxy,
            server: Some(server),
            store,
            http: client(),
            alice,
            bob,
            base,
            admin,
        }
    }

    /// Another instance on the same database (and proxy).
    pub async fn second_instance(&self, extra: &[(&str, &str)]) -> Running {
        let cfg = config(&self.db.url_via(self.proxy.addr), extra);
        let store = open_db(&cfg).unwrap();
        let running = start(cfg, store).await.unwrap();
        let app = running.app.clone();
        assert!(
            eventually(Duration::from_secs(5), || {
                let app = app.clone();
                async move { app.change_feed.load(Ordering::Acquire) }
            })
            .await,
            "change feed did not connect"
        );
        running
    }

    pub fn app(&self) -> &Arc<relink_server::server::App> {
        &self.server.as_ref().unwrap().app
    }

    pub async fn shutdown(&mut self) {
        if let Some(s) = self.server.take() {
            s.shutdown().await;
        }
    }

    pub async fn api(
        &self,
        method: reqwest::Method,
        path: &str,
        key: &str,
        body: Option<serde_json::Value>,
    ) -> (u16, serde_json::Value) {
        let mut req = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(key);
        if let Some(b) = body {
            req = req
                .header("content-type", "application/json")
                .body(b.to_string());
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap();
        let json = if text.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text))
        };
        (status, json)
    }

    pub async fn create(&self, body: serde_json::Value) -> serde_json::Value {
        let (status, json) = self
            .api(reqwest::Method::POST, "/v1/links", &self.alice, Some(body))
            .await;
        assert_eq!(status, 201, "create failed: {json}");
        json
    }

    /// GET /{code} without following redirects.
    pub async fn visit(&self, code: &str, headers: &[(&str, &str)]) -> reqwest::Response {
        let mut req = self.http.get(format!("{}/{code}", self.base));
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        req.send().await.unwrap()
    }

    pub async fn metrics(&self) -> String {
        self.http
            .get(format!("{}/metrics", self.admin))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    }
}

/// An HTTP client that never follows redirects and never uses proxies.
pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap()
}

/// Reads one metric value (first line starting with `name`).
pub fn metric(text: &str, name: &str) -> f64 {
    text.lines()
        .find(|l| l.starts_with(name) && l[name.len()..].starts_with([' ']))
        .and_then(|l| l.rsplit(' ').next())
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("metric {name} not found"))
}

/// Polls `f` until it returns true or the timeout passes.
pub async fn eventually<F, Fut>(timeout: Duration, mut f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if f().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

/// Inserts a link into its owner's personal workspace (created on first
/// use), the way an API request with that owner's key would.
pub async fn insert_link(
    store: &Db,
    new: &relink_server::store::NewLink,
    code_len: usize,
) -> Result<relink_server::store::StoredLink, relink_server::store::DbError> {
    let ws = store.personal_workspace(&new.owner).await?;
    store.tenant(ws).insert_link(new, code_len).await
}

/// A migrated store on `url`, with the test configuration.
pub async fn open_store(url: &str) -> Db {
    let store = open_db(&config(url, &[])).unwrap();
    migrate_with_retry(&store, Duration::from_secs(10))
        .await
        .unwrap();
    store
}

/// An enabled link to one destination, with an alias, for `owner`.
pub fn new_link_for(owner: &str, alias: &str) -> relink_server::store::NewLink {
    relink_server::store::NewLink {
        owner: owner.to_owned(),
        alias: Some(alias.to_owned()),
        destinations: vec![relink_server::model::Destination {
            url: "https://example.com/".into(),
            weight: 1,
        }],
        redirect_status: 302,
        expires_at: None,
        max_clicks: None,
        geo: None,
        fallback_url: None,
        enabled: true,
        health_check: false,
        rules: Default::default(),
        app: Default::default(),
        protection: Default::default(),
        conversion_window_days: None,
        optimize_conversions: false,
        tags: Vec::new(),
        folder: None,
        domain: None,
    }
}

/// A recursive resolver on loopback that answers TXT questions from a
/// table the test edits: names it does not know get NXDOMAIN. UDP only,
/// which is all relink needs for answers this small.
pub struct FakeDns {
    pub addr: SocketAddr,
    records: Arc<Mutex<HashMap<String, Vec<String>>>>,
    task: JoinHandle<()>,
}

impl FakeDns {
    pub async fn start() -> FakeDns {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let records: Arc<Mutex<HashMap<String, Vec<String>>>> = Arc::default();
        let table = records.clone();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    continue;
                };
                let answer = fake_answer(&buf[..n], &table.lock().unwrap());
                if let Some(answer) = answer {
                    let _ = sock.send_to(&answer, from).await;
                }
            }
        });
        FakeDns {
            addr,
            records,
            task,
        }
    }

    /// Sets the TXT records of `name` (an empty list removes it).
    pub fn set_txt(&self, name: &str, texts: &[&str]) {
        let mut r = self.records.lock().unwrap();
        if texts.is_empty() {
            r.remove(name);
        } else {
            r.insert(
                name.to_owned(),
                texts.iter().map(|t| t.to_string()).collect(),
            );
        }
    }
}

impl Drop for FakeDns {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Answers a one-question query from `table`.
fn fake_answer(query: &[u8], table: &HashMap<String, Vec<String>>) -> Option<Vec<u8>> {
    if query.len() < 17 {
        return None;
    }
    let mut labels = Vec::new();
    let mut pos = 12;
    loop {
        let len = *query.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        labels.push(String::from_utf8_lossy(query.get(pos..pos + len)?).to_lowercase());
        pos += len;
    }
    let question_end = pos + 4;
    let name = labels.join(".");
    let texts = table.get(&name);
    let mut out = query[..2].to_vec();
    let rcode = if texts.is_some() { 0 } else { 3 };
    out.extend_from_slice(&[0x81, 0x80 | rcode, 0, 1]);
    out.extend_from_slice(&(texts.map_or(0, Vec::len) as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(query.get(12..question_end)?);
    for t in texts.into_iter().flatten() {
        // The owner as a pointer to the question's name.
        out.extend_from_slice(&[0xc0, 12, 0, 16, 0, 1, 0, 0, 1, 44]);
        let bytes = t.as_bytes();
        let mut rdata = Vec::new();
        for chunk in bytes.chunks(255) {
            rdata.push(chunk.len() as u8);
            rdata.extend_from_slice(chunk);
        }
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata);
    }
    Some(out)
}

/// A 32-byte key from 64 hex characters.
pub fn hex32(hex: &str) -> [u8; 32] {
    relink_server::util::hex_decode(hex)
        .and_then(|b| b.try_into().ok())
        .expect("64 hex characters")
}
