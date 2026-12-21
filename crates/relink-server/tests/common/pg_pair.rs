//! A Postgres primary and a synchronous streaming standby of it, started
//! with the server binaries (`initdb`, `pg_ctl`, `pg_basebackup`) from
//! RELINK_TEST_PG_BIN, else `pg_config --bindir`, else the newest
//! /usr/lib/postgresql/*/bin. Postgres will not run as root, so as root (or
//! without binaries) the tests using it are skipped, except under CI, where
//! that is a failure. Shared by tests/failover.rs and tests/scaleout_walk.rs.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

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
pub fn usable_pg_bin() -> Option<PathBuf> {
    let why = match pg_bin() {
        Ok(_) if is_root() => "Postgres does not run as root".to_owned(),
        Ok(d) => return Some(d),
        Err(why) => why,
    };
    if std::env::var_os("CI").is_some() {
        panic!("this test must run in CI: {why}");
    }
    eprintln!("skipping: {why}");
    None
}

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Runs a Postgres binary to completion, off the async threads.
pub async fn run(bin: PathBuf, args: Vec<String>) {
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
pub struct Cluster {
    pub bin: PathBuf,
    pub data: PathBuf,
    pub port: u16,
}

impl Cluster {
    pub fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    pub fn url(&self, db: &str) -> String {
        format!("postgres://postgres@127.0.0.1:{}/{db}", self.port)
    }

    pub async fn pg_ctl(&self, args: &[&str]) {
        let mut all = vec!["-D".to_owned(), self.data.display().to_string()];
        all.extend(args.iter().map(|a| a.to_string()));
        run(self.bin.join("pg_ctl"), all).await;
    }

    pub async fn start(&self) {
        let log = self.data.with_extension("log").display().to_string();
        self.pg_ctl(&["-w", "-t", "60", "-l", &log, "start"]).await;
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(self.data.with_extension("log")).unwrap_or_default()
    }
}

/// A primary and a streaming standby it replicates to synchronously, in a
/// directory of their own, stopped and removed on drop.
pub struct Pair {
    pub dir: PathBuf,
    pub primary: Cluster,
    pub standby: Cluster,
}

impl Pair {
    pub async fn start(bin: &Path) -> Pair {
        Pair::start_with(bin, "").await
    }

    /// With `conf` added to the primary's postgresql.conf (and so to the
    /// standby's, which is copied from it).
    pub async fn start_with(bin: &Path, conf: &str) -> Pair {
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
             wal_keep_size = '256MB'\n{conf}\n",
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
        // The pair, and any cluster a test made beside them (a restore).
        let running = std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|d| d.join("postmaster.pid").is_file());
        for data in running {
            let _ = Command::new(self.primary.bin.join("pg_ctl"))
                .args(["-D", &data.display().to_string(), "-m", "immediate", "stop"])
                .output();
        }
        if std::thread::panicking() {
            // The pair's logs, then any other cluster's (a restore's).
            let mut logs: Vec<PathBuf> = std::fs::read_dir(&self.dir)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "log"))
                .collect();
            logs.sort_by_key(|p| {
                let name = p.file_stem().and_then(|n| n.to_str()).unwrap_or("");
                (name != "primary", name != "standby", p.clone())
            });
            for log in logs {
                let name = log.file_stem().and_then(|n| n.to_str()).unwrap_or("?");
                let text = std::fs::read_to_string(&log).unwrap_or_default();
                eprintln!("{name} log:\n{text}");
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn append(path: &Path, text: &str) {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    f.write_all(text.as_bytes()).unwrap();
}
