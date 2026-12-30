//! The relink command line against a real server and Postgres: device
//! sign-in approved on the console's page, then links (with ETags),
//! domains, an import with a bad row, and stats, each through
//! `relink_cli::run` with the key `login` stored.

mod common;

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Harness, admin_url};
use relink_cli::Env;
use relink_server::oidc::IdClaims;
use relink_server::session::NewUser;
use serde_json::Value;

/// Output shared with the test while a command runs.
#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Vec<u8>>>);

impl Write for Shared {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Shared {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

struct Cli {
    vars: HashMap<String, String>,
    dir: std::path::PathBuf,
}

struct Out {
    code: i32,
    out: String,
    err: String,
}

impl Out {
    fn json(&self) -> Value {
        serde_json::from_str(&self.out).unwrap_or_else(|e| panic!("{e}: {}", self.out))
    }
}

impl Cli {
    fn new() -> Cli {
        let mut b = [0u8; 6];
        getrandom::fill(&mut b).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "relink-cli-e2e-{}",
            relink_server::util::hex_encode(&b)
        ));
        let vars = HashMap::from([(
            "RELINK_CONFIG_DIR".to_owned(),
            dir.to_str().unwrap().to_owned(),
        )]);
        Cli { vars, dir }
    }

    fn env(&self) -> Env {
        Env::from_map(self.vars.clone())
    }

    async fn run(&self, line: &[&str]) -> Out {
        let argv: Vec<String> = line.iter().map(|s| s.to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = relink_cli::run(&argv, &self.env(), &mut out, &mut err).await;
        Out {
            code,
            out: String::from_utf8(out).unwrap(),
            err: String::from_utf8(err).unwrap(),
        }
    }

    /// Runs a command that must succeed, with --json, and returns its JSON.
    async fn json(&self, line: &[&str]) -> Value {
        let mut line = line.to_vec();
        line.push("--json");
        let r = self.run(&line).await;
        assert_eq!(r.code, 0, "{line:?}: {}", r.err);
        r.json()
    }
}

impl Drop for Cli {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn session(h: &Harness, subject: &str) -> (String, String, i64) {
    let claims = IdClaims {
        subject: subject.into(),
        email: None,
        email_verified: false,
        name: None,
        preferred_username: Some(subject.into()),
    };
    let user = h
        .store
        .sign_in_user(&NewUser {
            issuer: "https://idp.example.com",
            claims: &claims,
        })
        .await
        .unwrap();
    let (cookie, csrf) = h
        .store
        .create_session(user.id, Duration::from_secs(3_600))
        .await
        .unwrap();
    let personal = h.store.personal_workspace(&user.member).await.unwrap();
    (format!("relink_session={cookie}"), csrf, personal)
}

/// Signs in through the CLI, approving the code on the console as `who`.
async fn login(h: &Harness, cli: &Cli, who: &str, extra: &[&str]) -> Out {
    let (cookie, csrf, ws) = session(h, who).await;
    let mut argv: Vec<String> = vec!["login".into(), "--server".into(), h.base.clone()];
    argv.extend(extra.iter().map(|s| s.to_string()));
    let env = cli.env();
    let (out, err) = (Shared::default(), Shared::default());
    let (mut o, mut e) = (out.clone(), err.clone());
    let task = tokio::spawn(async move { relink_cli::run(&argv, &env, &mut o, &mut e).await });

    // The code the person is asked to check, from what the CLI printed.
    let code = loop {
        let text = err.text();
        if let Some(i) = text.find("shows the code ") {
            break text[i + 15..i + 24].to_owned();
        }
        assert!(!task.is_finished(), "login ended early: {text}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(
        err.text()
            .contains(&format!("/console/device?code={code}\n")),
        "{}",
        err.text()
    );
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", &csrf)
        .append_pair("code", &code)
        .append_pair("workspace", &ws.to_string())
        .append_pair("decision", "approve")
        .finish();
    let resp = h
        .http
        .post(format!("{}/console/device", h.base))
        .header("cookie", &cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    let code = tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .expect("login finished")
        .unwrap();
    Out {
        code,
        out: out.text(),
        err: err.text(),
    }
}

macro_rules! harness {
    () => {{
        let Some(admin) = admin_url() else { return };
        Harness::start(
            &admin,
            &[
                ("RELINK_AUTH_LOOKUP_RATE_PER_IP", "1000"),
                ("RELINK_JOB_POLL_MS", "20"),
            ],
        )
        .await
    }};
}

#[tokio::test]
async fn sign_in_then_links_domains_imports_and_stats() {
    let mut h = harness!();
    let cli = Cli::new();

    let r = login(&h, &cli, "ada", &[]).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains(" as ada in workspace "), "{}", r.out);
    let who = cli.json(&["whoami"]).await;
    assert_eq!(who["member"], "ada");
    assert_eq!(
        who["scope"],
        "links:read links:write stats:read conversions:write"
    );
    // The key is stored, privately, and named for the program on the server.
    let stored = std::fs::read_to_string(cli.dir.join("credentials.json")).unwrap();
    assert!(stored.contains("\"api_key\": \"rlk_"), "{stored}");
    let name: String = sqlx::query_scalar("SELECT name FROM api_keys WHERE id = $1")
        .bind(who["key_id"].as_i64().unwrap())
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    assert_eq!(name, "relink-cli (device sign-in)");

    // Links: create, read back with its ETag, change it only while the
    // ETag matches, list, delete.
    let link = cli
        .json(&[
            "links",
            "create",
            "https://example.com/cli",
            "--code",
            "cli-spring",
            "--tag",
            "spring",
            "--folder",
            "campaigns",
        ])
        .await;
    assert_eq!(link["code"], "cli-spring");
    assert_eq!(link["tags"], serde_json::json!(["spring"]));
    let shown = cli.run(&["links", "get", "cli-spring"]).await;
    assert_eq!(shown.code, 0, "{}", shown.err);
    let etag = shown
        .out
        .lines()
        .find_map(|l| l.strip_prefix("etag"))
        .unwrap()
        .trim()
        .to_owned();
    assert!(etag.starts_with('"') && etag.ends_with(".1\""), "{etag}");
    let changed = cli
        .json(&[
            "links",
            "update",
            "cli-spring",
            "--disable",
            "--if-match",
            &etag,
        ])
        .await;
    assert_eq!(
        (changed["enabled"].as_bool(), changed["version"].as_i64()),
        (Some(false), Some(2))
    );
    let stale = cli
        .run(&[
            "links",
            "update",
            "cli-spring",
            "--enable",
            "--if-match",
            &etag,
        ])
        .await;
    assert_eq!(stale.code, 1);
    assert!(
        stale
            .err
            .contains("(precondition_failed, HTTP 412, request "),
        "{}",
        stale.err
    );
    let r = cli.run(&["links", "list", "--tag", "spring"]).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.starts_with("CODE        SHORT URL"), "{}", r.out);
    assert!(
        r.out.contains("cli-spring") && r.out.contains("https://example.com/cli  no "),
        "{}",
        r.out
    );

    // Stats for the link (no clicks yet), in a range.
    let stats = cli
        .json(&[
            "stats",
            "cli-spring",
            "--from",
            "2027-01-01",
            "--to",
            "2027-01-03",
        ])
        .await;
    assert_eq!(stats["total_clicks"], 0);
    assert_eq!(
        (stats["from"].as_str(), stats["to"].as_str()),
        (Some("2027-01-01"), Some("2027-01-03"))
    );
    let r = cli.run(&["stats", "cli-spring"]).await;
    assert!(
        r.out.starts_with("0 clicks on cli-spring from "),
        "{}",
        r.out
    );

    // An import with one bad row: --wait reports it and fails.
    let file = cli.dir.join("links.csv");
    std::fs::write(
        &file,
        "url,code,tags\nhttps://example.com/one,cli-one,imported\nnot a url,cli-two,\n",
    )
    .unwrap();
    let r = cli
        .run(&["imports", "create", file.to_str().unwrap(), "--wait"])
        .await;
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(r.out.contains("state        succeeded\n"), "{}", r.out);
    assert!(
        r.out.contains("succeeded    1\nfailed       1\n"),
        "{}",
        r.out
    );
    assert!(
        r.out
            .contains("\nROW  CODE              MESSAGE\n2    invalid_argument  "),
        "{}",
        r.out
    );
    let page = cli.json(&["links", "list", "--tag", "imported"]).await;
    assert_eq!(page["links"][0]["code"], "cli-one");
    let id = r
        .out
        .lines()
        .find_map(|l| l.strip_prefix("id "))
        .unwrap()
        .trim()
        .to_owned();
    let job = cli.json(&["imports", "get", &id]).await;
    assert_eq!(
        (job["kind"].as_str(), job["failed"].as_i64()),
        (Some("import"), Some(1))
    );

    // Every page with --all.
    for i in 0..3 {
        cli.json(&[
            "links",
            "create",
            &format!("https://example.com/p{i}"),
            "--tag",
            "paged",
        ])
        .await;
    }
    let all = cli
        .json(&["links", "list", "--tag", "paged", "--limit", "2", "--all"])
        .await;
    assert_eq!(all["links"].as_array().unwrap().len(), 3);
    let first = cli
        .json(&["links", "list", "--tag", "paged", "--limit", "2"])
        .await;
    assert!(first["next_cursor"].is_string());

    let deleted = cli.json(&["links", "delete", "cli-spring"]).await;
    assert_eq!(deleted["deleted"], "cli-spring");
    let r = cli.run(&["links", "get", "cli-spring"]).await;
    assert_eq!(r.code, 1);
    assert!(r.err.contains("(not_found, HTTP 404"), "{}", r.err);

    // Domains: add shows the TXT record; a lookup that finds nothing
    // leaves it unverified; remove.
    let r = cli.run(&["domains", "add", "go.example.com"]).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(
        r.out.contains(
            "publish      _relink-challenge.go.example.com TXT \"relink-domain-verification="
        ),
        "{}",
        r.out
    );
    let list = cli.json(&["domains", "list"]).await;
    assert_eq!(list["domains"][0]["hostname"], "go.example.com");
    let r = cli.run(&["domains", "verify", "go.example.com"]).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(
        r.out.contains("check_error  no DNS resolver answered"),
        "{}",
        r.out
    );
    let got = cli.json(&["domains", "get", "go.example.com"]).await;
    assert_eq!(got["verified"], false);
    let r = cli.run(&["domains", "delete", "go.example.com"]).await;
    assert_eq!(r.out, "Removed go.example.com\n", "{}", r.err);

    // Signed out, the stored key is forgotten.
    let r = cli.run(&["logout"]).await;
    assert!(r.out.starts_with("Signed out of "), "{}", r.out);
    let r = cli.run(&["links", "list", "--server", &h.base]).await;
    assert!(r.err.contains("not signed in"), "{}", r.err);
    h.shutdown().await;
}

#[tokio::test]
async fn a_narrow_sign_in_gets_only_its_scopes() {
    let mut h = harness!();
    let cli = Cli::new();
    let r = login(&h, &cli, "bea", &["--scope", "links:read"]).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(cli.json(&["whoami"]).await["scope"], "links:read");
    assert_eq!(
        cli.json(&["links", "list"]).await["links"],
        serde_json::json!([])
    );
    let r = cli.run(&["links", "create", "https://example.com/"]).await;
    assert_eq!(r.code, 1);
    assert!(r.err.contains("(permission_denied, HTTP 403"), "{}", r.err);
    // A key in the environment wins over the stored one.
    let mut env_cli = Cli::new();
    env_cli
        .vars
        .insert("RELINK_API_KEY".into(), h.alice.clone());
    env_cli.vars.insert("RELINK_SERVER".into(), h.base.clone());
    let made = env_cli
        .json(&["links", "create", "https://example.com/alice"])
        .await;
    assert!(made["code"].is_string());
    h.shutdown().await;
}
