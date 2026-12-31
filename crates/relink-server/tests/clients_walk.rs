//! Week 10 end to end (docs/DESIGN.md, "API v2 and its clients, start to
//! finish"): a team run from the command line over API v2, on two
//! instances sharing one database, with Grace signed in through an OpenID
//! Connect provider.
//!
//! Grace runs `relink-cli login` against one instance and approves its code
//! on the console page of the other; the command line gets a key for the
//! team's workspace. With it she adds the team's domain and verifies it
//! with its DNS record, and creates a link on it. She then changes the link
//! in the console, so the ETag the command line held is stale: its change
//! is refused with 412 until it reads the link again. A create retried
//! with its idempotency key at the other instance is answered from storage,
//! once; the same key with another body is refused. v1 answers say when v1
//! ends and name their v2 successor; v2 and the redirect path do not. An
//! NDJSON import with a bad line reports that line. Real visits at both
//! instances are counted, and the command line's stats are the API's. Every
//! change is in the audit log, by the command line's key or Grace's
//! session, and its chain verifies. Revoked in the console, the key stops
//! working for the command line.

mod common;
#[path = "common/idp.rs"]
mod idp;

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{FakeDns, eventually};
use idp::*;
use relink_cli::Env;
use reqwest::Method;
use reqwest::header::{self, HeaderMap};
use serde_json::{Value, json};
use sqlx::Row;

const HOST: &str = "go.clients-walk.net";
const BROWSER: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36";
const IPHONE: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 \
                      Version/17.4 Mobile/15E148 Safari/604.1";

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

/// The command line with its own configuration directory.
struct Cli {
    dir: std::path::PathBuf,
}

struct Out {
    code: i32,
    out: String,
    err: String,
}

impl Cli {
    fn new() -> Cli {
        let mut b = [0u8; 6];
        getrandom::fill(&mut b).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "relink-clients-walk-{}",
            relink_server::util::hex_encode(&b)
        ));
        Cli { dir }
    }

    fn env(&self) -> Env {
        Env::from_map(HashMap::from([(
            "RELINK_CONFIG_DIR".to_owned(),
            self.dir.to_str().unwrap().to_owned(),
        )]))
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

    /// Runs a command that must succeed and returns what it printed.
    async fn ok(&self, line: &[&str]) -> String {
        let r = self.run(line).await;
        assert_eq!(r.code, 0, "{line:?}: {}{}", r.out, r.err);
        r.out
    }

    /// Runs a command that must succeed, with --json, and returns its JSON.
    async fn json(&self, line: &[&str]) -> Value {
        let mut line = line.to_vec();
        line.push("--json");
        let out = self.ok(&line).await;
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"))
    }

    /// The key `login` stored, as a program using an SDK would be given it.
    fn stored_key(&self) -> String {
        let text = std::fs::read_to_string(self.dir.join("credentials.json")).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        v["api_key"].as_str().unwrap().to_owned()
    }
}

impl Drop for Cli {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The text after `marker` in `html` up to the next `end`.
fn after(html: &str, marker: &str, end: char) -> String {
    let at = html
        .find(marker)
        .unwrap_or_else(|| panic!("{marker} in {html}"))
        + marker.len();
    html[at..at + html[at..].find(end).unwrap()].to_owned()
}

fn esc(s: &str) -> String {
    relink_console::query_escape(s)
}

/// A console page at `base`; its status and HTML.
async fn page(http: &reqwest::Client, base: &str, path: &str, jar: &str) -> (u16, String) {
    let resp = http
        .get(format!("{base}{path}"))
        .header(header::COOKIE, jar)
        .send()
        .await
        .unwrap();
    (resp.status().as_u16(), resp.text().await.unwrap())
}

async fn ok_page(http: &reqwest::Client, base: &str, path: &str, jar: &str) -> String {
    let (status, html) = page(http, base, path, jar).await;
    assert_eq!(status, 200, "{path}: {html}");
    html
}

async fn form(
    http: &reqwest::Client,
    base: &str,
    path: &str,
    jar: &str,
    body: &str,
) -> reqwest::Response {
    http.post(format!("{base}{path}"))
        .header(header::COOKIE, jar)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body.to_owned())
        .send()
        .await
        .unwrap()
}

/// One API request: status, headers and JSON body (Null when empty).
async fn call(
    http: &reqwest::Client,
    base: &str,
    method: Method,
    path: &str,
    key: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (u16, HeaderMap, Value) {
    let mut req = http
        .request(method, format!("{base}{path}"))
        .bearer_auth(key);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    if let Some(b) = body {
        req = req
            .header(header::CONTENT_TYPE, "application/json")
            .body(b.to_string());
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let text = resp.text().await.unwrap();
    let json = if text.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or(Value::String(text))
    };
    (status, headers, json)
}

fn hdr<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// The `field  value` line of a one-record table.
fn field(table: &str, name: &str) -> String {
    table
        .lines()
        .find_map(|l| {
            l.strip_prefix(name)
                .filter(|rest| rest.starts_with(' '))
                .map(|rest| rest.trim().to_owned())
        })
        .unwrap_or_else(|| panic!("{name} in {table}"))
}

/// A visit to `code` on the team's domain at `base`.
async fn visit(
    http: &reqwest::Client,
    base: &str,
    code: &str,
    ip: &str,
    country: &str,
    agent: &str,
) -> reqwest::Response {
    http.get(format!("{base}/{code}"))
        .header(header::HOST, HOST)
        .header("x-forwarded-for", ip)
        .header("cf-ipcountry", country)
        .header(header::USER_AGENT, agent)
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn a_team_runs_from_the_command_line_over_api_v2() {
    let idp = Idp::start().await;
    let dns = FakeDns::start().await;
    let dns_addr = dns.addr.to_string();
    let Some(mut h) = start(
        &idp,
        &[
            ("RELINK_DNS_SERVERS", &dns_addr),
            ("RELINK_JOB_POLL_MS", "20"),
        ],
    )
    .await
    else {
        return;
    };
    let idp_env = idp.env();
    let mut second_env: Vec<(&str, &str)> = idp_env.iter().map(|(k, v)| (*k, v.as_str())).collect();
    second_env.extend([
        ("RELINK_AUTH_LOOKUP_RATE_PER_IP", "1000"),
        ("RELINK_DNS_SERVERS", dns_addr.as_str()),
        ("RELINK_JOB_POLL_MS", "20"),
    ]);
    let second = h.second_instance(&second_env).await;
    let (a, b) = (h.base.clone(), format!("http://{}", second.addr));
    let http = h.http.clone();

    // The operator gives the team a workspace; Grace signs in to the console
    // for the first time and becomes its owner.
    let team: i64 =
        sqlx::query_scalar("INSERT INTO workspaces (name) VALUES ('team') RETURNING id")
            .fetch_one(h.store.pool())
            .await
            .unwrap();
    let grace = sign_in(
        &h,
        &idp,
        json!({"sub": "grace-1", "email": "grace@example.com", "email_verified": true,
               "name": "Grace Hopper", "preferred_username": "grace"}),
    )
    .await;
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member, role) VALUES ($1, 'grace', 'owner')",
    )
    .bind(team)
    .execute(h.store.pool())
    .await
    .unwrap();
    let jar = format!("relink_session={grace}; relink_console_ws={team}");

    // 1. The command line signs in against one instance; Grace approves its
    //    code for the team on the other instance's console page.
    let cli = Cli::new();
    let (out, err) = (Shared::default(), Shared::default());
    let task = {
        let argv: Vec<String> = ["login", "--server", &a]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let env = cli.env();
        let (mut o, mut e) = (out.clone(), err.clone());
        tokio::spawn(async move { relink_cli::run(&argv, &env, &mut o, &mut e).await })
    };
    let code = loop {
        let text = err.text();
        if let Some(i) = text.find("shows the code ") {
            break text[i + 15..i + 24].to_owned();
        }
        assert!(!task.is_finished(), "login ended early: {text}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let approve_at = format!("/console/device?code={code}");
    assert!(
        err.text().contains(&format!("{approve_at}\n")),
        "{}",
        err.text()
    );
    let html = ok_page(&http, &b, &approve_at, &jar).await;
    assert!(
        html.contains("<strong>relink-cli</strong> is asking to sign in as you."),
        "{html}"
    );
    assert!(html.contains(&format!("<dd><code>{code}</code></dd>")));
    assert!(
        html.contains(&format!(
            "<option value=\"{team}\" selected>team (owner)</option>"
        )),
        "{html}"
    );
    let csrf = after(&html, "name=\"csrf\" value=\"", '"');
    let resp = form(
        &http,
        &b,
        "/console/device",
        &jar,
        &format!("csrf={csrf}&code={code}&workspace={team}&decision=approve"),
    )
    .await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    let status = tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .expect("login finished")
        .unwrap();
    assert_eq!(status, 0, "{}", err.text());
    assert!(
        out.text()
            .starts_with(&format!("Signed in to {a}/ as grace in workspace {team} ")),
        "{}",
        out.text()
    );
    let who = cli.json(&["whoami"]).await;
    assert_eq!(
        (who["member"].as_str(), who["workspace_id"].as_i64()),
        (Some("grace"), Some(team))
    );
    let key_id = who["key_id"].as_i64().unwrap();
    let key = cli.stored_key();
    assert!(key.starts_with("rlk_"));
    assert!(!out.text().contains(&key) && !err.text().contains(&key));

    // 2. The team's domain, added and proved with its TXT record.
    let added = cli.ok(&["domains", "add", HOST]).await;
    let publish = field(&added, "publish");
    let record = publish
        .strip_prefix(&format!("_relink-challenge.{HOST} TXT \""))
        .and_then(|r| r.strip_suffix('"'))
        .unwrap_or_else(|| panic!("{publish}"))
        .to_owned();
    assert!(
        record.starts_with("relink-domain-verification="),
        "{record}"
    );
    dns.set_txt(&format!("_relink-challenge.{HOST}"), &[&record]);
    let domain = cli.json(&["domains", "verify", HOST]).await;
    assert_eq!(domain["verified"], true, "{domain}");

    // 3. A link on it.
    let link = cli
        .json(&[
            "links",
            "create",
            "https://example.com/launch",
            "--code",
            "launch",
            "--domain",
            HOST,
            "--tag",
            "launch",
        ])
        .await;
    assert_eq!(
        (link["code"].as_str(), link["domain"].as_str()),
        (Some("launch"), Some(HOST)),
        "{link}"
    );
    let held = field(
        &cli.ok(&["links", "get", "launch", "--domain", HOST]).await,
        "etag",
    );
    assert!(held.ends_with(".1\""), "{held}");

    // 4. Grace changes the link in the console at the other instance. The
    //    ETag the command line holds is stale now: its change is refused
    //    and the console's stands, until it reads the link again.
    let link_page = format!("/console/links/launch?domain={HOST}");
    let html = ok_page(&http, &b, &link_page, &jar).await;
    let version = after(&html, "name=\"version\" value=\"", '"');
    let resp = form(
        &http,
        &b,
        &link_page,
        &jar,
        &format!(
            "csrf={csrf}&version={version}&destinations={}&redirect_type=302&tags=launch\
             &folder=&enabled=on",
            esc("https://example.com/launch?utm_source=short")
        ),
    )
    .await;
    assert_eq!(resp.status(), 303, "{}", resp.text().await.unwrap());
    let stale = cli
        .run(&[
            "links",
            "update",
            "launch",
            "--domain",
            HOST,
            "--url",
            "https://example.com/old",
            "--if-match",
            &held,
        ])
        .await;
    assert_eq!(stale.code, 1, "{}", stale.out);
    assert!(
        stale
            .err
            .contains("(precondition_failed, HTTP 412, request "),
        "{}",
        stale.err
    );
    let now = cli.ok(&["links", "get", "launch", "--domain", HOST]).await;
    assert_eq!(
        field(&now, "destination"),
        "https://example.com/launch?utm_source=short"
    );
    let fresh = field(&now, "etag");
    assert!(fresh.ends_with(".2\""), "{fresh}");
    let changed = cli
        .json(&[
            "links",
            "update",
            "launch",
            "--domain",
            HOST,
            "--max-clicks",
            "1000",
            "--tag",
            "launch",
            "--tag",
            "q1",
            "--if-match",
            &fresh,
        ])
        .await;
    assert_eq!(
        (changed["version"].as_i64(), changed["max_clicks"].as_i64()),
        (Some(3), Some(1000)),
        "{changed}"
    );
    assert_eq!(changed["tags"], json!(["launch", "q1"]));

    // 5. A program using the same key creates a link with an idempotency
    //    key at one instance; its retry at the other is answered from
    //    storage, and the same key with another body is refused.
    let body = json!({"url": "https://example.com/careers", "alias": "careers"});
    let idem = [("idempotency-key", "walk-careers-1")];
    let (s1, h1, first) = call(
        &http,
        &a,
        Method::POST,
        "/v2/links",
        &key,
        &idem,
        Some(body.clone()),
    )
    .await;
    assert_eq!(s1, 201, "{first}");
    assert_eq!(hdr(&h1, "location"), Some("/v2/links/careers"));
    assert_eq!(hdr(&h1, "idempotent-replayed"), None);
    let (s2, h2, again) = call(
        &http,
        &b,
        Method::POST,
        "/v2/links",
        &key,
        &idem,
        Some(body),
    )
    .await;
    assert_eq!(s2, 201, "{again}");
    assert_eq!(hdr(&h2, "idempotent-replayed"), Some("true"));
    assert_eq!(again, first, "the stored answer");
    assert_eq!(hdr(&h2, "etag"), hdr(&h1, "etag"));
    let (s3, _, reused) = call(
        &http,
        &b,
        Method::POST,
        "/v2/links",
        &key,
        &idem,
        Some(json!({"url": "https://example.com/jobs", "alias": "careers"})),
    )
    .await;
    assert_eq!(
        (s3, reused["error"]["code"].as_str()),
        (422, Some("idempotency_key_reused"))
    );
    let made: i64 = sqlx::query_scalar("SELECT count(*) FROM links WHERE code = 'careers'")
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    assert_eq!(made, 1, "made once");
    let etag = hdr(&h1, "etag").unwrap().to_owned();
    let (s, _, _) = call(
        &http,
        &b,
        Method::GET,
        "/v2/links/careers",
        &key,
        &[("if-none-match", &etag)],
        None,
    )
    .await;
    assert_eq!(s, 304);

    // 6. v1 says when it ends and names its successor; v2 and the redirect
    //    path do not.
    let path = format!("/links/launch?domain={HOST}");
    let (s, v1h, v1) = call(
        &http,
        &b,
        Method::GET,
        &format!("/v1{path}"),
        &key,
        &[],
        None,
    )
    .await;
    assert_eq!(s, 200, "{v1}");
    assert_eq!(hdr(&v1h, "deprecation"), Some("@1799020800"));
    assert_eq!(hdr(&v1h, "sunset"), Some("Mon, 05 Jul 2027 00:00:00 GMT"));
    assert_eq!(
        hdr(&v1h, "link"),
        Some("</v2/links/launch>; rel=\"successor-version\"")
    );
    let (s, v2h, v2) = call(
        &http,
        &b,
        Method::GET,
        &format!("/v2{path}"),
        &key,
        &[],
        None,
    )
    .await;
    assert_eq!(s, 200, "{v2}");
    assert!(!v2h.contains_key("sunset") && !v2h.contains_key("deprecation"));
    assert_eq!(v1, v2, "one handler answers both");
    assert_eq!(
        hdr(&v2h, "etag"),
        Some(fresh.replace(".2\"", ".3\"").as_str())
    );

    // 7. An NDJSON import with a bad line: the command line waits for the
    //    job and names the line.
    let file = cli.dir.join("spring.ndjson");
    std::fs::write(
        &file,
        "{\"url\":\"https://example.com/spring/1\",\"alias\":\"spring1\",\"tags\":[\"spring\"]}\n\
         {\"url\":\"not a url\",\"alias\":\"spring-bad\"}\n\
         {\"url\":\"https://example.com/spring/2\",\"alias\":\"spring2\",\"tags\":[\"spring\"]}\n",
    )
    .unwrap();
    let r = cli
        .run(&["imports", "create", file.to_str().unwrap(), "--wait"])
        .await;
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    assert_eq!(field(&r.out, "state"), "succeeded", "{}", r.out);
    assert_eq!(
        (field(&r.out, "succeeded"), field(&r.out, "failed")),
        ("2".to_owned(), "1".to_owned())
    );
    assert!(
        r.out
            .contains("\nROW  CODE              MESSAGE\n2    invalid_argument  "),
        "{}",
        r.out
    );
    let spring = cli.json(&["links", "list", "--tag", "spring"]).await;
    let mut codes: Vec<&str> = spring["links"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["code"].as_str().unwrap())
        .collect();
    codes.sort_unstable();
    assert_eq!(codes, ["spring1", "spring2"]);

    // 8. Visitors at both instances are sent where the console said, and
    //    the command line's stats are the API's.
    let visits = [
        (&a, "203.0.113.1", "DE", IPHONE),
        (&b, "203.0.113.2", "US", BROWSER),
        (&a, "203.0.113.3", "US", IPHONE),
        (&b, "203.0.113.4", "FR", BROWSER),
        (&a, "203.0.113.5", "US", BROWSER),
    ];
    for (base, ip, country, agent) in visits {
        let r = visit(&http, base, "launch", ip, country, agent).await;
        assert_eq!(r.status(), 302);
        assert_eq!(
            r.headers()[header::LOCATION],
            "https://example.com/launch?utm_source=short"
        );
        assert!(!r.headers().contains_key("sunset"));
    }
    let counted = eventually(Duration::from_secs(10), || async {
        let s = cli.json(&["stats", "launch", "--domain", HOST]).await;
        s["total_clicks"] == 5
    })
    .await;
    assert!(counted, "every visit is counted");
    let stats = cli.json(&["stats", "launch", "--domain", HOST]).await;
    let (s, _, api) = call(
        &http,
        &b,
        Method::GET,
        &format!("/v2/links/launch/stats?domain={HOST}"),
        &key,
        &[],
        None,
    )
    .await;
    assert_eq!(s, 200, "{api}");
    assert_eq!(stats, api, "the command line prints the API's answer");
    let text = cli.ok(&["stats", "launch", "--domain", HOST]).await;
    assert!(text.starts_with("5 clicks on launch from "), "{text}");

    // 9. The audit log: the key made by Grace's approval, then every change
    //    by the command line's key, except the console's own.
    let rows = sqlx::query(
        "SELECT actor, via, action FROM audit_log WHERE workspace_id = $1 ORDER BY seq",
    )
    .bind(team)
    .fetch_all(h.store.pool())
    .await
    .unwrap();
    let by_key = format!("key:{key_id}");
    let mut changes: Vec<(String, &str, String)> = Vec::new();
    for r in &rows {
        let via: String = r.get("via");
        let actor: Option<String> = r.get("actor");
        let action: String = r.get("action");
        let how = if via == by_key {
            "key"
        } else if via.starts_with("session:") {
            "session"
        } else {
            panic!("{via} {action}")
        };
        let entry = (actor.unwrap(), how, action);
        if changes.last() != Some(&entry) {
            changes.push(entry);
        }
    }
    let changes: Vec<(&str, &str, &str)> = changes
        .iter()
        .map(|(a, b, c)| (a.as_str(), *b, c.as_str()))
        .collect();
    assert_eq!(
        changes,
        [
            ("grace", "session", "key.create"),
            ("grace", "key", "domain.create"),
            ("grace", "key", "domain.verify"),
            ("grace", "key", "link.create"),
            ("grace", "session", "link.update"),
            ("grace", "key", "link.update"),
            ("grace", "key", "link.create"),
            // The import and its two links.
            ("grace", "key", "job.create"),
            ("grace", "key", "link.create"),
        ]
    );
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_relink"))
        .args(["audit-verify"])
        .env("RELINK_DATABASE_URL", &h.db.url)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 10. Signing out of the command line keeps the key, as it says. Grace
    //     revokes it on the console of the instance the command line
    //     uses, where it stops working at once (other instances follow
    //     within their key cache's 30 s).
    let r = cli.run(&["logout"]).await;
    assert!(
        r.out.starts_with(&format!("Signed out of {a}")),
        "{}",
        r.out
    );
    let (s, _, _) = call(&http, &a, Method::GET, "/v2/links", &key, &[], None).await;
    assert_eq!(s, 200, "the key outlives the sign-out");
    let html = ok_page(&http, &a, "/console/keys", &jar).await;
    assert!(
        html.contains(&format!(
            "relink-cli (device sign-in) <span class=\"hint\">#{key_id}</span>"
        )),
        "{html}"
    );
    let resp = form(
        &http,
        &a,
        "/console/keys/revoke",
        &jar,
        &format!("csrf={csrf}&id={key_id}"),
    )
    .await;
    assert_eq!(resp.status(), 303, "{}", resp.text().await.unwrap());
    let env_cli = HashMap::from([
        ("RELINK_API_KEY".to_owned(), key.clone()),
        ("RELINK_SERVER".to_owned(), a.clone()),
        (
            "RELINK_CONFIG_DIR".to_owned(),
            cli.dir.to_str().unwrap().to_owned(),
        ),
    ]);
    let (mut o, mut e) = (Vec::new(), Vec::new());
    let argv = vec!["links".to_owned(), "list".to_owned()];
    let status = relink_cli::run(&argv, &Env::from_map(env_cli), &mut o, &mut e).await;
    let e = String::from_utf8(e).unwrap();
    assert_eq!(status, 1, "{e}");
    assert!(e.contains("(unauthenticated, HTTP 401"), "{e}");

    second.shutdown().await;
    h.shutdown().await;
}
