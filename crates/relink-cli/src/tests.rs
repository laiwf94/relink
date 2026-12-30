//! The program end to end against the scripted server: what each command
//! sends and prints, help, and the mistakes it refuses. The same commands
//! against a real server and Postgres are in
//! crates/relink-server/tests/cli.rs.

use std::collections::HashMap;
use std::path::PathBuf;

use serde_json::{Value, json};

use super::*;
use crate::testserver::{Reply, TestServer};

struct Run {
    code: i32,
    out: String,
    err: String,
}

fn scratch() -> PathBuf {
    let mut b = [0u8; 6];
    getrandom::fill(&mut b).unwrap();
    let name: String = b.iter().map(|x| format!("{x:02x}")).collect();
    std::env::temp_dir().join(format!("relink-cli-test-{name}"))
}

struct World {
    dir: PathBuf,
    vars: HashMap<String, String>,
}

impl World {
    fn new() -> World {
        let dir = scratch();
        let mut vars = HashMap::new();
        vars.insert(
            "RELINK_CONFIG_DIR".to_owned(),
            dir.to_str().unwrap().to_owned(),
        );
        World { dir, vars }
    }

    fn with(mut self, k: &str, v: &str) -> World {
        self.vars.insert(k.to_owned(), v.to_owned());
        self
    }

    async fn run(&self, line: &[&str]) -> Run {
        let argv: Vec<String> = line.iter().map(|s| s.to_string()).collect();
        let env = Env::from_map(self.vars.clone());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&argv, &env, &mut out, &mut err).await;
        Run {
            code,
            out: String::from_utf8(out).unwrap(),
            err: String::from_utf8(err).unwrap(),
        }
    }

    fn sign_in_as(&self, server: &str) {
        let env = Env::from_map(self.vars.clone());
        config::save(
            &env,
            &Credentials {
                server: api::parse_base(server).unwrap().to_string(),
                api_key: "rlk_stored".into(),
                key_id: 9,
                workspace_id: 4,
                member: "ada".into(),
                scope: "links:read links:write".into(),
                expires_at: "2027-04-04T00:00:00Z".into(),
            },
        )
        .unwrap();
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn link(code: &str) -> Value {
    json!({
        "code": code, "domain": null, "short_url": format!("http://s/{code}"),
        "destinations": [{"url": "https://example.com/", "weight": 1, "healthy": null}],
        "enabled": true, "tags": ["a"], "folder": null, "version": 1,
        "redirect_type": 302, "expires_at": null, "max_clicks": null,
        "created_at": "2027-01-04T00:00:00Z", "updated_at": "2027-01-04T00:00:00Z",
    })
}

fn ok(body: Value) -> Reply {
    Reply::new(200, &body.to_string()).header("content-type", "application/json")
}

#[tokio::test]
async fn help_version_and_usage_errors() {
    let w = World::new();
    let r = w.run(&[]).await;
    assert_eq!(r.code, 0);
    assert!(
        r.out
            .starts_with("relink-cli 0.1.0: the relink command line")
    );
    assert!(
        r.out
            .contains("  links        Links (list, get, create, update, delete)\n"),
        "{}",
        r.out
    );
    assert!(r.out.contains("RELINK_API_KEY"));
    let r = w.run(&["links"]).await;
    assert!(
        r.out.contains("Usage: relink-cli links <command> [flags]"),
        "{}",
        r.out
    );
    assert!(r.out.contains("  create  Create a link\n"), "{}", r.out);
    let r = w.run(&["links", "create", "--help"]).await;
    assert!(
        r.out
            .starts_with("Create a link\n\nUsage: relink-cli links create URL [flags]\n")
    );
    assert!(
        r.out
            .contains("  --tag TAG               Tag the link (repeatable)\n"),
        "{}",
        r.out
    );
    let r = w.run(&["logout", "--help"]).await;
    assert!(!r.out.contains("\nFlags:"), "{}", r.out);
    assert_eq!(w.run(&["--version"]).await.out, "relink-cli 0.1.0\n");

    let r = w.run(&["links", "get"]).await;
    assert_eq!(r.code, 2);
    assert_eq!(
        r.err,
        "error: missing CODE; usage: relink-cli links get CODE [flags]\n"
    );
    assert_eq!(w.run(&["completions", "tcsh"]).await.code, 2);
    let r = w.run(&["completions", "bash"]).await;
    assert_eq!((r.code, r.out), (0, completions::script("bash").unwrap()));
}

#[tokio::test]
async fn which_server_and_key_are_used() {
    let w = World::new();
    let r = w.run(&["links", "list"]).await;
    assert_eq!(r.code, 2);
    assert!(r.err.contains("no server: pass --server URL"), "{}", r.err);
    let r = w
        .run(&["links", "list", "--server", "http://h.example"])
        .await;
    assert_eq!(r.code, 1);
    assert!(
        r.err
            .contains("not signed in: run relink-cli login --server http://h.example/"),
        "{}",
        r.err
    );
    assert!(w.run(&["whoami"]).await.err.contains("not signed in"));

    // The stored key goes only to the server it came from.
    w.sign_in_as("http://h.example");
    let r = w
        .run(&["links", "list", "--server", "http://other.example"])
        .await;
    assert!(
        r.err
            .contains("signed in to http://h.example/, not http://other.example/"),
        "{}",
        r.err
    );
    let r = w.run(&["links", "list", "--workspace", "w1"]).await;
    assert_eq!(r.code, 2);
    assert!(r.err.contains("--workspace must be a workspace ID"));

    let r = w.run(&["whoami"]).await;
    assert_eq!(r.code, 0);
    assert!(
        r.out.contains("member      ada\n") && r.out.contains("workspace   4\n"),
        "{}",
        r.out
    );
    let r = w.run(&["whoami", "--json"]).await;
    let v: Value = serde_json::from_str(&r.out).unwrap();
    assert_eq!(v["member"], "ada");
    assert!(v.get("api_key").is_none(), "the key is never printed");

    let w = w
        .with("RELINK_API_KEY", "rlk_env")
        .with("RELINK_SERVER", "http://e.example");
    let r = w.run(&["whoami", "--output", "json"]).await;
    let v: Value = serde_json::from_str(&r.out).unwrap();
    assert_eq!(
        v,
        json!({"server": "http://e.example/", "source": "RELINK_API_KEY"})
    );
    assert!(
        w.run(&["whoami"])
            .await
            .out
            .contains("RELINK_API_KEY with http://e.example/")
    );

    let r = w.run(&["logout"]).await;
    assert!(
        r.out
            .starts_with("Signed out of http://h.example/. The key itself (ID 9)"),
        "{}",
        r.out
    );
    assert_eq!(w.run(&["logout"]).await.out, "Not signed in.\n");
    assert_eq!(
        w.run(&["logout", "--json"]).await.out,
        "{\n  \"signed_out\": false\n}\n"
    );
}

#[tokio::test]
async fn links_send_what_their_flags_say() {
    let page1 = json!({"links": [link("a")], "next_cursor": "c1"});
    let page2 = json!({"links": [link("b")], "next_cursor": null});
    let server = TestServer::start(vec![
        ok(page1.clone()),
        ok(page1),
        ok(page2),
        Reply::new(201, &link("new").to_string()).header("etag", "\"1.1\""),
        ok(link("a")).header("etag", "\"1.2\""),
        Reply::new(204, ""),
        ok(link("a")).header("etag", "\"1.3\""),
    ])
    .await;
    let w = World::new()
        .with("RELINK_API_KEY", "rlk_env")
        .with("RELINK_WORKSPACE", "4");
    let base = server.base();
    let s = ["--server", base.as_str()];

    let r = w
        .run(
            &[
                &[
                    "links", "list", "--tag", "x", "--tag", "y", "--folder", "", "--limit", "1",
                ],
                &s[..],
            ]
            .concat(),
        )
        .await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(
        r.out.starts_with(
            "CODE  SHORT URL   DESTINATION           ENABLED  TAGS  FOLDER\na     http://s/a"
        ),
        "{}",
        r.out
    );
    assert_eq!(r.err, "More links: pass --all to list every page.\n");
    let r = w
        .run(
            &[
                &["links", "list", "--all", "--json", "--search", "ex"],
                &s[..],
            ]
            .concat(),
        )
        .await;
    let v: Value = serde_json::from_str(&r.out).unwrap();
    assert_eq!(v["links"].as_array().unwrap().len(), 2);
    assert_eq!(v["next_cursor"], Value::Null);
    assert_eq!(r.err, "");

    let r = w
        .run(
            &[
                &[
                    "links",
                    "create",
                    "https://example.com/",
                    "--code",
                    "new",
                    "--tag",
                    "t",
                    "--max-clicks",
                    "5",
                ][..],
                &[
                    "--redirect-type",
                    "301",
                    "--expires-at",
                    "2028-01-01T00:00:00Z",
                    "--idempotency-key",
                    "k1",
                ],
                &s[..],
            ]
            .concat(),
        )
        .await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("etag           \"1.1\"\n"), "{}", r.out);

    let r = w
        .run(
            &[
                &[
                    "links",
                    "update",
                    "a",
                    "--disable",
                    "--folder",
                    "",
                    "--clear-tags",
                    "--if-match",
                    "\"1.1\"",
                ],
                &s[..],
            ]
            .concat(),
        )
        .await;
    assert_eq!(r.code, 0, "{}", r.err);
    let r = w
        .run(
            &[
                &[
                    "links",
                    "delete",
                    "a",
                    "--domain",
                    "go.example.com",
                    "--json",
                ],
                &s[..],
            ]
            .concat(),
        )
        .await;
    assert_eq!(r.out, "{\n  \"deleted\": \"a\"\n}\n");
    let r = w
        .run(
            &[
                &[
                    "links",
                    "update",
                    "a",
                    "--enable",
                    "--tag",
                    "p",
                    "--folder",
                    "f",
                    "--url",
                    "https://x.example",
                    "--max-clicks",
                    "1",
                    "--expires-at",
                    "2029-01-01T00:00:00Z",
                ],
                &s[..],
            ]
            .concat(),
        )
        .await;
    assert_eq!(r.code, 0, "{}", r.err);

    let reqs = server.requests();
    assert_eq!(
        reqs[0].line,
        "GET /v2/links?limit=1&tag=x%2Cy&folder= HTTP/1.1"
    );
    assert_eq!(reqs[0].header("relink-workspace"), Some("4"));
    assert_eq!(reqs[0].header("authorization"), Some("Bearer rlk_env"));
    assert_eq!(reqs[1].line, "GET /v2/links?q=ex HTTP/1.1");
    assert_eq!(reqs[2].line, "GET /v2/links?q=ex&cursor=c1 HTTP/1.1");
    assert_eq!(reqs[3].line, "POST /v2/links HTTP/1.1");
    assert_eq!(reqs[3].header("idempotency-key"), Some("k1"));
    assert_eq!(
        serde_json::from_str::<Value>(&reqs[3].body).unwrap(),
        json!({"url": "https://example.com/", "alias": "new", "tags": ["t"], "max_clicks": 5,
               "redirect_type": 301, "expires_at": "2028-01-01T00:00:00Z"})
    );
    assert_eq!(reqs[4].line, "PATCH /v2/links/a HTTP/1.1");
    assert_eq!(reqs[4].header("if-match"), Some("\"1.1\""));
    assert_eq!(
        serde_json::from_str::<Value>(&reqs[4].body).unwrap(),
        json!({"enabled": false, "folder": null, "tags": []})
    );
    assert_eq!(
        reqs[5].line,
        "DELETE /v2/links/a?domain=go.example.com HTTP/1.1"
    );
    assert_eq!(
        serde_json::from_str::<Value>(&reqs[6].body).unwrap(),
        json!({"enabled": true, "folder": "f", "tags": ["p"], "url": "https://x.example",
               "max_clicks": 1, "expires_at": "2029-01-01T00:00:00Z"})
    );
}

#[tokio::test]
async fn refused_changes_and_api_errors() {
    let server = TestServer::start(vec![Reply::new(
        412,
        r#"{"error":{"code":"precondition_failed","message":"the link has changed","request_id":"rq"}}"#,
    )])
    .await;
    let w = World::new()
        .with("RELINK_API_KEY", "k")
        .with("RELINK_SERVER", &server.base());
    for (line, msg) in [
        (&["links", "update", "a"][..], "nothing to change"),
        (
            &["links", "update", "a", "--enable", "--disable"],
            "not both",
        ),
        (
            &["links", "update", "a", "--tag", "x", "--clear-tags"],
            "not both",
        ),
        (
            &["links", "update", "a", "--max-clicks", "x"],
            "whole number",
        ),
        (
            &["links", "create", "u", "--max-clicks", "x"],
            "whole number",
        ),
        (&["links", "list", "--limit", "0"], "from 1 to 100"),
        (&["links", "list", "--limit", "x"], "whole number"),
        (&["imports", "get", "x"], "a number"),
        (&["imports", "create", "links.txt"], "pass --format"),
    ] {
        let r = w.run(line).await;
        assert_eq!(r.code, 2, "{line:?}");
        assert!(r.err.contains(msg), "{line:?}: {}", r.err);
    }
    let r = w
        .run(&["links", "update", "a", "--enable", "--if-match", "\"0.1\""])
        .await;
    assert_eq!(r.code, 1);
    assert_eq!(
        r.err,
        "error: the link has changed (precondition_failed, HTTP 412, request rq)\n"
    );
    let r = w
        .run(&["imports", "create", "/nonexistent/links.csv"])
        .await;
    assert_eq!(r.code, 1);
    assert!(
        r.err.starts_with("error: reading /nonexistent/links.csv:"),
        "{}",
        r.err
    );
}

#[tokio::test]
async fn domains_imports_and_stats() {
    let domain = json!({"hostname": "go.example.com", "verified": false,
        "verification": {"type": "TXT", "name": "_relink.go.example.com", "value": "v=1"},
        "certificate": null, "created_at": "2027-01-04T00:00:00Z"});
    let queued = json!({"id": 7, "state": "queued", "processed": 0, "total": 0, "succeeded": 0, "failed": 0});
    let running = json!({"id": 7, "state": "running", "processed": 1, "total": 2, "succeeded": 1, "failed": 0, "errors": []});
    let done = json!({"id": 7, "state": "succeeded", "processed": 2, "total": 2, "succeeded": 1, "failed": 1,
        "errors": [{"row": 2, "code": "invalid_argument", "message": "bad url"}]});
    let stats = json!({"code": "a", "from": "2027-01-01", "to": "2027-01-02", "total_clicks": 3,
        "days": [], "countries": [], "devices": [{"value": "mobile", "clicks": 3}], "referrers": []});
    let server = TestServer::start(vec![
        ok(json!({"domains": [domain.clone()]})),
        Reply::new(201, &domain.to_string()).header("etag", "\"5\""),
        ok(domain.clone()),
        ok(domain.clone()),
        Reply::new(204, ""),
        Reply::new(202, &queued.to_string()),
        ok(running),
        ok(done.clone()),
        Reply::new(202, &queued.to_string()),
        ok(done),
        ok(stats),
    ])
    .await;
    let w = World::new()
        .with("RELINK_API_KEY", "k")
        .with("RELINK_SERVER", &server.base());

    let r = w.run(&["domains", "list"]).await;
    assert!(
        r.out.starts_with(
            "HOSTNAME        VERIFIED  CERTIFICATE  CHECKED  CREATED\ngo.example.com  no"
        ),
        "{}",
        r.out
    );
    let r = w.run(&["domains", "add", "go.example.com"]).await;
    assert!(
        r.out
            .contains("publish      _relink.go.example.com TXT \"v=1\"\n"),
        "{}",
        r.out
    );
    assert_eq!(w.run(&["domains", "get", "go.example.com"]).await.code, 0);
    assert_eq!(
        w.run(&["domains", "verify", "go.example.com"]).await.code,
        0
    );
    let r = w
        .run(&["domains", "delete", "go.example.com", "--if-match", "\"5\""])
        .await;
    assert_eq!(r.out, "Removed go.example.com\n");

    let dir = scratch();
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("links.CSV");
    std::fs::write(&file, "url\nhttps://a.example\nnot a url\n").unwrap();
    let r = w
        .run(&["imports", "create", file.to_str().unwrap(), "--wait"])
        .await;
    assert_eq!(r.code, 1, "a failed row fails --wait: {}", r.err);
    assert!(
        r.out.contains("state        succeeded\n")
            && r.out.contains("2    invalid_argument  bad url"),
        "{}",
        r.out
    );
    let nd = dir.join("links.ndjson");
    std::fs::write(&nd, "{\"url\":\"https://a.example\"}\n").unwrap();
    let r = w
        .run(&[
            "imports",
            "create",
            nd.to_str().unwrap(),
            "--format",
            "csv",
            "--json",
        ])
        .await;
    assert_eq!(r.code, 0);
    assert_eq!(
        serde_json::from_str::<Value>(&r.out).unwrap()["state"],
        "queued"
    );
    let r = w.run(&["imports", "get", "7", "--wait"]).await;
    assert_eq!(r.code, 1);
    std::fs::remove_dir_all(&dir).unwrap();

    let r = w
        .run(&[
            "stats",
            "a",
            "--from",
            "2027-01-01",
            "--to",
            "2027-01-02",
            "--domain",
            "go.example.com",
        ])
        .await;
    assert!(
        r.out.starts_with(
            "3 clicks on a from 2027-01-01 to 2027-01-02\n\nDEVICE  CLICKS\nmobile  3\n"
        ),
        "{}",
        r.out
    );

    let reqs = server.requests();
    let lines: Vec<&str> = reqs.iter().map(|r| r.line.as_str()).collect();
    assert_eq!(
        lines,
        [
            "GET /v2/domains HTTP/1.1",
            "POST /v2/domains HTTP/1.1",
            "GET /v2/domains/go.example.com HTTP/1.1",
            "POST /v2/domains/go.example.com/verify HTTP/1.1",
            "DELETE /v2/domains/go.example.com HTTP/1.1",
            "POST /v2/jobs/import HTTP/1.1",
            "GET /v2/jobs/7 HTTP/1.1",
            "GET /v2/jobs/7 HTTP/1.1",
            "POST /v2/jobs/import HTTP/1.1",
            "GET /v2/jobs/7 HTTP/1.1",
            "GET /v2/links/a/stats?domain=go.example.com&from=2027-01-01&to=2027-01-02 HTTP/1.1",
        ]
    );
    assert_eq!(reqs[1].body, r#"{"hostname":"go.example.com"}"#);
    assert_eq!(reqs[4].header("if-match"), Some("\"5\""));
    assert_eq!(reqs[5].header("content-type"), Some("text/csv"));
    assert_eq!(reqs[5].header("idempotency-key"), None);
    assert_eq!(reqs[5].body, "url\nhttps://a.example\nnot a url\n");
    assert_eq!(reqs[8].header("content-type"), Some("text/csv"));
    assert_eq!(format_of("a.jsonl"), Some("ndjson"));
}

#[tokio::test]
async fn login_polls_until_approved_and_keeps_the_key() {
    let start = json!({"device_code": "rld_x", "user_code": "BCDF-GHJK",
        "verification_uri": "http://s/console/device",
        "verification_uri_complete": "http://s/console/device?code=BCDF-GHJK",
        "expires_in": 900, "interval": 1});
    let server = TestServer::start(vec![
        ok(start.clone()),
        Reply::new(
            400,
            r#"{"error":"authorization_pending","error_description":"waiting"}"#,
        ),
        Reply::new(
            400,
            r#"{"error":"slow_down","error_description":"slower","interval":1}"#,
        ),
        Reply::new(
            429,
            r#"{"error":{"code":"rate_limited","message":"slow","request_id":"r"}}"#,
        ),
        ok(
            json!({"access_token": "rlk_new", "token_type": "Bearer", "expires_in": 7_776_000,
            "scope": "links:read", "key_id": 11, "workspace_id": 4, "member": "ada"}),
        ),
    ])
    .await;
    let w = World::new();
    let r = w
        .run(&["login", "--server", &server.base(), "--scope", "links:read"])
        .await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(
        r.err
            .contains("    http://s/console/device?code=BCDF-GHJK\n"),
        "{}",
        r.err
    );
    assert!(r.err.contains("Key saved in"), "{}", r.err);
    assert!(
        r.out.starts_with(&format!(
            "Signed in to {}/ as ada in workspace 4 (scopes: links:read).",
            server.base()
        )),
        "{}",
        r.out
    );
    let reqs = server.requests();
    assert_eq!(reqs[0].line, "POST /v1/auth/device HTTP/1.1");
    assert_eq!(reqs[0].body, "client_id=relink-cli&scope=links%3Aread");
    assert_eq!(
        reqs[1].body,
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=rld_x&client_id=relink-cli"
    );
    let creds = config::load(&Env::from_map(w.vars.clone()))
        .unwrap()
        .unwrap();
    assert_eq!((creds.api_key.as_str(), creds.key_id), ("rlk_new", 11));

    // Denied, expired, refused at the start, and a broken answer.
    for (replies, msg) in [
        (
            vec![
                ok(start.clone()),
                Reply::new(400, r#"{"error":"access_denied","error_description":"no"}"#),
            ],
            "was denied",
        ),
        (
            vec![
                ok(start.clone()),
                Reply::new(
                    400,
                    r#"{"error":"expired_token","error_description":"late"}"#,
                ),
            ],
            "expired",
        ),
        (
            vec![
                ok(start.clone()),
                Reply::new(
                    400,
                    r#"{"error":"invalid_grant","error_description":"gone"}"#,
                ),
            ],
            "signing in failed: gone (invalid_grant)",
        ),
        (
            vec![ok(start.clone()), ok(json!({"token_type": "Bearer"}))],
            "missing the key",
        ),
        (
            vec![Reply::new(
                400,
                r#"{"error":"invalid_scope","error_description":"bad scope"}"#,
            )],
            "starting sign-in failed: bad scope (invalid_scope)",
        ),
        (
            vec![Reply::new(
                429,
                r#"{"error":{"code":"rate_limited","message":"slow"}}"#,
            )],
            "starting sign-in failed: slow (rate_limited)",
        ),
        (
            vec![Reply::new(502, "<html>")],
            "starting sign-in failed: unexpected answer",
        ),
        (vec![ok(json!({"user_code": "x"}))], "has no device_code"),
    ] {
        let server = TestServer::start(replies).await;
        let r = World::new()
            .run(&["login", "--server", &server.base()])
            .await;
        assert_eq!(r.code, 1, "{msg}");
        assert!(r.err.contains(msg), "{msg}: {}", r.err);
    }
    let dead = TestServer::closed_port().await;
    let r = World::new().run(&["login", "--server", &dead]).await;
    assert!(r.err.contains("could not reach"), "{}", r.err);
    assert_eq!(
        oauth_error(&json!({"error": {"x": 1}}), "d").to_string(),
        "d failed: error"
    );
}

#[tokio::test]
async fn an_unwritable_output_is_an_error() {
    struct Broken;
    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("closed"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let env = Env::from_map(HashMap::new());
    let mut err = Vec::new();
    let code = run(&["--version".to_owned()], &env, &mut Broken, &mut err).await;
    assert_eq!(code, 1);
    assert_eq!(
        String::from_utf8(err).unwrap(),
        "error: writing output: closed\n"
    );
    // Env::process reads the real environment.
    assert!(Env::process().var("PATH").is_some());
}
