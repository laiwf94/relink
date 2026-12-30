//! The relink command line (docs/DESIGN.md, "The command line"): device
//! sign-in, links, domains, imports and stats over API v2, printed as
//! tables or as the API's JSON.
//!
//! [`run`] is the whole program with its input, environment and output
//! passed in, so the tests drive it in-process against a real server.

pub mod api;
mod args;
pub mod completions;
pub mod config;
mod output;
pub mod spec;
#[cfg(test)]
mod testserver;

use std::collections::HashMap;
use std::io::Write;
use std::time::Duration;

use reqwest::Method;
use serde_json::{Map, Value, json};

use crate::api::{Body, Call, Client, Error};
use crate::args::{Invocation, Parsed, usage_line};
use crate::config::Credentials;
use crate::spec::{COMMANDS, Command, GLOBAL, group_about, groups, under};

/// The client ID device sign-in sends: shown on the approval page and in
/// the name of the key.
pub const CLIENT_ID: &str = "relink-cli";

/// Looks up an environment variable.
pub type Lookup = Box<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// The process environment, or a fixed one in tests.
pub struct Env {
    pub get: Lookup,
}

impl Env {
    pub fn process() -> Env {
        Env {
            get: Box::new(|k| std::env::var(k).ok()),
        }
    }

    pub fn from_map(map: HashMap<String, String>) -> Env {
        Env {
            get: Box::new(move |k| map.get(k).cloned()),
        }
    }

    fn var(&self, k: &str) -> Option<String> {
        (self.get)(k).filter(|v| !v.is_empty())
    }
}

type Out<'a> = &'a mut (dyn Write + Send);

/// Runs one command line (without the program name) and returns the exit
/// status: 0 on success, 1 when the command failed, 2 for a usage error.
pub async fn run(argv: &[String], env: &Env, out: Out<'_>, err: Out<'_>) -> i32 {
    match dispatch(argv, env, out, err).await {
        Ok(code) => code,
        Err(e) => {
            let _ = writeln!(err, "error: {e}");
            e.exit_code()
        }
    }
}

async fn dispatch(argv: &[String], env: &Env, out: Out<'_>, err: Out<'_>) -> Result<i32, Error> {
    let inv = match args::parse(argv).map_err(Error::Usage)? {
        Parsed::Help(words) => {
            write(out, &help(&words))?;
            return Ok(0);
        }
        Parsed::Version => {
            write(out, &format!("relink-cli {}\n", env!("CARGO_PKG_VERSION")))?;
            return Ok(0);
        }
        Parsed::Run(inv) => inv,
    };
    let json = inv.has("json") || inv.value("output") == Some("json");
    let mut cx = Cx {
        inv: &inv,
        env,
        json,
        out,
        err,
    };
    let path: Vec<&str> = inv.command.path.to_vec();
    match path.as_slice() {
        ["login"] => cx.login().await,
        ["logout"] => cx.logout(),
        ["whoami"] => cx.whoami(),
        ["completions"] => {
            let shell = &inv.args[0];
            let script = completions::script(shell).ok_or_else(|| {
                Error::Usage(format!(
                    "no completions for {shell:?}; choose bash, zsh or fish"
                ))
            })?;
            write(cx.out, &script)?;
            Ok(0)
        }
        _ => {
            let client = cx.client()?;
            match path.as_slice() {
                ["links", "list"] => cx.links_list(&client).await,
                ["links", "get"] => cx.links_get(&client).await,
                ["links", "create"] => cx.links_create(&client).await,
                ["links", "update"] => cx.links_update(&client).await,
                ["links", "delete"] => cx.links_delete(&client).await,
                ["domains", sub] => cx.domains(&client, sub).await,
                ["imports", "create"] => cx.imports_create(&client).await,
                ["imports", "get"] => cx.imports_get(&client).await,
                ["stats"] => cx.stats(&client).await,
                _ => unreachable!("every command in the table is dispatched"),
            }
        }
    }
}

fn write(w: Out<'_>, s: &str) -> Result<(), Error> {
    w.write_all(s.as_bytes())
        .and_then(|()| w.flush())
        .map_err(|e| Error::Other(format!("writing output: {e}")))
}

struct Cx<'a, 'o> {
    inv: &'a Invocation,
    env: &'a Env,
    json: bool,
    out: Out<'o>,
    err: Out<'o>,
}

impl Cx<'_, '_> {
    /// Prints the API's JSON with --output json, else the table.
    fn show(&mut self, body: &Value, table: impl FnOnce(&Value) -> String) -> Result<i32, Error> {
        let text = if self.json {
            let mut s = serde_json::to_string_pretty(body).expect("JSON");
            s.push('\n');
            s
        } else {
            table(body)
        };
        write(self.out, &text)?;
        Ok(0)
    }

    fn note(&mut self, s: &str) -> Result<(), Error> {
        write(self.err, s)
    }

    fn server(&self, creds: Option<&Credentials>) -> Result<url::Url, Error> {
        let given = self
            .inv
            .value("server")
            .map(str::to_owned)
            .or_else(|| self.env.var("RELINK_SERVER"))
            .or_else(|| creds.map(|c| c.server.clone()))
            .ok_or_else(|| {
                Error::Usage(
                    "no server: pass --server URL, set RELINK_SERVER, or run relink-cli login"
                        .into(),
                )
            })?;
        api::parse_base(&given)
    }

    /// The API client: the server, then RELINK_API_KEY or the stored key,
    /// which is only ever sent to the server it came from.
    fn client(&self) -> Result<Client, Error> {
        let creds = config::load(self.env).map_err(Error::Other)?;
        let base = self.server(creds.as_ref())?;
        let key = match (self.env.var("RELINK_API_KEY"), &creds) {
            (Some(k), _) => k,
            (None, Some(c)) if api::parse_base(&c.server).ok().as_ref() == Some(&base) => {
                c.api_key.clone()
            }
            (None, Some(c)) => {
                return Err(Error::Other(format!(
                    "signed in to {}, not {}: run relink-cli login --server {} or set RELINK_API_KEY",
                    c.server, base, base
                )));
            }
            (None, None) => {
                return Err(Error::Other(format!(
                    "not signed in: run relink-cli login --server {base} or set RELINK_API_KEY"
                )));
            }
        };
        let workspace = self
            .inv
            .value("workspace")
            .map(str::to_owned)
            .or_else(|| self.env.var("RELINK_WORKSPACE"));
        if let Some(w) = &workspace
            && (w.is_empty() || w.len() > 19 || !w.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(Error::Usage(format!(
                "--workspace must be a workspace ID (digits), not {w:?}"
            )));
        }
        Ok(Client::new(base, key, workspace))
    }

    // ----- sign-in -----

    async fn login(&mut self) -> Result<i32, Error> {
        let creds = config::load(self.env).map_err(Error::Other)?;
        let base = self.server(creds.as_ref())?;
        let http = api::http_client();
        let scope = self.inv.values("scope").join(" ");
        // Built before the await: the serializer is not Send.
        let form = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("client_id", CLIENT_ID);
            if !scope.is_empty() {
                form.append_pair("scope", &scope);
            }
            form.finish()
        };
        let start = oauth_post(&http, &base, &["v1", "auth", "device"], form).await?;
        let start = match start {
            (200, body) => body,
            (_, body) => return Err(oauth_error(&body, "starting sign-in")),
        };
        let field = |k: &str| {
            start[k]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| Error::Other(format!("the server's sign-in answer has no {k}")))
        };
        let device_code = field("device_code")?;
        let user_code = field("user_code")?;
        let page = field("verification_uri_complete")?;
        let mut interval = Duration::from_secs(start["interval"].as_u64().unwrap_or(5).max(1));
        let expires = Duration::from_secs(start["expires_in"].as_u64().unwrap_or(900));
        self.note(&format!(
            "To sign in, open this page in a browser:\n\n    {page}\n\n\
             and check that it shows the code {user_code}. Waiting for approval...\n"
        ))?;

        let deadline = tokio::time::Instant::now() + expires;
        loop {
            tokio::time::sleep(interval).await;
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Other(
                    "the sign-in code expired before it was approved; run relink-cli login again"
                        .into(),
                ));
            }
            let body = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
                .append_pair("device_code", &device_code)
                .append_pair("client_id", CLIENT_ID)
                .finish();
            let (status, body) =
                match oauth_post(&http, &base, &["v1", "auth", "device", "token"], body).await {
                    Ok(r) => r,
                    // A dropped connection while waiting: try again next interval.
                    Err(Error::Other(_)) => continue,
                    Err(e) => return Err(e),
                };
            match (status, body["error"].as_str()) {
                (200, _) => return self.signed_in(&base, &body),
                (_, Some("authorization_pending")) => {}
                (_, Some("slow_down")) => {
                    interval = body["interval"]
                        .as_u64()
                        .map(Duration::from_secs)
                        .unwrap_or(interval + Duration::from_secs(5));
                }
                // Over the sign-in endpoints' budget, or briefly unavailable.
                (429 | 503, _) => {}
                (_, Some("access_denied")) => {
                    return Err(Error::Other("the sign-in request was denied".into()));
                }
                (_, Some("expired_token")) => {
                    return Err(Error::Other(
                        "the sign-in code expired before it was approved; run relink-cli login again"
                            .into(),
                    ));
                }
                _ => return Err(oauth_error(&body, "signing in")),
            }
        }
    }

    fn signed_in(&mut self, base: &url::Url, token: &Value) -> Result<i32, Error> {
        let s = |k: &str| token[k].as_str().map(str::to_owned);
        let i = |k: &str| token[k].as_i64();
        let (Some(api_key), Some(key_id), Some(workspace_id), Some(member)) = (
            s("access_token"),
            i("key_id"),
            i("workspace_id"),
            s("member"),
        ) else {
            return Err(Error::Other(
                "the server's sign-in answer is missing the key".into(),
            ));
        };
        let expires_at = chrono::Utc::now()
            + chrono::TimeDelta::seconds(token["expires_in"].as_i64().unwrap_or(0));
        let creds = Credentials {
            server: base.to_string(),
            api_key,
            key_id,
            workspace_id,
            member,
            scope: s("scope").unwrap_or_default(),
            expires_at: expires_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        };
        let path = config::save(self.env, &creds).map_err(Error::Other)?;
        self.note(&format!("Key saved in {}\n", path.display()))?;
        self.show(&creds_json(&creds), |_| {
            format!(
                "Signed in to {} as {} in workspace {} (scopes: {}). The key lasts until {}.\n",
                creds.server, creds.member, creds.workspace_id, creds.scope, creds.expires_at
            )
        })
    }

    fn logout(&mut self) -> Result<i32, Error> {
        let creds = config::load(self.env).map_err(Error::Other)?;
        config::remove(self.env).map_err(Error::Other)?;
        let text = match &creds {
            Some(c) => format!(
                "Signed out of {}. The key itself (ID {}) works until {} unless it is revoked \
                 on the console's API keys page.\n",
                c.server, c.key_id, c.expires_at
            ),
            None => "Not signed in.\n".to_owned(),
        };
        let body = json!({"signed_out": creds.is_some()});
        self.show(&body, |_| text)
    }

    fn whoami(&mut self) -> Result<i32, Error> {
        let creds = config::load(self.env).map_err(Error::Other)?;
        if self.env.var("RELINK_API_KEY").is_some() {
            let base = self.server(creds.as_ref())?;
            let body = json!({"server": base.as_str(), "source": "RELINK_API_KEY"});
            return self.show(&body, |_| {
                format!("Using the key in RELINK_API_KEY with {base}\n")
            });
        }
        let Some(c) = creds else {
            return Err(Error::Other(
                "not signed in: run relink-cli login --server URL or set RELINK_API_KEY".into(),
            ));
        };
        self.show(&creds_json(&c), |_| {
            output::fields(&[
                ("server", c.server.clone()),
                ("member", c.member.clone()),
                ("workspace", c.workspace_id.to_string()),
                ("scopes", c.scope.clone()),
                ("key", c.key_id.to_string()),
                ("expires_at", c.expires_at.clone()),
            ])
        })
    }

    // ----- links -----

    async fn links_list(&mut self, c: &Client) -> Result<i32, Error> {
        let limit = self.inv.number("limit").map_err(Error::Usage)?;
        if let Some(n) = limit
            && !(1..=100).contains(&n)
        {
            return Err(Error::Usage("--limit must be from 1 to 100".into()));
        }
        let limit = limit.map(|n| n.to_string()).unwrap_or_default();
        let tags = self.inv.values("tag").join(",");
        let all = self.inv.has("all");
        let mut cursor = String::new();
        let mut links: Vec<Value> = Vec::new();
        let last = loop {
            let q = [
                ("limit", limit.as_str()),
                ("tag", tags.as_str()),
                ("q", self.inv.value("search").unwrap_or("")),
                ("cursor", cursor.as_str()),
            ];
            let mut u = c.url(&["v2", "links"], &q);
            // An empty folder means "in no folder", so it is sent as given.
            if let Some(f) = self.inv.value("folder") {
                u.query_pairs_mut().append_pair("folder", f);
            }
            let page = c.get(u).await?.body;
            links.extend(page["links"].as_array().cloned().unwrap_or_default());
            match page["next_cursor"].as_str() {
                Some(next) if all => cursor = next.to_owned(),
                _ => break page["next_cursor"].clone(),
            }
        };
        let body = json!({"links": links, "next_cursor": last});
        self.show(&body, |b| {
            output::links_table(b["links"].as_array().map(Vec::as_slice).unwrap_or(&[]))
        })?;
        if !self.json && last.is_string() {
            self.note("More links: pass --all to list every page.\n")?;
        }
        Ok(0)
    }

    fn link_url(&self, c: &Client, code: &str) -> url::Url {
        c.url(
            &["v2", "links", code],
            &[("domain", self.inv.value("domain").unwrap_or(""))],
        )
    }

    async fn links_get(&mut self, c: &Client) -> Result<i32, Error> {
        let a = c.get(self.link_url(c, &self.inv.args[0])).await?;
        self.show(&a.body, |b| output::link_fields(b, a.etag.as_deref()))
    }

    async fn links_create(&mut self, c: &Client) -> Result<i32, Error> {
        let inv = self.inv;
        let mut body = Map::new();
        body.insert("url".into(), json!(inv.args[0]));
        for (flag, field) in [
            ("code", "alias"),
            ("domain", "domain"),
            ("folder", "folder"),
            ("expires-at", "expires_at"),
        ] {
            if let Some(v) = inv.value(flag) {
                body.insert(field.into(), json!(v));
            }
        }
        if !inv.values("tag").is_empty() {
            body.insert("tags".into(), json!(inv.values("tag")));
        }
        if let Some(n) = inv.number("max-clicks").map_err(Error::Usage)? {
            body.insert("max_clicks".into(), json!(n));
        }
        if let Some(n) = inv.number("redirect-type").map_err(Error::Usage)? {
            body.insert("redirect_type".into(), json!(n));
        }
        let a = c
            .send(
                Method::POST,
                c.url(&["v2", "links"], &[]),
                Body::Json(Value::Object(body)),
                &Call {
                    idempotency_key: inv.value("idempotency-key"),
                    ..Call::default()
                },
            )
            .await?;
        self.show(&a.body, |b| output::link_fields(b, a.etag.as_deref()))
    }

    async fn links_update(&mut self, c: &Client) -> Result<i32, Error> {
        let inv = self.inv;
        let mut patch = Map::new();
        if let Some(u) = inv.value("url") {
            patch.insert("url".into(), json!(u));
        }
        match (inv.has("enable"), inv.has("disable")) {
            (true, true) => {
                return Err(Error::Usage("pass --enable or --disable, not both".into()));
            }
            (true, false) => {
                patch.insert("enabled".into(), json!(true));
            }
            (false, true) => {
                patch.insert("enabled".into(), json!(false));
            }
            (false, false) => {}
        }
        match (inv.values("tag"), inv.has("clear-tags")) {
            ([_, ..], true) => {
                return Err(Error::Usage("pass --tag or --clear-tags, not both".into()));
            }
            ([], true) => {
                patch.insert("tags".into(), json!([]));
            }
            ([], false) => {}
            (tags, false) => {
                patch.insert("tags".into(), json!(tags));
            }
        }
        match inv.value("folder") {
            Some("") => {
                patch.insert("folder".into(), Value::Null);
            }
            Some(f) => {
                patch.insert("folder".into(), json!(f));
            }
            None => {}
        }
        if let Some(t) = inv.value("expires-at") {
            patch.insert("expires_at".into(), json!(t));
        }
        if let Some(n) = inv.number("max-clicks").map_err(Error::Usage)? {
            patch.insert("max_clicks".into(), json!(n));
        }
        if patch.is_empty() {
            return Err(Error::Usage(format!(
                "nothing to change; see {} --help",
                usage_line(inv.command)
            )));
        }
        let a = c
            .send(
                Method::PATCH,
                self.link_url(c, &inv.args[0]),
                Body::Json(Value::Object(patch)),
                &Call {
                    if_match: inv.value("if-match"),
                    ..Call::default()
                },
            )
            .await?;
        self.show(&a.body, |b| output::link_fields(b, a.etag.as_deref()))
    }

    async fn links_delete(&mut self, c: &Client) -> Result<i32, Error> {
        let code = self.inv.args[0].clone();
        c.send(
            Method::DELETE,
            self.link_url(c, &code),
            Body::None,
            &Call {
                if_match: self.inv.value("if-match"),
                ..Call::default()
            },
        )
        .await?;
        self.show(&json!({"deleted": code}), |_| format!("Deleted {code}\n"))
    }

    // ----- domains -----

    async fn domains(&mut self, c: &Client, sub: &str) -> Result<i32, Error> {
        if sub == "list" {
            let a = c.get(c.url(&["v2", "domains"], &[])).await?;
            return self.show(&a.body, |b| {
                output::domains_table(b["domains"].as_array().map(Vec::as_slice).unwrap_or(&[]))
            });
        }
        let host = self.inv.args[0].clone();
        let one = c.url(&["v2", "domains", &host], &[]);
        let a = match sub {
            "get" => c.get(one).await?,
            "add" => {
                c.send(
                    Method::POST,
                    c.url(&["v2", "domains"], &[]),
                    Body::Json(json!({"hostname": host})),
                    &Call::default(),
                )
                .await?
            }
            "verify" => {
                c.send(
                    Method::POST,
                    c.url(&["v2", "domains", &host, "verify"], &[]),
                    Body::None,
                    &Call::default(),
                )
                .await?
            }
            "delete" => {
                c.send(
                    Method::DELETE,
                    one,
                    Body::None,
                    &Call {
                        if_match: self.inv.value("if-match"),
                        ..Call::default()
                    },
                )
                .await?;
                return self.show(&json!({"deleted": host}), |_| format!("Removed {host}\n"));
            }
            _ => unreachable!("domains {sub}"),
        };
        self.show(&a.body, |b| output::domain_fields(b, a.etag.as_deref()))
    }

    // ----- imports -----

    async fn imports_create(&mut self, c: &Client) -> Result<i32, Error> {
        let file = &self.inv.args[0];
        let format = match self.inv.value("format") {
            Some(f) => f,
            None => format_of(file).ok_or_else(|| {
                Error::Usage(format!(
                    "cannot tell the format of {file:?} from its name; pass --format csv or --format ndjson"
                ))
            })?,
        };
        let content_type = if format == "csv" {
            "text/csv"
        } else {
            "application/x-ndjson"
        };
        let bytes = if file == "-" {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut std::io::stdin(), &mut buf)
                .map_err(|e| Error::Other(format!("reading standard input: {e}")))?;
            buf
        } else {
            std::fs::read(file).map_err(|e| Error::Other(format!("reading {file}: {e}")))?
        };
        let a = c
            .send(
                Method::POST,
                c.url(&["v2", "jobs", "import"], &[]),
                Body::Raw(bytes, content_type),
                &Call::default(),
            )
            .await?;
        self.job_result(c, a.body).await
    }

    async fn imports_get(&mut self, c: &Client) -> Result<i32, Error> {
        let id = &self.inv.args[0];
        if id.parse::<u64>().is_err() {
            return Err(Error::Usage(format!(
                "an import ID is a number, not {id:?}"
            )));
        }
        let a = c.get(c.url(&["v2", "jobs", id], &[])).await?;
        self.job_result(c, a.body).await
    }

    /// Shows a job, after waiting for it to finish with --wait (polling
    /// every half second at first, then backing off to five). With --wait
    /// the exit status is 1 unless it succeeded with no failed rows.
    async fn job_result(&mut self, c: &Client, mut job: Value) -> Result<i32, Error> {
        if !self.inv.has("wait") {
            return self.show(&job, output::job_fields);
        }
        let id = job["id"].as_i64().unwrap_or_default().to_string();
        let mut delay = Duration::from_millis(500);
        while matches!(job["state"].as_str(), Some("queued" | "running")) {
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(5));
            job = c.get(c.url(&["v2", "jobs", &id], &[])).await?.body;
        }
        // Only GET lists the failed rows; the answer to the upload does not.
        if job.get("errors").is_none() {
            job = c.get(c.url(&["v2", "jobs", &id], &[])).await?.body;
        }
        self.show(&job, output::job_fields)?;
        let ok = job["state"] == "succeeded" && job["failed"].as_i64() == Some(0);
        Ok(if ok { 0 } else { 1 })
    }

    // ----- stats -----

    async fn stats(&mut self, c: &Client) -> Result<i32, Error> {
        let v = |k| self.inv.value(k).unwrap_or("");
        let u = c.url(
            &["v2", "links", &self.inv.args[0], "stats"],
            &[
                ("domain", v("domain")),
                ("from", v("from")),
                ("to", v("to")),
            ],
        );
        let a = c.get(u).await?;
        self.show(&a.body, output::stats_text)
    }
}

/// The import format a file name implies.
fn format_of(file: &str) -> Option<&'static str> {
    let lower = file.to_ascii_lowercase();
    if lower.ends_with(".csv") {
        Some("csv")
    } else if lower.ends_with(".ndjson") || lower.ends_with(".jsonl") {
        Some("ndjson")
    } else {
        None
    }
}

/// What `login` and `whoami` print as JSON: everything but the key.
fn creds_json(c: &Credentials) -> Value {
    json!({
        "server": c.server,
        "member": c.member,
        "workspace_id": c.workspace_id,
        "key_id": c.key_id,
        "scope": c.scope,
        "expires_at": c.expires_at,
    })
}

/// A form post to a device sign-in endpoint: its status and JSON body.
async fn oauth_post(
    http: &reqwest::Client,
    base: &url::Url,
    segments: &[&str],
    form: String,
) -> Result<(u16, Value), Error> {
    let mut u = base.clone();
    u.path_segments_mut()
        .expect("http URL")
        .pop_if_empty()
        .extend(segments);
    let resp = http
        .post(u.clone())
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(form)
        .send()
        .await
        .map_err(|e| {
            Error::Other(format!(
                "could not reach {}: {}",
                api::origin(&u),
                api::error_chain(&e)
            ))
        })?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    Ok((status, serde_json::from_str(&text).unwrap_or(Value::Null)))
}

/// An OAuth error body, or the API's own error shape (rate limits), as a
/// message.
fn oauth_error(body: &Value, doing: &str) -> Error {
    let (code, message) = match &body["error"] {
        Value::String(code) => (code.clone(), body["error_description"].as_str()),
        Value::Object(e) => (
            e.get("code")
                .and_then(Value::as_str)
                .unwrap_or("error")
                .to_owned(),
            e.get("message").and_then(Value::as_str),
        ),
        _ => ("unexpected answer".to_owned(), None),
    };
    match message {
        Some(m) => Error::Other(format!("{doing} failed: {m} ({code})")),
        None => Error::Other(format!("{doing} failed: {code}")),
    }
}

// ----- help -----

fn help(words: &[String]) -> String {
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    if let Some(c) = COMMANDS.iter().find(|c| c.path == words.as_slice()) {
        return command_help(c);
    }
    if let Some(g) = words.first() {
        let mut s = format!(
            "{}\n\nUsage: relink-cli {g} <command> [flags]\n\nCommands:\n",
            group_about(g)
        );
        let cmds: Vec<_> = under(g).collect();
        let w = cmds.iter().map(|c| c.path[1].len()).max().unwrap_or(0);
        for c in cmds {
            s.push_str(&format!("  {:w$}  {}\n", c.path[1], c.about));
        }
        s.push_str(&format!(
            "\nSee relink-cli {g} <command> --help for a command's flags.\n"
        ));
        return s;
    }
    let mut s = format!(
        "relink-cli {}: the relink command line\n\nUsage: relink-cli <command> [flags]\n\nCommands:\n",
        env!("CARGO_PKG_VERSION")
    );
    let gs = groups();
    let w = gs.iter().map(|g| g.len()).max().unwrap_or(0);
    for g in gs {
        s.push_str(&format!("  {g:w$}  {}\n", group_about(g)));
    }
    s.push_str("\nGlobal flags:\n");
    s.push_str(&flag_lines(GLOBAL));
    s.push_str(
        "  --version            Show the version\n\n\
         Environment:\n  \
           RELINK_SERVER        The server, if --server is not given\n  \
           RELINK_API_KEY       Use this API key instead of the one from login\n  \
           RELINK_WORKSPACE     The workspace, if --workspace is not given\n  \
           RELINK_CONFIG_DIR    Where login keeps its key (default ~/.config/relink)\n",
    );
    s
}

fn command_help(c: &Command) -> String {
    let mut s = format!("{}\n\nUsage: {}\n", c.about, usage_line(c));
    if !c.flags.is_empty() {
        s.push_str("\nFlags:\n");
        s.push_str(&flag_lines(c.flags));
    }
    s.push_str("\nGlobal flags:\n");
    s.push_str(&flag_lines(GLOBAL));
    s
}

fn flag_lines(flags: &[spec::Flag]) -> String {
    let left: Vec<String> = flags
        .iter()
        .map(|f| match f.value {
            Some(v) => format!("--{} {v}", f.name),
            None => format!("--{}", f.name),
        })
        .collect();
    let w = left.iter().map(String::len).max().unwrap_or(0).max(19);
    let mut s = String::new();
    for (l, f) in left.iter().zip(flags) {
        let more = if f.repeat { " (repeatable)" } else { "" };
        s.push_str(&format!("  {l:w$}  {}{more}\n", f.help));
    }
    s
}

#[cfg(test)]
mod tests;
