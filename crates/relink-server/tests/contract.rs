//! The contract cases in `sdk/contract/cases.json`, run through the relink
//! command line against a real server and Postgres. The TypeScript, Python
//! and Go SDKs run the same cases with their own runners in
//! `sdk/contract/` (CI's sdk-contract job); this is the command line's.
//!
//! Each operation is one `relink_cli::run` with `--json` and the key in
//! `RELINK_API_KEY`. The command line shows an ETag only in its table view,
//! so a step that saves a link or domain reads it from there, as a person
//! would. An error is read from what the command line prints on standard
//! error: `(code, HTTP status, ...)`.

mod common;

use std::collections::HashMap;

use common::{Harness, admin_url};
use relink_cli::Env;
use serde_json::{Map, Value, json};

fn suite() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../sdk/contract/cases.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

// ----- the shared rules: matching and substitution (sdk/contract/README.md) -----

fn scalar_eq(e: &Value, a: &Value) -> bool {
    match (e, a) {
        // 1 and 1.0 are the same JSON number.
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        _ => e == a,
    }
}

fn any_matches(want: &Value, list: &[Value]) -> bool {
    list.iter().any(|a| mismatch(want, a, "$").is_none())
}

/// Why `actual` does not match `expected`, or None if it does.
fn mismatch(expected: &Value, actual: &Value, path: &str) -> Option<String> {
    match expected {
        Value::Object(e) if e.contains_key("$includes") || e.contains_key("$excludes") => {
            let Value::Array(list) = actual else {
                return Some(format!("{path}: expected a list"));
            };
            if let Some(Value::Array(wants)) = e.get("$includes") {
                for (i, w) in wants.iter().enumerate() {
                    if !any_matches(w, list) {
                        return Some(format!("{path}: no element matches $includes[{i}]"));
                    }
                }
            }
            if let Some(Value::Array(bad)) = e.get("$excludes") {
                for (i, b) in bad.iter().enumerate() {
                    if any_matches(b, list) {
                        return Some(format!("{path}: an element matches $excludes[{i}]"));
                    }
                }
            }
            None
        }
        Value::Object(e) => {
            let Value::Object(a) = actual else {
                return Some(format!("{path}: expected an object, got {actual}"));
            };
            for (k, want) in e {
                let p = format!("{path}.{k}");
                match (want, a.get(k)) {
                    (Value::Null, None | Some(Value::Null)) => {}
                    (Value::Null, Some(got)) => {
                        return Some(format!("{p}: expected null, got {got}"));
                    }
                    (_, None) => return Some(format!("{p}: missing")),
                    (_, Some(got)) => {
                        if let Some(why) = mismatch(want, got, &p) {
                            return Some(why);
                        }
                    }
                }
            }
            None
        }
        Value::Array(e) => {
            let Value::Array(a) = actual else {
                return Some(format!("{path}: expected a list, got {actual}"));
            };
            if a.len() != e.len() {
                return Some(format!(
                    "{path}: expected {} elements, got {}",
                    e.len(),
                    a.len()
                ));
            }
            e.iter()
                .zip(a)
                .enumerate()
                .find_map(|(i, (w, g))| mismatch(w, g, &format!("{path}[{i}]")))
        }
        _ if scalar_eq(expected, actual) => None,
        _ => Some(format!("{path}: expected {expected}, got {actual}")),
    }
}

struct Vars {
    run: String,
    saved: HashMap<String, Value>,
    etags: HashMap<String, String>,
}

fn lookup<'a>(mut v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    for part in path {
        v = match v {
            Value::Object(m) => m.get(*part)?,
            Value::Array(a) => a.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(v)
}

/// `${run}`, `${etag:NAME}` and `${NAME.field...}` in every string.
fn substitute(v: &Value, vars: &Vars) -> Result<Value, String> {
    Ok(match v {
        Value::String(s) => {
            let mut out = String::new();
            let mut rest = s.as_str();
            while let Some(i) = rest.find("${") {
                out.push_str(&rest[..i]);
                let end = rest[i..]
                    .find('}')
                    .ok_or_else(|| format!("unclosed ${{ in {s:?}"))?;
                let r = &rest[i + 2..i + end];
                if r == "run" {
                    out.push_str(&vars.run);
                } else if let Some(name) = r.strip_prefix("etag:") {
                    let t = vars
                        .etags
                        .get(name)
                        .ok_or_else(|| format!("no ETag saved as {name}"))?;
                    out.push_str(t);
                } else {
                    let parts: Vec<&str> = r.split('.').collect();
                    match vars
                        .saved
                        .get(parts[0])
                        .and_then(|v| lookup(v, &parts[1..]))
                    {
                        Some(Value::String(x)) => out.push_str(x),
                        Some(Value::Number(n)) => out.push_str(&n.to_string()),
                        _ => return Err(format!("nothing to substitute for ${{{r}}}")),
                    }
                }
                rest = &rest[i + end + 1..];
            }
            out.push_str(rest);
            Value::String(out)
        }
        Value::Array(a) => Value::Array(
            a.iter()
                .map(|x| substitute(x, vars))
                .collect::<Result<_, _>>()?,
        ),
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, x)| Ok((k.clone(), substitute(x, vars)?)))
                .collect::<Result<Map<_, _>, String>>()?,
        ),
        other => other.clone(),
    })
}

#[test]
fn the_matcher_agrees_with_the_shared_checks() {
    let suite = suite();
    for (i, check) in suite["matcher_checks"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        assert_eq!(
            mismatch(&check["expected"], &check["actual"], "$").is_none(),
            check["match"].as_bool().unwrap(),
            "matcher check {}: {check}",
            i + 1
        );
    }
}

#[test]
fn substitution_reads_the_run_saved_values_and_etags() {
    let vars = Vars {
        run: "cl0".into(),
        saved: HashMap::from([(
            "a".to_owned(),
            json!({"code": "x1", "destinations": [{"url": "u"}], "version": 3, "n": null}),
        )]),
        etags: HashMap::from([("a".to_owned(), "\"1.2\"".to_owned())]),
    };
    let got = substitute(
        &json!({"k": ["${run}-${a.code}", "${a.destinations.0.url}", "${a.version}", "${etag:a}", 7]}),
        &vars,
    )
    .unwrap();
    assert_eq!(got, json!({"k": ["cl0-x1", "u", "3", "\"1.2\"", 7]}));
    for bad in [
        "${b.code}",
        "${etag:b}",
        "${a.n}",
        "${a.destinations.9}",
        "${run",
    ] {
        assert!(substitute(&json!(bad), &vars).is_err(), "{bad}");
    }
}

// ----- the operations, through the command line -----

struct Cli {
    vars: HashMap<String, String>,
    dir: std::path::PathBuf,
}

/// What a command printed, or the API error it reported.
enum Outcome {
    Ok(Value),
    Api { code: String, status: u16 },
}

impl Cli {
    async fn exec(&self, argv: &[String]) -> (i32, String, String) {
        let env = Env::from_map(self.vars.clone());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = relink_cli::run(argv, &env, &mut out, &mut err).await;
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    /// Runs a command with --json.
    async fn json(&self, mut argv: Vec<String>) -> Result<Outcome, String> {
        argv.push("--json".into());
        let (code, out, err) = self.exec(&argv).await;
        if code == 0 {
            return serde_json::from_str(&out)
                .map(Outcome::Ok)
                .map_err(|e| format!("{argv:?}: {e}: {out}"));
        }
        // An import that finished with failed rows exits 1 after printing it.
        if argv[0] == "imports"
            && let Ok(job) = serde_json::from_str::<Value>(&out)
            && job["kind"] == "import"
        {
            return Ok(Outcome::Ok(job));
        }
        api_error(&err).ok_or_else(|| format!("{argv:?} exited {code}: {err}"))
    }

    /// The `etag` line of a record's table view.
    async fn etag(&self, argv: Vec<String>) -> Result<String, String> {
        let (code, out, err) = self.exec(&argv).await;
        if code != 0 {
            return Err(format!("{argv:?} exited {code}: {err}"));
        }
        out.lines()
            .find_map(|l| l.strip_prefix("etag "))
            .map(|t| t.trim().to_owned())
            .ok_or_else(|| format!("{argv:?} showed no etag: {out}"))
    }
}

/// `... (not_found, HTTP 404, request ...)` from standard error.
fn api_error(err: &str) -> Option<Outcome> {
    let at = err.find(", HTTP ")?;
    let code_start = err[..at].rfind('(')? + 1;
    let digits: String = err[at + 7..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    Some(Outcome::Api {
        code: err[code_start..at].to_owned(),
        status: digits.parse().ok()?,
    })
}

fn words(w: &[&str]) -> Vec<String> {
    w.iter().map(|s| s.to_string()).collect()
}

fn s(a: &Value, k: &str) -> String {
    a[k].as_str()
        .unwrap_or_else(|| panic!("{k} in {a}"))
        .to_owned()
}

/// Adds `--flag value` for each of the case's (field, flag) present.
fn flags(argv: &mut Vec<String>, a: &Value, pairs: &[(&str, &str)]) {
    for (field, flag) in pairs {
        match &a[*field] {
            Value::Null => {}
            Value::String(v) => argv.extend([format!("--{flag}"), v.clone()]),
            v => argv.extend([format!("--{flag}"), v.to_string()]),
        }
    }
}

/// A link body as flags; a field the command line has no flag for is an
/// error, so the cases stay within what every client can say.
fn link_flags(argv: &mut Vec<String>, body: &Value, create: bool) -> Result<(), String> {
    for (k, v) in body.as_object().unwrap() {
        match (k.as_str(), v) {
            ("url", _) if create => {}
            ("url", Value::String(u)) => argv.extend(["--url".into(), u.clone()]),
            ("alias", Value::String(c)) if create => argv.extend(["--code".into(), c.clone()]),
            ("tags", Value::Array(t)) if t.is_empty() && !create => {
                argv.push("--clear-tags".into());
            }
            ("tags", Value::Array(t)) => {
                for tag in t {
                    argv.extend(["--tag".into(), tag.as_str().unwrap().to_owned()]);
                }
            }
            ("folder", Value::String(f)) => argv.extend(["--folder".into(), f.clone()]),
            ("folder", Value::Null) if !create => argv.extend(["--folder".into(), String::new()]),
            ("max_clicks", Value::Number(n)) => {
                argv.extend(["--max-clicks".into(), n.to_string()]);
            }
            ("enabled", Value::Bool(true)) if !create => argv.push("--enable".into()),
            ("enabled", Value::Bool(false)) if !create => argv.push("--disable".into()),
            _ => return Err(format!("the command line cannot send {k}: {v}")),
        }
    }
    Ok(())
}

impl Cli {
    /// Runs one operation; with `save`, also reads the ETag of what it returned.
    async fn perform(
        &self,
        op: &str,
        a: &Value,
        save: bool,
    ) -> Result<(Outcome, Option<String>), String> {
        let outcome = match op {
            "create_link" => {
                let mut argv = words(&["links", "create"]);
                argv.push(s(&a["body"], "url"));
                link_flags(&mut argv, &a["body"], true)?;
                flags(&mut argv, a, &[("idempotency_key", "idempotency-key")]);
                self.json(argv).await?
            }
            "get_link" => self.json(words(&["links", "get", &s(a, "code")])).await?,
            "update_link" => {
                let mut argv = words(&["links", "update", &s(a, "code")]);
                link_flags(&mut argv, &a["body"], false)?;
                flags(&mut argv, a, &[("if_match", "if-match")]);
                self.json(argv).await?
            }
            "delete_link" => {
                let mut argv = words(&["links", "delete", &s(a, "code")]);
                flags(&mut argv, a, &[("if_match", "if-match")]);
                match self.json(argv).await? {
                    Outcome::Ok(_) => Outcome::Ok(Value::Null),
                    e => e,
                }
            }
            "list_links" => {
                let mut argv = words(&["links", "list", "--all"]);
                flags(
                    &mut argv,
                    a,
                    &[
                        ("tag", "tag"),
                        ("folder", "folder"),
                        ("q", "search"),
                        ("limit", "limit"),
                    ],
                );
                match self.json(argv).await? {
                    Outcome::Ok(page) => Outcome::Ok(page["links"].clone()),
                    e => e,
                }
            }
            "link_stats" => {
                let mut argv = words(&["stats", &s(a, "code")]);
                flags(&mut argv, a, &[("from", "from"), ("to", "to")]);
                self.json(argv).await?
            }
            "import" => {
                let file = self.dir.join(format!("import.{}", s(a, "format")));
                std::fs::write(&file, s(a, "content")).map_err(|e| e.to_string())?;
                let file = file.to_str().unwrap();
                self.json(words(&["imports", "create", file, "--wait"]))
                    .await?
            }
            "create_domain" => {
                self.json(words(&["domains", "add", &s(a, "hostname")]))
                    .await?
            }
            "get_domain" => {
                self.json(words(&["domains", "get", &s(a, "hostname")]))
                    .await?
            }
            "list_domains" => match self.json(words(&["domains", "list"])).await? {
                Outcome::Ok(body) => Outcome::Ok(body["domains"].clone()),
                e => e,
            },
            "delete_domain" => {
                let mut argv = words(&["domains", "delete", &s(a, "hostname")]);
                flags(&mut argv, a, &[("if_match", "if-match")]);
                match self.json(argv).await? {
                    Outcome::Ok(_) => Outcome::Ok(Value::Null),
                    e => e,
                }
            }
            _ => return Err(format!("unknown operation {op}")),
        };
        let etag = match (&outcome, save, op) {
            (Outcome::Ok(_), true, "create_link" | "get_link" | "update_link") => {
                let code = match &outcome {
                    Outcome::Ok(link) => s(link, "code"),
                    Outcome::Api { .. } => unreachable!(),
                };
                Some(self.etag(words(&["links", "get", &code])).await?)
            }
            (Outcome::Ok(_), true, "create_domain" | "get_domain") => Some(
                self.etag(words(&["domains", "get", &s(a, "hostname")]))
                    .await?,
            ),
            _ => None,
        };
        Ok((outcome, etag))
    }

    async fn run_case(&self, case: &Value, run: &str) -> Result<(), String> {
        let mut vars = Vars {
            run: run.to_owned(),
            saved: HashMap::new(),
            etags: HashMap::new(),
        };
        for (i, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            let op = step["op"].as_str().unwrap();
            let at = |m: String| format!("step {} ({op}): {m}", i + 1);
            let args = substitute(&step["args"], &vars).map_err(at)?;
            let save = step["save"].as_str();
            let (outcome, etag) = self.perform(op, &args, save.is_some()).await.map_err(at)?;
            let want = &step["expect"]["error"];
            let result = match outcome {
                Outcome::Api { code, status } => {
                    if want.is_null() {
                        return Err(at(format!("failed with {code} (HTTP {status})")));
                    }
                    if want["code"] != code.as_str() || want["status"] != status {
                        return Err(at(format!(
                            "expected {} (HTTP {}), got {code} (HTTP {status})",
                            want["code"], want["status"]
                        )));
                    }
                    continue;
                }
                Outcome::Ok(_) if !want.is_null() => {
                    return Err(at(format!("expected {}, but it succeeded", want["code"])));
                }
                Outcome::Ok(v) => v,
            };
            if let Some(expected) = step["expect"].get("result") {
                let expected = substitute(expected, &vars).map_err(at)?;
                if let Some(why) = mismatch(&expected, &result, "$") {
                    return Err(at(why));
                }
            }
            if let Some(name) = save {
                vars.saved.insert(name.to_owned(), result);
                if let Some(t) = etag {
                    vars.etags.insert(name.to_owned(), t);
                }
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn the_command_line_passes_the_contract_cases() {
    let Some(admin) = admin_url() else { return };
    let mut h = Harness::start(&admin, &[("RELINK_JOB_POLL_MS", "20")]).await;
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).unwrap();
    let run = format!("cl{}", relink_server::util::hex_encode(&b));
    let dir = std::env::temp_dir().join(format!("relink-contract-{run}"));
    std::fs::create_dir_all(&dir).unwrap();
    let cli = Cli {
        vars: HashMap::from([
            (
                "RELINK_CONFIG_DIR".to_owned(),
                dir.to_str().unwrap().to_owned(),
            ),
            ("RELINK_SERVER".to_owned(), h.base.clone()),
            ("RELINK_API_KEY".to_owned(), h.alice.clone()),
        ]),
        dir: dir.clone(),
    };
    let suite = suite();
    let cases = suite["cases"].as_array().unwrap();
    assert!(cases.len() >= 12, "{} cases", cases.len());
    let mut failed = Vec::new();
    for case in cases {
        if let Err(why) = cli.run_case(case, &run).await {
            failed.push(format!("{}: {why}", case["name"].as_str().unwrap()));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    h.shutdown().await;
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
