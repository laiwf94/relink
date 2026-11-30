//! Week 5 end to end (#26): a campaign wired into a team's stack, at two
//! instances sharing one database, through every integration the week
//! added:
//!
//! - a link template with a required parameter, and a bulk import of 200
//!   links through it, with tags and a folder, that names the row missing
//!   the parameter; its progress is read at the other instance
//! - a signed `link.created` webhook for every imported link, delivered at
//!   least once (the first try is refused and retried) and logged
//! - tag, folder and text filters on the link list, and the tag and folder
//!   counts, alike at both instances
//! - conversions posted server to server for clicks on an A/B link,
//!   attributed to the click's destination and variant, counted once
//! - a bulk patch that moves links between folders, announced as
//!   `link.updated`, and an expiry announced as `link.expired`
//! - QR codes of a link's short URL as SVG and PNG, identical to the
//!   encoder's own output
//! - an NDJSON export that carries the tags and folders
//! - another workspace sees none of it

mod common;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use common::{Harness, admin_url, eventually};
use relink_core::qr::{EcLevel, QrCode, Render, Rgb};
use relink_server::webhooks::verify;
use reqwest::Method;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const SETTINGS: &[(&str, &str)] = &[
    // The webhook receiver is on loopback.
    ("RELINK_ALLOW_PRIVATE_DESTINATIONS", "true"),
    ("RELINK_WEBHOOK_POLL_MS", "20"),
    ("RELINK_WEBHOOK_RETRY_BASE_MS", "50"),
    ("RELINK_WEBHOOK_RETRY_MAX_MS", "200"),
    ("RELINK_WEBHOOK_TIMEOUT_MS", "2000"),
    ("RELINK_JOB_POLL_MS", "20"),
    ("RELINK_JOB_SLICE_MS", "50"),
];
const BROWSER: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36";
const LINKS: usize = 200;
const FOLDER: &str = "campaigns/spring";

/// One request the receiver got: its headers and body.
type Received = (HashMap<String, String>, Bytes);

#[derive(Default)]
struct Inbox {
    got: Mutex<Vec<Received>>,
    /// Requests left to refuse with 500.
    refuse: Mutex<usize>,
}

async fn receive(State(inbox): State<Arc<Inbox>>, headers: HeaderMap, body: Bytes) -> StatusCode {
    let headers = headers
        .iter()
        .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
        .collect();
    inbox.got.lock().unwrap().push((headers, body));
    let mut refuse = inbox.refuse.lock().unwrap();
    if *refuse > 0 {
        *refuse -= 1;
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::OK
    }
}

/// A webhook endpoint on loopback.
async fn receiver() -> (String, Arc<Inbox>) {
    let inbox = Arc::new(Inbox::default());
    let app = axum::Router::new()
        .route("/hook", post(receive))
        .with_state(inbox.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/hook"), inbox)
}

/// The events of `kind` received so far, by event id: the event and how
/// many times it came. Each must be signed with `secret`.
fn events(inbox: &Inbox, kind: &str, secret: &str) -> BTreeMap<String, (Value, usize)> {
    let now = chrono::Utc::now().timestamp();
    let mut out: BTreeMap<String, (Value, usize)> = BTreeMap::new();
    for (headers, body) in inbox.got.lock().unwrap().iter() {
        if headers.get("relink-event").map(String::as_str) != Some(kind) {
            continue;
        }
        verify(
            secret,
            &headers["relink-signature"],
            body,
            now,
            Duration::from_secs(300),
        )
        .unwrap_or_else(|e| panic!("bad signature {e:?}"));
        let event: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(event["id"], headers["relink-event-id"]);
        let entry = out
            .entry(event["id"].as_str().unwrap().to_owned())
            .or_insert((event.clone(), 0));
        // A retry is the same event, byte for byte.
        assert_eq!(entry.0, event);
        entry.1 += 1;
    }
    out
}

async fn wait_events(
    inbox: &Inbox,
    kind: &str,
    secret: &str,
    n: usize,
) -> BTreeMap<String, (Value, usize)> {
    assert!(
        eventually(Duration::from_secs(30), || async {
            events(inbox, kind, secret).len() >= n
        })
        .await,
        "expected {n} {kind} events, got {}",
        events(inbox, kind, secret).len()
    );
    events(inbox, kind, secret)
}

async fn call(h: &Harness, base: &str, method: Method, path: &str, key: &str) -> (u16, Value) {
    call_with(h, base, method, path, key, None).await
}

async fn call_with(
    h: &Harness,
    base: &str,
    method: Method,
    path: &str,
    key: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let mut req = h
        .http
        .request(method, format!("{base}{path}"))
        .bearer_auth(key);
    if let Some(b) = body {
        req = req
            .header("content-type", "application/json")
            .body(b.to_string());
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

/// Waits for a job to finish, reading its progress at `base`.
async fn finished(h: &Harness, base: &str, key: &str, id: &Value) -> Value {
    let mut last = Value::Null;
    for _ in 0..1_500 {
        let (status, job) = call(h, base, Method::GET, &format!("/v1/jobs/{id}"), key).await;
        assert_eq!(status, 200, "{job}");
        let p = job["progress"].as_f64().unwrap();
        assert!((0.0..=1.0).contains(&p), "{job}");
        if job["state"] != "queued" && job["state"] != "running" {
            return job;
        }
        last = job;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("job never finished: {last}");
}

/// Every code the list gives for `query`, following cursors.
async fn codes(h: &Harness, base: &str, key: &str, query: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut cursor = String::new();
    loop {
        let path = format!("/v1/links?limit=100&{query}{cursor}");
        let (status, page) = call(h, base, Method::GET, &path, key).await;
        assert_eq!(status, 200, "{path}: {page}");
        for l in page["links"].as_array().unwrap() {
            assert!(out.insert(l["code"].as_str().unwrap().to_owned()));
        }
        match page["next_cursor"].as_str() {
            Some(c) => cursor = format!("&cursor={c}"),
            None => return out,
        }
    }
}

/// `(name, count)` by name, from `/v1/tags` or `/v1/folders`.
async fn counts(h: &Harness, base: &str, key: &str, path: &str, field: &str) -> Vec<(String, i64)> {
    let (status, body) = call(h, base, Method::GET, path, key).await;
    assert_eq!(status, 200, "{body}");
    body[field]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["name"].as_str().unwrap().to_owned(),
                t["links"].as_i64().unwrap(),
            )
        })
        .collect()
}

/// The endpoint's whole delivery log, newest first.
async fn deliveries(h: &Harness, base: &str, key: &str, hook: i64) -> Vec<Value> {
    let mut log = Vec::new();
    let mut cursor = String::new();
    loop {
        let path = format!("/v1/webhooks/{hook}/deliveries?limit=200{cursor}");
        let (status, page) = call(h, base, Method::GET, &path, key).await;
        assert_eq!(status, 200, "{page}");
        log.extend(page["deliveries"].as_array().unwrap().iter().cloned());
        match page["next_cursor"].as_str() {
            Some(c) => cursor = format!("&cursor={c}"),
            None => return log,
        }
    }
}

fn code(i: usize) -> String {
    format!("sp-{i:03}")
}

/// What the template makes of product `i`'s URL.
fn expanded(i: usize) -> String {
    format!(
        "https://shop.example.com/p/{i}?utm_source=newsletter&utm_medium=email&utm_campaign=spring-sale"
    )
}

#[tokio::test]
async fn a_campaign_runs_through_every_integration() {
    let Some(admin) = admin_url() else { return };
    let mut h = Harness::start(&admin, SETTINGS).await;
    let b = h.second_instance(SETTINGS).await;
    let a_url = h.base.clone();
    let b_url = format!("http://{}", b.addr);

    // A webhook endpoint whose first answer is a refusal.
    let (hook_url, inbox) = receiver().await;
    *inbox.refuse.lock().unwrap() = 1;
    let (status, hook) = call_with(
        &h,
        &a_url,
        Method::POST,
        "/v1/webhooks",
        &h.alice,
        Some(json!({"url": hook_url, "events": ["link.created", "link.updated", "link.expired"]})),
    )
    .await;
    assert_eq!(status, 201, "{hook}");
    let secret = hook["secret"].as_str().unwrap().to_owned();
    let hook_id = hook["id"].as_i64().unwrap();

    // A template whose campaign parameter is required.
    let (status, template) = call_with(
        &h,
        &a_url,
        Method::POST,
        "/v1/templates",
        &h.alice,
        Some(json!({
            "name": "spring",
            "parameters": [{"name": "campaign"}, {"name": "channel", "required": false, "default": "email"}],
            "utm": {"source": "newsletter", "medium": "{channel}", "campaign": "{campaign}"},
            "lowercase": true,
            "defaults": {"conversion_window_days": 7}
        })),
    )
    .await;
    assert_eq!(status, 201, "{template}");

    // 200 links and an A/B link through the template, then a row without
    // the campaign, uploaded at A.
    let mut file = String::new();
    for i in 0..LINKS {
        let parity = if i % 2 == 0 { "even" } else { "odd" };
        file.push_str(
            &json!({
                "alias": code(i),
                "url": format!("https://shop.example.com/p/{i}"),
                "template": "spring",
                "params": {"campaign": "Spring-Sale"},
                "tags": ["Spring", parity],
                "folder": FOLDER,
            })
            .to_string(),
        );
        file.push('\n');
    }
    file.push_str(
        &json!({
            "alias": "sp-ab",
            "destinations": [
                {"url": "https://shop.example.com/a", "weight": 1},
                {"url": "https://shop.example.com/b", "weight": 1}
            ],
            "template": "spring",
            "params": {"campaign": "Spring-Sale", "channel": "social"},
            "tags": ["spring", "ab"],
            "folder": FOLDER,
        })
        .to_string(),
    );
    file.push('\n');
    file.push_str(r#"{"alias":"sp-bad","url":"https://shop.example.com/x","template":"spring"}"#);
    file.push('\n');
    let resp = h
        .http
        .post(format!("{a_url}/v1/jobs/import"))
        .bearer_auth(&h.alice)
        .header("content-type", "application/x-ndjson")
        .body(file)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let queued: Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
    assert_eq!(queued["total"], LINKS + 2);
    // Its progress, read at B while either instance's worker runs it.
    let job = finished(&h, &b_url, &h.alice, &queued["id"]).await;
    assert_eq!(job["state"], "succeeded", "{job}");
    assert_eq!(job["processed"], LINKS + 2);
    assert_eq!(job["succeeded"], LINKS + 1);
    assert_eq!(job["failed"], 1);
    assert_eq!(job["progress"], 1.0);
    let errors = job["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0]["row"], LINKS + 2);
    assert!(
        errors[0]["message"]
            .as_str()
            .unwrap()
            .starts_with("params.campaign: required"),
        "{job}"
    );
    let (status, _) = call(&h, &b_url, Method::GET, "/v1/links/sp-bad", &h.alice).await;
    assert_eq!(status, 404);
    let (_, ab) = call(&h, &b_url, Method::GET, "/v1/links/sp-ab", &h.alice).await;
    assert_eq!(ab["conversion_window_days"], 7, "{ab}");
    assert_eq!(ab["tags"], json!(["ab", "spring"]));
    assert_eq!(ab["folder"], FOLDER);
    assert_eq!(
        ab["destinations"][1]["url"],
        "https://shop.example.com/b?utm_source=newsletter&utm_medium=social&utm_campaign=spring-sale"
    );

    // A signed link.created for every link, at least once; the refused
    // try came again.
    let created = wait_events(&inbox, "link.created", &secret, LINKS + 1).await;
    assert_eq!(created.len(), LINKS + 1);
    let mut announced = BTreeSet::new();
    for (event, _) in created.values() {
        let link = &event["data"]["link"];
        let c = link["code"].as_str().unwrap().to_owned();
        if c != "sp-ab" {
            let i: usize = c[3..].parse().unwrap();
            assert_eq!(link["destinations"][0]["url"], expanded(i), "{event}");
            assert_eq!(link["folder"], FOLDER);
        }
        announced.insert(c);
    }
    assert_eq!(announced.len(), LINKS + 1);
    assert!(
        created.values().any(|(_, n)| *n >= 2),
        "the refused try came again"
    );
    // The delivery log has every one delivered, and the refused one with
    // its two tries.
    // A delivery is marked once its answer is in, just after the receiver
    // has it.
    let mut log = Vec::new();
    for _ in 0..500 {
        log = deliveries(&h, &b_url, &h.alice, hook_id).await;
        if log.iter().all(|d| d["state"] == "delivered") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(log.len(), LINKS + 1);
    assert!(log.iter().all(|d| d["state"] == "delivered"), "{log:?}");
    assert!(log.iter().all(|d| d["last_status"] == 200));
    let retried: Vec<&Value> = log.iter().filter(|d| d["attempts"] != 1).collect();
    assert_eq!(retried.len(), 1, "{retried:?}");
    assert_eq!(retried[0]["attempts"], 2);

    // Tags, folders and search, alike at both instances.
    let all: BTreeSet<String> = (0..LINKS).map(code).chain(["sp-ab".to_owned()]).collect();
    let even: BTreeSet<String> = (0..LINKS).step_by(2).map(code).collect();
    let even_p1: BTreeSet<String> = (0..LINKS)
        .step_by(2)
        .filter(|i| format!("https://shop.example.com/p/{i}?").contains("/p/1"))
        .map(code)
        .collect();
    assert_eq!(even_p1.len(), 55);
    for base in [&a_url, &b_url] {
        assert_eq!(codes(&h, base, &h.alice, "tag=spring").await, all);
        assert_eq!(codes(&h, base, &h.alice, "tag=SPRING,even").await, even);
        assert_eq!(
            codes(&h, base, &h.alice, "folder=campaigns%2Fspring").await,
            all
        );
        assert_eq!(
            codes(
                &h,
                base,
                &h.alice,
                "tag=even&folder=campaigns%2Fspring&q=%2Fp%2F1"
            )
            .await,
            even_p1
        );
        assert_eq!(
            codes(&h, base, &h.alice, "q=utm_medium%3Dsocial").await,
            BTreeSet::from(["sp-ab".to_owned()])
        );
        assert_eq!(
            counts(&h, base, &h.alice, "/v1/tags", "tags").await,
            vec![
                ("ab".to_owned(), 1),
                ("even".to_owned(), 100),
                ("odd".to_owned(), 100),
                ("spring".to_owned(), 201),
            ]
        );
        assert_eq!(
            counts(&h, base, &h.alice, "/v1/folders", "folders").await,
            vec![(FOLDER.to_owned(), 201)]
        );
    }

    // Clicks on the A/B link at B, as new visitors, each with a click id.
    let mut clicks: Vec<(String, String)> = Vec::new();
    for i in 0..40 {
        let resp = h
            .http
            .get(format!("{b_url}/sp-ab"))
            .header("user-agent", BROWSER)
            .header("x-forwarded-for", format!("203.0.113.{}", i + 1))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 302);
        let to = resp.headers()["location"].to_str().unwrap().to_owned();
        let id = relink_core::conversion::find(&to).expect("a click id");
        let url = to.replace(&format!("&rl_cid={id}"), "");
        clicks.push((id.to_owned(), url));
    }
    let urls: BTreeSet<&str> = clicks.iter().map(|(_, u)| u.as_str()).collect();
    assert_eq!(urls.len(), 2, "both variants were sent visitors: {urls:?}");
    // Conversions posted at A, server to server; every third click buys
    // twice under two order numbers, and one post is sent twice.
    let mut expected: BTreeMap<String, (i64, i64, i64)> = BTreeMap::new();
    for (n, (id, url)) in clicks.iter().enumerate() {
        let orders = if n % 3 == 0 { 2 } else { 1 };
        for o in 0..orders {
            let body = json!({
                "click_id": id, "event": "purchase", "value": 2500, "currency": "EUR",
                "external_id": format!("order-{n}-{o}"),
            });
            let (status, got) = call_with(
                &h,
                &a_url,
                Method::POST,
                "/v1/conversions",
                &h.alice,
                Some(body),
            )
            .await;
            assert_eq!(status, 201, "{got}");
            assert_eq!(got["destination"], url.as_str(), "{got}");
            assert_eq!(got["target"], "destination");
        }
        let e = expected.entry(url.clone()).or_default();
        e.0 += orders;
        e.1 += 1;
        e.2 += 2500 * orders;
    }
    let (status, again) = call_with(
        &h,
        &a_url,
        Method::POST,
        "/v1/conversions",
        &h.alice,
        Some(
            json!({"click_id": clicks[0].0, "event": "purchase", "value": 2500,
                    "currency": "EUR", "external_id": "order-0-0"}),
        ),
    )
    .await;
    assert_eq!(status, 200, "{again}");
    assert_eq!(again["duplicate"], true);
    let (status, stats) = call(
        &h,
        &b_url,
        Method::GET,
        "/v1/links/sp-ab/conversions",
        &h.alice,
    )
    .await;
    assert_eq!(status, 200, "{stats}");
    assert_eq!(stats["conversions"], 40 + 14);
    assert_eq!(stats["converted_clicks"], 40);
    let destinations = stats["destinations"].as_array().unwrap();
    assert_eq!(destinations.len(), 2, "{stats}");
    for (variant, d) in destinations.iter().enumerate() {
        assert_eq!(d["variant"], variant);
        assert_eq!(d["current"], true);
        let url = d["destination"].as_str().unwrap();
        assert_eq!(url, ab["destinations"][variant]["url"]);
        let (conversions, converted, value) = expected.get(url).copied().unwrap_or_default();
        assert_eq!(d["conversions"], conversions, "{d}");
        assert_eq!(d["converted_clicks"], converted, "{d}");
        assert_eq!(d["events"]["purchase"], conversions);
        assert_eq!(
            d["values"],
            json!([{"currency": "EUR", "total": value, "conversions": conversions}])
        );
    }

    // A bulk patch at B moves ten links to another folder; each move is a
    // link.updated.
    let moved: Vec<String> = (0..10).map(code).collect();
    let (status, patch) = call_with(
        &h,
        &b_url,
        Method::POST,
        "/v1/jobs/patch",
        &h.alice,
        Some(json!({"filter": {"codes": moved}, "patch": {"folder": "campaigns/archive"}})),
    )
    .await;
    assert_eq!(status, 202, "{patch}");
    let patch = finished(&h, &a_url, &h.alice, &patch["id"]).await;
    assert_eq!(patch["succeeded"], 10, "{patch}");
    let updated = wait_events(&inbox, "link.updated", &secret, 10).await;
    let codes_moved: BTreeSet<String> = updated
        .values()
        .map(|(e, _)| {
            assert_eq!(e["data"]["changed"], json!(["folder"]), "{e}");
            assert_eq!(e["data"]["previous"]["folder"], FOLDER);
            assert_eq!(e["data"]["link"]["folder"], "campaigns/archive");
            e["data"]["link"]["code"].as_str().unwrap().to_owned()
        })
        .collect();
    assert_eq!(codes_moved, moved.iter().cloned().collect());
    assert_eq!(
        counts(&h, &a_url, &h.alice, "/v1/folders", "folders").await,
        vec![
            ("campaigns/archive".to_owned(), 10),
            (FOLDER.to_owned(), 191),
        ]
    );
    // An expiry is announced once.
    let soon = (chrono::Utc::now() + chrono::Duration::milliseconds(500)).to_rfc3339();
    let (status, _) = call_with(
        &h,
        &a_url,
        Method::PATCH,
        "/v1/links/sp-199",
        &h.alice,
        Some(json!({"expires_at": soon})),
    )
    .await;
    assert_eq!(status, 200);
    let expired = wait_events(&inbox, "link.expired", &secret, 1).await;
    let (event, _) = expired.values().next().unwrap();
    assert_eq!(event["data"]["link"]["code"], "sp-199");
    // The PATCH that set it was an update of its own.
    let updated = wait_events(&inbox, "link.updated", &secret, 11).await;
    let set: Vec<&Value> = updated
        .values()
        .map(|(e, _)| e)
        .filter(|e| e["data"]["link"]["code"] == "sp-199")
        .collect();
    assert_eq!(set.len(), 1);
    assert_eq!(set[0]["data"]["changed"], json!(["expires_at"]));

    // QR codes of the short URL, at B, the encoder's own output.
    let short_url = ab["short_url"].as_str().unwrap();
    let resp = h
        .http
        .get(format!("{b_url}/v1/links/sp-ab/qr"))
        .bearer_auth(&h.alice)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let headers = resp.headers().clone();
    assert_eq!(headers["content-type"], "image/svg+xml");
    assert_eq!(
        headers["content-disposition"],
        "inline; filename=\"sp-ab.svg\""
    );
    assert_eq!(headers["cache-control"], "private, max-age=300");
    assert_eq!(headers["x-content-type-options"], "nosniff");
    assert!(
        headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("default-src 'none'")
    );
    let svg = resp.text().await.unwrap();
    let symbol = QrCode::encode(short_url.as_bytes(), EcLevel::Medium).unwrap();
    assert_eq!(svg, symbol.to_svg(&Render::default()).unwrap());
    let resp = h
        .http
        .get(format!(
            "{b_url}/v1/links/sp-ab/qr?format=png&ec=H&border=2&scale=4&dark=%23224466&light=%23fff"
        ))
        .bearer_auth(&h.alice)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "image/png");
    let png = resp.bytes().await.unwrap();
    let high = QrCode::encode(short_url.as_bytes(), EcLevel::High).unwrap();
    let render = Render {
        border: 2,
        scale: 4,
        dark: Rgb(0x22, 0x44, 0x66),
        light: Rgb(255, 255, 255),
    };
    assert_eq!(png.as_ref(), high.to_png(&render).unwrap().as_slice());
    for (query, want) in [
        ("?ec=X", 400),
        ("?scale=0", 400),
        ("?scale=33", 400),
        ("?dark=%23fff&light=%23ffffff", 400),
        ("?format=gif", 400),
        ("?domain=go.nowhere.example", 404),
    ] {
        let (status, body) = call(
            &h,
            &a_url,
            Method::GET,
            &format!("/v1/links/sp-ab/qr{query}"),
            &h.alice,
        )
        .await;
        assert_eq!(status, want, "{query}: {body}");
    }

    // An NDJSON export at A carries the tags and folders.
    let (status, export) = call_with(
        &h,
        &a_url,
        Method::POST,
        "/v1/jobs/export",
        &h.alice,
        Some(json!({"format": "ndjson"})),
    )
    .await;
    assert_eq!(status, 202, "{export}");
    let export = finished(&h, &b_url, &h.alice, &export["id"]).await;
    assert_eq!(export["state"], "succeeded", "{export}");
    let file = h
        .http
        .get(format!("{b_url}/v1/jobs/{}/output", export["id"]))
        .bearer_auth(&h.alice)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let exported: HashMap<String, Value> = file
        .lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            (v["code"].as_str().unwrap().to_owned(), v)
        })
        .collect();
    assert_eq!(exported.len(), LINKS + 1);
    assert_eq!(exported["sp-000"]["folder"], "campaigns/archive");
    assert_eq!(exported["sp-001"]["tags"], json!(["odd", "spring"]));
    assert_eq!(exported["sp-ab"]["folder"], FOLDER);

    // Bob's workspace sees none of it.
    let bob = h.bob.clone();
    assert!(codes(&h, &b_url, &bob, "tag=spring").await.is_empty());
    assert!(
        counts(&h, &a_url, &bob, "/v1/tags", "tags")
            .await
            .is_empty()
    );
    let (_, hooks) = call(&h, &a_url, Method::GET, "/v1/webhooks", &bob).await;
    assert_eq!(hooks["webhooks"], json!([]));
    let (_, templates) = call(&h, &a_url, Method::GET, "/v1/templates", &bob).await;
    assert_eq!(templates["templates"], json!([]));
    for path in ["/v1/links/sp-ab/qr", "/v1/links/sp-ab/conversions"] {
        let (status, _) = call(&h, &b_url, Method::GET, path, &bob).await;
        assert_eq!(status, 404, "{path}");
    }
    let (status, _) = call_with(
        &h,
        &a_url,
        Method::POST,
        "/v1/conversions",
        &bob,
        Some(json!({"click_id": clicks[1].0, "event": "purchase"})),
    )
    .await;
    assert_eq!(status, 404);
    let (status, _) = call(
        &h,
        &a_url,
        Method::GET,
        &format!("/v1/jobs/{}", queued["id"]),
        &bob,
    )
    .await;
    assert_eq!(status, 404);
    // Nothing more reached the receiver than the events above.
    let ids: HashSet<String> = inbox
        .got
        .lock()
        .unwrap()
        .iter()
        .map(|(headers, _)| headers["relink-event-id"].clone())
        .collect();
    assert_eq!(ids.len(), LINKS + 1 + 11 + 1);

    b.shutdown().await;
    h.shutdown().await;
}
