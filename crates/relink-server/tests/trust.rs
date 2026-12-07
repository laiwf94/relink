//! Week 6 end to end (#27): a deployment defending itself, at two instances
//! sharing one database and an edge reading the KV namespace they publish:
//!
//! - a blocklist feed served on loopback, fetched by one instance and
//!   loaded by the other, refusing a destination it lists at either
//! - a feed change reaching both instances, after which a redirect chain
//!   through a link here to a newly listed URL is refused, naming the hop
//! - a lookalike of a protected brand written, counted and held for review
//!   in a moderation case naming its signal and score
//! - a new workspace's links shown on the probation page at the origin and
//!   the edge, its hourly limit shared across instances, until the operator
//!   trusts it
//! - a report on a link whose destination a feed now lists, taking it down
//!   at once; and reports on a clean link gathered in a moderation case and
//!   taken down by a moderator at the other instance, reaching every
//!   instance and the edge's KV record within seconds, where the edge
//!   answers the warning page without asking the origin; then restored
//! - one visitor's burst of edge clicks flagged in the owner's analytics
//! - the other workspace sees none of the moderation, and holds no power
//!   over it

mod common;
#[path = "common/kv.rs"]
mod kv;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use chrono::NaiveDate;
use common::{Harness, admin_url, eventually, metric};
use kv::{FakeKv, TOKEN, fake_kv};
use relink_core::abtest::Signer;
use relink_core::rules::Settings;
use relink_edge::logic::{EdgeError, EdgeRequest, EdgeResponse, Kv, Origin, Served, handle};
use relink_server::abuse::solve;
use relink_server::audit::Actor;
use relink_server::model::Link;
use relink_server::util::{now_ms, utc_day};
use reqwest::Method;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const MODERATION: &str = "moderation-token-for-the-week-6-walk-0123";
const EDGE_TOKEN: &str = "edge-token-for-the-week-6-walk-0123456789";
/// The origin's own host (the test servers' public base URL).
const HOST: &str = "go.relink-walk.net";
const SHORT: &str = "https://go.relink-walk.net";

/// Blocklist feeds on loopback: the body of each by name.
#[derive(Default)]
struct Feeds(Mutex<std::collections::HashMap<String, String>>);

async fn feed(State(feeds): State<Arc<Feeds>>, Path(name): Path<String>) -> Response {
    match feeds.0.lock().unwrap().get(&name) {
        Some(body) => body.clone().into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn feed_server() -> (SocketAddr, Arc<Feeds>) {
    let feeds = Arc::new(Feeds::default());
    let app = axum::Router::new()
        .route("/{name}", get(feed))
        .with_state(feeds.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, feeds)
}

/// The edge's KV namespace: what the origins' KV sync published.
struct PublishedKv(Arc<FakeKv>);

impl Kv for PublishedKv {
    async fn get(&self, key: &str) -> Result<Option<String>, EdgeError> {
        Ok(self.0.values.lock().unwrap().get(key).cloned())
    }
}

/// An origin the edge must not need: every call is counted and fails.
#[derive(Default)]
struct Unreachable(AtomicUsize);

impl Origin for Unreachable {
    async fn redirect(&self, _: &EdgeRequest) -> Result<EdgeResponse, EdgeError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(EdgeError(
            "the origin is not reachable from this edge".into(),
        ))
    }
}

/// What the edge answers for `code`, which must be answered at the edge.
async fn at_edge(kv: &PublishedKv, origin: &Unreachable, code: &str) -> EdgeResponse {
    let signer = Signer::new([0x5a; 32]);
    let settings = Settings {
        signer: &signer,
        cookie_secure: false,
    };
    let req = EdgeRequest {
        code: code.to_owned(),
        host: Some(HOST.as_bytes().to_vec()),
        now_ms: now_ms(),
        random: 7,
        ..EdgeRequest::default()
    };
    let out = handle(kv, origin, &settings, HOST, &req).await;
    assert!(
        matches!(out.served, Served::Edge),
        "{code} must be answered at the edge"
    );
    assert_eq!(origin.0.load(Ordering::SeqCst), 0);
    out.response
}

fn header<'a>(r: &'a EdgeResponse, name: &str) -> Option<&'a str> {
    r.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn record(kv: &FakeKv, code: &str) -> Option<String> {
    kv.values
        .lock()
        .unwrap()
        .get(&format!("link:{code}"))
        .cloned()
}

async fn call(
    base: &str,
    method: Method,
    path: &str,
    key: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let mut req = common::client()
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
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

async fn visit(base: &str, code: &str) -> reqwest::Response {
    common::client()
        .get(format!("{base}/{code}"))
        .send()
        .await
        .unwrap()
}

async fn status_at(base: &str, code: &str) -> u16 {
    visit(base, code).await.status().as_u16()
}

/// A solved report on `url`, posted to `base` from `from`.
async fn report(base: &str, from: &str, url: &str, category: &str) -> (u16, Value) {
    let http = common::client();
    let c: Value = http
        .get(format!("{base}/v1/abuse/challenge"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .map(|t| serde_json::from_str(&t).unwrap())
        .unwrap();
    let token = c["challenge"].as_str().unwrap();
    let nonce = solve(token, c["bits"].as_u64().unwrap() as u8);
    let resp = http
        .post(format!("{base}/v1/abuse/reports"))
        .header("content-type", "application/json")
        .header("x-forwarded-for", from)
        .body(
            json!({"url": url, "category": category, "challenge": token, "nonce": nonce})
                .to_string(),
        )
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

async fn metrics_at(admin: &str) -> String {
    common::client()
        .get(format!("{admin}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
}

fn assert_refused(status: u16, body: &Value, message: &str) {
    assert_eq!(status, 422, "{body}");
    assert_eq!(body["error"]["code"], "destination_blocked", "{body}");
    let got = body["error"]["message"].as_str().unwrap();
    assert!(got.starts_with(message), "{got}");
}

/// Waits until `app` holds `n` blocklist prefixes.
async fn prefixes(app: &Arc<relink_server::server::App>, n: usize) {
    assert!(
        eventually(Duration::from_secs(10), || {
            let app = app.clone();
            async move { app.reputation.prefixes().len() == n }
        })
        .await,
        "expected {n} prefixes, have {}",
        app.reputation.prefixes().len()
    );
}

async fn link_id(h: &Harness, code: &str) -> i64 {
    sqlx::query_scalar("SELECT id FROM links WHERE code = $1")
        .bind(code)
        .fetch_one(h.store.pool())
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deployment_screens_scores_and_takes_down_links_at_every_instance_and_the_edge() {
    let Some(admin) = admin_url() else { return };
    // Leave a minute's margin before midnight UTC, so "yesterday" and
    // "today" stay the days the edge clicks and the query name.
    let to_midnight = 86_400_000 - now_ms().rem_euclid(86_400_000);
    if to_midnight < 60_000 {
        tokio::time::sleep(Duration::from_millis(to_midnight as u64 + 1_000)).await;
    }
    let (feed_addr, feeds) = feed_server().await;
    feeds
        .0
        .lock()
        .unwrap()
        .insert("phish.txt".into(), "kit.phish-demo.net\n".into());
    let (kv_addr, kv) = fake_kv().await;
    let kv_base = format!("http://{kv_addr}/client/v4");
    let feed_cfg = format!("phish=http://{feed_addr}/phish.txt");
    let shared: Vec<(&str, &str)> = vec![
        ("RELINK_PUBLIC_BASE_URL", SHORT),
        ("RELINK_MODERATION_TOKEN", MODERATION),
        ("RELINK_ABUSE_POW_BITS", "8"),
        ("RELINK_CLIENT_IP_HEADER", "x-forwarded-for"),
        ("RELINK_EDGE_TOKEN", EDGE_TOKEN),
        ("RELINK_KV_ACCOUNT_ID", "acct1"),
        ("RELINK_KV_NAMESPACE_ID", "ns1"),
        ("RELINK_KV_API_TOKEN", TOKEN),
        ("RELINK_KV_API_BASE", &kv_base),
        ("RELINK_KV_POLL_MS", "50"),
        ("RELINK_REPUTATION_POLL_MS", "50"),
        ("RELINK_LOOKALIKE_BRANDS", "paypal.com"),
        ("RELINK_PROBATION_DAYS", "7"),
        ("RELINK_PROBATION_LINKS_PER_HOUR", "3"),
    ];
    // Instance A fetches the feed every second; B only loads what A stored.
    let mut a_vars = shared.clone();
    a_vars.extend([
        ("RELINK_REPUTATION_FEEDS", feed_cfg.as_str()),
        ("RELINK_REPUTATION_REFRESH_S", "1"),
    ]);
    let mut b_vars = shared.clone();
    b_vars.push(("RELINK_REPUTATION_FETCH", "false"));
    let mut h = Harness::start(&admin, &a_vars).await;
    let b = h.second_instance(&b_vars).await;
    let (base_a, base_b) = (h.base.clone(), format!("http://{}", b.addr));
    let admin_b = format!("http://{}", b.admin_addr);
    let edge_kv = PublishedKv(kv.clone());
    let origin = Unreachable::default();
    // Bob's workspace is a month old; Alice's was made today.
    let alice_ws = h.store.personal_workspace("alice").await.unwrap();
    let bob_ws = h.store.personal_workspace("bob").await.unwrap();
    sqlx::query("UPDATE workspaces SET created_at = now() - interval '30 days' WHERE id = $1")
        .bind(bob_ws)
        .execute(h.store.pool())
        .await
        .unwrap();
    let bob = |base: &str, method: Method, path: &str, body: Option<Value>| {
        let (base, path, key) = (base.to_owned(), path.to_owned(), h.bob.clone());
        async move { call(&base, method, &path, &key, body).await }
    };

    // 1. The feed, fetched by A, is loaded by both; either refuses it.
    prefixes(h.app(), 1).await;
    prefixes(&b.app, 1).await;
    for base in [&base_a, &base_b] {
        let (s, e) = bob(
            base,
            Method::POST,
            "/v1/links",
            Some(json!({"url": "https://login.kit.phish-demo.net/verify"})),
        )
        .await;
        assert_refused(
            s,
            &e,
            "destinations[0].url is on the phish blocklist (as kit.phish-demo.net/)",
        );
    }

    // 2. Links written while nothing listed their destinations: stage goes
    // to a page the feed will list, relay through stage, promo elsewhere.
    for (alias, url) in [
        ("stage", "https://pay.later-phish.example.org/checkout"),
        ("relay", &format!("{SHORT}/stage")),
        ("promo", "https://shop.example.org/winter"),
    ] {
        let (s, l) = bob(
            &base_a,
            Method::POST,
            "/v1/links",
            Some(json!({"url": url, "alias": alias})),
        )
        .await;
        assert_eq!(s, 201, "{alias}: {l}");
        assert_eq!(l["probation_until"], Value::Null, "bob's workspace is old");
    }
    feeds.0.lock().unwrap().insert(
        "phish.txt".into(),
        "kit.phish-demo.net\nlater-phish.example.org\n".into(),
    );
    prefixes(h.app(), 2).await;
    prefixes(&b.app, 2).await;
    // A new link through stage, or through relay and stage, is refused at
    // either instance, naming how far on the listed URL is.
    for (base, via, hops) in [(&base_b, "stage", "1 hop"), (&base_a, "relay", "2 hops")] {
        let (s, e) = bob(
            base,
            Method::POST,
            "/v1/links",
            Some(json!({"url": format!("{SHORT}/{via}")})),
        )
        .await;
        assert_refused(
            s,
            &e,
            &format!(
                "destinations[0].url leads, {hops} on, to a URL on the phish blocklist \
                 (as later-phish.example.org/)"
            ),
        );
    }
    // Links already written still redirect until someone reports them.
    assert_eq!(status_at(&base_b, "stage").await, 302);

    // 3. A lookalike of a protected brand is written, counted, and held for
    // review: a case in the queue, read at the other instance, shows its
    // signal and score, and the link still redirects.
    let before = metric(
        &metrics_at(&admin_b).await,
        "relink_lookalike_flagged_total",
    );
    let (s, l) = bob(
        &base_b,
        Method::POST,
        "/v1/links",
        Some(json!({"url": "https://paypa1.com/signin", "alias": "look"})),
    )
    .await;
    assert_eq!(s, 201, "{l}");
    assert_eq!(
        metric(
            &metrics_at(&admin_b).await,
            "relink_lookalike_flagged_total"
        ),
        before + 1.0
    );
    let (s, queue) = call(
        &base_a,
        Method::GET,
        "/v1/moderation/cases",
        MODERATION,
        None,
    )
    .await;
    assert_eq!(s, 200, "{queue}");
    let held = queue["cases"].as_array().unwrap();
    assert_eq!(held.len(), 1, "{queue}");
    assert_eq!(held[0]["link"]["code"], "look");
    assert_eq!(held[0]["reporters"], 0);
    assert_eq!(held[0]["score"], 90);
    assert_eq!(held[0]["signals"][0]["signal"], "homograph");
    assert_eq!(held[0]["signals"][0]["url"], "https://paypa1.com/signin");
    assert_eq!(status_at(&base_a, "look").await, 302);

    // 4. Alice's new workspace: probation at the origin and the edge, and
    // a limit of three links an hour counted across both instances.
    let fresh = h
        .create(json!({"url": "https://example.org/offer?a=1", "alias": "fresh"}))
        .await;
    assert!(fresh["probation_until"].is_string(), "{fresh}");
    for base in [&base_a, &base_b] {
        let resp = visit(base, "fresh").await;
        assert_eq!(resp.status(), 200);
        assert!(resp.headers().get("location").is_none());
        let page = resp.text().await.unwrap();
        assert!(page.contains("example.org"), "{page}");
    }
    assert!(
        eventually(Duration::from_secs(5), || async {
            record(&kv, "fresh").is_some_and(|r| r.contains("probation_until_ms"))
        })
        .await,
        "the probation must reach the edge"
    );
    let page = at_edge(&edge_kv, &origin, "fresh").await;
    assert_eq!(page.status, 200);
    assert_eq!(header(&page, "location"), None);
    assert!(page.body.contains("https://example.org/offer?a=1"));
    for (i, base) in [&base_b, &base_a].into_iter().enumerate() {
        let (s, l) = call(
            base,
            Method::POST,
            "/v1/links",
            &h.alice,
            Some(json!({"url": format!("https://example.org/{i}")})),
        )
        .await;
        assert_eq!(s, 201, "{l}");
    }
    let resp = common::client()
        .post(format!("{base_b}/v1/links"))
        .bearer_auth(&h.alice)
        .header("content-type", "application/json")
        .body(json!({"url": "https://example.org/3"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 429);
    assert!(resp.headers().contains_key("retry-after"));
    let e: Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
    assert_eq!(e["error"]["code"], "velocity_exceeded", "{e}");
    // The operator trusts the workspace: the edge redirects.
    let trusted = h
        .store
        .trust_workspace(alice_ws, &Actor::cli())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(trusted.links, 3);
    assert!(
        eventually(Duration::from_secs(5), || async {
            record(&kv, "fresh").is_some_and(|r| !r.contains("probation"))
        })
        .await
    );
    let redirect = at_edge(&edge_kv, &origin, "fresh").await;
    assert_eq!(redirect.status, 302);
    assert_eq!(
        header(&redirect, "location"),
        Some("https://example.org/offer?a=1")
    );
    assert!(
        eventually(Duration::from_secs(5), || async {
            status_at(&base_b, "fresh").await == 302
        })
        .await
    );

    // 5. One report on stage, whose destination the feed now lists, takes
    // it down at once, at both instances and at the edge.
    let (s, r) = report(
        &base_b,
        "198.51.100.7",
        &format!("{SHORT}/stage"),
        "phishing",
    )
    .await;
    assert_eq!(s, 202, "{r}");
    let (_, down) = call(
        &base_a,
        Method::GET,
        "/v1/moderation/cases?status=taken_down",
        MODERATION,
        None,
    )
    .await;
    assert_eq!(down["cases"].as_array().unwrap().len(), 1, "{down}");
    assert_eq!(down["cases"][0]["decided_by"], "blocklist:phish");
    assert_eq!(down["cases"][0]["link"]["code"], "stage");
    for base in [&base_a, &base_b] {
        assert!(
            eventually(Duration::from_secs(5), || async {
                status_at(base, "stage").await == 410
            })
            .await
        );
    }
    assert!(
        eventually(Duration::from_secs(5), || async {
            record(&kv, "stage").is_some_and(|r| r.contains("takedown"))
        })
        .await
    );
    let warned = at_edge(&edge_kv, &origin, "stage").await;
    assert_eq!(warned.status, 410);
    assert!(warned.body.contains("this link has been disabled"));
    assert!(!warned.body.contains("later-phish"));

    // 6. Reports on promo from two people at A, decided at B by a
    // moderator; A, every instance's cache and the edge follow in seconds.
    assert_eq!(status_at(&base_a, "promo").await, 302);
    assert!(
        eventually(Duration::from_secs(5), || async {
            record(&kv, "promo").is_some()
        })
        .await
    );
    assert_eq!(at_edge(&edge_kv, &origin, "promo").await.status, 302);
    for from in ["198.51.100.20", "198.51.100.21"] {
        let (s, r) = report(&base_a, from, &format!("{SHORT}/promo"), "spam").await;
        assert_eq!(s, 202, "{r}");
    }
    let (s, queue) = call(
        &base_b,
        Method::GET,
        "/v1/moderation/cases",
        MODERATION,
        None,
    )
    .await;
    assert_eq!(s, 200, "{queue}");
    // The lookalike's held case, and the reported link's.
    let cases = queue["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2, "{queue}");
    assert_eq!(cases[0]["link"]["code"], "look");
    assert_eq!(cases[1]["link"]["code"], "promo");
    assert_eq!(cases[1]["reporters"], 2);
    assert_eq!(cases[1]["reports"]["spam"], 2);
    assert_eq!(cases[1]["signal_count"], 0);
    // Alice's key, Bob's key or no token: the queue is the operator's.
    for key in [h.alice.as_str(), h.bob.as_str(), ""] {
        let (s, _) = call(&base_a, Method::GET, "/v1/moderation/cases", key, None).await;
        assert_eq!(s, 401);
    }
    let id = cases[1]["id"].as_i64().unwrap();
    let started = Instant::now();
    let (s, decided) = call(
        &base_b,
        Method::POST,
        &format!("/v1/moderation/cases/{id}/takedown"),
        MODERATION,
        Some(json!({"reason": "phishing", "moderator": "ana"})),
    )
    .await;
    assert_eq!(s, 200, "{decided}");
    assert!(
        eventually(Duration::from_secs(5), || async {
            status_at(&base_a, "promo").await == 410
        })
        .await,
        "the other instance must drop its cached redirect"
    );
    let at_origin = started.elapsed();
    assert!(
        eventually(Duration::from_secs(5), || async {
            record(&kv, "promo").is_some_and(|r| r.contains("takedown"))
        })
        .await,
        "the tombstone must be published"
    );
    let at_kv = started.elapsed();
    assert!(at_kv < Duration::from_secs(5), "{at_kv:?}");
    println!("takedown: every instance in {at_origin:?}, published to KV in {at_kv:?}");
    let raw = record(&kv, "promo").unwrap();
    assert!(!raw.contains("shop.example.org"), "{raw}");
    let tomb: Link = serde_json::from_str(&raw).unwrap();
    assert!(!tomb.enabled && tomb.destinations.is_empty());
    let warned = at_edge(&edge_kv, &origin, "promo").await;
    assert_eq!(warned.status, 410);
    assert!(warned.body.contains("phishing page"), "{}", warned.body);
    let at_a = visit(&base_a, "promo").await.text().await.unwrap();
    assert_eq!(at_a, warned.body, "the origin and the edge warn alike");
    // Bob sees the takedown and cannot lift it.
    let (_, got) = bob(&base_a, Method::GET, "/v1/links/promo", None).await;
    assert_eq!(got["takedown"]["reason"], "phishing");
    let (s, _) = bob(
        &base_a,
        Method::PATCH,
        "/v1/links/promo",
        Some(json!({"enabled": true})),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(status_at(&base_b, "promo").await, 410);
    // The moderator restores it: the edge redirects again.
    let (s, restored) = call(
        &base_a,
        Method::POST,
        &format!("/v1/moderation/cases/{id}/restore"),
        MODERATION,
        Some(json!({"moderator": "ben", "note": "a misunderstanding"})),
    )
    .await;
    assert_eq!(s, 200, "{restored}");
    assert!(
        eventually(Duration::from_secs(5), || async {
            record(&kv, "promo").is_some_and(|r| !r.contains("takedown"))
        })
        .await
    );
    let back = at_edge(&edge_kv, &origin, "promo").await;
    assert_eq!(back.status, 302);
    assert_eq!(
        header(&back, "location"),
        Some("https://shop.example.org/winter")
    );
    for base in [&base_a, &base_b] {
        assert!(
            eventually(Duration::from_secs(5), || async {
                status_at(base, "promo").await == 302
            })
            .await
        );
    }

    // 7. Yesterday's last edge batch, delivered late: one visitor clicked
    // look 25 times in a minute and five people clicked promo once each;
    // then a click on look today closes that minute. Only look's hour is
    // flagged, in Bob's analytics.
    let today = utc_day(now_ms());
    let yesterday = today - 1;
    let (promo, look) = (link_id(&h, "promo").await, link_id(&h, "look").await);
    let wire = |link: i64, day: i32, fp: u128| {
        json!({"link_id": link, "day": day, "country": "NZ", "device": "mobile",
               "referrer": null, "fingerprint": format!("{fp:032x}")})
    };
    let mut clicks: Vec<Value> = (0..25).map(|_| wire(look, yesterday, 0xb0b)).collect();
    clicks.extend((0..5).map(|i| wire(promo, yesterday, 0x1000 + i)));
    clicks.push(wire(look, today, 0x2000));
    let resp = common::client()
        .post(format!("{base_b}/v1/edge/clicks"))
        .bearer_auth(EDGE_TOKEN)
        .header("content-type", "application/json")
        .body(json!({ "clicks": clicks }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let date = |d: i32| {
        (NaiveDate::from_ymd_opt(1970, 1, 1).unwrap() + chrono::Duration::days(i64::from(d)))
            .to_string()
    };
    let period = format!("/v1/analytics?from={}&to={}", date(yesterday), date(today));
    assert!(
        eventually(Duration::from_secs(10), || async {
            let r = bob(&base_a, Method::GET, &period, None).await.1;
            r["flagged_hours"] == 1 && r["series"][0]["clicks"] == 30
        })
        .await,
        "the burst must be flagged"
    );
    let (_, r) = bob(&base_a, Method::GET, &period, None).await;
    assert_eq!(r["anomalies"].as_array().unwrap().len(), 1, "{r}");
    let flagged = &r["anomalies"][0];
    assert_eq!(flagged["link"], "look", "{r}");
    assert_eq!(flagged["hour"], format!("{}T23:00:00Z", date(yesterday)));
    assert_eq!(flagged["clicks"], 25);
    assert_eq!(flagged["repeat_minutes"], 1);
    assert_eq!(flagged["rate_minutes"], 0, "a new link is still learning");
    assert_eq!(flagged["peak_visitor_clicks"], 25);
    assert!(flagged["score"].as_f64().unwrap() > 0.0);
    assert!(r["series"][0]["anomaly_score"].is_number(), "{r}");
    let m = metrics_at(&admin_b).await;
    assert_eq!(metric(&m, "relink_click_anomalies_repeat_total"), 1.0);

    // 8. Alice's workspace sees none of Bob's links, cases or anomalies.
    let (_, theirs) = call(&base_b, Method::GET, &period, &h.alice, None).await;
    assert_eq!(theirs["flagged_hours"], 0, "{theirs}");
    assert_eq!(theirs["anomalies"], json!([]));
    for code in ["promo", "stage", "look"] {
        let (s, _) = call(
            &base_a,
            Method::GET,
            &format!("/v1/links/{code}"),
            &h.alice,
            None,
        )
        .await;
        assert_eq!(s, 404, "{code}");
    }
    let m = metrics_at(&admin_b).await;
    assert_eq!(metric(&m, "relink_takedowns_automatic_total"), 1.0);
    assert_eq!(metric(&m, "relink_takedowns_total"), 2.0);
    assert_eq!(origin.0.load(Ordering::SeqCst), 0, "the edge never asked");
    b.shutdown().await;
    h.shutdown().await;
}
