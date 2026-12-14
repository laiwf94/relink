//! Week 7 end to end (#28): every link feature at the edge, in front of
//! two instances sharing one database. The edge is assembled from the
//! Worker's own parts, as `worker.rs` wires them:
//!
//! - a colo's copy of KV, which is only as fresh as the test makes it, so
//!   KV's propagation delay is played out in full
//! - the invalidation hub (`relink_edge::invalidate::Hub`) behind an HTTP
//!   endpoint the origins push every KV round to, and an isolate's `View`
//!   of it, asked before serving or in the background as the Worker asks
//! - one click counter (`relink_edge::counter::ClickCounter`) per limited
//!   link, spending leases from the origins' lease endpoints over HTTP and
//!   keeping its balance in storage that outlives it
//! - a click queue the isolate sends one message per click to, delivered
//!   to the origins by `relink_edge::ingest`
//!
//! It walks:
//!
//! - targeting rules, app targets and a protected link's interstitial,
//!   answered at the edge exactly as either instance answers them
//! - a click-limited link spent at the edge and both instances at once,
//!   with counters and isolates evicted on the way, serving exactly its
//!   limit and then the origin's own limit page at the edge
//! - a delete and a takedown at the instances while the colo still holds
//!   the old records, refused at the edge within 5 seconds, by a running
//!   isolate and by a new one; the takedown's tombstone served at the
//!   edge once KV catches up
//! - every edge click, queued from isolates since evicted, counted once
//!   though answers are lost, so each link's total is what visitors saw

mod common;
#[path = "common/kv.rs"]
mod kv;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use common::{Harness, admin_url, client, eventually, metric};
use kv::{FakeKv, TOKEN, fake_kv};
use relink_core::abtest::Signer;
use relink_core::gate::takedown_page;
use relink_core::lease::{LeaseGrant, LeaseRelease, LeaseRequest};
use relink_core::model::{AbuseCategory, Link};
use relink_core::rules::Settings;
use relink_core::site::LIMIT_TEXT;
use relink_core::wire::{ClickBatch, InvalidationLog, kv_key};
use relink_edge::counter::{Admit, ClickCounter, Durable, LeaseSource, Saved};
use relink_edge::ingest::{self, ClickSink, Queued, Report, Verdict};
use relink_edge::invalidate::{
    Checked, Due, Hub, HubClient, HubStore, INVALIDATE_PATH, View, refresh, token_matches,
};
use relink_edge::logic::{
    Counters, EdgeError, EdgeRequest, EdgeResponse, Kv, Origin, Outcome, Served, forwarded_host,
    handle_counted, origin_path,
};
use relink_server::util::now_ms;
use reqwest::Method;
use serde_json::{Value, json};

const EDGE_TOKEN: &str = "edge-token-for-the-week-7-walk-0123456789";
const MODERATION: &str = "moderation-token-for-the-week-7-walk-0123";
/// The origin's own host, which the Worker's `DEFAULT_HOST` names.
const HOST: &str = "go.edge-walk.net";
const LIMIT: i64 = 40;

const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";
const IPHONE: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 \
                      (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1";

/// Who is visiting.
#[derive(Clone, Copy, Default)]
struct Visitor<'a> {
    country: Option<&'static str>,
    user_agent: Option<&'static str>,
    cookie: Option<&'a str>,
}

impl Visitor<'_> {
    fn firefox(country: &'static str) -> Visitor<'static> {
        Visitor {
            country: Some(country),
            user_agent: Some(FIREFOX),
            cookie: None,
        }
    }
}

fn request(path: &str, who: &Visitor<'_>, form: Option<&str>) -> EdgeRequest {
    let (code, query) = match path.split_once('?') {
        Some((c, q)) => (c, Some(q.to_owned())),
        None => (path, None),
    };
    EdgeRequest {
        code: code.to_owned(),
        host: Some(HOST.as_bytes().to_vec()),
        cookies: who
            .cookie
            .map(|c| vec![c.as_bytes().to_vec()])
            .unwrap_or_default(),
        country: who.country.map(|c| c.as_bytes().try_into().unwrap()),
        user_agent: who.user_agent.map(|u| u.as_bytes().to_vec()),
        query,
        form: form.map(str::to_owned),
        now_ms: now_ms(),
        random: 7,
        ..EdgeRequest::default()
    }
}

/// What a visitor sees: compared between the edge and the origin.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    status: u16,
    location: Option<String>,
    content_type: Option<String>,
    body: String,
}

impl Seen {
    fn of(r: &EdgeResponse) -> Seen {
        Seen {
            status: r.status,
            location: r.header("location").map(str::to_owned),
            content_type: r.header("content-type").map(str::to_owned),
            body: r.body.clone(),
        }
    }

    /// Whether this is a redirect to a destination, which is a click.
    fn is_click(&self) -> bool {
        matches!(self.status, 301 | 302 | 307 | 308)
    }
}

/// `req` answered by the instance at `base`, sent as the Worker sends it.
async fn at_instance(http: &reqwest::Client, base: &str, req: &EdgeRequest) -> EdgeResponse {
    let url = format!("{base}/{}", origin_path(req));
    let mut r = match &req.form {
        Some(body) => http
            .post(url)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body.clone()),
        None => http.get(url),
    };
    r = r.header("host", HOST);
    if let Some(h) = forwarded_host(req) {
        r = r.header("x-forwarded-host", h);
    }
    let text = |b: &Option<Vec<u8>>| b.as_ref().map(|v| String::from_utf8(v.clone()).unwrap());
    let cookie = req
        .cookies
        .iter()
        .map(|c| String::from_utf8(c.clone()).unwrap())
        .collect::<Vec<_>>()
        .join("; ");
    let country = req.country.map(|c| String::from_utf8(c.to_vec()).unwrap());
    for (k, v) in [
        ("user-agent", text(&req.user_agent)),
        ("cf-ipcountry", country),
        ("cookie", (!cookie.is_empty()).then_some(cookie)),
    ] {
        if let Some(v) = v {
            r = r.header(k, v);
        }
    }
    let resp = r.send().await.unwrap();
    let status = resp.status().as_u16();
    let headers = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap().to_owned()))
        .collect();
    let body = resp.text().await.unwrap();
    EdgeResponse {
        status,
        headers,
        body,
    }
}

/// The colo's cached copy of KV: what the origins published, as of the
/// last [`Colo::catch_up`].
#[derive(Default)]
struct Colo(RefCell<BTreeMap<String, String>>);

impl Colo {
    fn catch_up(&self, kv: &FakeKv) {
        *self.0.borrow_mut() = kv.values.lock().unwrap().clone();
    }

    fn holds(&self, code: &str) -> Option<String> {
        self.0.borrow().get(&kv_key(code)).cloned()
    }
}

impl Kv for Colo {
    async fn get(&self, key: &str) -> Result<Option<String>, EdgeError> {
        Ok(self.0.borrow().get(key).cloned())
    }
}

/// The hub's Durable Object storage.
#[derive(Default)]
struct HubStorage(Mutex<BTreeMap<String, String>>);

impl HubStore for HubStorage {
    async fn put(&self, key: &str, value: String) -> Result<(), EdgeError> {
        self.0.lock().unwrap().insert(key.to_owned(), value);
        Ok(())
    }

    async fn delete(&self, keys: Vec<String>) -> Result<(), EdgeError> {
        let mut stored = self.0.lock().unwrap();
        for k in keys {
            stored.remove(&k);
        }
        Ok(())
    }
}

/// The Worker's `/.relink/invalidate` and the hub object behind it.
struct HubObject {
    hub: Mutex<Hub>,
    storage: HubStorage,
    pushes: AtomicUsize,
}

async fn push(State(hub): State<Arc<HubObject>>, headers: HeaderMap, body: String) -> StatusCode {
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok());
    if !token_matches(auth, EDGE_TOKEN) {
        return StatusCode::UNAUTHORIZED;
    }
    let writes = hub.hub.lock().unwrap().take(&body, now_ms());
    match writes {
        Ok(writes) => match writes.apply(&hub.storage).await {
            Ok(_) => {
                hub.pushes.fetch_add(1, Ordering::SeqCst);
                StatusCode::NO_CONTENT
            }
            Err(_) => StatusCode::SERVICE_UNAVAILABLE,
        },
        Err(_) => StatusCode::BAD_REQUEST,
    }
}

async fn hub_server() -> (String, Arc<HubObject>) {
    let hub = Arc::new(HubObject {
        hub: Mutex::new(Hub::restore(None, Vec::new(), 1, now_ms())),
        storage: HubStorage::default(),
        pushes: AtomicUsize::new(0),
    });
    let app = axum::Router::new()
        .route(INVALIDATE_PATH, post(push))
        .with_state(hub.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}{INVALIDATE_PATH}"), hub)
}

/// The hub as an isolate reaches it (a stub fetch of `/since`).
struct HubStub(Arc<HubObject>);

impl HubClient for HubStub {
    async fn since(&self, epoch: u64, seq: u64) -> Result<InvalidationLog, EdgeError> {
        Ok(self.0.hub.lock().unwrap().since(epoch, seq, now_ms()))
    }
}

/// The origins' lease endpoints as the counters reach them, alternating
/// between the instances.
struct Leases {
    http: reqwest::Client,
    bases: [String; 2],
    calls: Cell<usize>,
}

impl Leases {
    fn base(&self) -> &str {
        let n = self.calls.get();
        self.calls.set(n + 1);
        &self.bases[n % 2]
    }
}

impl LeaseSource for Leases {
    async fn reserve(&self, link_id: i64, max_lease: i64) -> Result<i64, EdgeError> {
        let resp = self
            .http
            .post(format!("{}/v1/edge/leases", self.base()))
            .bearer_auth(EDGE_TOKEN)
            .header("content-type", "application/json")
            .body(serde_json::to_string(&LeaseRequest { link_id, max_lease }).unwrap())
            .send()
            .await
            .map_err(|e| EdgeError(e.to_string()))?;
        assert_eq!(resp.status(), 200);
        let grant: LeaseGrant = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
        Ok(grant.granted)
    }

    async fn release(&self, link_id: i64, clicks: i64) -> Result<(), EdgeError> {
        let resp = self
            .http
            .post(format!("{}/v1/edge/leases/release", self.base()))
            .bearer_auth(EDGE_TOKEN)
            .header("content-type", "application/json")
            .body(serde_json::to_string(&LeaseRelease { link_id, clicks }).unwrap())
            .send()
            .await
            .map_err(|e| EdgeError(e.to_string()))?;
        assert_eq!(resp.status(), 204);
        Ok(())
    }
}

/// One counter object's storage, which outlives the object.
struct Slot<'a>(&'a RefCell<HashMap<i64, Saved>>, i64);

impl Durable for Slot<'_> {
    async fn save(&self, saved: Saved) -> Result<(), EdgeError> {
        // Stored as the object stores it.
        let saved = Saved::decode(&saved.encode()).unwrap();
        self.0.borrow_mut().insert(self.1, saved);
        Ok(())
    }
}

/// The `COUNTERS` namespace: one object per link, evicted at will and
/// restored from its storage.
struct CounterObjects {
    leases: Leases,
    storage: RefCell<HashMap<i64, Saved>>,
    live: RefCell<HashMap<i64, Rc<ClickCounter>>>,
    restores: Cell<u32>,
}

impl CounterObjects {
    fn evict(&self) {
        self.live.borrow_mut().clear();
    }
}

impl Counters for CounterObjects {
    fn enabled(&self) -> bool {
        true
    }

    async fn admit(&self, link: &Link) -> Admit {
        let counter = self
            .live
            .borrow_mut()
            .entry(link.id)
            .or_insert_with(|| {
                self.restores.set(self.restores.get() + 1);
                let saved = self.storage.borrow().get(&link.id).copied();
                Rc::new(ClickCounter::restore(link.id, saved, now_ms()))
            })
            .clone();
        let slot = Slot(&self.storage, link.id);
        counter
            .admit(link.max_clicks.unwrap(), now_ms(), &self.leases, &slot)
            .await
    }
}

/// The origin the Worker forwards to.
struct Forward {
    http: reqwest::Client,
    base: String,
    calls: Cell<usize>,
}

impl Origin for Forward {
    async fn redirect(&self, req: &EdgeRequest) -> Result<EdgeResponse, EdgeError> {
        self.calls.set(self.calls.get() + 1);
        Ok(at_instance(&self.http, &self.base, req).await)
    }
}

/// The Worker: what outlives an isolate (KV, the hub, the counter
/// objects, the queue) and the isolate itself (its view of the hub).
struct Edge {
    colo: Colo,
    hub: HubStub,
    counters: CounterObjects,
    origin: Forward,
    queue: RefCell<Vec<Queued>>,
    view: RefCell<View>,
    isolates: Cell<u32>,
}

impl Edge {
    /// A new isolate: everything it held in memory is gone.
    fn evict_isolate(&self) {
        *self.view.borrow_mut() = View::new();
        self.isolates.set(self.isolates.get() + 1);
    }

    /// One request, as `worker.rs` serves it.
    async fn serve(&self, req: &EdgeRequest) -> Outcome {
        let now = req.now_ms;
        let due = self.view.borrow().due(now);
        if due == Due::Inline {
            refresh(&self.view, &self.hub, now).await;
        }
        let kv = Checked {
            kv: &self.colo,
            view: &self.view,
            now_ms: now,
        };
        let signer = Signer::new([0x5a; 32]);
        let settings = Settings {
            signer: &signer,
            cookie_secure: false,
        };
        let out = handle_counted(&kv, &self.origin, &self.counters, &settings, HOST, req).await;
        if let Some(click) = &out.click {
            let mut queue = self.queue.borrow_mut();
            let id = format!("msg-{:05}", queue.len());
            queue.push(Queued {
                id,
                body: Some(ingest::encode(click)),
            });
        }
        // The Worker asks in the background, after this request.
        if due == Due::Background {
            refresh(&self.view, &self.hub, now).await;
        }
        out
    }
}

/// The origins as the queue consumer reaches them: posts alternate
/// between the instances, and every third answer is lost after the
/// origin counted the batch.
struct Consumer {
    http: reqwest::Client,
    bases: [String; 2],
    posts: Cell<usize>,
    lost: Cell<usize>,
}

impl ClickSink for Consumer {
    async fn post(&self, batch: &ClickBatch) -> Result<(u16, String), EdgeError> {
        let n = self.posts.get();
        self.posts.set(n + 1);
        let resp = self
            .http
            .post(format!("{}/v1/edge/clicks", self.bases[n % 2]))
            .bearer_auth(EDGE_TOKEN)
            .header("content-type", "application/json")
            .body(serde_json::to_string(batch).unwrap())
            .send()
            .await
            .map_err(|e| EdgeError(e.to_string()))?;
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if n % 3 == 2 {
            self.lost.set(self.lost.get() + 1);
            return Err(EdgeError("connection reset after the answer".into()));
        }
        Ok((status, body))
    }

    async fn pause(&self, _attempt: usize) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn api(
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
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

/// Clicks counted per code: each redirect a visitor got, wherever it was
/// answered.
#[derive(Default)]
struct Tally(BTreeMap<String, i64>);

impl Tally {
    fn note(&mut self, code: &str, seen: &Seen) {
        if seen.is_click() {
            *self.0.entry(code.to_owned()).or_default() += 1;
        }
    }
}

#[tokio::test]
async fn every_link_feature_at_the_edge_with_exact_limits_and_fast_invalidation() {
    let Some(admin) = admin_url() else { return };
    let (kv_addr, kv) = fake_kv().await;
    let kv_base = format!("http://{kv_addr}/client/v4");
    let (hub_url, hub) = hub_server().await;
    let public = format!("https://{HOST}");
    let vars = [
        ("RELINK_PUBLIC_BASE_URL", public.as_str()),
        ("RELINK_KV_ACCOUNT_ID", "acct1"),
        ("RELINK_KV_NAMESPACE_ID", "ns1"),
        ("RELINK_KV_API_TOKEN", TOKEN),
        ("RELINK_KV_API_BASE", &kv_base),
        ("RELINK_KV_POLL_MS", "50"),
        ("RELINK_EDGE_TOKEN", EDGE_TOKEN),
        ("RELINK_EDGE_INVALIDATE_URL", &hub_url),
        ("RELINK_MODERATION_TOKEN", MODERATION),
        // Small origin leases, so the instances and the edge's counter
        // come back to the store often and interleave to the limit.
        ("RELINK_LEASE_MAX", "8"),
    ];
    let mut h = Harness::start(&admin, &vars).await;
    let other = h.second_instance(&vars).await;
    let bases = [h.base.clone(), format!("http://{}", other.addr)];
    let http = client();
    let edge = Edge {
        colo: Colo::default(),
        hub: HubStub(hub.clone()),
        counters: CounterObjects {
            leases: Leases {
                http: client(),
                bases: bases.clone(),
                calls: Cell::new(0),
            },
            storage: RefCell::default(),
            live: RefCell::default(),
            restores: Cell::new(0),
        },
        origin: Forward {
            http: client(),
            base: bases[0].clone(),
            calls: Cell::new(0),
        },
        queue: RefCell::default(),
        view: RefCell::new(View::new()),
        isolates: Cell::new(1),
    };
    let mut tally = Tally::default();

    // The week's links, written at the first instance.
    let links = [
        json!({"url": "https://shop.example.org/drop", "alias": "drop", "max_clicks": LIMIT,
               "rules": [{"if": {"country": ["DE"]}, "url": "https://shop.example.org/drop/de"}]}),
        json!({"url": "https://launch.example.org/", "alias": "launch",
               "rules": [{"if": {"country": ["DE", "AT"]}, "url": "https://launch.example.org/de"}],
               "app": {"ios": {"store_url": "https://apps.apple.com/app/id6400000001"}}}),
        json!({"url": "https://launch.example.org/press-kit", "alias": "vault",
               "protection": {"password": "embargo until 9",
                              "consent": "This kit is under embargo until launch."}}),
        json!({"url": "https://example.org/retired", "alias": "retired"}),
        json!({"url": "https://example.org/promo", "alias": "promo"}),
    ];
    for body in links {
        h.create(body).await;
    }
    let codes = ["drop", "launch", "vault", "retired", "promo"];
    assert!(
        eventually(Duration::from_secs(5), || async {
            let values = kv.values.lock().unwrap();
            codes.iter().all(|c| values.contains_key(&kv_key(c)))
        })
        .await,
        "the links never reached KV: {:?}",
        kv.keys()
    );
    edge.colo.catch_up(&kv);

    // 1. Rules, app targets and an interstitial: answered at the edge by
    // the same relink-core code, exactly as either instance answers.
    let cases = [
        (Visitor::firefox("DE"), "https://launch.example.org/de"),
        (Visitor::firefox("AT"), "https://launch.example.org/de"),
        (Visitor::firefox("NZ"), "https://launch.example.org/"),
        (
            Visitor {
                country: Some("NZ"),
                user_agent: Some(IPHONE),
                cookie: None,
            },
            "https://apps.apple.com/app/id6400000001",
        ),
    ];
    for (i, (who, want)) in cases.iter().enumerate() {
        let req = request("launch", who, None);
        let out = edge.serve(&req).await;
        let seen = Seen::of(&out.response);
        assert_eq!(
            out.served,
            Served::Edge,
            "case {i}: the edge answers itself"
        );
        assert_eq!(
            (seen.status, seen.location.as_deref()),
            (302, Some(*want)),
            "case {i}"
        );
        tally.note("launch", &seen);
        let at_origin = Seen::of(&at_instance(&http, &bases[i % 2], &req).await);
        assert_eq!(
            at_origin, seen,
            "case {i}: the edge and the origin disagree"
        );
        tally.note("launch", &at_origin);
    }
    let nobody = Visitor::firefox("NZ");
    let req = request("vault", &nobody, None);
    let out = edge.serve(&req).await;
    assert_eq!(out.served, Served::Edge);
    let page = Seen::of(&out.response);
    assert_eq!(page.status, 200);
    assert!(page.body.contains("type=\"password\"") && page.body.contains("embargo"));
    assert!(
        !page.body.contains("press-kit"),
        "the page hides the destination"
    );
    assert_eq!(Seen::of(&at_instance(&http, &bases[1], &req).await), page);
    // The form goes through the edge to the origin, which grants.
    let form = "password=embargo+until+9&consent=yes";
    let out = edge.serve(&request("vault", &nobody, Some(form))).await;
    assert_eq!(out.served, Served::Origin);
    assert_eq!(out.response.status, 303);
    let grant = out
        .response
        .header("set-cookie")
        .map(|c| c.split(';').next().unwrap().to_owned())
        .expect("a grant cookie");
    let granted = Visitor {
        cookie: Some(&grant),
        ..nobody
    };
    let req = request("vault", &granted, None);
    let out = edge.serve(&req).await;
    let seen = Seen::of(&out.response);
    assert_eq!(
        out.served,
        Served::Edge,
        "a granted visitor is redirected at the edge"
    );
    assert_eq!(
        (seen.status, seen.location.as_deref()),
        (302, Some("https://launch.example.org/press-kit"))
    );
    tally.note("vault", &seen);
    for base in &bases {
        let at_origin = Seen::of(&at_instance(&http, base, &req).await);
        assert_eq!(at_origin, seen);
        tally.note("vault", &at_origin);
    }

    // 2. The click-limited link, spent at the edge and at both instances
    // in turn, by visitors its rule sends to two places. The edge's
    // counter is evicted every fourth edge visit and the isolate every
    // tenth; neither loses or invents a click.
    let mut served = [0i64; 3];
    let mut refused = [0u32; 3];
    let mut edge_visits = 0;
    let mut limit_page = None;
    for i in 0..600usize {
        let who = Visitor::firefox(if i % 4 == 0 { "DE" } else { "NZ" });
        let req = request("drop", &who, None);
        let holder = i % 3;
        let seen = if holder == 0 {
            edge_visits += 1;
            if edge_visits % 4 == 0 {
                edge.counters.evict();
            }
            if edge_visits % 10 == 0 {
                edge.evict_isolate();
            }
            let out = edge.serve(&req).await;
            assert_eq!(
                out.served,
                Served::Edge,
                "visit {i}: the edge never asks the origin"
            );
            Seen::of(&out.response)
        } else {
            Seen::of(&at_instance(&http, &bases[holder - 1], &req).await)
        };
        tally.note("drop", &seen);
        if seen.is_click() {
            let want = if who.country == Some("DE") {
                "https://shop.example.org/drop/de"
            } else {
                "https://shop.example.org/drop"
            };
            assert_eq!(seen.location.as_deref(), Some(want), "visit {i}");
            served[holder] += 1;
            refused[holder] = 0;
        } else {
            assert_eq!(
                (seen.status, seen.body.as_str()),
                (410, LIMIT_TEXT),
                "visit {i}"
            );
            refused[holder] += 1;
            if holder == 0 {
                limit_page = Some(seen);
            }
        }
        if refused.iter().all(|&r| r >= 3) {
            break;
        }
    }
    assert!(
        refused.iter().all(|&r| r >= 3),
        "the link never ran out: {served:?}"
    );
    assert_eq!(
        served.iter().sum::<i64>(),
        LIMIT,
        "served at edge, A, B: {served:?}"
    );
    assert!(
        served.iter().all(|&n| n > 0),
        "every holder served some: {served:?}"
    );
    assert!(
        edge.counters.restores.get() >= 3,
        "the counter was evicted and restored"
    );
    // At the limit the edge answers with the origin's own page.
    let req = request("drop", &nobody, None);
    let at_origin = Seen::of(&at_instance(&http, &bases[0], &req).await);
    assert_eq!(limit_page.as_ref(), Some(&at_origin));
    println!(
        "click limit {LIMIT}: edge {}, instance A {}, instance B {}",
        served[0], served[1], served[2]
    );

    // 3. A delete at one instance and a takedown at the other, while the
    // colo still holds both links' old records: KV would take up to a
    // minute here, the hub takes the edge seconds.
    for code in ["retired", "promo"] {
        let out = edge.serve(&request(code, &nobody, None)).await;
        assert_eq!(
            (out.response.status, out.served),
            (302, Served::Edge),
            "{code}"
        );
        tally.note(code, &Seen::of(&out.response));
    }
    let started = Instant::now();
    let (s, _) = api(
        &h,
        &bases[1],
        Method::DELETE,
        "/v1/links/retired",
        &h.alice,
        None,
    )
    .await;
    assert_eq!(s, 204);
    let (s, taken) = api(
        &h,
        &bases[0],
        Method::POST,
        "/v1/moderation/takedowns",
        MODERATION,
        Some(
            json!({"url": format!("https://{HOST}/promo"), "reason": "phishing",
                    "moderator": "ana"}),
        ),
    )
    .await;
    assert_eq!(s, 200, "{taken}");
    // Visitors keep coming every 50 ms while the change travels.
    let mut stopped = [None, None];
    while stopped.iter().any(Option::is_none) {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the edge still redirects after 5 s: {stopped:?}"
        );
        for (i, code) in ["retired", "promo"].into_iter().enumerate() {
            let out = edge.serve(&request(code, &nobody, None)).await;
            let seen = Seen::of(&out.response);
            tally.note(code, &seen);
            if stopped[i].is_none() && !seen.is_click() {
                stopped[i] = Some((started.elapsed(), out.served, seen));
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let [
        Some((gone_after, gone_by, gone)),
        Some((down_after, down_by, down)),
    ] = stopped
    else {
        unreachable!()
    };
    println!("at the edge: delete in {gone_after:?}, takedown in {down_after:?}");
    assert_eq!((gone_by, gone.status), (Served::Origin, 404));
    assert_eq!((down_by, down.status), (Served::Origin, 410));
    assert_eq!(down.body, takedown_page(AbuseCategory::Phishing));
    assert!(
        !down.body.contains("example.org/promo"),
        "the warning hides the destination"
    );
    // The colo never caught up: the hub alone did this.
    assert!(edge.colo.holds("retired").is_some());
    assert!(
        edge.colo
            .holds("promo")
            .is_some_and(|r| !r.contains("takedown"))
    );
    // A new isolate asks the hub before it serves anything.
    edge.evict_isolate();
    for (code, status) in [("retired", 404), ("promo", 410)] {
        let out = edge.serve(&request(code, &nobody, None)).await;
        assert_eq!(
            (out.response.status, out.served),
            (status, Served::Origin),
            "{code}"
        );
    }
    // Once KV catches up the edge answers both itself or from the origin
    // as it would with fresh records: the tombstone at the edge, with the
    // origin's own page, and the missing record at the origin.
    assert!(
        eventually(Duration::from_secs(5), || async {
            let values = kv.values.lock().unwrap();
            !values.contains_key(&kv_key("retired"))
                && values
                    .get(&kv_key("promo"))
                    .is_some_and(|r| r.contains("takedown"))
        })
        .await
    );
    edge.colo.catch_up(&kv);
    let req = request("promo", &nobody, None);
    let out = edge.serve(&req).await;
    assert_eq!(
        out.served,
        Served::Edge,
        "the tombstone is answered at the edge"
    );
    let tombstone = Seen::of(&out.response);
    assert_eq!(
        Seen::of(&at_instance(&http, &bases[1], &req).await),
        tombstone
    );
    assert_eq!(tombstone, down);
    let out = edge.serve(&request("retired", &nobody, None)).await;
    assert_eq!((out.response.status, out.served), (404, Served::Origin));
    assert!(hub.pushes.load(Ordering::SeqCst) > 0);

    // 4. The queue outlives the isolates that filled it: evicted once
    // more, the clicks are delivered in groups to both instances, with
    // answers lost after counting, and each counted once.
    edge.evict_isolate();
    let queued = edge.queue.take();
    let edge_clicks = queued.len();
    assert!(edge_clicks > 20, "{edge_clicks} edge clicks");
    let consumer = Consumer {
        http: client(),
        bases: bases.clone(),
        posts: Cell::new(0),
        lost: Cell::new(0),
    };
    let mut pending = queued;
    let mut total = Report::default();
    let mut rounds = 0;
    while !pending.is_empty() {
        rounds += 1;
        assert!(rounds < 200, "the queue never drained");
        let group: Vec<Queued> = pending.drain(..pending.len().min(7)).collect();
        let (verdicts, report) = ingest::deliver(&consumer, &group).await;
        total.accepted += report.accepted;
        total.duplicates += report.duplicates;
        total.dropped += report.dropped;
        total.retried += report.retried;
        for (m, v) in group.into_iter().zip(verdicts) {
            if v == Verdict::Retry {
                pending.push(m);
            }
        }
    }
    assert_eq!(total.accepted + total.duplicates, edge_clicks, "{total:?}");
    assert_eq!(total.dropped, 0, "{total:?}");
    assert!(
        consumer.lost.get() > 0 && total.duplicates > 0,
        "answers were lost: {total:?}"
    );
    for (code, want) in &tally.0 {
        if code == "retired" {
            // Its clicks went with it.
            continue;
        }
        let path = format!("/v1/links/{code}/stats");
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let (_, s) = h.api(Method::GET, &path, &h.alice, None).await;
            if s["total_clicks"] == *want {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "{code}: want {want} clicks, have {s}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    assert_eq!(
        tally.0["drop"], LIMIT,
        "the limit is the clicks counted, too"
    );
    let other_metrics = client()
        .get(format!("http://{}/metrics", other.admin_addr))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let counted: f64 = [h.metrics().await, other_metrics]
        .iter()
        .map(|m| metric(m, "relink_edge_clicks_total"))
        .sum();
    assert_eq!(counted, edge_clicks as f64);
    println!(
        "{edge_clicks} edge clicks from {} isolates, {} origin calls from the edge",
        edge.isolates.get(),
        edge.origin.calls.get()
    );
    other.shutdown().await;
    h.shutdown().await;
}
