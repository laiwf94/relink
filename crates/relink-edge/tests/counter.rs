//! Click limits served at the edge: the edge's counters and the origin
//! spend leases from one store, through the origin's own lease endpoints,
//! and together serve exactly `max_clicks`, while counters are evicted and
//! restored from their storage mid-run. Once the limit is reached the edge
//! answers with the origin's own page.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::Response;
use relink_core::abtest::Signer;
use relink_core::lease::{LeaseGrant, LeaseRelease, LeaseRequest, grant_size};
use relink_core::model::{Destination, Link};
use relink_core::rules::Settings;
use relink_core::site::LIMIT_TEXT;
use relink_core::wire::kv_key;
use relink_edge::counter::{Admit, ClickCounter, Durable, LeaseSource, Saved};
use relink_edge::logic::{
    Counters, EdgeError, EdgeRequest, EdgeResponse, Kv, Origin, Served, handle_counted,
};
use relink_server::api::{EdgeAuthed, StrictJson, edge_lease, edge_lease_release};
use relink_server::config::Config;
use relink_server::limiter::{LeaseStore, StoreUnavailable};
use relink_server::metrics::Metrics;
use relink_server::resolver::LinkSource;
use relink_server::server::{App, open_db};
use relink_server::store::DbError;
use relink_server::util::{BoxFuture, now_ms};

const KEY_HEX: &str = "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e";
const HOST: &str = "relink.example";
const LIMIT: i64 = 300;

fn limited() -> Link {
    Link {
        id: 7,
        code: "sale".into(),
        destinations: vec![Destination {
            url: "https://example.com/sale".into(),
            weight: 1,
        }],
        destinations_version: 1,
        redirect_status: 302,
        expires_at: None,
        max_clicks: Some(LIMIT),
        geo: None,
        fallback_url: None,
        enabled: true,
        health_check: false,
        unhealthy: vec![false],
        rules: Default::default(),
        app: Default::default(),
        protection: Default::default(),
        conversion_window_days: None,
        takedown: None,
        bandit: None,
        probation_until_ms: None,
    }
}

struct OneLink(Link);

impl LinkSource for OneLink {
    fn load<'a>(&'a self, code: &'a str) -> BoxFuture<'a, Result<Option<Link>, DbError>> {
        Box::pin(async move { Ok((code == self.0.code).then(|| self.0.clone())) })
    }
}

/// The database's lease rows: the rule `relink_reserve_clicks` applies.
#[derive(Default)]
struct Leases {
    rows: Mutex<HashMap<i64, (i64, i64)>>,
}

impl LeaseStore for Leases {
    fn reserve(
        &self,
        link_id: i64,
        max_lease: i64,
    ) -> BoxFuture<'_, Result<i64, StoreUnavailable>> {
        Box::pin(async move {
            let mut rows = self.rows.lock().unwrap();
            let Some((max, reserved)) = rows.get_mut(&link_id) else {
                return Ok(0);
            };
            let g = grant_size(*max, *reserved, max_lease);
            *reserved += g;
            Ok(g)
        })
    }
    fn release(&self, link_id: i64, n: i64) -> BoxFuture<'_, Result<(), StoreUnavailable>> {
        Box::pin(async move {
            if let Some((_, reserved)) = self.rows.lock().unwrap().get_mut(&link_id) {
                *reserved = (*reserved - n).max(0);
            }
            Ok(())
        })
    }
}

fn origin(link: &Link, leases: Arc<Leases>) -> Arc<App> {
    leases
        .rows
        .lock()
        .unwrap()
        .insert(link.id, (link.max_clicks.unwrap(), 0));
    let cfg = Config::from_vars(&|k| match k {
        "RELINK_DATABASE_URL" => Some("postgres://x:x@127.0.0.1:1/x".into()),
        "RELINK_PUBLIC_BASE_URL" => Some(format!("https://{HOST}")),
        "RELINK_COOKIE_KEY" => Some(KEY_HEX.into()),
        "RELINK_TRUSTED_PROXIES" => Some("10.0.0.0/8".into()),
        // Small origin leases, so the origin comes back for more often and
        // the two kinds of holder interleave all the way to the limit.
        "RELINK_LEASE_MAX" => Some("16".into()),
        _ => None,
    })
    .unwrap();
    let db = open_db(&cfg).unwrap();
    let (app, _rx) = App::new(
        cfg,
        db,
        Arc::new(OneLink(link.clone())),
        leases,
        Arc::new(Metrics::default()),
    );
    app
}

async fn body(resp: Response) -> (u16, String) {
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

/// The origin's lease endpoints, called in process.
struct Endpoints {
    app: Arc<App>,
    reserved: Cell<i64>,
    returned: Cell<i64>,
}

impl LeaseSource for Endpoints {
    async fn reserve(&self, link_id: i64, max_lease: i64) -> Result<i64, EdgeError> {
        let req = LeaseRequest { link_id, max_lease };
        let resp = edge_lease(State(self.app.clone()), EdgeAuthed, StrictJson(req))
            .await
            .map_err(|_| EdgeError("refused".into()))?;
        let (status, text) = body(resp).await;
        assert_eq!(status, 200);
        let g: LeaseGrant = serde_json::from_str(&text).unwrap();
        self.reserved.set(self.reserved.get() + g.granted);
        Ok(g.granted)
    }

    async fn release(&self, link_id: i64, clicks: i64) -> Result<(), EdgeError> {
        let req = LeaseRelease { link_id, clicks };
        let resp = edge_lease_release(State(self.app.clone()), EdgeAuthed, StrictJson(req))
            .await
            .map_err(|_| EdgeError("refused".into()))?;
        assert_eq!(resp.status(), 204);
        self.returned.set(self.returned.get() + clicks);
        Ok(())
    }
}

/// A Durable Object's storage, which outlives the object.
#[derive(Default)]
struct Storage(RefCell<Option<Saved>>);

impl Durable for Storage {
    async fn save(&self, saved: Saved) -> Result<(), EdgeError> {
        // Stored as the object stores it.
        *self.0.borrow_mut() = Saved::decode(&saved.encode());
        Ok(())
    }
}

/// The `COUNTERS` namespace: one counter per link, which can be evicted
/// and comes back from its storage.
struct Namespace {
    endpoints: Endpoints,
    storage: Storage,
    live: RefCell<Option<Rc<ClickCounter>>>,
    restores: Cell<u32>,
}

impl Namespace {
    fn evict(&self) {
        self.live.borrow_mut().take();
    }
}

impl Counters for Namespace {
    fn enabled(&self) -> bool {
        true
    }

    async fn admit(&self, link: &Link) -> Admit {
        let counter = self
            .live
            .borrow_mut()
            .get_or_insert_with(|| {
                self.restores.set(self.restores.get() + 1);
                Rc::new(ClickCounter::restore(
                    link.id,
                    *self.storage.0.borrow(),
                    now_ms(),
                ))
            })
            .clone();
        counter
            .admit(
                link.max_clicks.unwrap(),
                now_ms(),
                &self.endpoints,
                &self.storage,
            )
            .await
    }
}

struct MemoryKv(HashMap<String, String>);

impl Kv for MemoryKv {
    async fn get(&self, key: &str) -> Result<Option<String>, EdgeError> {
        Ok(self.0.get(key).cloned())
    }
}

/// The origin behind the edge, reached from a trusted address.
struct Behind(Arc<App>);

impl Origin for Behind {
    async fn redirect(&self, req: &EdgeRequest) -> Result<EdgeResponse, EdgeError> {
        Ok(at_origin(&self.0, &req.code).await)
    }
}

async fn at_origin(app: &Arc<App>, code: &str) -> EdgeResponse {
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_static(HOST));
    let peer: IpAddr = "10.0.0.7".parse().unwrap();
    let (resp, _) = relink_server::redirect::handle(app, code, None, &headers, peer).await;
    let location = resp
        .headers()
        .get("location")
        .map(|v| ("location".to_owned(), v.to_str().unwrap().to_owned()));
    let content_type = resp
        .headers()
        .get("content-type")
        .map(|v| ("content-type".to_owned(), v.to_str().unwrap().to_owned()));
    let (status, body) = body(resp).await;
    EdgeResponse {
        status,
        headers: location.into_iter().chain(content_type).collect(),
        body,
    }
}

/// A small xorshift, so the interleaving is varied but repeatable.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[tokio::test]
async fn edge_and_origin_together_serve_exactly_the_limit() {
    let link = limited();
    let leases = Arc::new(Leases::default());
    let app = origin(&link, leases.clone());
    let kv = MemoryKv(HashMap::from([(
        kv_key(&link.code),
        serde_json::to_string(&link).unwrap(),
    )]));
    let ns = Namespace {
        endpoints: Endpoints {
            app: app.clone(),
            reserved: Cell::new(0),
            returned: Cell::new(0),
        },
        storage: Storage::default(),
        live: RefCell::new(None),
        restores: Cell::new(0),
    };
    let signer = Signer::new(
        relink_core::hex::decode(KEY_HEX)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let settings = Settings {
        signer: &signer,
        cookie_secure: true,
    };
    let behind = Behind(app.clone());
    let req = EdgeRequest {
        code: link.code.clone(),
        host: Some(HOST.as_bytes().to_vec()),
        now_ms: now_ms(),
        ..EdgeRequest::default()
    };

    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut at_edge, mut at_the_origin, mut edge_clicks) = (0, 0, 0);
    let mut last = None;
    for _ in 0..(3 * LIMIT) {
        let r = rng.next();
        if r.is_multiple_of(17) {
            // The isolate holding the object goes away.
            ns.evict();
        }
        let (resp, edge_served) = if r.is_multiple_of(3) {
            (at_origin(&app, &link.code).await, false)
        } else {
            let out = handle_counted(&kv, &behind, &ns, &settings, HOST, &req).await;
            if out.click.is_some() {
                edge_clicks += 1;
            }
            (out.response, out.served == Served::Edge)
        };
        match resp.status {
            302 => {
                assert_eq!(resp.header("location"), Some("https://example.com/sale"));
                if edge_served {
                    at_edge += 1;
                } else {
                    at_the_origin += 1;
                }
            }
            410 => {
                assert_eq!(resp.body, LIMIT_TEXT);
                last = Some(resp);
            }
            other => panic!("unexpected {other}: {resp:?}"),
        }
    }

    // Not one click more than the limit, and none lost: neither holder died.
    assert_eq!(
        at_edge + at_the_origin,
        LIMIT,
        "{at_edge} + {at_the_origin}"
    );
    assert!(at_edge > LIMIT / 2, "the edge served {at_edge}");
    assert!(at_the_origin > 0);
    assert_eq!(
        edge_clicks, at_edge,
        "every edge redirect reports its click"
    );
    assert!(ns.restores.get() > 5, "{} restores", ns.restores.get());
    assert_eq!(leases.rows.lock().unwrap()[&link.id], (LIMIT, LIMIT));
    assert_eq!(ns.storage.0.borrow().unwrap().remaining, 0);
    // Grants were capped at RELINK_LEASE_MAX like the origin's own.
    assert!(ns.endpoints.reserved.get() <= LIMIT);

    // At the limit both answer alike.
    let edge = handle_counted(&kv, &behind, &ns, &settings, HOST, &req).await;
    assert_eq!(edge.served, Served::Edge);
    let mut edge = edge.response;
    let mut origin = at_origin(&app, &link.code).await;
    edge.headers
        .retain(|(k, _)| k == "content-type" || k == "location");
    edge.headers.sort();
    origin.headers.sort();
    assert_eq!(edge, origin);
    assert!(last.is_some());
}

#[tokio::test]
async fn a_lowered_limit_hands_the_edge_lease_back_to_the_origin() {
    let mut link = limited();
    let leases = Arc::new(Leases::default());
    let app = origin(&link, leases.clone());
    let ns = Namespace {
        endpoints: Endpoints {
            app: app.clone(),
            reserved: Cell::new(0),
            returned: Cell::new(0),
        },
        storage: Storage::default(),
        live: RefCell::new(None),
        restores: Cell::new(0),
    };
    assert_eq!(ns.admit(&link).await, Admit::Yes);
    let held = ns.live.borrow().as_ref().unwrap().remaining();
    assert!(held > 0);
    let reserved = leases.rows.lock().unwrap()[&link.id].1;
    assert_eq!(reserved, held + 1);

    // The link is edited down to 10 clicks; the counter is evicted before
    // its next request, which carries the new record.
    leases.rows.lock().unwrap().get_mut(&link.id).unwrap().0 = 10;
    link.max_clicks = Some(10);
    ns.evict();
    let mut yes = 1;
    for _ in 0..50 {
        if ns.admit(&link).await == Admit::Yes {
            yes += 1;
        }
    }
    assert_eq!(ns.endpoints.returned.get(), held);
    assert_eq!(yes, 10);
    assert_eq!(leases.rows.lock().unwrap()[&link.id], (10, 10));
}
