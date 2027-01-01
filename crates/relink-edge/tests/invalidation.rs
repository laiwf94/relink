//! Push invalidation, from the origin's push to an isolate's decision: a
//! colo that still holds an old copy of a record stops serving it from the
//! edge once the hub has the newer version and the isolate has asked, and
//! serves the record again once KV holds it. Time is simulated: an isolate
//! serves a request every 50 ms, asking the hub when its view says so.

use std::cell::RefCell;
use std::collections::HashMap;

use relink_core::abtest::Signer;
use relink_core::model::{AbuseCategory, Destination, Link, Takedown};
use relink_core::rules::Settings;
use relink_core::wire::{Invalidation, InvalidationBatch, InvalidationLog, kv_key, versioned};
use relink_edge::invalidate::{
    Checked, Due, Hub, HubClient, HubStore, INLINE_AFTER_MS, POLL_MS, View, refresh,
};
use relink_edge::logic::{
    EdgeError, EdgeRequest, EdgeResponse, Kv, Origin, Outcome, Served, handle,
};

const SIGNER: Signer = Signer::new([9; 32]);
const SETTINGS: Settings = Settings {
    signer: &SIGNER,
    cookie_secure: true,
};
const DEFAULT: &str = "s.relink.example";
const T0: i64 = 86_400_000 * 20_000;

fn link(id: i64, code: &str) -> Link {
    Link {
        id,
        code: code.into(),
        destinations: vec![Destination {
            url: format!("https://example.com/{code}"),
            weight: 1,
        }],
        destinations_version: 1,
        redirect_status: 302,
        expires_at: None,
        max_clicks: None,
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

/// The colo's view of KV, which does not change unless a test says so.
#[derive(Default)]
struct MemoryKv {
    values: RefCell<HashMap<String, String>>,
}

impl Kv for MemoryKv {
    async fn get(&self, key: &str) -> Result<Option<String>, EdgeError> {
        Ok(self.values.borrow().get(key).cloned())
    }
}

/// The origin, which knows the links were changed.
struct FakeOrigin;

impl Origin for FakeOrigin {
    async fn redirect(&self, _: &EdgeRequest) -> Result<EdgeResponse, EdgeError> {
        Ok(EdgeResponse {
            status: 404,
            headers: Vec::new(),
            body: "not found\n".into(),
        })
    }
}

/// What the colo's KV cache returns for `code`: `link` as published with
/// `version`.
fn publish(kv: &MemoryKv, link: &Link, version: u64) {
    let json = serde_json::to_string(link).unwrap();
    kv.values
        .borrow_mut()
        .insert(kv_key(&link.code), versioned(&json, version));
}

struct NoStorage;

impl HubStore for NoStorage {
    async fn put(&self, _: &str, _: String) -> Result<(), EdgeError> {
        Ok(())
    }
    async fn delete(&self, _: Vec<String>) -> Result<(), EdgeError> {
        Ok(())
    }
}

struct Local<'a> {
    hub: &'a RefCell<Hub>,
    now: i64,
}

impl HubClient for Local<'_> {
    async fn since(&self, epoch: u64, seq: u64) -> Result<InvalidationLog, EdgeError> {
        Ok(self.hub.borrow().since(epoch, seq, self.now))
    }
}

/// One isolate: its view, and how often it asked.
struct Isolate {
    view: RefCell<View>,
    asked: usize,
}

impl Isolate {
    fn new() -> Isolate {
        Isolate {
            view: RefCell::new(View::new()),
            asked: 0,
        }
    }

    /// Serves `/code` at `now` as the Worker does: asking the hub first
    /// when the view is due (a background question is answered before the
    /// next request here, which is when it would matter).
    async fn serve(
        &mut self,
        hub: &RefCell<Hub>,
        kv: &MemoryKv,
        origin: &FakeOrigin,
        code: &str,
        now: i64,
    ) -> Outcome {
        let due = self.view.borrow().due(now);
        if due != Due::No {
            self.asked += 1;
            assert!(refresh(&self.view, &Local { hub, now }, now).await);
        }
        let checked = Checked {
            kv,
            view: &self.view,
            now_ms: now,
        };
        let req = EdgeRequest {
            code: code.into(),
            client_ip: Some("198.51.100.7".parse().unwrap()),
            now_ms: now,
            ..EdgeRequest::default()
        };
        handle(&checked, origin, &SETTINGS, DEFAULT, &req).await
    }
}

async fn push(hub: &RefCell<Hub>, keys: &[(&str, u64)], now: i64) {
    let body = serde_json::to_string(&InvalidationBatch {
        keys: keys
            .iter()
            .map(|(k, v)| Invalidation((*k).into(), *v))
            .collect(),
    })
    .unwrap();
    let writes = hub.borrow_mut().take(&body, now).unwrap();
    writes.apply(&NoStorage).await.unwrap();
}

fn run<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn deletes_and_takedowns_stop_stale_copies_within_seconds() {
    run(async {
        let hub = RefCell::new(Hub::restore(None, Vec::new(), 1, T0));
        let kv = MemoryKv::default();
        let origin = FakeOrigin;
        let (gone, taken, other) = (link(1, "gone-soon"), link(2, "bad-one"), link(3, "stays"));
        publish(&kv, &gone, 10);
        publish(&kv, &taken, 11);
        publish(&kv, &other, 12);
        let mut isolate = Isolate::new();

        // Before any change everything is answered at the edge.
        let mut now = T0;
        for code in ["gone-soon", "bad-one", "stays"] {
            let out = isolate.serve(&hub, &kv, &origin, code, now).await;
            assert_eq!(out.served, Served::Edge, "{code}");
            now += 50;
        }

        // The origin deletes one link and takes the other down; KV here
        // keeps the old copies for the rest of the test. Every request from
        // POLL_MS after the push on goes to the origin.
        let pushed_at = now;
        push(
            &hub,
            &[("link:gone-soon", 20), ("link:bad-one", 21)],
            pushed_at,
        )
        .await;
        let mut last_edge = None;
        while now < pushed_at + 10_000 {
            let out = isolate.serve(&hub, &kv, &origin, "gone-soon", now).await;
            if out.served == Served::Edge {
                last_edge = Some(now);
            }
            let out = isolate.serve(&hub, &kv, &origin, "bad-one", now).await;
            if out.served == Served::Edge {
                last_edge = Some(now);
            }
            assert_eq!(
                isolate.serve(&hub, &kv, &origin, "stays", now).await.served,
                Served::Edge,
                "an unrelated link stays at the edge"
            );
            now += 50;
        }
        let stale_for = last_edge.map_or(0, |t| t - pushed_at);
        assert!(
            stale_for < POLL_MS,
            "stale copy served {stale_for} ms after the push"
        );
        // About one question a second, not one per request.
        assert!(isolate.asked <= 12, "asked {} times", isolate.asked);

        // KV catches up: the taken-down link's tombstone is answered at the
        // edge again, with the warning page and no click.
        let mut down = taken.clone();
        down.takedown = Some(Takedown {
            reason: AbuseCategory::Phishing,
        });
        publish(&kv, &down.tombstone(), 21);
        let out = isolate.serve(&hub, &kv, &origin, "bad-one", now).await;
        assert_eq!(out.served, Served::Edge);
        assert!(out.click.is_none());
        assert_ne!(out.response.status, 302);
        // The deleted one is gone from KV too: unknown codes go to the
        // origin as always.
        kv.values.borrow_mut().remove(&kv_key("gone-soon"));
        let out = isolate.serve(&hub, &kv, &origin, "gone-soon", now).await;
        assert_eq!(out.served, Served::Origin);
    });
}

#[test]
fn an_isolate_that_was_idle_or_new_asks_before_serving() {
    run(async {
        let hub = RefCell::new(Hub::restore(None, Vec::new(), 1, T0));
        let kv = MemoryKv::default();
        let origin = FakeOrigin;
        let l = link(1, "promo-x");
        publish(&kv, &l, 5);
        push(&hub, &[("link:promo-x", 6)], T0).await;
        // A new isolate learns of the change on its first request.
        let mut fresh = Isolate::new();
        let out = fresh.serve(&hub, &kv, &origin, "promo-x", T0 + 1).await;
        assert_eq!(out.served, Served::Origin);
        // One that sat idle past INLINE_AFTER_MS asks before serving too.
        publish(&kv, &l, 6);
        let mut idle = Isolate::new();
        let out = idle.serve(&hub, &kv, &origin, "promo-x", T0 + 2).await;
        assert_eq!(out.served, Served::Edge);
        let later = T0 + 2 + INLINE_AFTER_MS + 1;
        assert_eq!(idle.view.borrow().due(later), Due::Inline);
        push(&hub, &[("link:promo-x", 7)], later - 1).await;
        let out = idle.serve(&hub, &kv, &origin, "promo-x", later).await;
        assert_eq!(out.served, Served::Origin);
    });
}
