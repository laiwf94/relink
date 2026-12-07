//! Click limits at the edge: one Durable Object per click-limited link.
//!
//! The counter spends click leases exactly as an origin process does
//! (`relink_core::lease`): it reserves a block from the origin with
//! `POST /v1/edge/leases`, which takes it from the same row and by the same
//! rule as the origin's own leases, and admits one click per unit it takes.
//! The database never grants more than `max_clicks` in total, so
//!
//! ```text
//! clicks served (origin and edge)  <=  clicks reserved  <=  max_clicks
//! ```
//!
//! and the overshoot is zero. A Durable Object is a single instance
//! worldwide, so one counter is the only holder of a link's edge lease, and
//! it runs one event at a time except where it awaits.
//!
//! Its balance survives eviction because every change is written to the
//! object's storage before the click it admits is answered. Writes are
//! applied in the order they are made, and the runtime holds a response
//! until the writes before it are durable, so the stored balance is never
//! more than what is really unspent: an object that restarts can lose
//! clicks (undershoot) but never serve one twice. For the same reason a
//! balance handed back (the link's limit changed, or the lease sat idle for
//! [`IDLE_RETURN_MS`]) is zeroed in storage before it is released.
//!
//! The state machine is plain Rust over two traits, [`LeaseSource`] and
//! [`Durable`], so it runs (and is tested) natively; the Durable Object
//! that wraps it is only built for wasm32.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use relink_core::lease::{
    EDGE_MAX_LEASE, EXHAUSTED_RECHECK_MS, IDLE_RETURN_MS, RETRY_AFTER_FAILURE_MS,
};

use crate::logic::EdgeError;

/// Whether a click may be served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    Yes,
    /// The link has served its `max_clicks`.
    LimitReached,
    /// No lease left and none could be reserved (or the counter could not
    /// be reached): the origin decides instead.
    Unavailable,
}

/// The origin's lease endpoints.
pub trait LeaseSource {
    /// Reserves up to `max_lease` clicks; the number granted, 0 at the limit.
    fn reserve(&self, link_id: i64, max_lease: i64)
    -> impl Future<Output = Result<i64, EdgeError>>;
    /// Hands back `clicks` unspent clicks.
    fn release(&self, link_id: i64, clicks: i64) -> impl Future<Output = Result<(), EdgeError>>;
}

/// The counter's own storage. Saves must be applied in the order they are
/// made, as Durable Object storage applies them.
pub trait Durable {
    fn save(&self, saved: Saved) -> impl Future<Output = Result<(), EdgeError>>;
}

/// What a counter keeps across evictions: its unspent balance and the
/// limit that balance was reserved under.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Saved {
    pub remaining: i64,
    pub max_clicks: Option<i64>,
}

impl Saved {
    /// `"<remaining> <max_clicks>"`, with `-` for no limit yet.
    pub fn encode(&self) -> String {
        match self.max_clicks {
            Some(m) => format!("{} {m}", self.remaining),
            None => format!("{} -", self.remaining),
        }
    }

    pub fn decode(s: &str) -> Option<Saved> {
        let (remaining, max) = s.split_once(' ')?;
        let remaining: i64 = remaining.parse().ok().filter(|r| *r >= 0)?;
        let max_clicks = match max {
            "-" => None,
            m => Some(m.parse().ok().filter(|m: &i64| *m >= 0)?),
        };
        Some(Saved {
            remaining,
            max_clicks,
        })
    }
}

struct State {
    remaining: i64,
    /// The limit the balance was reserved under; a request that carries a
    /// different one (the link was edited) hands the balance back first.
    max_clicks: Option<i64>,
    exhausted_at: Option<i64>,
    failed_until: Option<i64>,
    last_used: i64,
    /// A reservation, hand-back or restore is in flight: the others wait.
    busy: bool,
    waiters: Vec<Waker>,
}

impl State {
    fn saved(&self) -> Saved {
        Saved {
            remaining: self.remaining,
            max_clicks: self.max_clicks,
        }
    }
}

/// One link's click counter.
pub struct ClickCounter {
    link_id: i64,
    state: RefCell<State>,
    reservations: Cell<u64>,
}

/// Marks the counter busy and, when dropped (even by a cancelled request),
/// idle again, waking whoever waited.
struct Busy<'a>(&'a ClickCounter);

impl<'a> Busy<'a> {
    fn take(counter: &'a ClickCounter) -> Busy<'a> {
        counter.state.borrow_mut().busy = true;
        Busy(counter)
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        let waiters = {
            let mut s = self.0.state.borrow_mut();
            s.busy = false;
            std::mem::take(&mut s.waiters)
        };
        for w in waiters {
            w.wake();
        }
    }
}

/// Resolves once the counter is not busy.
struct Idle<'a>(&'a ClickCounter);

impl Future for Idle<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut s = self.0.state.borrow_mut();
        if s.busy {
            s.waiters.push(cx.waker().clone());
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

impl ClickCounter {
    /// The counter for `link_id`, with what storage held (if anything).
    pub fn restore(link_id: i64, saved: Option<Saved>, now_ms: i64) -> ClickCounter {
        let saved = saved.unwrap_or_default();
        ClickCounter {
            link_id,
            state: RefCell::new(State {
                remaining: saved.remaining,
                max_clicks: saved.max_clicks,
                exhausted_at: None,
                failed_until: None,
                last_used: now_ms,
                busy: false,
                waiters: Vec::new(),
            }),
            reservations: Cell::new(0),
        }
    }

    pub fn link_id(&self) -> i64 {
        self.link_id
    }

    /// Unspent clicks held.
    pub fn remaining(&self) -> i64 {
        self.state.borrow().remaining
    }

    /// Reservations granted so far (one round trip to the origin each).
    pub fn reservations(&self) -> u64 {
        self.reservations.get()
    }

    /// When the lease should be checked for idleness, if one is held.
    pub fn idle_deadline(&self) -> Option<i64> {
        let s = self.state.borrow();
        (s.remaining > 0).then_some(s.last_used + IDLE_RETURN_MS)
    }

    /// Takes one click for a link whose record says `max_clicks`, reserving
    /// a lease from `leases` when none is left. Callers that arrive while a
    /// reservation is in flight wait for it and share its grant.
    pub async fn admit<L: LeaseSource, D: Durable>(
        &self,
        max_clicks: i64,
        now_ms: i64,
        leases: &L,
        store: &D,
    ) -> Admit {
        loop {
            Idle(self).await;
            let changed = {
                let mut s = self.state.borrow_mut();
                s.last_used = s.last_used.max(now_ms);
                if s.max_clicks == Some(max_clicks) {
                    None
                } else {
                    let stale = s.saved();
                    s.max_clicks = Some(max_clicks);
                    s.remaining = 0;
                    s.exhausted_at = None;
                    s.failed_until = None;
                    Some(stale)
                }
            };
            if let Some(stale) = changed
                && stale.remaining > 0
            {
                self.hand_back(stale.remaining, leases, store).await;
                continue;
            }
            let take = {
                let mut s = self.state.borrow_mut();
                if s.remaining > 0 {
                    s.remaining -= 1;
                    Some(s.saved())
                } else {
                    None
                }
            };
            if let Some(saved) = take {
                return persisted(store.save(saved).await);
            }
            {
                let s = self.state.borrow();
                if s.exhausted_at
                    .is_some_and(|t| now_ms - t < EXHAUSTED_RECHECK_MS)
                {
                    return Admit::LimitReached;
                }
                if s.failed_until.is_some_and(|t| now_ms < t) {
                    return Admit::Unavailable;
                }
            }
            return self.refill(now_ms, leases, store).await;
        }
    }

    async fn refill<L: LeaseSource, D: Durable>(
        &self,
        now_ms: i64,
        leases: &L,
        store: &D,
    ) -> Admit {
        let _busy = Busy::take(self);
        let granted = leases.reserve(self.link_id, EDGE_MAX_LEASE).await;
        let saved = {
            let mut s = self.state.borrow_mut();
            match granted {
                Ok(0) => {
                    s.exhausted_at = Some(now_ms);
                    return Admit::LimitReached;
                }
                Ok(n) if n > 0 => {
                    self.reservations.set(self.reservations.get() + 1);
                    s.exhausted_at = None;
                    s.failed_until = None;
                    // One for this caller, the rest for those after it.
                    s.remaining += n - 1;
                    s.saved()
                }
                Ok(_) | Err(_) => {
                    s.failed_until = Some(now_ms + RETRY_AFTER_FAILURE_MS);
                    return Admit::Unavailable;
                }
            }
        };
        persisted(store.save(saved).await)
    }

    /// Zeroes `clicks` of balance in storage (already zero in memory), then
    /// returns them. If the save fails they are not returned: storage still
    /// holds them, and returning them too could serve them twice.
    async fn hand_back<L: LeaseSource, D: Durable>(&self, clicks: i64, leases: &L, store: &D) {
        let _busy = Busy::take(self);
        let saved = self.state.borrow().saved();
        if store.save(saved).await.is_ok() {
            // Unreturned clicks stay reserved and unused: undershoot only.
            let _ = leases.release(self.link_id, clicks).await;
        }
    }

    /// Hands back a lease unused for [`IDLE_RETURN_MS`], so a link clicked
    /// once in a while does not keep clicks away from the origin. Returns
    /// when to look again, if a lease is still held.
    pub async fn sweep<L: LeaseSource, D: Durable>(
        &self,
        now_ms: i64,
        leases: &L,
        store: &D,
    ) -> Option<i64> {
        Idle(self).await;
        let idle = {
            let mut s = self.state.borrow_mut();
            if s.remaining > 0 && now_ms - s.last_used >= IDLE_RETURN_MS {
                let n = s.remaining;
                s.remaining = 0;
                Some(n)
            } else {
                None
            }
        };
        if let Some(n) = idle {
            self.hand_back(n, leases, store).await;
        }
        self.idle_deadline()
    }
}

fn persisted(saved: Result<(), EdgeError>) -> Admit {
    match saved {
        Ok(()) => Admit::Yes,
        // The click is spent in memory but was not recorded, so it is not
        // served: losing it costs a click, serving it could cost the limit.
        Err(_) => Admit::Unavailable,
    }
}

/// The path the Worker asks a counter: `/admit?link=<id>&max=<max_clicks>`.
pub fn admit_path(link_id: i64, max_clicks: i64) -> String {
    format!("/admit?link={link_id}&max={max_clicks}")
}

/// The link id and limit of an [`admit_path`] query.
pub fn parse_admit(query: &str) -> Option<(i64, i64)> {
    let (mut link, mut max) = (None, None);
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some(("link", v)) => link = v.parse().ok().filter(|v: &i64| *v > 0),
            Some(("max", v)) => max = v.parse().ok().filter(|v: &i64| *v >= 0),
            _ => return None,
        }
    }
    Some((link?, max?))
}

/// The status a counter answers [`Admit`] with, and back.
pub fn admit_status(a: Admit) -> u16 {
    match a {
        Admit::Yes => 200,
        Admit::LimitReached => 410,
        Admit::Unavailable => 503,
    }
}

pub fn status_admit(status: u16) -> Admit {
    match status {
        200 => Admit::Yes,
        410 => Admit::LimitReached,
        _ => Admit::Unavailable,
    }
}

#[cfg(target_arch = "wasm32")]
pub use durable::ClickCounterObject;

#[cfg(target_arch = "wasm32")]
mod durable {
    //! The Durable Object: one per click-limited link, named by its id.

    use std::cell::OnceCell;
    use std::rc::Rc;

    use relink_core::lease::{LeaseGrant, LeaseRelease, LeaseRequest};
    use worker::{
        DurableObject, Env, Fetch, Headers, Method, Request, RequestInit, Response, Result, State,
        Storage, console_warn, durable_object, wasm_bindgen::JsValue,
    };

    use super::*;

    const KEY: &str = "lease";

    /// The origin's lease endpoints, as the Worker reaches them.
    struct OriginLeases {
        base: String,
        token: String,
    }

    impl OriginLeases {
        async fn post(&self, path: &str, body: String) -> std::result::Result<Response, EdgeError> {
            let err = |e: worker::Error| EdgeError(e.to_string());
            let headers = Headers::new();
            headers
                .set("authorization", &format!("Bearer {}", self.token))
                .map_err(err)?;
            headers
                .set("content-type", "application/json")
                .map_err(err)?;
            let mut init = RequestInit::new();
            init.with_method(Method::Post)
                .with_headers(headers)
                .with_body(Some(JsValue::from_str(&body)));
            let req =
                Request::new_with_init(&format!("{}{path}", self.base), &init).map_err(err)?;
            Fetch::Request(req).send().await.map_err(err)
        }
    }

    impl LeaseSource for OriginLeases {
        async fn reserve(
            &self,
            link_id: i64,
            max_lease: i64,
        ) -> std::result::Result<i64, EdgeError> {
            let body = serde_json::to_string(&LeaseRequest { link_id, max_lease })
                .map_err(|e| EdgeError(e.to_string()))?;
            let mut resp = self.post("/v1/edge/leases", body).await?;
            if resp.status_code() != 200 {
                return Err(EdgeError(format!("lease refused: {}", resp.status_code())));
            }
            let text = resp.text().await.map_err(|e| EdgeError(e.to_string()))?;
            let grant: LeaseGrant =
                serde_json::from_str(&text).map_err(|e| EdgeError(e.to_string()))?;
            Ok(grant.granted)
        }

        async fn release(&self, link_id: i64, clicks: i64) -> std::result::Result<(), EdgeError> {
            let body = serde_json::to_string(&LeaseRelease { link_id, clicks })
                .map_err(|e| EdgeError(e.to_string()))?;
            let resp = self.post("/v1/edge/leases/release", body).await?;
            if resp.status_code() == 204 {
                Ok(())
            } else {
                console_warn!(
                    "{clicks} clicks of link {link_id} not returned: {}",
                    resp.status_code()
                );
                Err(EdgeError(format!(
                    "release refused: {}",
                    resp.status_code()
                )))
            }
        }
    }

    struct ObjectStorage(Storage);

    impl Durable for ObjectStorage {
        async fn save(&self, saved: Saved) -> std::result::Result<(), EdgeError> {
            self.0
                .put_raw(KEY, saved.encode())
                .await
                .map_err(|e| EdgeError(e.to_string()))
        }
    }

    fn now_ms() -> i64 {
        worker::Date::now().as_millis() as i64
    }

    #[durable_object]
    pub struct ClickCounterObject {
        state: State,
        env: Env,
        /// Filled from storage before any event is delivered.
        saved: Rc<OnceCell<Option<Saved>>>,
        counter: OnceCell<ClickCounter>,
    }

    impl ClickCounterObject {
        fn leases(&self) -> Result<OriginLeases> {
            let base = self.env.var("ORIGIN_URL")?.to_string();
            Ok(OriginLeases {
                base: base.trim_end_matches('/').to_owned(),
                token: self.env.secret("EDGE_TOKEN")?.to_string(),
            })
        }

        fn counter(&self, link_id: i64) -> &ClickCounter {
            self.counter.get_or_init(|| {
                let saved = self.saved.get().copied().flatten();
                ClickCounter::restore(link_id, saved, now_ms())
            })
        }

        /// Wakes the object when its lease may have gone idle.
        async fn arm(&self, counter: &ClickCounter) {
            if let Some(at) = counter.idle_deadline() {
                let storage = self.state.storage();
                if storage.get_alarm().await.ok().flatten().is_none() {
                    let _ = storage.set_alarm(at).await;
                }
            }
        }
    }

    impl DurableObject for ClickCounterObject {
        fn new(state: State, env: Env) -> Self {
            let saved = Rc::new(OnceCell::new());
            let (slot, storage) = (saved.clone(), state.storage());
            let _restore = state.block_concurrency_while(async move {
                let stored: Option<String> = storage.get(KEY).await?;
                let _ = slot.set(stored.as_deref().and_then(Saved::decode));
                Ok(())
            });
            ClickCounterObject {
                state,
                env,
                saved,
                counter: OnceCell::new(),
            }
        }

        async fn fetch(&self, req: Request) -> Result<Response> {
            let url = req.url()?;
            let Some((link_id, max)) = url.query().and_then(parse_admit) else {
                return Response::error("bad counter request\n", 400);
            };
            let counter = self.counter(link_id);
            if counter.link_id() != link_id {
                return Response::error("wrong counter\n", 400);
            }
            let storage = ObjectStorage(self.state.storage());
            let admit = counter
                .admit(max, now_ms(), &self.leases()?, &storage)
                .await;
            self.arm(counter).await;
            Ok(Response::empty()?.with_status(admit_status(admit)))
        }

        async fn alarm(&self) -> Result<Response> {
            // An object woken only by its alarm has not seen a request since
            // it was restored; its name is its link's id. Restored, it
            // counts as used now, so its lease goes back one idle period on.
            let link_id = match self.counter.get() {
                Some(c) => c.link_id(),
                None => match self.state.id().name().and_then(|n| n.parse().ok()) {
                    Some(id) => id,
                    None => return Response::empty(),
                },
            };
            let counter = self.counter(link_id);
            let storage = ObjectStorage(self.state.storage());
            if let Some(at) = counter.sweep(now_ms(), &self.leases()?, &storage).await {
                self.state.storage().set_alarm(at).await?;
            }
            Response::empty()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use relink_core::lease::grant_size;

    /// The origin's lease store: the same rule as Postgres.
    #[derive(Default)]
    struct Origin {
        max: Cell<i64>,
        reserved: Cell<i64>,
        calls: Cell<u32>,
        down: Cell<bool>,
        returned: Cell<i64>,
        /// Yield this many times inside each call, so others interleave.
        yields: u32,
    }

    impl Origin {
        fn new(max: i64) -> Origin {
            Origin {
                max: Cell::new(max),
                ..Origin::default()
            }
        }
    }

    impl LeaseSource for Origin {
        async fn reserve(&self, _: i64, max_lease: i64) -> Result<i64, EdgeError> {
            for _ in 0..self.yields {
                tokio::task::yield_now().await;
            }
            self.calls.set(self.calls.get() + 1);
            if self.down.get() {
                return Err(EdgeError("down".into()));
            }
            let g = grant_size(self.max.get(), self.reserved.get(), max_lease);
            self.reserved.set(self.reserved.get() + g);
            Ok(g)
        }
        async fn release(&self, _: i64, clicks: i64) -> Result<(), EdgeError> {
            for _ in 0..self.yields {
                tokio::task::yield_now().await;
            }
            if self.down.get() {
                return Err(EdgeError("down".into()));
            }
            self.reserved.set((self.reserved.get() - clicks).max(0));
            self.returned.set(self.returned.get() + clicks);
            Ok(())
        }
    }

    /// Storage, with failure injection.
    #[derive(Default)]
    struct Store {
        saved: RefCell<Option<Saved>>,
        writes: AtomicU32,
        fail: AtomicBool,
    }

    impl Durable for Store {
        async fn save(&self, saved: Saved) -> Result<(), EdgeError> {
            tokio::task::yield_now().await;
            if self.fail.load(Ordering::Relaxed) {
                return Err(EdgeError("storage".into()));
            }
            self.writes.fetch_add(1, Ordering::Relaxed);
            *self.saved.borrow_mut() = Some(saved);
            Ok(())
        }
    }

    fn run<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn saved_state_round_trips() {
        for s in [
            Saved::default(),
            Saved {
                remaining: 12,
                max_clicks: Some(1000),
            },
            Saved {
                remaining: 0,
                max_clicks: Some(0),
            },
        ] {
            assert_eq!(Saved::decode(&s.encode()), Some(s));
        }
        for bad in ["", "1", "x 2", "-1 5", "1 -2", "1 2 3", "1  2"] {
            assert_eq!(Saved::decode(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn admit_paths_round_trip() {
        assert_eq!(admit_path(7, 100), "/admit?link=7&max=100");
        assert_eq!(parse_admit("link=7&max=100"), Some((7, 100)));
        assert_eq!(parse_admit("max=0&link=3"), Some((3, 0)));
        for bad in [
            "",
            "link=7",
            "max=1",
            "link=0&max=1",
            "link=1&max=-1",
            "link=1&max=1&x=2",
            "link=a&max=1",
        ] {
            assert_eq!(parse_admit(bad), None, "{bad:?}");
        }
        for a in [Admit::Yes, Admit::LimitReached, Admit::Unavailable] {
            assert_eq!(status_admit(admit_status(a)), a);
        }
        assert_eq!(status_admit(500), Admit::Unavailable);
    }

    #[test]
    fn serves_exactly_the_limit_with_few_round_trips() {
        let origin = Origin::new(1000);
        let store = Store::default();
        let c = ClickCounter::restore(1, None, 0);
        let yes = run(async {
            let mut yes = 0;
            for i in 0..1500 {
                if c.admit(1000, i, &origin, &store).await == Admit::Yes {
                    yes += 1;
                }
            }
            yes
        });
        assert_eq!(yes, 1000);
        assert_eq!(origin.reserved.get(), 1000);
        assert_eq!(c.remaining(), 0);
        // 100-click leases early, shrinking near the end: far fewer round
        // trips than clicks.
        assert_eq!(c.reservations(), 48);
        // At the limit it stops asking for EXHAUSTED_RECHECK_MS.
        let calls = origin.calls.get();
        run(async {
            for _ in 0..100 {
                assert_eq!(
                    c.admit(1000, 2000, &origin, &store).await,
                    Admit::LimitReached
                );
            }
            assert_eq!(origin.calls.get(), calls);
            let later = 2000 + EXHAUSTED_RECHECK_MS;
            assert_eq!(
                c.admit(1000, later, &origin, &store).await,
                Admit::LimitReached
            );
        });
        assert_eq!(origin.calls.get(), calls + 1);
    }

    #[test]
    fn concurrent_callers_share_one_reservation_and_never_overshoot() {
        let origin = Rc::new(Origin {
            yields: 3,
            ..Origin::new(500)
        });
        let store = Rc::new(Store::default());
        let c = Rc::new(ClickCounter::restore(9, None, 0));
        let served = run(async {
            let local = tokio::task::LocalSet::new();
            let served = Rc::new(Cell::new(0));
            for i in 0..2000 {
                let (o, s, c, served) = (origin.clone(), store.clone(), c.clone(), served.clone());
                local.spawn_local(async move {
                    if c.admit(500, i, &*o, &*s).await == Admit::Yes {
                        served.set(served.get() + 1);
                    }
                });
            }
            local.await;
            served.get()
        });
        assert_eq!(served, 500);
        assert_eq!(origin.reserved.get(), 500);
        // Waiting callers share grants instead of each reserving one.
        assert!(c.reservations() < 80, "{}", c.reservations());
        assert_eq!(store.saved.borrow().unwrap().remaining, 0);
    }

    #[test]
    fn eviction_keeps_the_balance_and_never_serves_more() {
        let origin = Origin::new(300);
        let store = Store::default();
        let mut served = 0;
        // A fresh object every 7 clicks, restored from storage each time.
        run(async {
            for round in 0..100 {
                let saved = *store.saved.borrow();
                let c = ClickCounter::restore(1, saved, round);
                for _ in 0..7 {
                    if c.admit(300, round, &origin, &store).await == Admit::Yes {
                        served += 1;
                    }
                }
            }
        });
        // Nothing lost to the restarts, nothing served twice.
        assert_eq!(served, 300);
        assert_eq!(origin.reserved.get(), 300);
    }

    #[test]
    fn a_failed_save_refuses_the_click_and_never_over_serves() {
        let origin = Origin::new(50);
        let store = Store::default();
        let c = ClickCounter::restore(1, None, 0);
        run(async {
            assert_eq!(c.admit(50, 0, &origin, &store).await, Admit::Yes);
            store.fail.store(true, Ordering::Relaxed);
            assert_eq!(c.admit(50, 0, &origin, &store).await, Admit::Unavailable);
            store.fail.store(false, Ordering::Relaxed);
        });
        // The object dies here; storage has the balance from before the
        // failed write, which is at least one more than memory had.
        let saved = *store.saved.borrow();
        let c = ClickCounter::restore(1, saved, 0);
        let mut served = 1;
        run(async {
            for _ in 0..100 {
                if c.admit(50, 0, &origin, &store).await == Admit::Yes {
                    served += 1;
                }
            }
        });
        assert!(served <= 50, "{served}");
        assert_eq!(served, 50);
    }

    #[test]
    fn an_unreachable_origin_is_asked_once_a_second() {
        let origin = Origin::new(10);
        origin.down.set(true);
        let store = Store::default();
        let c = ClickCounter::restore(1, None, 0);
        run(async {
            for _ in 0..50 {
                assert_eq!(
                    c.admit(10, 1_000, &origin, &store).await,
                    Admit::Unavailable
                );
            }
            assert_eq!(origin.calls.get(), 1);
            origin.down.set(false);
            assert_eq!(
                c.admit(10, 1_999, &origin, &store).await,
                Admit::Unavailable
            );
            assert_eq!(c.admit(10, 2_000, &origin, &store).await, Admit::Yes);
        });
        assert_eq!(origin.calls.get(), 2);
    }

    #[test]
    fn a_raised_limit_is_noticed_after_the_recheck() {
        let origin = Origin::new(2);
        let store = Store::default();
        let c = ClickCounter::restore(1, None, 0);
        run(async {
            assert_eq!(c.admit(2, 0, &origin, &store).await, Admit::Yes);
            assert_eq!(c.admit(2, 0, &origin, &store).await, Admit::Yes);
            assert_eq!(c.admit(2, 0, &origin, &store).await, Admit::LimitReached);
            // Raised in the database while KV still says 2.
            origin.max.set(3);
            assert_eq!(c.admit(2, 1, &origin, &store).await, Admit::LimitReached);
            assert_eq!(
                c.admit(2, EXHAUSTED_RECHECK_MS, &origin, &store).await,
                Admit::Yes
            );
        });
    }

    #[test]
    fn a_changed_limit_hands_the_balance_back_first() {
        let origin = Origin::new(1000);
        let store = Store::default();
        let c = ClickCounter::restore(1, None, 0);
        run(async {
            assert_eq!(c.admit(1000, 0, &origin, &store).await, Admit::Yes);
            assert_eq!(c.remaining(), 99);
            // Lowered to 10: the 99 go back before anything else is served.
            origin.max.set(10);
            let mut yes = 0;
            for _ in 0..50 {
                if c.admit(10, 0, &origin, &store).await == Admit::Yes {
                    yes += 1;
                }
            }
            assert_eq!(origin.returned.get(), 99);
            assert_eq!(yes, 9, "one was served under the old limit");
            assert_eq!(origin.reserved.get(), 10);
        });
        assert_eq!(
            *store.saved.borrow(),
            Some(Saved {
                remaining: 0,
                max_clicks: Some(10)
            })
        );
    }

    #[test]
    fn a_hand_back_that_cannot_be_saved_is_not_released() {
        let origin = Origin::new(1000);
        let store = Store::default();
        let c = ClickCounter::restore(1, None, 0);
        run(async {
            assert_eq!(c.admit(1000, 0, &origin, &store).await, Admit::Yes);
            store.fail.store(true, Ordering::Relaxed);
            assert_eq!(c.admit(500, 0, &origin, &store).await, Admit::Unavailable);
        });
        // Storage still holds the 99, so they were not returned as well.
        assert_eq!(origin.returned.get(), 0);
        assert_eq!(store.saved.borrow().unwrap().remaining, 99);
        // A restart finds them under the old limit and returns them then.
        let saved = *store.saved.borrow();
        store.fail.store(false, Ordering::Relaxed);
        let c = ClickCounter::restore(1, saved, 0);
        run(async {
            assert_eq!(c.admit(500, 0, &origin, &store).await, Admit::Yes);
        });
        assert_eq!(origin.returned.get(), 99);
    }

    #[test]
    fn an_idle_lease_goes_back_to_the_origin() {
        let origin = Origin::new(1000);
        let store = Store::default();
        let c = ClickCounter::restore(1, None, 0);
        run(async {
            assert_eq!(c.idle_deadline(), None);
            assert_eq!(c.admit(1000, 5, &origin, &store).await, Admit::Yes);
            assert_eq!(c.idle_deadline(), Some(5 + IDLE_RETURN_MS));
            // Too early: kept.
            assert_eq!(
                c.sweep(IDLE_RETURN_MS, &origin, &store).await,
                Some(5 + IDLE_RETURN_MS)
            );
            assert_eq!(c.remaining(), 99);
            assert_eq!(c.sweep(5 + IDLE_RETURN_MS, &origin, &store).await, None);
            assert_eq!(c.remaining(), 0);
            assert_eq!(origin.returned.get(), 99);
            assert_eq!(origin.reserved.get(), 1);
            assert_eq!(store.saved.borrow().unwrap().remaining, 0);
            // Nothing held: nothing to do.
            assert_eq!(c.sweep(i64::MAX / 2, &origin, &store).await, None);
        });
    }

    #[test]
    fn a_cancelled_reservation_does_not_wedge_the_counter() {
        let origin = Origin {
            yields: 5,
            ..Origin::new(100)
        };
        let store = Store::default();
        let c = ClickCounter::restore(1, None, 0);
        run(async {
            // Dropped mid-reservation, as a disconnected request would be.
            let mut first = Box::pin(c.admit(100, 0, &origin, &store));
            let polled = std::future::poll_fn(|cx| Poll::Ready(first.as_mut().poll(cx))).await;
            assert!(polled.is_pending());
            drop(first);
            assert_eq!(c.admit(100, 0, &origin, &store).await, Admit::Yes);
        });
    }
}
