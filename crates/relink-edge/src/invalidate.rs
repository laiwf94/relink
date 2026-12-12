//! Push invalidation: how a delete or a takedown reaches every isolate in
//! seconds instead of waiting for KV.
//!
//! KV takes up to about a minute to carry a write to other locations, and
//! the Worker caches each read in its colo for another minute. Every record
//! the origin publishes therefore leads with a version
//! (`relink_core::wire::versioned`), taken from a database sequence when the
//! change was queued, and after writing a round of records to KV the origin
//! pushes their keys and versions to the Worker (`POST /.relink/invalidate`,
//! with the edge token). The Worker hands them to one Durable Object, the
//! [`Hub`] (class `InvalidationHubObject`, binding `INVALIDATIONS`), which
//! numbers them, stores them and keeps them for
//! [`INVALIDATION_RETAIN_MS`], longer than KV and the colo cache can lag.
//!
//! Each isolate keeps a [`View`]: the newest version it has heard of per
//! key. It asks the hub for the entries after the last one it saw at most
//! once every [`POLL_MS`], in the background, and before serving when its
//! view is older than [`INLINE_AFTER_MS`] (a new isolate, or one that sat
//! idle). A record older than the version the view holds for its key is
//! not trusted ([`Checked`]): the request goes to the origin, which answers
//! from the database. So a delete or a takedown applies at the edge once
//! the outbox has published it and the isolate has asked, within a few
//! seconds, however stale KV still is where the visitor is.
//!
//! Without the binding, or while the hub cannot be reached, isolates serve
//! what KV says, as before: the channel only ever sends more requests to
//! the origin, never fewer.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;

use relink_core::wire::{
    INVALIDATION_RETAIN_MS, Invalidation, InvalidationBatch, InvalidationLog, KvKey,
    MAX_INVALIDATIONS, record_version,
};
use serde::{Deserialize, Serialize};

use crate::logic::{EdgeError, Kv};

/// Where the origin pushes invalidations. Codes never contain `.`, so this
/// is never a link.
pub const INVALIDATE_PATH: &str = "/.relink/invalidate";

/// How often an isolate that is serving asks the hub for news.
pub const POLL_MS: i64 = 1_000;

/// An isolate whose view is older than this asks before serving, and
/// serves with what it has if the hub does not answer within
/// [`INLINE_WAIT_MS`].
pub const INLINE_AFTER_MS: i64 = 3_000;

/// How long a request waits for the hub before serving without it.
pub const INLINE_WAIT_MS: u64 = 1_000;

/// Most entries the hub holds. Past it the oldest go early, and isolates
/// that had not seen them distrust every record up to their versions
/// ([`InvalidationLog::floor`]) for [`INVALIDATION_RETAIN_MS`].
pub const HUB_MAX_ENTRIES: usize = 100_000;

/// Storage key of the hub's numbering and floor.
pub const META_KEY: &str = "meta";

/// Prefix of the storage keys of pushed batches.
pub const BATCH_PREFIX: &str = "b:";

/// One stored push.
#[derive(Debug, Serialize, Deserialize)]
struct StoredBatch {
    /// When it arrived, in milliseconds since the epoch.
    at: i64,
    /// The number of its first entry; the rest follow in order.
    seq: u64,
    keys: Vec<Invalidation>,
}

/// The hub's storage. Writes must be applied in the order they are made,
/// as Durable Object storage applies them.
pub trait HubStore {
    fn put(&self, key: &str, value: String) -> impl Future<Output = Result<(), EdgeError>>;
    fn delete(&self, keys: Vec<String>) -> impl Future<Output = Result<(), EdgeError>>;
}

/// Why a push was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum PushError {
    /// Not a batch of keys the origin publishes: 400.
    Invalid,
    /// Storage failed: 503, and the origin pushes again.
    Storage(EdgeError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Floor {
    /// The newest version among entries dropped early.
    version: u64,
    /// The number of the last entry dropped early.
    seq: u64,
    /// When it was raised last.
    at: i64,
}

#[derive(Debug)]
struct Entry {
    seq: u64,
    at: i64,
    key: String,
    version: u64,
}

/// What storing a push takes: the batch and the numbering, then the
/// batches no longer needed.
#[derive(Debug)]
pub struct Writes {
    seq: u64,
    puts: Vec<(String, String)>,
    gone: Vec<String>,
}

impl Writes {
    /// Writes them; returns the number of the push's last entry.
    pub async fn apply<S: HubStore>(self, store: &S) -> Result<u64, PushError> {
        for (key, value) in self.puts {
            store.put(&key, value).await.map_err(PushError::Storage)?;
        }
        if !self.gone.is_empty() {
            // Only space: a batch left behind is skipped when restored.
            let _ = store.delete(self.gone).await;
        }
        Ok(self.seq)
    }
}

/// The invalidation hub: one Durable Object for the whole Worker, holding
/// the invalidations of the last [`INVALIDATION_RETAIN_MS`] in order.
#[derive(Debug)]
pub struct Hub {
    epoch: u64,
    seq: u64,
    entries: VecDeque<Entry>,
    /// Stored batches: storage key, number of the last entry, arrival.
    batches: VecDeque<(String, u64, i64)>,
    floor: Option<Floor>,
}

fn batch_key(seq: u64) -> String {
    format!("{BATCH_PREFIX}{seq:020}")
}

impl Hub {
    /// The hub as storage left it: `meta` is the [`META_KEY`] value and
    /// `batches` the values under [`BATCH_PREFIX`], in any order. Without
    /// `meta` (a new hub, or one whose storage was lost) the numbering
    /// starts afresh in a new epoch, `new_epoch`.
    pub fn restore(meta: Option<&str>, batches: Vec<String>, new_epoch: u64, now_ms: i64) -> Hub {
        let mut hub = Hub {
            epoch: new_epoch,
            seq: 0,
            entries: VecDeque::new(),
            batches: VecDeque::new(),
            floor: None,
        };
        let Some((epoch, seq, floor)) = meta.and_then(decode_meta) else {
            return hub;
        };
        hub.epoch = epoch;
        hub.seq = seq;
        hub.floor = floor;
        let mut stored: Vec<StoredBatch> = batches
            .iter()
            .filter_map(|b| serde_json::from_str(b).ok())
            .collect();
        stored.sort_by_key(|b| b.seq);
        let dropped = floor.map_or(0, |f| f.seq);
        // Numbering never goes back, even if a batch was stored after the
        // numbering that counted it.
        hub.seq = stored
            .iter()
            .map(|b| b.seq + b.keys.len() as u64 - u64::from(!b.keys.is_empty()))
            .fold(hub.seq, u64::max);
        for b in stored {
            let last = b.seq + b.keys.len() as u64 - u64::from(!b.keys.is_empty());
            hub.batches.push_back((batch_key(b.seq), last, b.at));
            for (i, Invalidation(key, version)) in b.keys.into_iter().enumerate() {
                let seq = b.seq + i as u64;
                if seq > dropped && seq <= hub.seq {
                    hub.entries.push_back(Entry {
                        seq,
                        at: b.at,
                        key,
                        version,
                    });
                }
            }
        }
        hub.expire(now_ms);
        hub
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The number of the newest entry.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Entries held.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Drops what is past its time; returns the storage keys to delete.
    fn expire(&mut self, now_ms: i64) -> Vec<String> {
        while self
            .entries
            .front()
            .is_some_and(|e| e.at + INVALIDATION_RETAIN_MS <= now_ms)
        {
            self.entries.pop_front();
        }
        while self.entries.len() > HUB_MAX_ENTRIES {
            let e = self.entries.pop_front().expect("over the cap");
            let version = self.floor.map_or(0, |f| f.version).max(e.version);
            self.floor = Some(Floor {
                version,
                seq: e.seq,
                at: now_ms,
            });
        }
        if self
            .floor
            .is_some_and(|f| f.at + INVALIDATION_RETAIN_MS <= now_ms)
        {
            self.floor = None;
        }
        // A batch goes once none of its entries is held.
        let first_held = self.entries.front().map_or(u64::MAX, |e| e.seq);
        let mut gone = Vec::new();
        while self
            .batches
            .front()
            .is_some_and(|(_, last, _)| *last < first_held)
        {
            gone.push(self.batches.pop_front().expect("checked").0);
        }
        gone
    }

    fn meta(&self) -> String {
        match self.floor {
            Some(f) => format!(
                "{} {} {} {} {}",
                self.epoch, self.seq, f.version, f.seq, f.at
            ),
            None => format!("{} {}", self.epoch, self.seq),
        }
    }

    /// Takes a pushed batch (the body of `POST /.relink/invalidate`): the
    /// entries are numbered and held, and so served to isolates, at once,
    /// and the returned [`Writes`] store them. The push succeeds only once
    /// they are written; a failed write fails it and the origin repeats it,
    /// and entries held twice say nothing wrong. Taking is synchronous so
    /// that no borrow of the hub is held while storage is awaited.
    pub fn take(&mut self, body: &str, now_ms: i64) -> Result<Writes, PushError> {
        let batch: InvalidationBatch =
            serde_json::from_str(body).map_err(|_| PushError::Invalid)?;
        if batch.keys.len() > MAX_INVALIDATIONS
            || batch
                .keys
                .iter()
                .any(|Invalidation(k, _)| KvKey::parse(k).is_none())
        {
            return Err(PushError::Invalid);
        }
        if batch.keys.is_empty() {
            return Ok(Writes {
                seq: self.seq,
                puts: Vec::new(),
                gone: Vec::new(),
            });
        }
        let first = self.seq + 1;
        for (i, Invalidation(key, version)) in batch.keys.iter().enumerate() {
            self.entries.push_back(Entry {
                seq: first + i as u64,
                at: now_ms,
                key: key.clone(),
                version: *version,
            });
        }
        self.seq += batch.keys.len() as u64;
        let name = batch_key(first);
        self.batches.push_back((name.clone(), self.seq, now_ms));
        let gone = self.expire(now_ms);
        let stored = StoredBatch {
            at: now_ms,
            seq: first,
            keys: batch.keys,
        };
        let text = serde_json::to_string(&stored).expect("plain data");
        Ok(Writes {
            seq: self.seq,
            puts: vec![(name, text), (META_KEY.to_owned(), self.meta())],
            gone,
        })
    }

    /// [`Hub::take`] and [`Writes::apply`] together.
    pub async fn push<S: HubStore>(
        &mut self,
        body: &str,
        now_ms: i64,
        store: &S,
    ) -> Result<u64, PushError> {
        self.take(body, now_ms)?.apply(store).await
    }

    /// What an isolate that last saw entry `seq` of `epoch` has missed.
    pub fn since(&self, epoch: u64, seq: u64, now_ms: i64) -> InvalidationLog {
        let after = if epoch == self.epoch && seq <= self.seq {
            seq
        } else {
            0
        };
        let start = self.entries.partition_point(|e| e.seq <= after);
        let entries = self
            .entries
            .range(start..)
            .filter(|e| e.at + INVALIDATION_RETAIN_MS > now_ms)
            .map(|e| Invalidation(e.key.clone(), e.version))
            .collect();
        let floor = self
            .floor
            .filter(|f| after < f.seq && f.at + INVALIDATION_RETAIN_MS > now_ms)
            .map(|f| f.version);
        InvalidationLog {
            epoch: self.epoch,
            seq: self.seq,
            entries,
            floor,
        }
    }
}

fn decode_meta(s: &str) -> Option<(u64, u64, Option<Floor>)> {
    let mut parts = s.split(' ');
    let epoch = parts.next()?.parse().ok()?;
    let seq = parts.next()?.parse().ok()?;
    let floor = match (parts.next(), parts.next(), parts.next()) {
        (Some(v), Some(s), Some(a)) => Some(Floor {
            version: v.parse().ok()?,
            seq: s.parse().ok()?,
            at: a.parse().ok()?,
        }),
        (None, None, None) => None,
        _ => return None,
    };
    parts.next().is_none().then_some((epoch, seq, floor))
}

/// The `/since` query an isolate sends: `epoch=<e>&seq=<n>`.
pub fn since_query(epoch: u64, seq: u64) -> String {
    format!("epoch={epoch}&seq={seq}")
}

/// Reads [`since_query`].
pub fn parse_since(query: &str) -> Option<(u64, u64)> {
    let (mut epoch, mut seq) = (None, None);
    for pair in query.split('&') {
        match pair.split_once('=')? {
            ("epoch", v) => epoch = Some(v.parse().ok()?),
            ("seq", v) => seq = Some(v.parse().ok()?),
            _ => return None,
        }
    }
    Some((epoch?, seq?))
}

/// Whether `authorization` is `Bearer <token>`, compared in constant time
/// for a given length. An empty token matches nothing.
pub fn token_matches(authorization: Option<&str>, token: &str) -> bool {
    let Some(sent) = authorization.and_then(|a| a.strip_prefix("Bearer ")) else {
        return false;
    };
    if token.is_empty() || sent.len() != token.len() {
        return false;
    }
    sent.bytes()
        .zip(token.bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// The hub as an isolate reaches it.
pub trait HubClient {
    fn since(
        &self,
        epoch: u64,
        seq: u64,
    ) -> impl Future<Output = Result<InvalidationLog, EdgeError>>;
}

/// When an isolate should ask the hub.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Due {
    /// Its view is recent enough.
    No,
    /// Ask, and serve this request without waiting.
    Background,
    /// Ask first: the view is too old to serve with.
    Inline,
}

/// What an isolate knows of recent changes: per key, the newest version
/// it has heard of, kept for [`INVALIDATION_RETAIN_MS`] after hearing it.
#[derive(Debug, Default)]
pub struct View {
    epoch: u64,
    seq: u64,
    /// Sorted by key: key, version, kept until.
    keys: Vec<(String, u64, i64)>,
    /// Versions at or below this are not trusted until the time given.
    floor: Option<(u64, i64)>,
    /// When the last answer that arrived was asked for.
    synced_ms: Option<i64>,
    /// When the hub was last asked.
    asked_ms: Option<i64>,
}

impl View {
    pub fn new() -> View {
        View::default()
    }

    /// Whether to ask the hub now. At most one question a [`POLL_MS`],
    /// whether the last one was answered or not, so a hub that is down
    /// costs each isolate one failed call a second.
    pub fn due(&self, now_ms: i64) -> Due {
        if self.asked_ms.is_some_and(|a| now_ms - a < POLL_MS) {
            return Due::No;
        }
        match self.synced_ms {
            Some(s) if now_ms - s < POLL_MS => Due::No,
            Some(s) if now_ms - s < INLINE_AFTER_MS => Due::Background,
            _ => Due::Inline,
        }
    }

    /// Records a question about to be sent; returns what to ask after.
    pub fn ask(&mut self, now_ms: i64) -> (u64, u64) {
        self.asked_ms = Some(now_ms);
        (self.epoch, self.seq)
    }

    /// Takes the hub's answer to a question sent at `asked_ms`.
    pub fn apply(&mut self, log: InvalidationLog, asked_ms: i64) {
        let until = asked_ms + INVALIDATION_RETAIN_MS;
        // Answers can arrive out of order; the numbering only moves on.
        if log.epoch != self.epoch || log.seq >= self.seq {
            self.epoch = log.epoch;
            self.seq = log.seq;
        }
        for Invalidation(key, version) in log.entries {
            match self.keys.binary_search_by(|(k, _, _)| k.as_str().cmp(&key)) {
                Ok(i) => {
                    let e = &mut self.keys[i];
                    e.1 = e.1.max(version);
                    e.2 = e.2.max(until);
                }
                Err(i) => self.keys.insert(i, (key, version, until)),
            }
        }
        if let Some(f) = log.floor {
            let version = self.floor.map_or(f, |(v, _)| v.max(f));
            self.floor = Some((version, until));
        }
        self.synced_ms = Some(self.synced_ms.map_or(asked_ms, |s| s.max(asked_ms)));
        self.keys.retain(|(_, _, until)| *until > asked_ms);
        if self.floor.is_some_and(|(_, until)| until <= asked_ms) {
            self.floor = None;
        }
    }

    /// Whether `text`, the record KV returned for `key`, is at least as
    /// new as everything this isolate has heard about the key.
    pub fn trusts(&self, key: &str, text: &str, now_ms: i64) -> bool {
        if self.keys.is_empty() && self.floor.is_none() {
            return true;
        }
        let version = record_version(text);
        if self
            .floor
            .is_some_and(|(floor, until)| until > now_ms && version <= floor)
        {
            return false;
        }
        match self.keys.binary_search_by(|(k, _, _)| k.as_str().cmp(key)) {
            Ok(i) => {
                let (_, newest, until) = &self.keys[i];
                *until <= now_ms || version >= *newest
            }
            Err(_) => true,
        }
    }

    /// Keys with a version held.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// Asks the hub what changed and applies the answer to `view`. Returns
/// whether the hub answered.
pub async fn refresh<H: HubClient>(view: &RefCell<View>, hub: &H, now_ms: i64) -> bool {
    let (epoch, seq) = view.borrow_mut().ask(now_ms);
    match hub.since(epoch, seq).await {
        Ok(log) => {
            view.borrow_mut().apply(log, now_ms);
            true
        }
        Err(_) => false,
    }
}

/// KV as the request logic should see it: a record older than what the
/// isolate has heard of its key reads as a failure, which sends the
/// request to the origin.
pub struct Checked<'a, K> {
    pub kv: &'a K,
    pub view: &'a RefCell<View>,
    pub now_ms: i64,
}

impl<K: Kv> Kv for Checked<'_, K> {
    async fn get(&self, key: &str) -> Result<Option<String>, EdgeError> {
        match self.kv.get(key).await? {
            Some(text) if !self.view.borrow().trusts(key, &text, self.now_ms) => {
                Err(EdgeError(format!("{key} is older than its invalidation")))
            }
            other => Ok(other),
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub use durable::InvalidationHubObject;

#[cfg(target_arch = "wasm32")]
mod durable {
    //! The Durable Object holding the [`Hub`].

    use std::cell::{OnceCell, RefCell};
    use std::rc::Rc;

    use worker::{
        DurableObject, Env, ListOptions, Method, Request, Response, Result, State, Storage,
        durable_object, js_sys, wasm_bindgen::JsValue,
    };

    use super::*;

    struct ObjectStorage(Storage);

    impl HubStore for ObjectStorage {
        async fn put(&self, key: &str, value: String) -> std::result::Result<(), EdgeError> {
            self.0
                .put_raw(key, value)
                .await
                .map_err(|e| EdgeError(e.to_string()))
        }

        async fn delete(&self, keys: Vec<String>) -> std::result::Result<(), EdgeError> {
            self.0
                .delete_multiple(keys)
                .await
                .map(|_| ())
                .map_err(|e| EdgeError(e.to_string()))
        }
    }

    fn now_ms() -> i64 {
        worker::Date::now().as_millis() as i64
    }

    #[durable_object]
    pub struct InvalidationHubObject {
        state: State,
        /// Filled from storage before any event is delivered.
        hub: Rc<OnceCell<RefCell<Hub>>>,
    }

    impl DurableObject for InvalidationHubObject {
        fn new(state: State, _env: Env) -> Self {
            let hub = Rc::new(OnceCell::new());
            let (slot, storage) = (hub.clone(), state.storage());
            let _restore = state.block_concurrency_while(async move {
                let meta: Option<String> = storage.get(META_KEY).await?;
                let listed = storage
                    .list_with_options(ListOptions::new().prefix(BATCH_PREFIX))
                    .await?;
                let mut batches = Vec::new();
                listed.for_each(&mut |value: JsValue, _key: JsValue| {
                    if let Some(s) = value.as_string() {
                        batches.push(s);
                    }
                });
                let now = now_ms();
                let epoch = (js_sys::Math::random() * 9e15) as u64 ^ now as u64;
                let _ = slot.set(RefCell::new(Hub::restore(
                    meta.as_deref(),
                    batches,
                    epoch,
                    now,
                )));
                Ok(())
            });
            InvalidationHubObject { state, hub }
        }

        async fn fetch(&self, mut req: Request) -> Result<Response> {
            let Some(hub) = self.hub.get() else {
                return Response::error("hub not restored\n", 503);
            };
            let url = req.url()?;
            match (req.method(), url.path()) {
                (Method::Post, "/push") => {
                    let body = req.text().await?;
                    let storage = ObjectStorage(self.state.storage());
                    let taken = hub.borrow_mut().take(&body, now_ms());
                    let pushed = match taken {
                        Ok(writes) => writes.apply(&storage).await,
                        Err(e) => Err(e),
                    };
                    match pushed {
                        Ok(seq) => Response::ok(format!("{seq}\n")),
                        Err(PushError::Invalid) => Response::error("bad invalidations\n", 400),
                        Err(PushError::Storage(e)) => {
                            Response::error(format!("not stored: {}\n", e.0), 503)
                        }
                    }
                }
                (Method::Get, "/since") => {
                    let Some((epoch, seq)) = url.query().and_then(parse_since) else {
                        return Response::error("bad since\n", 400);
                    };
                    Response::from_json(&hub.borrow().since(epoch, seq, now_ms()))
                }
                _ => Response::error("not found\n", 404),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::BTreeMap;

    use crate::logic::testing::MemoryKv;
    use relink_core::wire::versioned;

    const T0: i64 = 1_800_000_000_000;

    #[derive(Default)]
    struct Mem {
        values: RefCell<BTreeMap<String, String>>,
        fail: Cell<bool>,
    }

    impl HubStore for Mem {
        async fn put(&self, key: &str, value: String) -> Result<(), EdgeError> {
            if self.fail.get() {
                return Err(EdgeError("storage down".into()));
            }
            self.values.borrow_mut().insert(key.into(), value);
            Ok(())
        }

        async fn delete(&self, keys: Vec<String>) -> Result<(), EdgeError> {
            let mut v = self.values.borrow_mut();
            for k in keys {
                v.remove(&k);
            }
            Ok(())
        }
    }

    impl Mem {
        fn restore(&self, now: i64) -> Hub {
            let v = self.values.borrow();
            let batches = v
                .iter()
                .filter(|(k, _)| k.starts_with(BATCH_PREFIX))
                .map(|(_, b)| b.clone())
                .collect();
            Hub::restore(v.get(META_KEY).map(String::as_str), batches, 99, now)
        }
    }

    fn run<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    fn body(keys: &[(&str, u64)]) -> String {
        serde_json::to_string(&InvalidationBatch {
            keys: keys
                .iter()
                .map(|(k, v)| Invalidation((*k).into(), *v))
                .collect(),
        })
        .unwrap()
    }

    fn keys(log: &InvalidationLog) -> Vec<(&str, u64)> {
        log.entries
            .iter()
            .map(|Invalidation(k, v)| (k.as_str(), *v))
            .collect()
    }

    #[test]
    fn the_hub_numbers_stores_and_serves_pushes() {
        run(async {
            let store = Mem::default();
            let mut hub = Hub::restore(None, Vec::new(), 7, T0);
            assert_eq!((hub.epoch(), hub.seq()), (7, 0));
            assert_eq!(
                hub.push(
                    &body(&[("link:aaa", 10), ("host:go.example.com", 11)]),
                    T0,
                    &store
                )
                .await,
                Ok(2)
            );
            assert_eq!(
                hub.push(&body(&[("link:bbb", 12)]), T0 + 10, &store).await,
                Ok(3)
            );
            assert_eq!(hub.push(&body(&[]), T0 + 20, &store).await, Ok(3));
            let all = hub.since(0, 0, T0 + 30);
            assert_eq!((all.epoch, all.seq, all.floor), (7, 3, None));
            assert_eq!(
                keys(&all),
                [
                    ("link:aaa", 10),
                    ("host:go.example.com", 11),
                    ("link:bbb", 12)
                ]
            );
            assert_eq!(keys(&hub.since(7, 2, T0 + 30)), [("link:bbb", 12)]);
            assert!(hub.since(7, 3, T0 + 30).entries.is_empty());
            // Another epoch, or a number from the future, gets everything.
            assert_eq!(hub.since(6, 3, T0 + 30).entries.len(), 3);
            assert_eq!(hub.since(7, 9, T0 + 30).entries.len(), 3);

            // Bad pushes change nothing.
            for bad in [
                "nope".to_string(),
                r#"{"keys":[["link:aaa",1]],"x":1}"#.to_string(),
                body(&[("link:aaa", 1), ("link:bad/../x", 2)]),
                body(&[("other:a", 1)]),
                body(&vec![("link:aaa", 1); MAX_INVALIDATIONS + 1]),
            ] {
                assert_eq!(hub.push(&bad, T0, &store).await, Err(PushError::Invalid));
            }
            assert_eq!(hub.seq(), 3);

            // A failed write fails the push; the entries are served anyway
            // (over-invalidating is safe) and the origin pushes again.
            store.fail.set(true);
            assert!(matches!(
                hub.push(&body(&[("link:ccc", 13)]), T0 + 40, &store).await,
                Err(PushError::Storage(_))
            ));
            assert_eq!(keys(&hub.since(7, 3, T0 + 40)), [("link:ccc", 13)]);
            store.fail.set(false);
            assert_eq!(
                hub.push(&body(&[("link:ccc", 13)]), T0 + 50, &store).await,
                Ok(5)
            );

            // Restored from storage: the same numbering and entries, less
            // the batch whose write failed.
            let back = store.restore(T0 + 60);
            assert_eq!((back.epoch(), back.seq()), (7, 5));
            assert_eq!(
                keys(&back.since(7, 0, T0 + 60)),
                [
                    ("link:aaa", 10),
                    ("host:go.example.com", 11),
                    ("link:bbb", 12),
                    ("link:ccc", 13)
                ]
            );
            assert_eq!(keys(&back.since(7, 3, T0 + 60)), [("link:ccc", 13)]);
            // A hub whose storage is gone starts a new epoch.
            let fresh = Mem::default().restore(T0);
            assert_eq!((fresh.epoch(), fresh.seq()), (99, 0));
        });
    }

    #[test]
    fn the_hub_forgets_after_the_retention_and_deletes_old_batches() {
        run(async {
            let store = Mem::default();
            let mut hub = Hub::restore(None, Vec::new(), 1, T0);
            hub.push(&body(&[("link:aaa", 1)]), T0, &store)
                .await
                .unwrap();
            hub.push(&body(&[("link:bbb", 2)]), T0 + 1_000, &store)
                .await
                .unwrap();
            // Expired entries are not served, even before they are pruned.
            let later = T0 + INVALIDATION_RETAIN_MS;
            assert_eq!(keys(&hub.since(1, 0, later)), [("link:bbb", 2)]);
            hub.push(&body(&[("link:ccc", 3)]), later, &store)
                .await
                .unwrap();
            assert_eq!(hub.len(), 2);
            let stored: Vec<String> = store.values.borrow().keys().cloned().collect();
            assert_eq!(stored, [batch_key(2), batch_key(3), META_KEY.to_string()]);
            // Restoring after everything expired keeps the numbering.
            let back = store.restore(later + INVALIDATION_RETAIN_MS);
            assert!(back.is_empty());
            assert_eq!((back.epoch(), back.seq()), (1, 3));
        });
    }

    #[test]
    fn past_its_cap_the_hub_tells_isolates_that_missed_entries_to_distrust_older_records() {
        run(async {
            let store = Mem::default();
            let mut hub = Hub::restore(None, Vec::new(), 1, T0);
            let n = HUB_MAX_ENTRIES / MAX_INVALIDATIONS;
            for round in 0..n as u64 {
                let batch: Vec<(String, u64)> = (0..MAX_INVALIDATIONS as u64)
                    .map(|i| (format!("link:key{i}"), round * 10_000 + i))
                    .collect();
                let refs: Vec<(&str, u64)> = batch.iter().map(|(k, v)| (k.as_str(), *v)).collect();
                hub.push(&body(&refs), T0, &store).await.unwrap();
            }
            assert_eq!(hub.len(), HUB_MAX_ENTRIES);
            assert_eq!(hub.since(1, 0, T0).floor, None);
            // Two more: the two oldest go early.
            hub.push(&body(&[("link:xxx", 5), ("link:yyy", 6)]), T0 + 1, &store)
                .await
                .unwrap();
            assert_eq!(hub.len(), HUB_MAX_ENTRIES);
            let behind = hub.since(1, 0, T0 + 2);
            assert_eq!(behind.floor, Some(1), "the newest version dropped");
            assert_eq!(behind.entries.len(), HUB_MAX_ENTRIES);
            // An isolate that saw them is not told.
            assert_eq!(hub.since(1, 2, T0 + 2).floor, None);
            // The floor is stored, and its first batch is not deleted while
            // part of it is held.
            let back = store.restore(T0 + 3);
            assert_eq!(back.since(1, 0, T0 + 3).floor, Some(1));
            assert_eq!(back.len(), HUB_MAX_ENTRIES);
            assert!(store.values.borrow().contains_key(&batch_key(1)));
            // And it ends with the retention.
            assert_eq!(
                back.since(1, 0, T0 + 1 + INVALIDATION_RETAIN_MS).floor,
                None
            );
        });
    }

    #[test]
    fn numbering_never_goes_back_on_restore() {
        run(async {
            let store = Mem::default();
            let mut hub = Hub::restore(None, Vec::new(), 7, T0);
            hub.push(&body(&[("link:aaa", 1), ("link:bbb", 2)]), T0, &store)
                .await
                .unwrap();
            // Numbering stored before a batch it did not count yet.
            store
                .values
                .borrow_mut()
                .insert(META_KEY.into(), "7 0".into());
            let back = store.restore(T0 + 1);
            assert_eq!(back.seq(), 2);
            assert_eq!(back.since(7, 0, T0 + 1).entries.len(), 2);
        });
    }

    #[test]
    fn pushes_need_the_edge_token() {
        let token = "t".repeat(32);
        assert!(token_matches(Some(&format!("Bearer {token}")), &token));
        for bad in [
            None,
            Some(token.clone()),
            Some(format!("Bearer {token}x")),
            Some(format!("Bearer {}", "u".repeat(32))),
            Some(format!("bearer {token}")),
            Some("Bearer ".to_string()),
        ] {
            assert!(!token_matches(bad.as_deref(), &token), "{bad:?}");
        }
        assert!(!token_matches(Some("Bearer "), ""));
    }

    #[test]
    fn meta_and_queries_parse_only_what_they_print() {
        assert_eq!(decode_meta("3 4"), Some((3, 4, None)));
        let f = Floor {
            version: 5,
            seq: 6,
            at: 7,
        };
        assert_eq!(decode_meta("3 4 5 6 7"), Some((3, 4, Some(f))));
        for bad in ["", "3", "3 x", "3 4 5", "3 4 5 6 7 8", "3 4 5 6 x"] {
            assert_eq!(decode_meta(bad), None, "{bad}");
        }
        assert_eq!(parse_since(&since_query(3, 9)), Some((3, 9)));
        for bad in [
            "",
            "epoch=1",
            "seq=1",
            "epoch=1&seq=x",
            "epoch=1&seq=2&z=3",
            "epoch",
        ] {
            assert_eq!(parse_since(bad), None, "{bad}");
        }
        // A hub whose meta will not parse starts again.
        let hub = Hub::restore(Some("junk"), vec!["junk".into()], 4, T0);
        assert_eq!((hub.epoch(), hub.seq(), hub.len()), (4, 0, 0));
    }

    fn log(epoch: u64, seq: u64, entries: &[(&str, u64)], floor: Option<u64>) -> InvalidationLog {
        InvalidationLog {
            epoch,
            seq,
            entries: entries
                .iter()
                .map(|(k, v)| Invalidation((*k).into(), *v))
                .collect(),
            floor,
        }
    }

    #[test]
    fn a_view_distrusts_records_older_than_what_it_heard() {
        let mut view = View::new();
        let old = versioned(r#"{"id":1}"#, 4);
        let new = versioned(r#"{"id":1}"#, 9);
        let unversioned = r#"{"id":1}"#;
        assert!(
            view.trusts("link:aaa", unversioned, T0),
            "nothing heard yet"
        );
        view.apply(log(1, 2, &[("link:aaa", 9), ("link:aaa", 7)], None), T0);
        assert_eq!(view.len(), 1);
        assert!(!view.trusts("link:aaa", &old, T0));
        assert!(!view.trusts("link:aaa", unversioned, T0));
        assert!(view.trusts("link:aaa", &new, T0));
        assert!(view.trusts("link:aaa", &versioned("{}", 10), T0));
        assert!(view.trusts("link:bbb", &old, T0), "another key");
        // An answer that arrives late does not move the numbering back, but
        // still counts for its keys.
        view.apply(log(1, 1, &[("link:ccc", 3)], None), T0 + 5);
        assert_eq!(view.ask(T0 + 6), (1, 2));
        assert!(!view.trusts("link:ccc", unversioned, T0 + 6));
        // A new epoch replaces the numbering and keeps what was heard.
        view.apply(log(2, 1, &[], None), T0 + 7);
        assert_eq!(view.ask(T0 + 8), (2, 1));
        assert!(!view.trusts("link:aaa", &old, T0 + 8));
        // After the retention KV has caught up: everything is trusted again.
        let later = T0 + INVALIDATION_RETAIN_MS;
        assert!(view.trusts("link:aaa", &old, later));
        view.apply(log(2, 1, &[], None), later + 10);
        assert!(view.is_empty());

        // A floor distrusts every record up to it, for the retention.
        view.apply(log(2, 5, &[], Some(8)), later);
        assert!(!view.trusts("link:zzz", &old, later + 1));
        assert!(view.trusts("link:zzz", &new, later + 1));
        view.apply(log(2, 6, &[], Some(3)), later + 2);
        assert!(
            !view.trusts("link:zzz", &old, later + 3),
            "the floor only rises"
        );
        assert!(view.trusts("link:zzz", &old, later + 2 + INVALIDATION_RETAIN_MS));
        view.apply(log(2, 6, &[], None), later + 2 + INVALIDATION_RETAIN_MS);
        assert!(view.trusts("link:zzz", unversioned, later + 3 + INVALIDATION_RETAIN_MS));
    }

    #[test]
    fn a_view_asks_once_a_second_and_first_when_it_is_old() {
        let mut view = View::new();
        assert_eq!(view.due(T0), Due::Inline, "a new isolate asks first");
        view.ask(T0);
        assert_eq!(view.due(T0 + 500), Due::No, "asked a moment ago");
        // Unanswered: asked again a second later, still before serving.
        assert_eq!(view.due(T0 + POLL_MS), Due::Inline);
        view.ask(T0 + POLL_MS);
        view.apply(log(1, 0, &[], None), T0 + POLL_MS);
        let synced = T0 + POLL_MS;
        assert_eq!(view.due(synced + POLL_MS - 1), Due::No);
        assert_eq!(view.due(synced + POLL_MS), Due::Background);
        assert_eq!(view.due(synced + INLINE_AFTER_MS - 1), Due::Background);
        view.ask(synced + INLINE_AFTER_MS - 1);
        assert_eq!(view.due(synced + INLINE_AFTER_MS), Due::No, "just asked");
        assert_eq!(view.due(synced + INLINE_AFTER_MS + POLL_MS), Due::Inline);
    }

    struct FakeHub<'a> {
        hub: &'a RefCell<Hub>,
        now: i64,
        down: Cell<bool>,
    }

    impl HubClient for FakeHub<'_> {
        async fn since(&self, epoch: u64, seq: u64) -> Result<InvalidationLog, EdgeError> {
            if self.down.get() {
                return Err(EdgeError("hub down".into()));
            }
            Ok(self.hub.borrow().since(epoch, seq, self.now))
        }
    }

    #[test]
    fn checked_kv_reads_stale_records_as_failures() {
        run(async {
            let store = Mem::default();
            let hub = RefCell::new(Hub::restore(None, Vec::new(), 1, T0));
            let client = FakeHub {
                hub: &hub,
                now: T0,
                down: Cell::new(true),
            };
            let kv = MemoryKv::default();
            kv.values
                .borrow_mut()
                .insert("link:aaa".into(), versioned(r#"{"id":1}"#, 3));
            let view = RefCell::new(View::new());
            assert!(!refresh(&view, &client, T0).await, "the hub is down");
            let checked = Checked {
                kv: &kv,
                view: &view,
                now_ms: T0,
            };
            assert!(checked.get("link:aaa").await.unwrap().is_some());
            // The origin deleted it (version 5); KV here has not caught up.
            let writes = hub.borrow_mut().take(&body(&[("link:aaa", 5)]), T0);
            assert_eq!(writes.unwrap().apply(&store).await, Ok(1));
            client.down.set(false);
            assert!(refresh(&view, &client, T0).await);
            assert!(checked.get("link:aaa").await.is_err());
            assert_eq!(checked.get("link:missing").await, Ok(None));
            // Once KV holds the new record it is served again.
            kv.values
                .borrow_mut()
                .insert("link:aaa".into(), versioned(r#"{"id":1}"#, 5));
            assert!(checked.get("link:aaa").await.unwrap().is_some());
        });
    }
}
