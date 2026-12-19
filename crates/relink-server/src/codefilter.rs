//! A cuckoo filter of every link key, so most made-up codes are answered
//! without a lookup.
//!
//! The filter (Fan, Andersen, Kaminsky and Mitzenmacher, "Cuckoo Filter:
//! Practically Better Than Bloom", CoNEXT 2014) holds a 16-bit fingerprint
//! of each [`link_key`] in buckets of four, two candidate buckets per key:
//! 2.5 to 5 bytes per link, and about one made-up code in 8,000 is a false
//! positive, which only costs the lookup it would have cost anyway. A
//! "no" is exact for every key the filter has been told about.
//!
//! It is built from the database when the change listener connects and kept
//! current from the change feed: every link notification inserts its key.
//! Nothing is ever taken out (a notification does not say whether a link
//! was deleted), so deleted codes linger as false positives until the next
//! rebuild. A rebuild happens on every reconnect, and when an insert finds
//! the table full, at twice the size.
//!
//! A "no" is not enough on its own: a code created on another instance may
//! be requested here before its notification arrives. The *sync handshake*
//! closes that gap. Each instance listens on a channel of its own; to
//! answer "no such code" it sends `pg_notify(<its channel>, <n>)` and waits
//! until notification `n` comes back on the listening connection. Postgres
//! delivers notifications in commit order, so by then every link committed
//! before the sync was sent has been inserted. Anyone who could know a new
//! code learnt it after its commit, and so before the request arrived, and so
//! before a sync sent after the request arrived. The filter then asks again.
//!
//! A sync is one statement that touches no table, and one sync answers every
//! request that arrived before it was sent: [`run_syncs`] keeps at most one
//! in flight, so a flood of made-up codes costs one round trip at a time
//! instead of one lookup per code. While the change feed is down, being
//! rebuilt, or a sync fails or is not heard within [`SYNC_PATIENCE`], the
//! filter says "don't know" and the request is looked up as before.
//!
//! [`link_key`]: crate::store::link_key

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::sync::{Notify, watch};

use crate::store::{Db, DbError, link_key};
use crate::util::{BoxFuture, secure_random, stopped};

/// Fingerprints per bucket.
const SLOTS: usize = 4;
/// Relocations tried before an insert gives up and the table counts as full.
const MAX_KICKS: usize = 500;
/// The smallest table: 1,024 buckets, 8 KiB.
const MIN_BUCKETS: usize = 1024;
/// Load a table is sized for when it is built. Four-slot cuckoo tables fill
/// to about 95% before inserts fail; the rest is room for new links.
const BUILD_LOAD: f64 = 0.8;
/// Keys read per page while building.
pub const PAGE: i64 = 10_000;
/// Longest a "no such code" waits for its sync before the code is looked up.
pub const SYNC_PATIENCE: Duration = Duration::from_millis(500);
/// Wait before a failed build is tried again.
const REBUILD_RETRY: Duration = Duration::from_secs(1);

/// The table was full: the key was not inserted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

/// A cuckoo filter of strings with 16-bit fingerprints. Keys are hashed with
/// SipHash under a random key, so nobody can aim codes at one bucket.
pub struct Cuckoo {
    buckets: Vec<[u16; SLOTS]>,
    mask: usize,
    len: usize,
    /// The fingerprint left homeless by the last relocation chain, if it
    /// ran out of kicks. Kept so nothing inserted is ever lost; while it is
    /// held, the table is full.
    victim: Option<(usize, u16)>,
    hasher: RandomState,
    rng: u64,
}

impl Cuckoo {
    /// A table with room for at least `keys` keys at [`BUILD_LOAD`].
    pub fn with_capacity(keys: usize) -> Cuckoo {
        let wanted = (keys as f64 / (SLOTS as f64 * BUILD_LOAD)).ceil() as usize;
        let n = wanted.max(MIN_BUCKETS).next_power_of_two();
        let mut seed = [0u8; 8];
        secure_random(&mut seed);
        Cuckoo {
            buckets: vec![[0; SLOTS]; n],
            mask: n - 1,
            len: 0,
            victim: None,
            hasher: RandomState::new(),
            rng: u64::from_le_bytes(seed) | 1,
        }
    }

    /// Fingerprints held.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Fingerprints the table can hold at most.
    pub fn slots(&self) -> usize {
        self.buckets.len() * SLOTS
    }

    /// Bytes of fingerprint storage.
    pub fn bytes(&self) -> usize {
        self.buckets.len() * std::mem::size_of::<[u16; SLOTS]>()
    }

    /// Whether the last insert could not place everything: the next one
    /// will fail.
    pub fn is_full(&self) -> bool {
        self.victim.is_some()
    }

    fn locate(&self, key: &str) -> (usize, usize, u16) {
        let h = self.hasher.hash_one(key);
        // The top 16 bits; 0 marks an empty slot, so it is never a fingerprint.
        let fp = ((h >> 48) as u16).max(1);
        let i = (h as usize) & self.mask;
        (i, self.alt(i, fp), fp)
    }

    /// The other bucket of a fingerprint in bucket `i`; `alt(alt(i)) == i`.
    fn alt(&self, i: usize, fp: u16) -> usize {
        (i ^ (fp as usize).wrapping_mul(0x5bd1_e995)) & self.mask
    }

    /// False only if `key` was never inserted.
    pub fn contains(&self, key: &str) -> bool {
        let (i1, i2, fp) = self.locate(key);
        self.buckets[i1].contains(&fp)
            || self.buckets[i2].contains(&fp)
            || self
                .victim
                .is_some_and(|(i, v)| v == fp && (i == i1 || i == i2))
    }

    /// Adds `key` unless [`Cuckoo::contains`] already says yes. Returns
    /// whether a fingerprint was added; [`Full`] leaves the table unchanged.
    pub fn insert(&mut self, key: &str) -> Result<bool, Full> {
        if self.contains(key) {
            return Ok(false);
        }
        if self.victim.is_some() {
            return Err(Full);
        }
        let (i1, i2, mut fp) = self.locate(key);
        self.len += 1;
        if self.place(i1, fp) || self.place(i2, fp) {
            return Ok(true);
        }
        let mut i = if self.next_random() & 1 == 0 { i1 } else { i2 };
        for _ in 0..MAX_KICKS {
            let slot = (self.next_random() % SLOTS as u64) as usize;
            std::mem::swap(&mut fp, &mut self.buckets[i][slot]);
            i = self.alt(i, fp);
            if self.place(i, fp) {
                return Ok(true);
            }
        }
        self.victim = Some((i, fp));
        Ok(true)
    }

    fn place(&mut self, i: usize, fp: u16) -> bool {
        match self.buckets[i].iter_mut().find(|s| **s == 0) {
            Some(s) => {
                *s = fp;
                true
            }
            None => false,
        }
    }

    /// xorshift64: which bucket and slot a relocation evicts from.
    fn next_random(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        x
    }
}

/// What the filter knows, published to waiting requests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct State {
    /// Bumped whenever the table stops being trustworthy: the change feed
    /// went down, a build started, or an insert found it full.
    generation: u64,
    /// The table holds every key: built since the change feed connected,
    /// and nothing failed to go in since.
    ready: bool,
    /// The newest sync heard back.
    heard: u64,
    /// The newest sync that could not be sent.
    failed: u64,
}

/// Counts for /metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilterStats {
    pub ready: bool,
    pub keys: usize,
    pub bytes: usize,
    pub syncs: u64,
}

/// The filter shared by the resolver, the change listener and the
/// background build and sync tasks.
pub struct CodeFilter {
    table: RwLock<Option<Cuckoo>>,
    state: watch::Sender<State>,
    /// Syncs started; a sync's number is this after it was counted.
    issued: AtomicU64,
    want_sync: Notify,
    want_build: Notify,
    /// Size of the next build when an insert found the table full.
    grow_to: AtomicU64,
    channel: String,
    patience: Duration,
}

impl Default for CodeFilter {
    fn default() -> CodeFilter {
        CodeFilter::new(SYNC_PATIENCE)
    }
}

impl CodeFilter {
    /// An empty filter that answers "don't know" until it is built.
    /// `patience` bounds how long a "no" waits for its sync.
    pub fn new(patience: Duration) -> CodeFilter {
        let mut id = [0u8; 8];
        secure_random(&mut id);
        CodeFilter {
            table: RwLock::new(None),
            state: watch::Sender::new(State::default()),
            issued: AtomicU64::new(0),
            want_sync: Notify::new(),
            want_build: Notify::new(),
            grow_to: AtomicU64::new(0),
            channel: format!("relink_sync_{}", relink_core::hex::encode(&id)),
            patience,
        }
    }

    /// The channel this instance's syncs travel on. The change listener
    /// must listen on it, on the same connection as the link changes.
    pub fn channel(&self) -> &str {
        &self.channel
    }

    pub fn is_ready(&self) -> bool {
        self.state.borrow().ready
    }

    pub fn stats(&self) -> FilterStats {
        let t = self.table.read().unwrap_or_else(|e| e.into_inner());
        FilterStats {
            ready: self.is_ready(),
            keys: t.as_ref().map_or(0, Cuckoo::len),
            bytes: t.as_ref().map_or(0, Cuckoo::bytes),
            syncs: self.issued.load(Ordering::Relaxed),
        }
    }

    /// False only if the table holds every key and `key` is not one of them.
    fn may_contain(&self, key: &str) -> bool {
        let t = self.table.read().unwrap_or_else(|e| e.into_inner());
        t.as_ref().is_none_or(|t| t.contains(key))
    }

    /// Records a key from the change feed (or a local change).
    pub fn insert(&self, key: &str) {
        let mut t = self.table.write().unwrap_or_else(|e| e.into_inner());
        let Some(table) = t.as_mut() else {
            return;
        };
        match table.insert(key) {
            Ok(_) if !table.is_full() => {}
            Ok(_) => self.grow(table.len()),
            Err(Full) => {
                self.grow(table.len());
                // This key is missing: nothing may be answered "no" until
                // the bigger table is built.
                self.state.send_modify(|s| {
                    s.generation += 1;
                    s.ready = false;
                });
            }
        }
    }

    fn grow(&self, len: usize) {
        self.grow_to
            .fetch_max((len as u64).saturating_mul(2), Ordering::AcqRel);
        self.want_build.notify_one();
    }

    /// The change listener connected: build the table again, since
    /// changes may have been missed.
    pub fn feed_up(&self) {
        self.want_build.notify_one();
    }

    /// The change listener lost its connection: until it is back and the
    /// table rebuilt, nothing is answered from the filter.
    pub fn feed_lost(&self) {
        self.state.send_modify(|s| {
            s.generation += 1;
            s.ready = false;
        });
    }

    /// A notification on [`CodeFilter::channel`] arrived.
    pub fn heard(&self, payload: &str) {
        if let Ok(n) = payload.parse::<u64>() {
            self.state.send_if_modified(|s| {
                let newer = n > s.heard;
                s.heard = s.heard.max(n);
                newer
            });
        }
    }

    /// Starts a build sized for `keys`: a fresh, untrusted table that
    /// change notifications already insert into. Returns its generation.
    fn begin_build(&self, keys: usize) -> u64 {
        let keys = keys.max(self.grow_to.swap(0, Ordering::AcqRel) as usize);
        let mut t = self.table.write().unwrap_or_else(|e| e.into_inner());
        *t = Some(Cuckoo::with_capacity(keys));
        let mut generation = 0;
        self.state.send_modify(|s| {
            s.generation += 1;
            s.ready = false;
            generation = s.generation;
        });
        generation
    }

    /// Inserts a page of a build. False if the build is stale or the table
    /// filled up, and should stop.
    fn fill(&self, generation: u64, keys: &[String]) -> bool {
        if self.state.borrow().generation != generation {
            return false;
        }
        for key in keys {
            self.insert(key);
        }
        self.state.borrow().generation == generation
    }

    /// The build of `generation` has read every key. Trusted from now on,
    /// unless something made it stale meanwhile.
    fn finish_build(&self, generation: u64) -> bool {
        self.state.send_if_modified(|s| {
            let current = s.generation == generation;
            if current {
                s.ready = true;
            }
            current
        })
    }

    /// True if `key` is certainly not a link right now: the table does not
    /// have it, and still does not once a sync sent after this call has
    /// come back. False means "look it up".
    pub async fn absent(&self, key: &str) -> bool {
        let start = *self.state.borrow();
        if !start.ready || self.may_contain(key) {
            return false;
        }
        // Any sync numbered above what has been started so far is sent
        // after this point.
        let want = self.issued.load(Ordering::Acquire) + 1;
        self.want_sync.notify_one();
        let mut rx = self.state.subscribe();
        let wait = rx.wait_for(|s| {
            s.generation != start.generation || !s.ready || s.heard >= want || s.failed >= want
        });
        let s = match tokio::time::timeout(self.patience, wait).await {
            Ok(Ok(s)) => *s,
            _ => return false,
        };
        s.generation == start.generation && s.ready && s.heard >= want && !self.may_contain(key)
    }
}

/// Sends a sync: `pg_notify(channel, n)`.
pub trait SyncSender: Send + Sync {
    fn send<'a>(&'a self, channel: &'a str, n: u64) -> BoxFuture<'a, Result<(), DbError>>;
}

impl SyncSender for Db {
    fn send<'a>(&'a self, channel: &'a str, n: u64) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            self.timed(
                sqlx::query("SELECT pg_notify($1, $2)")
                    .bind(channel)
                    .bind(n.to_string())
                    .execute(self.pool()),
            )
            .await
            .map(|_| ())
        })
    }
}

/// Sends syncs while requests want them, one at a time: each covers every
/// request that was waiting when it was sent.
pub async fn run_syncs(
    filter: Arc<CodeFilter>,
    sender: Arc<dyn SyncSender>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = filter.want_sync.notified() => {}
            _ = stopped(&mut stop) => return,
        }
        let n = filter.issued.fetch_add(1, Ordering::AcqRel) + 1;
        if let Err(e) = sender.send(&filter.channel, n).await {
            tracing::debug!(error = %e, "code filter sync failed");
            filter.state.send_modify(|s| s.failed = s.failed.max(n));
        }
    }
}

/// Where a build reads every link key from. Implemented by [`Db`].
pub trait KeySource: Send + Sync {
    /// About how many links there are, to size the table.
    fn estimate(&self) -> BoxFuture<'_, Result<usize, DbError>>;
    /// Up to `limit` links with an ID above `after`, by ID: (ID, key).
    fn page(&self, after: i64, limit: i64) -> BoxFuture<'_, Result<Vec<(i64, String)>, DbError>>;
}

impl KeySource for Db {
    fn estimate(&self) -> BoxFuture<'_, Result<usize, DbError>> {
        Box::pin(async move {
            // The planner's estimate: a count of a large table would take
            // longer than the statement timeout. -1 when never analysed.
            let n: f32 = self
                .timed(
                    sqlx::query_scalar(
                        "SELECT reltuples FROM pg_class WHERE oid = 'links'::regclass",
                    )
                    .fetch_one(self.pool()),
                )
                .await?;
            Ok(n.max(0.0) as usize)
        })
    }

    fn page(&self, after: i64, limit: i64) -> BoxFuture<'_, Result<Vec<(i64, String)>, DbError>> {
        Box::pin(async move {
            let rows: Vec<(i64, Option<i64>, String)> = self
                .timed(
                    sqlx::query_as(
                        "SELECT id, domain_id, code FROM links WHERE id > $1 ORDER BY id LIMIT $2",
                    )
                    .bind(after)
                    .bind(limit)
                    .fetch_all(self.pool()),
                )
                .await?;
            Ok(rows
                .into_iter()
                .map(|(id, domain, code)| (id, link_key(domain, &code)))
                .collect())
        })
    }
}

/// One build: size, read every key in pages, and mark the table ready.
/// Ok(false) if it went stale before it finished.
async fn build(filter: &CodeFilter, source: &dyn KeySource) -> Result<bool, DbError> {
    let estimate = source.estimate().await?;
    let generation = filter.begin_build(estimate);
    let mut after = 0;
    loop {
        let page = source.page(after, PAGE).await?;
        let Some(&(last, _)) = page.last() else {
            break;
        };
        let keys: Vec<String> = page.into_iter().map(|(_, k)| k).collect();
        if !filter.fill(generation, &keys) {
            return Ok(false);
        }
        if (keys.len() as i64) < PAGE {
            break;
        }
        after = last;
    }
    Ok(filter.finish_build(generation))
}

/// Builds the table whenever asked: when the change listener connects and
/// when an insert finds it full. A failed build is retried while the
/// change feed is up.
pub async fn run_builds(
    filter: Arc<CodeFilter>,
    source: Arc<dyn KeySource>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = filter.want_build.notified() => {}
            _ = stopped(&mut stop) => return,
        }
        let started = std::time::Instant::now();
        let result = tokio::select! {
            r = build(&filter, &*source) => r,
            _ = stopped(&mut stop) => return,
        };
        match result {
            Ok(true) => {
                let s = filter.stats();
                tracing::info!(
                    keys = s.keys,
                    bytes = s.bytes,
                    ms = started.elapsed().as_millis() as u64,
                    "code filter built"
                );
            }
            // Something asked for another build meanwhile; it is queued.
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(error = %e, "code filter build failed; retrying");
                tokio::select! {
                    _ = tokio::time::sleep(REBUILD_RETRY) => {}
                    _ = stopped(&mut stop) => return,
                }
                filter.want_build.notify_one();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    fn keys(prefix: &str, n: usize) -> Vec<String> {
        (0..n).map(|i| format!("{prefix}{i}")).collect()
    }

    #[test]
    fn inserted_keys_are_always_found() {
        let mut t = Cuckoo::with_capacity(50_000);
        for k in keys("code", 50_000) {
            assert!(t.insert(&k).is_ok());
        }
        assert!(!t.is_full());
        assert!(keys("code", 50_000).iter().all(|k| t.contains(k)));
        // Deduplicated: inserting again adds nothing.
        let before = t.len();
        assert_eq!(t.insert("code7"), Ok(false));
        assert_eq!(t.len(), before);
        assert!(before <= 50_000 && before > 49_990, "{before}");
    }

    #[test]
    fn false_positives_are_rare() {
        let mut t = Cuckoo::with_capacity(100_000);
        for k in keys("real", 100_000) {
            t.insert(&k).unwrap();
        }
        let fp = keys("madeup", 200_000)
            .iter()
            .filter(|k| t.contains(k))
            .count();
        // 2 buckets x 4 slots / 65,535 fingerprints at about 76% load: ~0.01%.
        assert!(fp < 60, "{fp} false positives in 200,000");
    }

    #[test]
    fn sizing_and_memory() {
        let t = Cuckoo::with_capacity(0);
        assert_eq!(t.slots(), MIN_BUCKETS * SLOTS);
        assert_eq!(t.bytes(), MIN_BUCKETS * 8);
        assert!(t.is_empty());
        let t = Cuckoo::with_capacity(1_000_000);
        assert!(t.slots() as f64 * BUILD_LOAD >= 1_000_000.0);
        // 2^19 buckets: 4 MiB for a million links.
        assert_eq!(t.bytes(), 4 << 20);
    }

    #[test]
    fn a_full_table_keeps_what_it_has_and_refuses_more() {
        let mut t = Cuckoo::with_capacity(0);
        let all = keys("k", t.slots() * 2);
        let mut inserted = Vec::new();
        let mut refused = None;
        for k in &all {
            match t.insert(k) {
                Ok(_) => inserted.push(k.clone()),
                Err(Full) => {
                    refused = Some(k.clone());
                    break;
                }
            }
        }
        let refused = refused.expect("the table filled up");
        assert!(t.is_full());
        // Well past 90% before the first failure.
        assert!(t.len() as f64 > t.slots() as f64 * 0.9, "{}", t.len());
        // Nothing that went in was lost, the victim included.
        assert!(inserted.iter().all(|k| t.contains(k)));
        let len = t.len();
        assert_eq!(
            t.insert(&refused),
            if t.contains(&refused) {
                Ok(false)
            } else {
                Err(Full)
            }
        );
        assert_eq!(t.len(), len);
    }

    #[test]
    fn alt_is_an_involution() {
        let t = Cuckoo::with_capacity(0);
        for i in [0, 1, 17, MIN_BUCKETS - 1] {
            for fp in [1u16, 2, 0x8000, u16::MAX] {
                assert_eq!(t.alt(t.alt(i, fp), fp), i);
            }
        }
    }

    /// Keys in memory, with a hook run before each page is returned.
    #[derive(Default)]
    struct Keys {
        rows: Mutex<Vec<String>>,
        estimate: usize,
        fail: AtomicUsize,
        pages: AtomicUsize,
        before_page: Mutex<Option<Box<dyn Fn() + Send>>>,
    }

    impl KeySource for Keys {
        fn estimate(&self) -> BoxFuture<'_, Result<usize, DbError>> {
            Box::pin(async move { Ok(self.estimate) })
        }
        fn page(
            &self,
            after: i64,
            limit: i64,
        ) -> BoxFuture<'_, Result<Vec<(i64, String)>, DbError>> {
            Box::pin(async move {
                if self.fail.load(Ordering::SeqCst) > 0 {
                    self.fail.fetch_sub(1, Ordering::SeqCst);
                    return Err(DbError::Unavailable("down".into()));
                }
                self.pages.fetch_add(1, Ordering::SeqCst);
                if let Some(f) = &*self.before_page.lock().unwrap() {
                    f();
                }
                let rows = self.rows.lock().unwrap();
                Ok(rows
                    .iter()
                    .enumerate()
                    .map(|(i, k)| (i as i64 + 1, k.clone()))
                    .filter(|(id, _)| *id > after)
                    .take(limit as usize)
                    .collect())
            })
        }
    }

    /// Hands each sync to the filter as the listener would, after a delay,
    /// or fails it.
    struct Loopback {
        filter: Arc<CodeFilter>,
        delay: Duration,
        sent: AtomicU64,
        fail: std::sync::atomic::AtomicBool,
        /// Run before the sync comes back: what commits ahead of it.
        before: Mutex<Option<Box<dyn Fn() + Send>>>,
    }

    impl SyncSender for Loopback {
        fn send<'a>(&'a self, _: &'a str, n: u64) -> BoxFuture<'a, Result<(), DbError>> {
            Box::pin(async move {
                self.sent.fetch_add(1, Ordering::SeqCst);
                if self.fail.load(Ordering::SeqCst) {
                    return Err(DbError::Unavailable("down".into()));
                }
                tokio::time::sleep(self.delay).await;
                if let Some(f) = &*self.before.lock().unwrap() {
                    f();
                }
                self.filter.heard(&n.to_string());
                Ok(())
            })
        }
    }

    struct Rig {
        filter: Arc<CodeFilter>,
        keys: Arc<Keys>,
        sync: Arc<Loopback>,
        _stop: watch::Sender<bool>,
    }

    fn rig(rows: Vec<String>, estimate: usize) -> Rig {
        rig_with(rows, estimate, Duration::from_millis(2))
    }

    fn rig_with(rows: Vec<String>, estimate: usize, delay: Duration) -> Rig {
        let filter = Arc::new(CodeFilter::new(Duration::from_millis(200)));
        let keys = Arc::new(Keys {
            rows: Mutex::new(rows),
            estimate,
            ..Keys::default()
        });
        let sync = Arc::new(Loopback {
            filter: filter.clone(),
            delay,
            sent: AtomicU64::new(0),
            fail: Default::default(),
            before: Mutex::new(None),
        });
        let (stop, rx) = watch::channel(false);
        tokio::spawn(run_builds(filter.clone(), keys.clone(), rx.clone()));
        tokio::spawn(run_syncs(filter.clone(), sync.clone(), rx));
        Rig {
            filter,
            keys,
            sync,
            _stop: stop,
        }
    }

    async fn until_ready(f: &CodeFilter) {
        for _ in 0..500 {
            if f.is_ready() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("the filter never became ready");
    }

    #[tokio::test]
    async fn nothing_is_absent_until_built() {
        let r = rig(keys("c", 10), 10);
        assert!(!r.filter.absent("nope").await);
        assert_eq!(r.sync.sent.load(Ordering::SeqCst), 0);
        r.filter.feed_up();
        until_ready(&r.filter).await;
        assert!(r.filter.absent("nope").await);
        assert!(!r.filter.absent("c3").await);
        assert_eq!(r.filter.stats().keys, 10);
        assert!(r.filter.stats().ready);
    }

    #[tokio::test]
    async fn builds_read_every_page() {
        let n = PAGE as usize * 2 + 5;
        let r = rig(keys("c", n), 0);
        r.filter.feed_up();
        until_ready(&r.filter).await;
        let s = r.filter.stats();
        assert!(s.keys > n - 10 && s.keys <= n);
        // The estimate said 0: the first build filled its table, and the
        // next started over twice as big, until one held every page.
        assert!(s.bytes > MIN_BUCKETS * 8);
        let pages = r.keys.pages.load(Ordering::SeqCst);
        assert!(pages > 3, "{pages}");
        assert!(s.syncs == 0);
        assert!(!r.filter.absent(&format!("c{}", n - 1)).await);
        assert!(r.filter.absent("zz").await);
    }

    #[tokio::test]
    async fn a_code_created_elsewhere_is_seen_through_the_sync() {
        let r = rig(keys("c", 10), 10);
        r.filter.feed_up();
        until_ready(&r.filter).await;
        // "fresh" commits on another instance; its notification is
        // delivered just before this instance's sync comes back.
        let f = r.filter.clone();
        *r.sync.before.lock().unwrap() = Some(Box::new(move || f.insert("fresh")));
        assert!(!r.filter.absent("fresh").await);
        assert!(r.filter.absent("other").await);
    }

    #[tokio::test]
    async fn one_sync_answers_a_flood() {
        let r = rig(keys("c", 100), 100);
        r.filter.feed_up();
        until_ready(&r.filter).await;
        let answers = futures_util::future::join_all((0..10_000).map(|i| {
            let f = r.filter.clone();
            async move { f.absent(&format!("madeup{i}")).await }
        }))
        .await;
        let absent = answers.iter().filter(|a| **a).count();
        // The rest are false positives, which are looked up.
        assert!(absent > 9_980, "{absent}");
        let syncs = r.sync.sent.load(Ordering::SeqCst);
        assert!(syncs <= 3, "{syncs} syncs for 10,000 made-up codes");
    }

    #[tokio::test]
    async fn failed_or_lost_syncs_mean_look_it_up() {
        let r = rig(keys("c", 10), 10);
        r.filter.feed_up();
        until_ready(&r.filter).await;
        r.sync.fail.store(true, Ordering::SeqCst);
        assert!(!r.filter.absent("nope").await);
        r.sync.fail.store(false, Ordering::SeqCst);
        assert!(r.filter.absent("nope").await);

        // A sync that never comes back: patience runs out.
        let f = Arc::new(CodeFilter::new(Duration::from_millis(30)));
        *f.table.write().unwrap() = Some(Cuckoo::with_capacity(0));
        let g = f.state.borrow().generation;
        assert!(f.finish_build(g));
        let started = std::time::Instant::now();
        let waiting = {
            let f = f.clone();
            tokio::spawn(async move { f.absent("nope").await })
        };
        assert!(!waiting.await.unwrap());
        assert!(started.elapsed() >= Duration::from_millis(30));
    }

    #[tokio::test]
    async fn losing_the_feed_stops_answers_until_rebuilt() {
        let r = rig_with(keys("c", 10), 10, Duration::from_millis(50));
        r.filter.feed_up();
        until_ready(&r.filter).await;
        // The feed drops while a request waits for its sync.
        let waiting = {
            let f = r.filter.clone();
            tokio::spawn(async move { f.absent("nope").await })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        r.filter.feed_lost();
        assert!(!waiting.await.unwrap());
        assert!(!r.filter.is_ready());
        assert!(!r.filter.absent("nope").await);
        r.filter.feed_up();
        until_ready(&r.filter).await;
        assert!(r.filter.absent("nope").await);
    }

    #[tokio::test]
    async fn changes_during_a_build_are_kept_and_failed_builds_retry() {
        let r = rig(keys("c", 10), 10);
        // A link is created while the first page is being read, and the
        // first read fails.
        r.keys.fail.store(1, Ordering::SeqCst);
        let f = r.filter.clone();
        *r.keys.before_page.lock().unwrap() = Some(Box::new(move || f.insert("during")));
        r.filter.feed_up();
        until_ready(&r.filter).await;
        assert!(!r.filter.absent("during").await);
        assert!(!r.filter.absent("c9").await);
        assert!(r.filter.absent("never").await);
    }

    #[tokio::test]
    async fn a_full_table_is_rebuilt_twice_as_big() {
        let r = rig(Vec::new(), 0);
        r.filter.feed_up();
        until_ready(&r.filter).await;
        let first = r.filter.stats().bytes;
        // New links arrive from the feed faster than the table can hold
        // them; each also lands in the database the rebuild reads.
        let fresh = keys("new", MIN_BUCKETS * SLOTS * 2);
        for k in &fresh {
            r.keys.rows.lock().unwrap().push(k.clone());
            r.filter.insert(k);
        }
        until_ready(&r.filter).await;
        let s = r.filter.stats();
        assert!(s.bytes >= first * 2, "{} -> {}", first, s.bytes);
        assert!(fresh.iter().all(|k| r.filter.may_contain(k)));
        assert!(r.filter.absent("unknown").await);
    }

    #[tokio::test]
    async fn stale_syncs_and_junk_are_ignored() {
        let f = CodeFilter::default();
        assert!(f.channel().starts_with("relink_sync_"));
        assert_eq!(f.channel().len(), "relink_sync_".len() + 16);
        f.heard("5");
        f.heard("3");
        f.heard("junk");
        assert_eq!(f.state.borrow().heard, 5);
        // Inserting before any build is a no-op.
        f.insert("x");
        assert_eq!(f.stats(), FilterStats::default());
        assert!(!f.absent("x").await);
    }
}
