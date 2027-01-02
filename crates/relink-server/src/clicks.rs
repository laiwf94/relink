//! Click analytics off the redirect path.
//!
//! A redirect hands its click to a bounded channel with `try_send` and moves
//! on; if the channel is full the click is counted as dropped rather than
//! making the visitor wait. One flusher task aggregates clicks in memory by
//! (link, hour, country, device, referrer), keeps the raw events, and writes
//! them as batches of at most [`FLUSH_CHUNK`] rows of each kind.
//!
//! One batch feeds every rollup at once, in one transaction: the daily and
//! hourly counts, the quota meter, the visitor hashes, the hourly and daily
//! visitor sketches and the raw events (docs/DESIGN.md, "Rollups"). Each
//! batch carries a random key that the transaction records first. A batch
//! that failed is kept whole and retried with the same key, so when only the
//! acknowledgement of a commit was lost the retry finds its key and writes
//! nothing: replaying a batch never counts its clicks twice.
//!
//! When the database is down the aggregated rows stay in memory (bounded by
//! `max_backlog`) and are retried with exponential backoff, so a short outage
//! loses no clicks and a long one loses only what exceeds the bound, counted
//! in a metric. Raw events take one entry per click, so they have their own
//! bound, `max_events`; past it a click still reaches every rollup and only
//! its raw event is dropped.
//!
//! Clicks whose User-Agent names an automated client
//! (`relink_core::classify::bot_kind`) are counted under the device class
//! `bot`, flagged in their raw event, and never counted as visitors.
//!
//! Every click that is not a bot's also feeds [`RateTracker`], which scores
//! each link's clicks per minute against the link's own baseline and flags
//! bursts and visitors that click again and again (click fraud). Flagged
//! minutes are merged per link and hour and written with the batch to
//! `click_anomalies`, where the analytics API reports them
//! (docs/DESIGN.md, "Click anomalies").
//!
//! Client addresses never reach the database. A redirect computes a 16-byte
//! SHA-256 fingerprint of (address, User-Agent) that only lives in memory; the
//! flusher turns it into HMAC(daily salt, link, fingerprint). Salts are random,
//! one per UTC day, and deleted after two days (the scheme used by Plausible
//! Analytics), after which a stored hash cannot be linked to an address.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tokio::sync::{mpsc, watch};

use crate::classify::Device;
use crate::metrics::{DbOp, DropReason, Metrics};
use crate::store::{AnomalyRow, Applied, ClickRow, Db, DbError, FlushBatch, HourRow, StoredEvent};
use crate::util::{BoxFuture, now_ms, utc_day};
use relink_core::hll::Hll;

/// Milliseconds in an hour and in a minute.
const HOUR_MS: i64 = 3_600_000;
const MINUTE_MS: i64 = 60_000;

/// One click, as queued by the redirect path.
#[derive(Clone, Debug)]
pub struct ClickEvent {
    pub link_id: i64,
    /// When the click happened, in milliseconds since the Unix epoch.
    pub at_ms: i64,
    pub country: [u8; 2],
    pub device: Device,
    pub referrer: Option<Box<str>>,
    /// In-memory only; see the module documentation.
    pub fingerprint: [u8; 16],
    /// For a new visitor a split assigned to a destination: the link's
    /// destinations version and the destination's index. Counted per
    /// destination in `split_visitors`, which is what an optimised split
    /// learns from (docs/DESIGN.md, "Optimising a split for conversions").
    pub arm: Option<(i32, u8)>,
}

impl ClickEvent {
    /// UTC days since the Unix epoch.
    pub fn day(&self) -> i32 {
        utc_day(self.at_ms)
    }

    /// UTC hours since the Unix epoch.
    pub fn hour(&self) -> i32 {
        self.at_ms.div_euclid(HOUR_MS) as i32
    }
}

pub use relink_core::visitor::fingerprint;

/// The stored visitor hash for one link and day.
pub fn visitor_hash(salt: &[u8; 32], link_id: i64, fingerprint: &[u8; 16]) -> [u8; 16] {
    let mut mac = Hmac::<Sha256>::new_from_slice(salt).expect("HMAC accepts any key length");
    mac.update(&link_id.to_be_bytes());
    mac.update(fingerprint);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag[..16]);
    out
}

/// The hash a visitor sketch is fed for one day: HMAC(daily salt,
/// fingerprint), the same for every link, so sketches of different links
/// merge into the visitors of all of them. Its input is 19 bytes against the
/// 24 of [`visitor_hash`], so the two can never be computed from the same
/// message.
pub fn sketch_hash(salt: &[u8; 32], fingerprint: &[u8; 16]) -> u64 {
    let mut mac = Hmac::<Sha256>::new_from_slice(salt).expect("HMAC accepts any key length");
    mac.update(b"hll");
    mac.update(fingerprint);
    let tag = mac.finalize().into_bytes();
    u64::from_be_bytes(tag[..8].try_into().expect("8 bytes"))
}

/// The sending side, held by the redirect path.
#[derive(Clone)]
pub struct ClickQueue {
    tx: mpsc::Sender<ClickEvent>,
    capacity: usize,
    metrics: Arc<Metrics>,
}

impl ClickQueue {
    pub fn new(capacity: usize, metrics: Arc<Metrics>) -> (ClickQueue, mpsc::Receiver<ClickEvent>) {
        let (tx, rx) = mpsc::channel(capacity);
        (
            ClickQueue {
                tx,
                capacity,
                metrics,
            },
            rx,
        )
    }

    /// Queues a click without waiting. Never blocks the caller.
    pub fn record(&self, event: ClickEvent) {
        match self.tx.try_send(event) {
            Ok(()) => self.metrics.clicks_enqueued.inc(),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.metrics.dropped(DropReason::QueueFull, 1)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.metrics.dropped(DropReason::Closed, 1)
            }
        }
    }

    /// Clicks waiting in the channel.
    pub fn depth(&self) -> usize {
        self.capacity - self.tx.capacity()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }
}

/// Where flushed clicks go. Implemented by [`Db`]; tests use a fake.
pub trait ClickSink: Send + Sync {
    /// The salt for `day`, or `None` if that day's salt has been destroyed.
    fn salt(&self, day: i32) -> BoxFuture<'_, Result<Option<[u8; 32]>, DbError>>;
    /// Writes one batch atomically; see [`Db::write_batch`].
    fn write<'a>(&'a self, batch: &'a FlushBatch) -> BoxFuture<'a, Result<Applied, DbError>>;
}

impl ClickSink for Db {
    fn salt(&self, day: i32) -> BoxFuture<'_, Result<Option<[u8; 32]>, DbError>> {
        Box::pin(self.salt_for_day(day, utc_day(now_ms())))
    }
    fn write<'a>(&'a self, batch: &'a FlushBatch) -> BoxFuture<'a, Result<Applied, DbError>> {
        Box::pin(self.write_batch(batch))
    }
}

/// Attempts before a batch the database keeps refusing is dropped.
pub const MAX_REJECTIONS: u32 = 3;

/// Most rows of each kind (counts, visitors, events) written per
/// transaction.
pub const FLUSH_CHUNK: usize = 5_000;

/// Flusher settings.
#[derive(Clone, Copy, Debug)]
pub struct FlushConfig {
    /// Longest time a click waits in memory before a flush is attempted.
    pub interval: Duration,
    /// Clicks that trigger an early flush.
    pub batch: usize,
    /// Most aggregated rows (counts plus visitor fingerprints) held while the
    /// database is unavailable.
    pub max_backlog: usize,
    /// Most raw events held while the database is unavailable.
    pub max_events: usize,
    /// Longest wait between retries after failed flushes.
    pub max_backoff: Duration,
    /// Click-fraud scoring.
    pub anomaly: AnomalyConfig,
}

#[derive(Default)]
struct Pending {
    counts: HashMap<HourRow, i64>,
    /// (link, hour, fingerprint).
    visitors: HashSet<(i64, i32, [u8; 16])>,
    events: Vec<ClickEvent>,
    /// Flagged minutes merged by (link, hour).
    anomalies: HashMap<(i64, i32), AnomalyRow>,
    /// New visitors a split assigned, by (link, destinations version,
    /// destination index).
    arms: HashMap<(i64, i32, u8), i64>,
    /// Clicks counted in `counts`.
    clicks: u64,
}

impl Pending {
    fn size(&self) -> usize {
        self.counts.len() + self.visitors.len() + self.anomalies.len() + self.arms.len()
    }

    fn is_empty(&self) -> bool {
        self.counts.is_empty()
            && self.visitors.is_empty()
            && self.events.is_empty()
            && self.anomalies.is_empty()
            && self.arms.is_empty()
    }
}

/// Settings of click-fraud scoring ([`RateTracker`]).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AnomalyConfig {
    /// The score (see [`surprise`]) at which a minute's rate is flagged.
    pub threshold: f64,
    /// Fewest clicks in one minute that can be flagged for their rate, and
    /// fewest clicks of one visitor in one minute flagged as repeats.
    pub min_clicks: u32,
    /// Most links scored at once; 0 turns scoring off.
    pub max_links: usize,
}

impl Default for AnomalyConfig {
    fn default() -> AnomalyConfig {
        AnomalyConfig {
            threshold: DEFAULT_ANOMALY_SCORE,
            min_clicks: DEFAULT_ANOMALY_MIN_CLICKS,
            max_links: DEFAULT_ANOMALY_LINKS,
        }
    }
}

/// Defaults of `RELINK_CLICK_ANOMALY_SCORE`, `_MIN_CLICKS` and `_LINKS`.
pub const DEFAULT_ANOMALY_SCORE: f64 = 6.0;
pub const DEFAULT_ANOMALY_MIN_CLICKS: u32 = 20;
pub const DEFAULT_ANOMALY_LINKS: usize = 50_000;

/// Weight of the newest minute in a link's baseline once it has an hour of
/// history: a time constant of an hour.
const ALPHA: f64 = 1.0 / 60.0;
/// Minutes of history a link needs before its rate can be flagged. A new
/// process knows nothing of a link, and a link steady at 500 clicks a
/// minute must not be flagged by every restart.
pub const WARMUP_MINUTES: u32 = 15;
/// The expected clicks of a minute are never taken below this.
const MIN_EXPECTED: f64 = 1.0;
/// Bound of the dispersion (variance over mean) a baseline may claim.
const MAX_DISPERSION: f64 = 25.0;
/// Scores are capped here: beyond, the bound says nothing more.
pub const MAX_SCORE: f64 = 99.0;
/// A link whose baseline has decayed below this many clicks a minute, with
/// no click in its open minute, is forgotten.
const FORGET_BELOW: f64 = 0.01;
/// Heavy-hitter counters per link (Misra–Gries).
const HEAVY: usize = 4;

/// How surprising `clicks` in one minute are against a baseline of
/// `expected` clicks with dispersion `dispersion` (variance over mean, at
/// least 1): `-log10` of the Chernoff bound on the upper tail of a Poisson
/// count scaled by the dispersion (a quasi-Poisson model),
///
/// `(k ln(k/λ) − k + λ) / (d ln 10)`,
///
/// so a score of 6 means "fewer than one minute in a million would see as
/// many clicks if the baseline held". 0 when `clicks <= expected`, capped
/// at [`MAX_SCORE`].
pub fn surprise(clicks: f64, expected: f64, dispersion: f64) -> f64 {
    if clicks <= expected || expected <= 0.0 {
        return 0.0;
    }
    let nats = clicks * (clicks / expected).ln() - clicks + expected;
    (nats / dispersion.max(1.0) / std::f64::consts::LN_10).min(MAX_SCORE)
}

/// One minute of a link flagged by [`RateTracker`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Flag {
    pub link_id: i64,
    /// Minutes since the Unix epoch.
    pub minute: i64,
    pub clicks: u32,
    /// Clicks the baseline expected in the minute.
    pub expected: f64,
    /// [`surprise`] of the minute.
    pub score: f64,
    /// Flagged for its rate.
    pub rate: bool,
    /// Flagged because one visitor made at least `min_clicks` of them.
    pub repeat: bool,
    /// Clicks of the minute's busiest visitor (a lower bound).
    pub top_visitor: u32,
}

/// What one link's clicks have looked like, in 64 bytes.
#[derive(Clone, Debug)]
struct LinkRate {
    /// The open minute, whose clicks are still being counted.
    minute: i64,
    clicks: u32,
    /// Closed minutes seen, saturating.
    minutes: u32,
    /// Exponentially weighted mean and variance of clicks per closed
    /// minute, idle minutes included.
    mean: f32,
    var: f32,
    /// Misra–Gries counters of the open minute's visitors, by the first
    /// four bytes of their fingerprint: any visitor with more than a fifth
    /// of the minute's clicks is held, and every count is a lower bound.
    heavy: [(u32, u32); HEAVY],
}

impl LinkRate {
    fn new(minute: i64) -> LinkRate {
        LinkRate {
            minute,
            clicks: 0,
            minutes: 0,
            mean: 0.0,
            var: 0.0,
            heavy: [(0, 0); HEAVY],
        }
    }

    fn count(&mut self, fingerprint: &[u8; 16]) {
        self.clicks = self.clicks.saturating_add(1);
        let key = u32::from_be_bytes(fingerprint[..4].try_into().expect("4 bytes"));
        if let Some(slot) = self.heavy.iter_mut().find(|s| s.1 > 0 && s.0 == key) {
            slot.1 += 1;
        } else if let Some(slot) = self.heavy.iter_mut().find(|s| s.1 == 0) {
            *slot = (key, 1);
        } else {
            for slot in &mut self.heavy {
                slot.1 -= 1;
            }
        }
    }

    /// Adds one closed minute of `x` clicks to the baseline: an exact mean
    /// and variance over the first `1/ALPHA` minutes, then exponentially
    /// weighted.
    fn learn(&mut self, x: f64) {
        let a = (1.0 / (f64::from(self.minutes) + 1.0)).max(ALPHA);
        let (mean, var) = (f64::from(self.mean), f64::from(self.var));
        let diff = x - mean;
        self.mean = (mean + a * diff) as f32;
        self.var = ((1.0 - a) * (var + a * diff * diff)) as f32;
        self.minutes = self.minutes.saturating_add(1);
    }

    /// Adds `n` idle minutes: one at a time while the weight still
    /// changes, then in closed form, since `n` zeros take the mean `m` to
    /// `m q^n` and the variance `v` to `q^n (v + m² (1 − q^n))` with
    /// `q = 1 − ALPHA`.
    fn idle(&mut self, mut n: i64) {
        while n > 0 && f64::from(self.minutes) + 1.0 < 1.0 / ALPHA {
            self.learn(0.0);
            n -= 1;
        }
        if n <= 0 {
            return;
        }
        let q = (1.0 - ALPHA).powf(n.min(1 << 20) as f64);
        let (m, v) = (f64::from(self.mean), f64::from(self.var));
        self.mean = (m * q) as f32;
        self.var = (q * (v + m * m * (1.0 - q))) as f32;
        self.minutes = self
            .minutes
            .saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
    }

    /// Closes the open minute: scores it, learns it and opens the next.
    fn close(&mut self, link_id: i64, cfg: &AnomalyConfig) -> Option<Flag> {
        let k = f64::from(self.clicks);
        let (mean, var) = (f64::from(self.mean), f64::from(self.var));
        let expected = mean.max(MIN_EXPECTED);
        let dispersion = if mean > 0.0 {
            (var / mean).clamp(1.0, MAX_DISPERSION)
        } else {
            1.0
        };
        let score = surprise(k, expected, dispersion);
        let warm = self.minutes >= WARMUP_MINUTES;
        let rate = warm && self.clicks >= cfg.min_clicks && score >= cfg.threshold;
        let top_visitor = self.heavy.iter().map(|s| s.1).max().unwrap_or(0);
        let repeat = top_visitor >= cfg.min_clicks;
        // A flagged minute teaches the baseline only what it could have
        // expected, so one burst does not hide the next for an hour; a
        // lasting rise still lifts it, by up to four deviations a minute.
        let x = if warm && (rate || repeat) {
            k.min(mean + 4.0 * var.max(mean).max(1.0).sqrt())
        } else {
            k
        };
        let flag = (rate || repeat).then_some(Flag {
            link_id,
            minute: self.minute,
            clicks: self.clicks,
            expected,
            score,
            rate,
            repeat,
            top_visitor,
        });
        self.learn(x);
        self.minute += 1;
        self.clicks = 0;
        self.heavy = [(0, 0); HEAVY];
        flag
    }

    /// The baseline `minutes_ahead` idle minutes from now.
    fn decayed_mean(&self, minutes_ahead: i64) -> f64 {
        f64::from(self.mean) * (1.0 - ALPHA).powf(minutes_ahead.clamp(0, 1 << 20) as f64)
    }
}

/// Per-link click-rate anomaly scores (click-fraud detection), fed by the
/// flusher with every click that is not a bot's.
///
/// Each link keeps a baseline of its clicks per minute: the exponentially
/// weighted mean and variance over about the last hour, idle minutes
/// included. When a minute closes it is scored with [`surprise`] against
/// that baseline and flagged when, after [`WARMUP_MINUTES`] of history, it
/// has at least `min_clicks` clicks and a score of at least `threshold`
/// (`rate`). Independently, a minute in which one visitor fingerprint made
/// at least `min_clicks` clicks is flagged at once (`repeat`). A flagged
/// minute adds at most four deviations above the baseline to it, so a
/// burst cannot hide the next one.
///
/// State is 64 bytes per link and bounded by `max_links`; links whose
/// baseline has decayed to nothing are forgotten. Each instance scores the
/// clicks it sees: with several instances behind a balancer, each sees its
/// share of every link, and a burst is flagged by those that see it.
pub struct RateTracker {
    cfg: AnomalyConfig,
    links: HashMap<i64, LinkRate>,
    /// The minute up to which every link was last closed.
    swept: i64,
    /// Clicks of links not scored because `max_links` were already held.
    pub untracked: u64,
}

impl RateTracker {
    pub fn new(cfg: AnomalyConfig) -> RateTracker {
        RateTracker {
            cfg,
            links: HashMap::new(),
            swept: i64::MIN,
            untracked: 0,
        }
    }

    /// Links held.
    pub fn len(&self) -> usize {
        self.links.len()
    }

    pub fn is_empty(&self) -> bool {
        self.links.is_empty()
    }

    /// Counts one click at `minute`. A click is never put in a minute later
    /// than `now` (an edge batch dated ahead) or earlier than its link's
    /// open minute (a late click counts in the minute it arrived in).
    /// Returns the flag of the minute this click closed, if any.
    pub fn observe(
        &mut self,
        link_id: i64,
        minute: i64,
        fingerprint: &[u8; 16],
        now: i64,
    ) -> Option<Flag> {
        if self.cfg.max_links == 0 {
            return None;
        }
        let minute = minute.min(now);
        let full = self.links.len() >= self.cfg.max_links;
        let state = match self.links.entry(link_id) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(_) if full => {
                self.untracked += 1;
                return None;
            }
            std::collections::hash_map::Entry::Vacant(e) => e.insert(LinkRate::new(minute)),
        };
        let mut flag = None;
        if minute > state.minute {
            flag = state.close(link_id, &self.cfg);
            state.idle(minute - state.minute);
            state.minute = minute;
        }
        state.count(fingerprint);
        flag
    }

    /// Closes every minute before `now` and forgets links that have gone
    /// quiet. Does nothing more than once per minute.
    pub fn sweep(&mut self, now: i64) -> Vec<Flag> {
        if now <= self.swept {
            return Vec::new();
        }
        self.swept = now;
        let cfg = self.cfg;
        let mut flags = Vec::new();
        self.links.retain(|&link_id, s| {
            if s.minute < now && s.clicks > 0 {
                flags.extend(s.close(link_id, &cfg));
            }
            s.clicks > 0 || s.decayed_mean(now - s.minute) >= FORGET_BELOW
        });
        flags
    }
}

/// Aggregates queued clicks and writes them to the sink.
pub struct Flusher {
    sink: Arc<dyn ClickSink>,
    metrics: Arc<Metrics>,
    cfg: FlushConfig,
    pending: Pending,
    /// A batch that failed, retried whole with the same key before anything
    /// else is written.
    retry: Option<FlushBatch>,
    salts: HashMap<i32, [u8; 32]>,
    backoff: Duration,
    next_attempt: Instant,
    /// Consecutive non-transient failures of the current batch.
    rejections: u32,
    rates: RateTracker,
}

impl Flusher {
    pub fn new(sink: Arc<dyn ClickSink>, metrics: Arc<Metrics>, cfg: FlushConfig) -> Flusher {
        Flusher {
            sink,
            metrics,
            cfg,
            pending: Pending::default(),
            retry: None,
            salts: HashMap::new(),
            backoff: Duration::ZERO,
            next_attempt: Instant::now(),
            rejections: 0,
            rates: RateTracker::new(cfg.anomaly),
        }
    }

    /// Aggregated rows waiting to be written, including a batch waiting to
    /// be retried.
    pub fn backlog(&self) -> usize {
        self.pending.size() + self.retry.as_ref().map_or(0, FlushBatch::size)
    }

    /// Raw events waiting to be written.
    pub fn event_backlog(&self) -> usize {
        self.pending.events.len() + self.retry.as_ref().map_or(0, |b| b.events.len())
    }

    /// Clicks waiting to be written.
    fn clicks_pending(&self) -> u64 {
        self.pending.clicks + self.retry.as_ref().map_or(0, |b| b.clicks() as u64)
    }

    fn publish_backlog(&self) {
        self.metrics
            .backlog
            .store(self.backlog() as u64, std::sync::atomic::Ordering::Relaxed);
        self.metrics.anomaly_links.store(
            self.rates.len() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Links whose click rate is being scored.
    pub fn scored_links(&self) -> usize {
        self.rates.len()
    }

    /// Adds a flagged minute to the pending rows of its link and hour.
    fn flagged(&mut self, f: Flag) {
        if f.rate {
            self.metrics.anomalies_rate.inc();
        }
        if f.repeat {
            self.metrics.anomalies_repeat.inc();
        }
        let hour = f.minute.div_euclid(60) as i32;
        let key = (f.link_id, hour);
        if !self.pending.anomalies.contains_key(&key) && self.backlog() + 1 > self.cfg.max_backlog {
            tracing::warn!(
                link_id = f.link_id,
                "click backlog full; anomaly not recorded"
            );
            return;
        }
        self.pending
            .anomalies
            .entry(key)
            .or_insert_with(|| AnomalyRow::empty(f.link_id, hour))
            .add(&f);
    }

    /// Closes the click-rate minutes that have ended.
    fn sweep_rates(&mut self) {
        for f in self.rates.sweep(now_ms().div_euclid(MINUTE_MS)) {
            self.flagged(f);
        }
    }

    /// Adds one click to the pending aggregates, or counts it as dropped if
    /// the backlog is full. [`Flusher::run`] calls this for every queued click.
    pub fn absorb(&mut self, ev: ClickEvent) {
        // An hourly row, a visitor and, for a new visitor of a split, an
        // arm count.
        let rows = 2 + usize::from(ev.arm.is_some());
        if self.backlog() + rows > self.cfg.max_backlog {
            self.metrics.dropped(DropReason::Backlog, 1);
            return;
        }
        let row = HourRow {
            link_id: ev.link_id,
            hour: ev.hour(),
            country: ev.country,
            device: ev.device.as_str(),
            referrer: ev.referrer.clone(),
        };
        *self.pending.counts.entry(row).or_insert(0) += 1;
        // A bot is counted as a click of device class "bot", never as a
        // visitor: sketches have no device dimension to leave it out by.
        if ev.device != Device::Bot {
            self.pending
                .visitors
                .insert((ev.link_id, ev.hour(), ev.fingerprint));
            let untracked = self.rates.untracked;
            let flag = self.rates.observe(
                ev.link_id,
                ev.at_ms.div_euclid(MINUTE_MS),
                &ev.fingerprint,
                now_ms().div_euclid(MINUTE_MS),
            );
            if self.rates.untracked != untracked {
                self.metrics.anomaly_untracked.inc();
            }
            if let Some(f) = flag {
                self.flagged(f);
            }
            // A bot never converts, so it would only dilute the arm it
            // was sent to.
            if let Some((version, index)) = ev.arm {
                *self
                    .pending
                    .arms
                    .entry((ev.link_id, version, index))
                    .or_insert(0) += 1;
            }
        }
        self.pending.clicks += 1;
        if self.event_backlog() < self.cfg.max_events {
            self.pending.events.push(ev);
        } else {
            self.metrics.events_dropped.inc();
        }
    }

    /// Tries to write everything pending, in batches of at most
    /// [`FLUSH_CHUNK`] rows of each kind so that each transaction stays well
    /// inside the query timeout even after a long outage. Batches that were
    /// written are forgotten; a failed one is kept whole for the next
    /// attempt. Returns true when nothing is left.
    pub async fn flush(&mut self) -> bool {
        self.sweep_rates();
        if let Some(batch) = self.retry.take()
            && !self.send(batch).await
        {
            return false;
        }
        if self.pending.is_empty() {
            return self.finished();
        }
        let days: HashSet<i32> = self
            .pending
            .visitors
            .iter()
            .map(|v| v.1.div_euclid(24))
            .chain(self.pending.events.iter().map(ClickEvent::day))
            .collect();
        for day in days {
            if self.salts.contains_key(&day) {
                continue;
            }
            match self.sink.salt(day).await {
                Ok(Some(salt)) => {
                    self.salts.insert(day, salt);
                }
                Ok(None) => {
                    // The day's salt is gone (a flush delayed past the
                    // retention window). A new salt would count these
                    // visitors a second time, so their unique-visitor data is
                    // dropped; the click counts are still written, and the
                    // raw events without a visitor hash.
                    let before = self.pending.visitors.len();
                    self.pending.visitors.retain(|v| v.1.div_euclid(24) != day);
                    let dropped = (before - self.pending.visitors.len()) as u64;
                    self.metrics.late_visitors.add(dropped);
                    tracing::warn!(day, dropped, "visitor hashes for an expired day dropped");
                }
                Err(e) => return self.failed(&e),
            }
        }
        while !self.pending.is_empty() {
            let batch = self.next_batch();
            if !self.send(batch).await {
                return false;
            }
        }
        self.finished()
    }

    fn finished(&mut self) -> bool {
        self.backoff = Duration::ZERO;
        // Salts older than yesterday are destroyed in the database; forget
        // them here too.
        let today = utc_day(now_ms());
        self.salts.retain(|&d, _| d >= today - 1);
        self.publish_backlog();
        true
    }

    /// Takes the next batch out of the pending aggregates. Every visitor's
    /// day has a salt in `self.salts` (days without one were removed).
    fn next_batch(&mut self) -> FlushBatch {
        let mut id = [0u8; 16];
        crate::util::secure_random(&mut id);
        let keys: Vec<HourRow> = self
            .pending
            .counts
            .keys()
            .take(FLUSH_CHUNK)
            .cloned()
            .collect();
        let hourly: Vec<(HourRow, i64)> = keys
            .into_iter()
            .map(|k| {
                let n = self.pending.counts.remove(&k).unwrap_or(0);
                (k, n)
            })
            .collect();
        let mut daily: HashMap<ClickRow, i64> = HashMap::with_capacity(hourly.len());
        for (row, n) in &hourly {
            *daily.entry(row.daily()).or_insert(0) += n;
        }
        let clicks: i64 = hourly.iter().map(|(_, n)| n).sum();
        self.pending.clicks = self.pending.clicks.saturating_sub(clicks as u64);

        let taken: Vec<(i64, i32, [u8; 16])> = self
            .pending
            .visitors
            .iter()
            .take(FLUSH_CHUNK)
            .copied()
            .collect();
        let mut visitors: HashSet<(i64, i32, [u8; 16])> = HashSet::with_capacity(taken.len());
        let mut hour_sketches: HashMap<(i64, i32), Hll> = HashMap::new();
        let mut day_sketches: HashMap<(i64, i32), Hll> = HashMap::new();
        for v in &taken {
            self.pending.visitors.remove(v);
            let (link, hour, fp) = *v;
            let day = hour.div_euclid(24);
            let salt = &self.salts[&day];
            visitors.insert((link, day, visitor_hash(salt, link, &fp)));
            let h = sketch_hash(salt, &fp);
            hour_sketches
                .entry((link, hour))
                .or_default()
                .insert_hash(h);
            day_sketches.entry((link, day)).or_default().insert_hash(h);
        }

        let keys: Vec<(i64, i32)> = self
            .pending
            .anomalies
            .keys()
            .take(FLUSH_CHUNK)
            .copied()
            .collect();
        let anomalies: Vec<AnomalyRow> = keys
            .iter()
            .filter_map(|k| self.pending.anomalies.remove(k))
            .collect();

        let keys: Vec<(i64, i32, u8)> = self
            .pending
            .arms
            .keys()
            .take(FLUSH_CHUNK)
            .copied()
            .collect();
        let arms: Vec<(i64, i32, u8, i64)> = keys
            .iter()
            .filter_map(|&(l, v, i)| self.pending.arms.remove(&(l, v, i)).map(|n| (l, v, i, n)))
            .collect();

        let n = self.pending.events.len().min(FLUSH_CHUNK);
        let events: Vec<StoredEvent> = self
            .pending
            .events
            .drain(..n)
            .map(|ev| StoredEvent {
                at_ms: ev.at_ms,
                link_id: ev.link_id,
                country: ev.country,
                device: ev.device.as_str(),
                bot: ev.device == Device::Bot,
                visitor: self
                    .salts
                    .get(&ev.day())
                    .filter(|_| ev.device != Device::Bot)
                    .map(|salt| visitor_hash(salt, ev.link_id, &ev.fingerprint)),
                referrer: ev.referrer,
            })
            .collect();
        FlushBatch {
            id,
            daily: daily.into_iter().collect(),
            hourly,
            visitors: visitors.into_iter().collect(),
            events,
            hour_sketches: hour_sketches
                .into_iter()
                .map(|((l, h), s)| (l, h, s))
                .collect(),
            day_sketches: day_sketches
                .into_iter()
                .map(|((l, d), s)| (l, d, s))
                .collect(),
            anomalies,
            arms,
        }
    }

    /// Writes one batch. Returns false, keeping the batch for a retry, when
    /// it failed and should be tried again.
    async fn send(&mut self, batch: FlushBatch) -> bool {
        let clicks = batch.clicks().max(0) as u64;
        match self.sink.write(&batch).await {
            Ok(applied) => {
                self.rejections = 0;
                if applied == Applied::Replayed {
                    // An earlier attempt committed; its clicks are stored,
                    // and counted here because that attempt reported an
                    // error.
                    self.metrics.batches_replayed.inc();
                }
                self.metrics.clicks_flushed.add(clicks);
                self.metrics.flushes.inc();
                true
            }
            Err(DbError::Other(e)) if self.rejections + 1 >= MAX_REJECTIONS => {
                // Refused again for a reason that is not an outage (a bug
                // or a constraint). Retrying forever would block every
                // later click, so this batch is dropped.
                self.rejections = 0;
                self.metrics.dropped(DropReason::Rejected, clicks);
                self.metrics.db_error(DbOp::Flush);
                tracing::error!(error = %e, clicks, "click batch rejected by the database; dropped");
                true
            }
            Err(e) => {
                if matches!(e, DbError::Other(_)) {
                    self.rejections += 1;
                }
                self.retry = Some(batch);
                self.failed(&e)
            }
        }
    }

    fn failed(&mut self, e: &DbError) -> bool {
        self.metrics.db_error(DbOp::Flush);
        self.backoff = (self.backoff * 2)
            .max(Duration::from_millis(250))
            .min(self.cfg.max_backoff);
        self.next_attempt = Instant::now() + self.backoff;
        self.publish_backlog();
        tracing::warn!(error = %e, backlog = self.backlog(), retry_in_ms = self.backoff.as_millis() as u64, "click flush failed");
        false
    }

    /// Runs until `shutdown` carries a deadline (or its sender is gone), then
    /// drains the channel and keeps retrying the final flush until that
    /// deadline.
    pub async fn run(
        mut self,
        mut rx: mpsc::Receiver<ClickEvent>,
        mut shutdown: watch::Receiver<Option<tokio::time::Instant>>,
    ) {
        let mut buf = Vec::with_capacity(self.cfg.batch);
        let mut tick = tokio::time::interval(self.cfg.interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                n = rx.recv_many(&mut buf, self.cfg.batch) => {
                    if n == 0 {
                        break;
                    }
                    for ev in buf.drain(..) {
                        self.absorb(ev);
                    }
                    self.publish_backlog();
                    if self.pending.clicks as usize >= self.cfg.batch && Instant::now() >= self.next_attempt {
                        self.flush().await;
                    }
                }
                _ = tick.tick() => {
                    if Instant::now() >= self.next_attempt {
                        self.flush().await;
                    }
                }
                _ = shutdown_deadline(&mut shutdown) => break,
            }
        }
        // Every sender gone without a shutdown (only in tests and tools):
        // allow a fixed drain time.
        let deadline = shutdown
            .borrow()
            .map(tokio::time::Instant::into_std)
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(10));
        rx.close();
        while let Some(ev) = rx.recv().await {
            self.absorb(ev);
        }
        while !self.flush().await {
            let now = Instant::now();
            if now >= deadline {
                let lost = self.clicks_pending();
                self.metrics.dropped(DropReason::Closed, lost);
                tracing::error!(
                    lost_clicks = lost,
                    "database unavailable at shutdown; pending clicks dropped"
                );
                return;
            }
            tokio::time::sleep(self.backoff.min(deadline - now)).await;
        }
        tracing::info!("click queue drained");
    }
}

/// Waits for a shutdown deadline. A dropped sender means "stop now".
async fn shutdown_deadline(
    rx: &mut watch::Receiver<Option<tokio::time::Instant>>,
) -> tokio::time::Instant {
    match rx.wait_for(Option::is_some).await {
        Ok(d) => d.unwrap_or_else(tokio::time::Instant::now),
        Err(_) => tokio::time::Instant::now(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// Applies batches the way [`Db::write_batch`] does: once per key.
    #[derive(Default)]
    struct FakeSink {
        down: AtomicBool,
        salt_down: AtomicBool,
        /// Commit the next batch, then report an error as if the
        /// acknowledgement was lost.
        lose_ack: AtomicBool,
        attempts: Mutex<Vec<[u8; 16]>>,
        seen: Mutex<HashSet<[u8; 16]>>,
        rows: Mutex<HashMap<ClickRow, i64>>,
        hourly: Mutex<HashMap<HourRow, i64>>,
        visitors: Mutex<HashSet<(i64, i32, [u8; 16])>>,
        events: Mutex<Vec<StoredEvent>>,
        hour_sketches: Mutex<HashMap<(i64, i32), Hll>>,
        day_sketches: Mutex<HashMap<(i64, i32), Hll>>,
        anomalies: Mutex<Vec<AnomalyRow>>,
        arms: Mutex<HashMap<(i64, i32, u8), i64>>,
    }

    impl FakeSink {
        fn clicks(&self) -> i64 {
            self.rows.lock().unwrap().values().sum()
        }
        fn hourly_clicks(&self) -> i64 {
            self.hourly.lock().unwrap().values().sum()
        }
    }

    impl ClickSink for FakeSink {
        fn salt(&self, day: i32) -> BoxFuture<'_, Result<Option<[u8; 32]>, DbError>> {
            Box::pin(async move {
                if self.salt_down.load(Ordering::SeqCst) {
                    return Err(DbError::Unavailable("down".into()));
                }
                // Days before 0 stand for days whose salt is gone.
                Ok((day >= 0).then_some([day as u8; 32]))
            })
        }
        fn write<'a>(&'a self, batch: &'a FlushBatch) -> BoxFuture<'a, Result<Applied, DbError>> {
            Box::pin(async move {
                self.attempts.lock().unwrap().push(batch.id);
                if self.down.load(Ordering::SeqCst) {
                    return Err(DbError::Unavailable("down".into()));
                }
                if !self.seen.lock().unwrap().insert(batch.id) {
                    return Ok(Applied::Replayed);
                }
                let mut stored = self.rows.lock().unwrap();
                for (k, v) in &batch.daily {
                    *stored.entry(k.clone()).or_insert(0) += v;
                }
                let mut hourly = self.hourly.lock().unwrap();
                for (k, v) in &batch.hourly {
                    *hourly.entry(k.clone()).or_insert(0) += v;
                }
                self.visitors
                    .lock()
                    .unwrap()
                    .extend(batch.visitors.iter().copied());
                for &(l, v, i, n) in &batch.arms {
                    *self.arms.lock().unwrap().entry((l, v, i)).or_insert(0) += n;
                }
                self.events
                    .lock()
                    .unwrap()
                    .extend(batch.events.iter().cloned());
                for (l, h, sk) in &batch.hour_sketches {
                    self.hour_sketches
                        .lock()
                        .unwrap()
                        .entry((*l, *h))
                        .or_default()
                        .merge(sk);
                }
                for (l, d, sk) in &batch.day_sketches {
                    self.day_sketches
                        .lock()
                        .unwrap()
                        .entry((*l, *d))
                        .or_default()
                        .merge(sk);
                }
                self.anomalies
                    .lock()
                    .unwrap()
                    .extend(batch.anomalies.iter().cloned());
                if self.lose_ack.swap(false, Ordering::SeqCst) {
                    return Err(DbError::Unavailable("connection reset".into()));
                }
                Ok(Applied::Written)
            })
        }
    }

    /// A click on `link` in UTC hour `hour` from visitor `visitor`.
    fn at(link_id: i64, hour: i32, visitor: u8) -> ClickEvent {
        ClickEvent {
            link_id,
            at_ms: i64::from(hour) * HOUR_MS + 1_234,
            country: *b"DE",
            device: Device::Mobile,
            referrer: Some("example.com".into()),
            fingerprint: [visitor; 16],
            arm: None,
        }
    }

    /// A click on `link` on UTC day `day` (in its first hour).
    fn event(link_id: i64, day: i32, visitor: u8) -> ClickEvent {
        at(link_id, day * 24, visitor)
    }

    fn cfg() -> FlushConfig {
        FlushConfig {
            interval: Duration::from_millis(10),
            batch: 100,
            max_backlog: 1000,
            max_events: 1000,
            max_backoff: Duration::from_millis(40),
            anomaly: AnomalyConfig::default(),
        }
    }

    /// A deterministic generator for simulated traffic.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn unit(&mut self) -> f64 {
            (self.next() >> 11) as f64 / (1u64 << 53) as f64
        }
        /// A Poisson draw (Knuth), for means up to a few hundred.
        fn poisson(&mut self, mean: f64) -> u32 {
            let limit = (-mean).exp();
            let mut p = 1.0;
            let mut k = 0;
            loop {
                p *= self.unit();
                if p <= limit {
                    return k;
                }
                k += 1;
            }
        }
    }

    /// A visitor fingerprint whose first four bytes are `n`.
    fn visitor(n: u32) -> [u8; 16] {
        let mut fp = [0xa5; 16];
        fp[..4].copy_from_slice(&n.to_be_bytes());
        fp
    }

    /// Feeds `clicks` clicks from distinct visitors into `minute` (closing
    /// the minutes before it) and returns the flags raised.
    fn minute_of(
        t: &mut RateTracker,
        link: i64,
        minute: i64,
        clicks: u32,
        next: &mut u32,
    ) -> Vec<Flag> {
        let mut flags = t.sweep(minute);
        for _ in 0..clicks {
            *next += 1;
            flags.extend(t.observe(link, minute, &visitor(*next), minute));
        }
        flags
    }

    fn strict() -> AnomalyConfig {
        AnomalyConfig::default()
    }

    #[test]
    fn surprise_is_the_poisson_chernoff_bound() {
        assert_eq!(surprise(5.0, 5.0, 1.0), 0.0);
        assert_eq!(surprise(3.0, 5.0, 1.0), 0.0);
        assert_eq!(surprise(3.0, 0.0, 1.0), 0.0);
        // 22 clicks against 5: 22 ln 4.4 - 17 nats.
        let s = surprise(22.0, 5.0, 1.0);
        assert!((s - (22.0 * 4.4f64.ln() - 17.0) / 10f64.ln()).abs() < 1e-12);
        assert!((6.0..7.0).contains(&s), "{s}");
        // The bound is above the exact tail: P(X >= 22 | 5) is 1.1e-7.
        assert!(s < -(1.1e-7f64).log10());
        assert!(surprise(23.0, 5.0, 1.0) > s, "more clicks, more surprise");
        assert!(surprise(22.0, 6.0, 1.0) < s, "a higher baseline, less");
        assert!((surprise(22.0, 5.0, 2.0) - s / 2.0).abs() < 1e-12);
        assert_eq!(surprise(22.0, 5.0, 0.1), s, "dispersion is at least 1");
        assert_eq!(surprise(1e9, 1.0, 1.0), MAX_SCORE);
    }

    #[test]
    fn link_state_is_small() {
        assert_eq!(std::mem::size_of::<(i64, LinkRate)>(), 64);
    }

    /// Three days of ordinary Poisson traffic, quiet nights included, and a
    /// link that is clicked in bursts of a steady size, are never flagged.
    #[test]
    fn ordinary_traffic_is_never_flagged() {
        let mut t = RateTracker::new(strict());
        let mut rng = Rng(7);
        let mut next = 0;
        let mut flags = Vec::new();
        for minute in 0..3 * 1440i64 {
            // 2 a minute at night, 40 at midday.
            let phase = (minute % 1440) as f64 / 1440.0 * std::f64::consts::TAU;
            let mean = 21.0 - 19.0 * phase.cos();
            flags.extend(minute_of(&mut t, 1, minute, rng.poisson(mean), &mut next));
            // Link 2: 30 clicks every tenth minute, nothing between.
            let n = if minute % 10 == 0 { 30 } else { 0 };
            flags.extend(minute_of(&mut t, 2, minute, n, &mut next));
        }
        assert!(flags.is_empty(), "{flags:?}");
        assert_eq!(t.len(), 2);
    }

    /// A burst far above a link's baseline is flagged with a score above
    /// the threshold; the minutes after it are not; and the burst does not
    /// teach the baseline enough to hide a second one ten minutes later.
    #[test]
    fn bursts_are_flagged_and_do_not_hide_the_next() {
        let mut t = RateTracker::new(strict());
        let mut rng = Rng(11);
        let mut next = 0;
        let mut flags = Vec::new();
        for minute in 0..300i64 {
            let n = match minute {
                120 | 130 => 200,
                _ => rng.poisson(5.0),
            };
            flags.extend(minute_of(&mut t, 1, minute, n, &mut next));
        }
        let minutes: Vec<i64> = flags.iter().map(|f| f.minute).collect();
        assert_eq!(minutes, [120, 130], "{flags:?}");
        for f in &flags {
            assert!(f.rate && !f.repeat, "{f:?}");
            assert_eq!(f.clicks, 200);
            assert!((3.0..8.0).contains(&f.expected), "{f:?}");
            assert!(f.score >= 6.0, "{f:?}");
            assert!(f.top_visitor <= 1, "{f:?}");
        }
        // The second burst scores lower than the first but is still flagged.
        assert!(flags[1].score <= flags[0].score);
    }

    /// A link that knows nothing yet is not flagged for its rate, however
    /// busy: a restarted instance must not flag every busy link. Once warm,
    /// steady traffic at that level is ordinary.
    #[test]
    fn rates_are_not_flagged_while_learning() {
        let mut t = RateTracker::new(strict());
        let mut next = 0;
        let mut flags = Vec::new();
        for minute in 0..120i64 {
            flags.extend(minute_of(&mut t, 1, minute, 500, &mut next));
        }
        assert!(flags.is_empty(), "{flags:?}");
        // A link quiet through its warm-up is flagged on its first burst.
        let mut t = RateTracker::new(strict());
        let mut flags = Vec::new();
        for minute in 0..60i64 {
            let n = if minute < WARMUP_MINUTES as i64 + 1 {
                1
            } else {
                0
            };
            let n = if minute == 40 { 100 } else { n };
            flags.extend(minute_of(&mut t, 1, minute, n, &mut next));
        }
        assert_eq!(flags.len(), 1, "{flags:?}");
        assert_eq!(flags[0].minute, 40);
        assert_eq!(flags[0].expected, MIN_EXPECTED);
    }

    /// A lasting rise is flagged at first and becomes the new baseline.
    #[test]
    fn a_lasting_rise_becomes_the_baseline() {
        let mut t = RateTracker::new(strict());
        let mut rng = Rng(3);
        let mut next = 0;
        let mut flagged = Vec::new();
        for minute in 0..12 * 60i64 {
            let mean = if minute < 120 { 5.0 } else { 60.0 };
            let n = rng.poisson(mean);
            flagged.extend(
                minute_of(&mut t, 1, minute, n, &mut next)
                    .iter()
                    .map(|f| f.minute),
            );
        }
        assert!(flagged.first() == Some(&120), "{flagged:?}");
        // Within an hour of the rise it is ordinary again (over 200 seeds
        // the last flag came 12 minutes after it).
        let last = *flagged.last().unwrap();
        assert!(last < 180, "still flagged at minute {last}");
    }

    /// One visitor clicking again and again is flagged at once, warm-up or
    /// not; many visitors clicking once each are not.
    #[test]
    fn repeat_visitors_are_flagged() {
        let mut t = RateTracker::new(strict());
        let mut flags = Vec::new();
        for i in 0..45u32 {
            // Visitor 1 makes two clicks in three, among 15 others.
            let fp = if i % 3 < 2 {
                visitor(1)
            } else {
                visitor(100 + i)
            };
            flags.extend(t.observe(5, 10, &fp, 10));
        }
        flags.extend(t.sweep(11));
        assert_eq!(flags.len(), 1, "{flags:?}");
        let f = flags[0];
        assert!(f.repeat && !f.rate, "{f:?}");
        assert_eq!((f.link_id, f.minute, f.clicks), (5, 10, 45));
        // Misra–Gries counts the heavy visitor low by at most n/5.
        assert!((30 - 9..=30).contains(&f.top_visitor), "{f:?}");
        assert!(f.top_visitor >= strict().min_clicks);
        // Nineteen repeats are not enough.
        for _ in 0..19 {
            flags.extend(t.observe(5, 11, &visitor(1), 11));
        }
        assert!(t.sweep(12).is_empty());
    }

    /// A minute closes when its link's next minute starts or when a sweep
    /// passes it; sweeps run once a minute; late clicks count in the open
    /// minute and clicks dated ahead in the current one; quiet links are
    /// forgotten.
    #[test]
    fn minutes_close_and_quiet_links_are_forgotten() {
        let cfg = AnomalyConfig {
            min_clicks: 3,
            ..strict()
        };
        let mut t = RateTracker::new(cfg);
        for _ in 0..3 {
            assert_eq!(t.observe(1, 100, &visitor(1), 100), None);
        }
        // The next minute's click closes minute 100.
        let f = t.observe(1, 101, &visitor(2), 101).expect("flagged");
        assert_eq!((f.minute, f.clicks, f.top_visitor), (100, 3, 3));
        // A late click (minute 50) counts in the open minute, 101; one dated
        // an hour ahead counts in the current minute, 101 too.
        t.observe(1, 50, &visitor(2), 101);
        t.observe(1, 161, &visitor(2), 101);
        let f = t.sweep(102);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!((f[0].minute, f[0].clicks), (101, 3));
        assert!(t.sweep(102).is_empty(), "once a minute");
        assert_eq!(t.len(), 1);
        // Hours later the link's baseline has decayed away.
        assert!(t.sweep(102 + 8 * 60).is_empty());
        assert!(t.is_empty());
    }

    /// Idle minutes in closed form agree with learning zeros one by one.
    #[test]
    fn idle_minutes_in_closed_form_match_one_by_one() {
        let mut a = LinkRate::new(0);
        for x in [3.0, 8.0, 0.0, 12.0, 5.0] {
            a.learn(x);
        }
        let mut b = a.clone();
        a.idle(500);
        for _ in 0..500 {
            b.learn(0.0);
        }
        assert_eq!(a.minutes, b.minutes);
        let close = |x: f32, y: f32| (x - y).abs() <= 1e-4 * x.abs().max(1e-6);
        assert!(close(a.mean, b.mean), "{} {}", a.mean, b.mean);
        assert!(close(a.var, b.var), "{} {}", a.var, b.var);
        // The first minutes weigh equally: their mean and variance exactly.
        let mut c = LinkRate::new(0);
        for x in [2.0, 4.0, 6.0] {
            c.learn(x);
        }
        assert_eq!((c.mean, c.var), (4.0, 8.0 / 3.0));
    }

    /// At most `max_links` links are scored; 0 turns scoring off.
    #[test]
    fn tracked_links_are_bounded() {
        let mut t = RateTracker::new(AnomalyConfig {
            max_links: 2,
            ..strict()
        });
        for link in 1..=4 {
            t.observe(link, 0, &visitor(1), 0);
        }
        t.observe(1, 0, &visitor(1), 0);
        assert_eq!((t.len(), t.untracked), (2, 2));
        let mut off = RateTracker::new(AnomalyConfig {
            max_links: 0,
            ..strict()
        });
        for _ in 0..100 {
            assert_eq!(off.observe(1, 0, &visitor(1), 0), None);
        }
        assert!(off.sweep(1).is_empty());
        assert_eq!((off.len(), off.untracked), (0, 0));
    }

    /// The flusher scores what it absorbs: a repeat visitor's minute is
    /// flagged when a flush passes it, merged per link and hour into the
    /// batch, and counted; bots are never scored.
    #[tokio::test]
    async fn flagged_minutes_reach_the_batch() {
        let sink = Arc::new(FakeSink::default());
        let metrics = Arc::new(Metrics::default());
        let mut f = Flusher::new(
            sink.clone(),
            metrics.clone(),
            FlushConfig {
                anomaly: AnomalyConfig {
                    min_clicks: 3,
                    max_links: 10,
                    ..strict()
                },
                ..cfg()
            },
        );
        let minute = now_ms() / MINUTE_MS - 3;
        let click = |link_id, m: i64, v: u8, device| ClickEvent {
            link_id,
            at_ms: m * MINUTE_MS + 500,
            device,
            fingerprint: [v; 16],
            ..at(link_id, 0, v)
        };
        for m in [minute, minute + 1] {
            for _ in 0..4 {
                f.absorb(click(1, m, 9, Device::Mobile));
                f.absorb(click(2, m, 9, Device::Bot));
            }
        }
        assert_eq!(f.scored_links(), 1, "bots are not scored");
        assert!(f.flush().await);
        assert_eq!(metrics.anomalies_repeat.get(), 2);
        assert_eq!(metrics.anomaly_links.load(Ordering::Relaxed), 1);
        let rows = sink.anomalies.lock().unwrap().clone();
        let hours: HashSet<i32> = [minute, minute + 1]
            .iter()
            .map(|m| m.div_euclid(60) as i32)
            .collect();
        assert_eq!(rows.len(), hours.len(), "{rows:?}");
        assert_eq!(rows.iter().map(|r| r.repeat_minutes).sum::<i32>(), 2);
        assert_eq!(rows.iter().map(|r| r.clicks).sum::<i64>(), 8);
        assert!(
            rows.iter()
                .all(|r| r.link_id == 1 && r.peak_visitor_clicks == 4)
        );
        assert_eq!(f.backlog(), 0);
    }

    #[test]
    fn visitor_hashes_depend_on_link_and_salt() {
        let fp = fingerprint("203.0.113.1".parse().unwrap(), b"ua");
        let salt = [1u8; 32];
        assert_ne!(visitor_hash(&salt, 1, &fp), visitor_hash(&salt, 2, &fp));
        assert_ne!(
            visitor_hash(&salt, 1, &fp),
            visitor_hash(&[2u8; 32], 1, &fp)
        );
        // The sketch hash is the same for every link, but not every day.
        assert_ne!(sketch_hash(&salt, &fp), sketch_hash(&[2u8; 32], &fp));
        assert_ne!(sketch_hash(&salt, &fp), sketch_hash(&salt, &[0; 16]));
    }

    #[test]
    fn events_know_their_hour_and_day() {
        let ev = ClickEvent {
            at_ms: 86_400_000 + 2 * HOUR_MS + 5,
            ..at(1, 0, 1)
        };
        assert_eq!((ev.day(), ev.hour()), (1, 26));
        let before_epoch = ClickEvent { at_ms: -1, ..ev };
        assert_eq!((before_epoch.day(), before_epoch.hour()), (-1, -1));
    }

    #[tokio::test]
    async fn aggregates_and_flushes() {
        let sink = Arc::new(FakeSink::default());
        let metrics = Arc::new(Metrics::default());
        let mut f = Flusher::new(sink.clone(), metrics.clone(), cfg());
        for v in [1, 1, 2] {
            f.absorb(event(7, 100, v));
        }
        f.absorb(event(8, 100, 1));
        assert_eq!(f.event_backlog(), 4);
        assert!(f.flush().await);
        {
            let rows = sink.rows.lock().unwrap();
            assert_eq!(rows.len(), 2);
            assert_eq!(rows.values().sum::<i64>(), 4);
        }
        assert_eq!(sink.visitors.lock().unwrap().len(), 3);
        assert_eq!(sink.events.lock().unwrap().len(), 4);
        assert_eq!(metrics.clicks_flushed.get(), 4);
        assert_eq!(f.backlog(), 0);
        assert_eq!(f.event_backlog(), 0);
        assert!(f.flush().await, "nothing pending is success");
        assert_eq!(sink.attempts.lock().unwrap().len(), 1);
    }

    /// New visitors a split assigned are added up per link, destinations
    /// version and destination, and a bot is not one of them. They count
    /// against the backlog like any other row.
    #[tokio::test]
    async fn new_visitors_are_counted_per_arm() {
        let sink = Arc::new(FakeSink::default());
        let mut f = Flusher::new(sink.clone(), Arc::new(Metrics::default()), cfg());
        let assigned = |link, version, index, v| ClickEvent {
            arm: Some((version, index)),
            ..event(link, 100, v)
        };
        for v in 0..3 {
            f.absorb(assigned(7, 2, 0, v));
        }
        f.absorb(assigned(7, 2, 1, 9));
        f.absorb(assigned(7, 1, 1, 9));
        f.absorb(assigned(8, 1, 0, 9));
        f.absorb(ClickEvent {
            device: Device::Bot,
            ..assigned(7, 2, 1, 4)
        });
        // A returning visitor's click names no arm.
        f.absorb(event(7, 100, 1));
        assert_eq!(f.pending.arms.len(), 4);
        assert!(f.flush().await);
        let arms = sink.arms.lock().unwrap().clone();
        assert_eq!(
            arms,
            HashMap::from([
                ((7, 2, 0), 3),
                ((7, 2, 1), 1),
                ((7, 1, 1), 1),
                ((8, 1, 0), 1)
            ])
        );
        assert_eq!(sink.clicks(), 8);
        assert_eq!(f.backlog(), 0);

        // A full backlog drops an assigned click whole.
        let mut small = Flusher::new(
            sink.clone(),
            Arc::new(Metrics::default()),
            FlushConfig {
                max_backlog: 2,
                ..cfg()
            },
        );
        small.absorb(assigned(9, 1, 0, 1));
        assert_eq!(small.backlog(), 0);
        small.absorb(event(9, 100, 1));
        assert_eq!(small.backlog(), 2);
    }

    /// A bot's click is counted under device class "bot" and kept as a raw
    /// event flagged as a bot, but is no visitor: no hash, no sketch.
    #[tokio::test]
    async fn bots_are_clicks_but_never_visitors() {
        let sink = Arc::new(FakeSink::default());
        let mut f = Flusher::new(sink.clone(), Arc::new(Metrics::default()), cfg());
        f.absorb(event(7, 100, 1));
        for v in [2, 3] {
            f.absorb(ClickEvent {
                device: Device::Bot,
                ..event(7, 100, v)
            });
        }
        assert!(f.flush().await);
        let rows = sink.rows.lock().unwrap();
        let by_device = |d: &str| -> i64 {
            rows.iter()
                .filter(|(k, _)| k.device == d)
                .map(|(_, n)| n)
                .sum()
        };
        assert_eq!((by_device("mobile"), by_device("bot")), (1, 2));
        assert_eq!(sink.visitors.lock().unwrap().len(), 1);
        assert_eq!(sink.day_sketches.lock().unwrap()[&(7, 100)].count(), 1);
        assert_eq!(sink.hour_sketches.lock().unwrap()[&(7, 2400)].count(), 1);
        let events = sink.events.lock().unwrap();
        let mut flags: Vec<(bool, bool)> = events
            .iter()
            .map(|e| (e.bot, e.visitor.is_some()))
            .collect();
        flags.sort();
        assert_eq!(flags, [(false, true), (true, false), (true, false)]);
    }

    /// Hourly rows keep the hour; the daily rows of the same batch add the
    /// hours of a day up; raw events keep the exact time.
    #[tokio::test]
    async fn hourly_and_daily_rollups_agree() {
        let sink = Arc::new(FakeSink::default());
        let mut f = Flusher::new(sink.clone(), Arc::new(Metrics::default()), cfg());
        // Day 10 is hours 240 to 263.
        for (hour, n) in [(240, 3), (241, 2), (263, 1), (264, 4)] {
            for v in 0..n {
                f.absorb(at(1, hour, v));
            }
        }
        assert!(f.flush().await);
        let hourly = sink.hourly.lock().unwrap();
        let by_hour = |h: i32| -> i64 {
            hourly
                .iter()
                .filter(|(k, _)| k.hour == h)
                .map(|(_, n)| n)
                .sum()
        };
        assert_eq!(
            [by_hour(240), by_hour(241), by_hour(263), by_hour(264)],
            [3, 2, 1, 4]
        );
        let rows = sink.rows.lock().unwrap();
        let by_day = |d: i32| -> i64 {
            rows.iter()
                .filter(|(k, _)| k.day == d)
                .map(|(_, n)| n)
                .sum()
        };
        assert_eq!((by_day(10), by_day(11)), (6, 4));
        let events = sink.events.lock().unwrap();
        assert_eq!(events.len(), 10);
        assert!(events.iter().all(|e| e.at_ms % HOUR_MS == 1_234));
        assert!(events.iter().all(|e| e.visitor.is_some()));
    }

    /// Visitor sketches per hour and per day estimate the distinct visitors,
    /// and sketches of two links merge into the visitors of both.
    #[tokio::test]
    async fn sketches_count_visitors_per_hour_day_and_across_links() {
        let sink = Arc::new(FakeSink::default());
        let mut f = Flusher::new(
            sink.clone(),
            Arc::new(Metrics::default()),
            FlushConfig {
                max_backlog: 10_000,
                max_events: 10_000,
                ..cfg()
            },
        );
        // Link 1: visitors 0..100 in hour 240 and 50..150 in hour 241.
        // Link 2: visitors 100..200 in hour 241.
        for v in 0..100u8 {
            f.absorb(at(1, 240, v));
            f.absorb(at(1, 241, v + 50));
            f.absorb(at(2, 241, v + 100));
        }
        assert!(f.flush().await);
        let hours = sink.hour_sketches.lock().unwrap();
        let days = sink.day_sketches.lock().unwrap();
        assert_eq!(hours[&(1, 240)].count(), 100);
        assert_eq!(hours[&(1, 241)].count(), 100);
        assert_eq!(days[&(1, 10)].count(), 150);
        assert_eq!(days[&(2, 10)].count(), 100);
        let mut both = days[&(1, 10)].clone();
        both.merge(&days[&(2, 10)]);
        assert_eq!(both.count(), 200, "visitors 100..150 clicked both links");
        // The day sketch is the merge of the day's hour sketches.
        let mut merged = hours[&(1, 240)].clone();
        merged.merge(&hours[&(1, 241)]);
        assert_eq!(merged, days[&(1, 10)]);
    }

    /// A batch whose commit succeeded but whose acknowledgement was lost is
    /// retried whole, with the same key, and found already applied: no click
    /// is counted twice, and nothing else is written before it.
    #[tokio::test]
    async fn a_replayed_batch_is_not_counted_twice() {
        let sink = Arc::new(FakeSink::default());
        let metrics = Arc::new(Metrics::default());
        let mut f = Flusher::new(sink.clone(), metrics.clone(), cfg());
        for v in 0..5 {
            f.absorb(at(1, 240, v));
        }
        sink.lose_ack.store(true, Ordering::SeqCst);
        assert!(!f.flush().await, "the error is all the flusher sees");
        assert_eq!(f.backlog(), 6, "the batch is kept for a retry");
        assert_eq!(f.event_backlog(), 5);
        f.absorb(at(1, 240, 9));
        assert!(f.flush().await);
        let attempts = sink.attempts.lock().unwrap().clone();
        assert_eq!(attempts.len(), 3, "retry, then the new click");
        assert_eq!(attempts[0], attempts[1], "the retry has the same key");
        assert_ne!(attempts[1], attempts[2]);
        assert_eq!(sink.clicks(), 6);
        assert_eq!(sink.hourly_clicks(), 6);
        assert_eq!(sink.events.lock().unwrap().len(), 6);
        assert_eq!(metrics.batches_replayed.get(), 1);
        assert_eq!(metrics.clicks_flushed.get(), 6);
        assert_eq!(f.backlog(), 0);
    }

    #[tokio::test]
    async fn keeps_backlog_while_down_and_bounds_it() {
        let sink = Arc::new(FakeSink::default());
        sink.down.store(true, Ordering::SeqCst);
        let metrics = Arc::new(Metrics::default());
        let mut f = Flusher::new(
            sink.clone(),
            metrics.clone(),
            FlushConfig {
                max_backlog: 10,
                ..cfg()
            },
        );
        for v in 0..20 {
            f.absorb(event(1, 100, v));
        }
        // Each event adds one visitor and the first adds one count row.
        assert!(f.backlog() <= 10);
        let kept = metrics.dropped_count(DropReason::Backlog);
        assert!(kept > 0);
        assert!(!f.flush().await);
        assert!(f.backlog() <= 10, "a batch kept for retry still counts");
        assert!(!f.flush().await);
        assert_eq!(metrics.db_error_count(DbOp::Flush), 2);
        f.absorb(event(1, 100, 99));
        assert_eq!(metrics.dropped_count(DropReason::Backlog), kept + 1);
        sink.down.store(false, Ordering::SeqCst);
        assert!(f.flush().await);
        assert_eq!(sink.clicks() as u64 + kept, 20);
    }

    /// Past the event bound a click still reaches every rollup; only its raw
    /// event is dropped, and counted.
    #[tokio::test]
    async fn raw_events_have_their_own_bound() {
        let sink = Arc::new(FakeSink::default());
        let metrics = Arc::new(Metrics::default());
        let mut f = Flusher::new(
            sink.clone(),
            metrics.clone(),
            FlushConfig {
                max_events: 3,
                ..cfg()
            },
        );
        for v in 0..5 {
            f.absorb(at(1, 240, v));
        }
        assert_eq!(f.event_backlog(), 3);
        assert_eq!(metrics.events_dropped.get(), 2);
        assert_eq!(metrics.dropped_count(DropReason::Backlog), 0);
        assert!(f.flush().await);
        assert_eq!(sink.clicks(), 5);
        assert_eq!(sink.visitors.lock().unwrap().len(), 5);
        assert_eq!(sink.events.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn large_backlogs_are_written_in_chunks() {
        #[derive(Default)]
        struct Counting {
            inner: FakeSink,
            writes: AtomicUsize,
            fail_on: AtomicUsize,
        }
        impl ClickSink for Counting {
            fn salt(&self, day: i32) -> BoxFuture<'_, Result<Option<[u8; 32]>, DbError>> {
                self.inner.salt(day)
            }
            fn write<'a>(
                &'a self,
                batch: &'a FlushBatch,
            ) -> BoxFuture<'a, Result<Applied, DbError>> {
                assert!(batch.hourly.len() <= FLUSH_CHUNK);
                assert!(batch.daily.len() <= FLUSH_CHUNK);
                assert!(batch.visitors.len() <= FLUSH_CHUNK);
                assert!(batch.events.len() <= FLUSH_CHUNK);
                let n = self.writes.fetch_add(1, Ordering::SeqCst) + 1;
                if n == self.fail_on.load(Ordering::SeqCst) {
                    return Box::pin(async { Err(DbError::Unavailable("flaky".into())) });
                }
                self.inner.write(batch)
            }
        }
        let sink = Arc::new(Counting::default());
        sink.fail_on.store(2, Ordering::SeqCst);
        let metrics = Arc::new(Metrics::default());
        let mut f = Flusher::new(
            sink.clone(),
            metrics.clone(),
            FlushConfig {
                max_backlog: 100_000,
                max_events: 100_000,
                ..cfg()
            },
        );
        // 12,000 distinct links: 12,000 count rows and 12,000 visitors.
        for link in 0..12_000 {
            f.absorb(event(link, 1, 7));
        }
        assert!(!f.flush().await, "the second chunk fails");
        assert_eq!(metrics.clicks_flushed.get(), FLUSH_CHUNK as u64);
        assert!(f.flush().await);
        assert_eq!(metrics.clicks_flushed.get(), 12_000);
        assert_eq!(sink.inner.clicks(), 12_000);
        assert_eq!(sink.inner.hourly_clicks(), 12_000);
        assert_eq!(sink.inner.visitors.lock().unwrap().len(), 12_000);
        assert_eq!(sink.inner.events.lock().unwrap().len(), 12_000);
        assert_eq!(sink.inner.day_sketches.lock().unwrap().len(), 12_000);
        assert_eq!(f.backlog(), 0);
    }

    #[tokio::test]
    async fn non_transient_failures_drop_the_chunk_instead_of_blocking() {
        struct Refusing;
        impl ClickSink for Refusing {
            fn salt(&self, _: i32) -> BoxFuture<'_, Result<Option<[u8; 32]>, DbError>> {
                Box::pin(async { Ok(Some([0; 32])) })
            }
            fn write<'a>(&'a self, _: &'a FlushBatch) -> BoxFuture<'a, Result<Applied, DbError>> {
                Box::pin(async { Err(DbError::Other("check constraint".into())) })
            }
        }
        let metrics = Arc::new(Metrics::default());
        let mut f = Flusher::new(Arc::new(Refusing), metrics.clone(), cfg());
        f.absorb(event(1, 1, 1));
        f.absorb(event(1, 1, 2));
        for _ in 1..MAX_REJECTIONS {
            assert!(!f.flush().await, "retried a few times first");
        }
        assert!(
            f.flush().await,
            "then dropped, so nothing blocks later clicks"
        );
        assert_eq!(metrics.dropped_count(DropReason::Rejected), 2);
        assert_eq!(f.backlog(), 0);
        assert_eq!(f.event_backlog(), 0);
    }

    #[tokio::test]
    async fn visitors_for_a_day_without_salt_are_dropped_but_clicks_kept() {
        let sink = Arc::new(FakeSink::default());
        let metrics = Arc::new(Metrics::default());
        let mut f = Flusher::new(sink.clone(), metrics.clone(), cfg());
        f.absorb(event(1, -3, 1));
        f.absorb(event(1, -3, 2));
        f.absorb(event(1, 5, 1));
        assert!(f.flush().await);
        assert_eq!(sink.clicks(), 3);
        assert_eq!(sink.visitors.lock().unwrap().len(), 1);
        assert_eq!(metrics.late_visitors.get(), 2);
        assert_eq!(sink.day_sketches.lock().unwrap().len(), 1);
        // Their raw events are kept, without a visitor hash.
        let events = sink.events.lock().unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events.iter().filter(|e| e.visitor.is_none()).count(), 2);
    }

    #[tokio::test]
    async fn salt_failure_keeps_pending() {
        let sink = Arc::new(FakeSink::default());
        sink.salt_down.store(true, Ordering::SeqCst);
        let mut f = Flusher::new(sink.clone(), Arc::new(Metrics::default()), cfg());
        f.absorb(event(1, 5, 1));
        assert!(!f.flush().await);
        sink.salt_down.store(false, Ordering::SeqCst);
        assert!(f.flush().await);
        assert_eq!(sink.visitors.lock().unwrap().len(), 1);
    }

    /// A kept batch is retried before the salts for newer clicks are
    /// fetched, and a salt failure after it leaves the newer clicks pending.
    #[tokio::test]
    async fn retry_goes_first_then_a_salt_failure_keeps_the_rest() {
        let sink = Arc::new(FakeSink::default());
        let mut f = Flusher::new(sink.clone(), Arc::new(Metrics::default()), cfg());
        f.absorb(event(1, 5, 1));
        sink.down.store(true, Ordering::SeqCst);
        assert!(!f.flush().await);
        sink.down.store(false, Ordering::SeqCst);
        sink.salt_down.store(true, Ordering::SeqCst);
        f.absorb(event(1, 6, 1));
        assert!(!f.flush().await);
        assert_eq!(sink.clicks(), 1, "the kept batch was written");
        sink.salt_down.store(false, Ordering::SeqCst);
        assert!(f.flush().await);
        assert_eq!(sink.clicks(), 2);
    }

    #[tokio::test]
    async fn queue_drops_when_full_and_after_close() {
        let metrics = Arc::new(Metrics::default());
        let (q, mut rx) = ClickQueue::new(2, metrics.clone());
        for _ in 0..3 {
            q.record(event(1, 1, 1));
        }
        assert_eq!(q.depth(), 2);
        assert_eq!(q.capacity(), 2);
        assert_eq!(metrics.clicks_enqueued.get(), 2);
        assert_eq!(metrics.dropped_count(DropReason::QueueFull), 1);
        rx.close();
        q.record(event(1, 1, 1));
        assert_eq!(metrics.dropped_count(DropReason::Closed), 1);
    }

    #[tokio::test]
    async fn run_flushes_on_interval_and_drains_on_shutdown() {
        let sink = Arc::new(FakeSink::default());
        let metrics = Arc::new(Metrics::default());
        let (q, rx) = ClickQueue::new(1000, metrics.clone());
        let (stop_tx, stop_rx) = watch::channel(None);
        let f = Flusher::new(sink.clone(), metrics.clone(), cfg());
        let task = tokio::spawn(f.run(rx, stop_rx));
        q.record(event(1, 1, 1));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(sink.clicks(), 1);
        // A full batch flushes immediately.
        for i in 0..250 {
            q.record(event(1, 1, (i % 200) as u8));
        }
        q.record(event(2, 1, 1));
        stop_tx
            .send(Some(tokio::time::Instant::now() + Duration::from_secs(1)))
            .unwrap();
        task.await.unwrap();
        assert_eq!(sink.clicks(), 252);
    }

    #[tokio::test]
    async fn run_gives_up_at_the_drain_deadline() {
        let sink = Arc::new(FakeSink::default());
        sink.down.store(true, Ordering::SeqCst);
        let metrics = Arc::new(Metrics::default());
        let (q, rx) = ClickQueue::new(10, metrics.clone());
        q.record(event(1, 1, 1));
        let (stop_tx, stop_rx) = watch::channel(None);
        let f = Flusher::new(sink.clone(), metrics.clone(), cfg());
        let task = tokio::spawn(f.run(rx, stop_rx));
        tokio::time::sleep(Duration::from_millis(20)).await;
        stop_tx
            .send(Some(
                tokio::time::Instant::now() + Duration::from_millis(100),
            ))
            .unwrap();
        task.await.unwrap();
        assert_eq!(metrics.dropped_count(DropReason::Closed), 1);
    }

    #[tokio::test]
    async fn run_stops_when_all_senders_are_gone() {
        let sink = Arc::new(FakeSink::default());
        let metrics = Arc::new(Metrics::default());
        let (q, rx) = ClickQueue::new(10, metrics.clone());
        let (_stop_tx, stop_rx) = watch::channel(None);
        let f = Flusher::new(sink.clone(), metrics.clone(), cfg());
        q.record(event(1, 1, 1));
        drop(q);
        f.run(rx, stop_rx).await;
        assert_eq!(sink.clicks(), 1);
    }
}
