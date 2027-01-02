//! Prometheus metrics in the text exposition format, without a client library.
//!
//! Counters and histogram buckets are plain atomics, so recording on the
//! redirect path is a handful of relaxed increments.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use crate::quota::QuotaKind;

/// A monotonically increasing counter.
#[derive(Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub fn inc(&self) {
        self.0.fetch_add(1, Relaxed);
    }
    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Relaxed);
    }
    pub fn get(&self) -> u64 {
        self.0.load(Relaxed)
    }
}

/// Latency histogram with fixed bucket bounds in seconds.
pub struct Histogram {
    bounds: &'static [f64],
    buckets: Box<[AtomicU64]>,
    sum_nanos: AtomicU64,
    count: AtomicU64,
}

/// Bounds from 10 µs to 2.5 s: the redirect path lives in the first few,
/// database-backed misses in the middle.
pub const LATENCY_BOUNDS: &[f64] = &[
    0.00001, 0.000025, 0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05,
    0.1, 0.25, 0.5, 1.0, 2.5,
];

impl Histogram {
    pub fn new(bounds: &'static [f64]) -> Self {
        Histogram {
            bounds,
            buckets: (0..bounds.len()).map(|_| AtomicU64::new(0)).collect(),
            sum_nanos: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    pub fn observe(&self, d: Duration) {
        let secs = d.as_secs_f64();
        if let Some(i) = self.bounds.iter().position(|&b| secs <= b) {
            self.buckets[i].fetch_add(1, Relaxed);
        }
        self.sum_nanos
            .fetch_add(d.as_nanos().min(u64::MAX as u128) as u64, Relaxed);
        self.count.fetch_add(1, Relaxed);
    }

    pub fn count(&self) -> u64 {
        self.count.load(Relaxed)
    }

    fn render(&self, out: &mut String, name: &str, help: &str) {
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} histogram");
        let mut cumulative = 0;
        for (bound, bucket) in self.bounds.iter().zip(self.buckets.iter()) {
            cumulative += bucket.load(Relaxed);
            let _ = writeln!(out, "{name}_bucket{{le=\"{bound}\"}} {cumulative}");
        }
        let count = self.count.load(Relaxed);
        let _ = writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {count}");
        let sum = self.sum_nanos.load(Relaxed) as f64 / 1e9;
        let _ = writeln!(out, "{name}_sum {sum}\n{name}_count {count}");
    }
}

/// How a write forwarded to the primary region's origin ended
/// (src/region.rs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardOutcome {
    /// The primary origin answered (whatever its status).
    Answered,
    /// It could not be reached: nothing was sent, so nothing was written.
    Unreachable,
    /// It was sent but no answer came; it may have been applied.
    Failed,
}

impl ForwardOutcome {
    const ALL: [ForwardOutcome; 3] = [
        ForwardOutcome::Answered,
        ForwardOutcome::Unreachable,
        ForwardOutcome::Failed,
    ];
    fn label(self) -> &'static str {
        match self {
            ForwardOutcome::Answered => "answered",
            ForwardOutcome::Unreachable => "unreachable",
            ForwardOutcome::Failed => "failed",
        }
    }
}

/// How a redirect request ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Redirect,
    Fallback,
    NotFound,
    Gone,
    GeoBlocked,
    Unavailable,
    /// A custom domain's `/` sent to its root URL.
    Root,
    /// Sent where a targeting rule said.
    Rule,
    /// A phone sent to the link's app target.
    App,
    /// A custom domain's app association file.
    AppFile,
    /// A link's preview page (`/{code}+`).
    Preview,
    /// A protected link's password or consent page, shown.
    Gate,
    /// A protected link's form accepted: the visitor is let through.
    GateAccepted,
    /// A wrong password, or a form without the consent.
    GateRejected,
    /// A password refused unchecked: the link's attempts are used up.
    GateLocked,
    /// The warning page of a link taken down after an abuse report.
    TakenDown,
    /// A redirect from a workspace on probation, answered with the page
    /// that shows where it goes.
    Probation,
}

impl Outcome {
    const ALL: [Outcome; 17] = [
        Outcome::Redirect,
        Outcome::Fallback,
        Outcome::NotFound,
        Outcome::Gone,
        Outcome::GeoBlocked,
        Outcome::Unavailable,
        Outcome::Root,
        Outcome::Rule,
        Outcome::App,
        Outcome::AppFile,
        Outcome::Preview,
        Outcome::Gate,
        Outcome::GateAccepted,
        Outcome::GateRejected,
        Outcome::GateLocked,
        Outcome::TakenDown,
        Outcome::Probation,
    ];
    fn label(self) -> &'static str {
        match self {
            Outcome::Redirect => "redirect",
            Outcome::Fallback => "fallback",
            Outcome::NotFound => "not_found",
            Outcome::Gone => "gone",
            Outcome::GeoBlocked => "geo_blocked",
            Outcome::Unavailable => "unavailable",
            Outcome::Root => "root",
            Outcome::Rule => "rule",
            Outcome::App => "app",
            Outcome::AppFile => "app_file",
            Outcome::Preview => "preview",
            Outcome::Gate => "gate",
            Outcome::GateAccepted => "gate_accepted",
            Outcome::GateRejected => "gate_rejected",
            Outcome::GateLocked => "gate_locked",
            Outcome::TakenDown => "taken_down",
            Outcome::Probation => "probation",
        }
    }
}

/// What the in-process cache answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheResult {
    /// Fresh entry.
    Hit,
    /// Fresh negative entry: the code is known not to exist.
    NegativeHit,
    /// Served a stale entry while refreshing it in the background.
    Stale,
    /// Served a stale entry because the database could not be reached.
    StaleOnError,
    /// Nothing usable; the request waited for the database.
    Miss,
    /// Nothing cached, and the code filter showed no such code exists.
    Filtered,
}

impl CacheResult {
    const ALL: [CacheResult; 6] = [
        CacheResult::Hit,
        CacheResult::NegativeHit,
        CacheResult::Stale,
        CacheResult::StaleOnError,
        CacheResult::Miss,
        CacheResult::Filtered,
    ];
    fn label(self) -> &'static str {
        match self {
            CacheResult::Hit => "hit",
            CacheResult::NegativeHit => "negative_hit",
            CacheResult::Stale => "stale",
            CacheResult::StaleOnError => "stale_on_error",
            CacheResult::Miss => "miss",
            CacheResult::Filtered => "filtered",
        }
    }
}

/// Which database operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DbOp {
    Lookup,
    Lease,
    Flush,
    Api,
    Health,
    Listen,
    Maintenance,
    Kv,
    Schedule,
    Webhook,
    Job,
    Reputation,
    Abuse,
}

impl DbOp {
    const ALL: [DbOp; 13] = [
        DbOp::Lookup,
        DbOp::Lease,
        DbOp::Flush,
        DbOp::Api,
        DbOp::Health,
        DbOp::Listen,
        DbOp::Maintenance,
        DbOp::Kv,
        DbOp::Schedule,
        DbOp::Webhook,
        DbOp::Job,
        DbOp::Reputation,
        DbOp::Abuse,
    ];
    fn label(self) -> &'static str {
        match self {
            DbOp::Lookup => "lookup",
            DbOp::Lease => "lease",
            DbOp::Flush => "flush",
            DbOp::Api => "api",
            DbOp::Health => "health",
            DbOp::Listen => "listen",
            DbOp::Maintenance => "maintenance",
            DbOp::Kv => "kv",
            DbOp::Schedule => "schedule",
            DbOp::Webhook => "webhook",
            DbOp::Job => "job",
            DbOp::Reputation => "reputation",
            DbOp::Abuse => "abuse",
        }
    }
}

/// Why a click was not recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    /// The in-memory queue was full.
    QueueFull,
    /// The flusher's backlog was full because the database was unavailable.
    Backlog,
    /// The process was shutting down.
    Closed,
    /// The database refused the batch for a non-transient reason.
    Rejected,
}

impl DropReason {
    const ALL: [DropReason; 4] = [
        DropReason::QueueFull,
        DropReason::Backlog,
        DropReason::Closed,
        DropReason::Rejected,
    ];
    fn label(self) -> &'static str {
        match self {
            DropReason::QueueFull => "queue_full",
            DropReason::Backlog => "backlog",
            DropReason::Closed => "closed",
            DropReason::Rejected => "rejected",
        }
    }
}

/// Result of one destination health probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeResult {
    Healthy,
    Unhealthy,
    Blocked,
    RateLimited,
}

impl ProbeResult {
    const ALL: [ProbeResult; 4] = [
        ProbeResult::Healthy,
        ProbeResult::Unhealthy,
        ProbeResult::Blocked,
        ProbeResult::RateLimited,
    ];
    fn label(self) -> &'static str {
        match self {
            ProbeResult::Healthy => "healthy",
            ProbeResult::Unhealthy => "unhealthy",
            ProbeResult::Blocked => "blocked",
            ProbeResult::RateLimited => "rate_limited",
        }
    }
}

/// Point-in-time values sampled when /metrics is scraped.
pub struct Gauges {
    pub queue_depth: usize,
    pub queue_capacity: usize,
    pub backlog_keys: usize,
    pub cache_entries: usize,
    pub leases: usize,
    pub db_pool_size: u32,
    pub db_pool_idle: usize,
    /// Custom-domain certificates loaded for the TLS listener.
    pub tls_certificates: usize,
    /// Open live click streams (src/live.rs).
    pub live_streams: usize,
    /// Blocklist hash prefixes held in memory (src/reputation.rs).
    pub reputation_prefixes: usize,
    /// Links whose click rate is scored (src/clicks.rs).
    pub anomaly_links: usize,
    /// The code filter (src/codefilter.rs).
    pub code_filter: crate::codefilter::FilterStats,
}

/// Every metric the service exports.
pub struct Metrics {
    pub redirect_latency: Histogram,
    pub api_latency: Histogram,
    /// Time for the primary region's origin to answer a forwarded write,
    /// up to its response headers.
    pub forward_latency: Histogram,
    forwards: [Counter; ForwardOutcome::ALL.len()],
    outcomes: [Counter; Outcome::ALL.len()],
    cache: [Counter; CacheResult::ALL.len()],
    db_errors: [Counter; DbOp::ALL.len()],
    drops: [Counter; 4],
    probes: [Counter; 4],
    /// Requests refused for quota, by limit: links, monthly clicks,
    /// pending invitations.
    quotas: [Counter; 4],
    pub coalesced: Counter,
    pub lookups_shed: Counter,
    pub clicks_enqueued: Counter,
    pub clicks_flushed: Counter,
    pub flushes: Counter,
    pub lease_grants: Counter,
    pub api_requests: Counter,
    pub api_errors: Counter,
    pub rate_limited: Counter,
    /// v2 writes answered from a stored answer to an earlier request with
    /// the same Idempotency-Key (src/api_v2.rs).
    pub idempotent_replays: Counter,
    /// Requests refused because the key lacks the scope or its owner's role
    /// does not grant it.
    pub permission_denied: Counter,
    /// Session-cookie requests refused for a missing or wrong CSRF token.
    pub csrf_rejected: Counter,
    /// Completed OpenID Connect sign-ins.
    pub sign_ins: Counter,
    /// Sign-in callbacks that did not end in a session.
    pub sign_in_failures: Counter,
    pub invalidations: Counter,
    pub kv_writes: Counter,
    pub kv_deletes: Counter,
    pub kv_errors: Counter,
    pub kv_reconciled: Counter,
    /// KV keys pushed to the edge's invalidation hub after their write.
    pub edge_invalidations: Counter,
    /// Pushes to the edge's invalidation hub that failed (retried).
    pub edge_invalidation_errors: Counter,
    pub edge_hostnames_added: Counter,
    pub edge_hostnames_removed: Counter,
    pub edge_clicks: Counter,
    /// Edge click batches that arrived again with an id already counted.
    pub edge_duplicate_batches: Counter,
    /// Clicks granted to the edge's click counters in leases.
    pub edge_leased_clicks: Counter,
    /// Unspent clicks the edge's counters handed back.
    pub edge_returned_clicks: Counter,
    /// Certificates issued or renewed through ACME.
    pub certificates_issued: Counter,
    /// ACME orders that did not end in a certificate.
    pub certificate_failures: Counter,
    /// HTTP-01 challenge requests answered with a key authorization.
    pub acme_challenges_served: Counter,
    /// TLS handshakes completed on the TLS listener.
    pub tls_handshakes: Counter,
    /// TLS handshakes that failed or timed out.
    pub tls_handshake_failures: Counter,
    /// Stored certificates that could not be opened or parsed.
    pub tls_certificate_errors: Counter,
    /// Visitor hashes dropped because their day's salt was already destroyed.
    pub late_visitors: Counter,
    /// Scheduled link changes applied by the scheduler.
    pub schedules_applied: Counter,
    /// Optimised splits whose arms the publisher counted (src/bandit.rs).
    pub bandit_publications: Counter,
    /// Of those, the ones whose arms had changed, so were republished to
    /// every instance's cache and the edge.
    pub bandit_republished: Counter,
    /// Scheduled link changes that could not be applied and were marked failed.
    pub schedules_failed: Counter,
    /// Housekeeping passes finished (one a minute, the first at start).
    pub housekeeping_runs: Counter,
    /// Monthly partitions of click_events created by the partition manager.
    pub partitions_created: Counter,
    /// Monthly partitions of click_events dropped for retention.
    pub partitions_dropped: Counter,
    /// Raw click events not stored because the flusher's event backlog was
    /// full (the clicks still reached every rollup).
    pub events_dropped: Counter,
    /// Click batches found already committed when retried.
    pub batches_replayed: Counter,
    /// Analytics queries answered, refused by the cost limit, and the rows
    /// they read.
    pub analytics_queries: Counter,
    pub analytics_refused: Counter,
    pub analytics_rows: Counter,
    /// Live clicks written to streams, missed by streams that fell behind,
    /// relayed to and received from other instances, and not relayed
    /// because the relay queue was full or the notification failed; and
    /// streams refused at a limit (src/live.rs).
    pub live_sent: Counter,
    pub live_lagged: Counter,
    pub live_relayed: Counter,
    pub live_received: Counter,
    pub live_relay_dropped: Counter,
    pub live_refused: Counter,
    /// Webhook deliveries delivered, tries that failed and will be retried,
    /// deliveries that failed for good, and link expiries announced
    /// (src/webhooks.rs).
    pub webhook_delivered: Counter,
    pub webhook_retried: Counter,
    pub webhook_failed: Counter,
    pub webhook_expiries: Counter,
    /// Conversions posted (src/conversions.rs): stored, already stored,
    /// and refused.
    pub conversions_recorded: Counter,
    pub conversions_duplicate: Counter,
    pub conversions_rejected: Counter,
    /// Background jobs (src/jobs.rs): jobs that succeeded and failed, and
    /// rows (links) they processed.
    pub jobs_succeeded: Counter,
    pub jobs_failed: Counter,
    pub job_rows: Counter,
    /// Blocklist feeds (src/reputation.rs): fetches that changed a feed's
    /// entries, fetches that found it unchanged, failed fetches, URLs
    /// checked and URLs refused.
    pub reputation_updates: Counter,
    pub reputation_unchanged: Counter,
    pub reputation_failures: Counter,
    pub reputation_checks: Counter,
    pub reputation_blocked: Counter,
    /// The recheck of stored links: links re-screened, links it took down
    /// and sweeps of every link finished.
    pub reputation_rechecked: Counter,
    pub reputation_recheck_takedowns: Counter,
    pub reputation_recheck_sweeps: Counter,
    pub lookalike_flagged: Counter,
    pub lookalike_held: Counter,
    pub lookalike_hold_failed: Counter,
    /// Links refused by a workspace's hourly limit (src/velocity.rs), and
    /// of them those under the stricter limit of probation.
    pub velocity_exceeded: Counter,
    pub velocity_exceeded_probation: Counter,
    pub chain_link_hops: Counter,
    pub chain_redirect_hops: Counter,
    pub chain_unresolved: Counter,
    pub chain_cut: Counter,
    /// Abuse reports (src/abuse.rs): challenges issued, reports filed,
    /// reports refused (challenge or rate), links taken down (of them,
    /// automatically) and takedowns lifted.
    pub abuse_challenges: Counter,
    pub abuse_reports: Counter,
    pub abuse_refused: Counter,
    pub takedowns: Counter,
    pub takedowns_automatic: Counter,
    pub takedowns_lifted: Counter,
    /// Minutes flagged by click-fraud scoring (src/clicks.rs) for their
    /// rate and for one visitor's repeats, and clicks not scored because
    /// the tracker held as many links as it may.
    pub anomalies_rate: Counter,
    pub anomalies_repeat: Counter,
    pub anomaly_untracked: Counter,
    /// Gauge: aggregated click rows held by the flusher.
    pub backlog: AtomicU64,
    /// Gauge: links whose click rate is scored.
    pub anomaly_links: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Metrics {
            redirect_latency: Histogram::new(LATENCY_BOUNDS),
            api_latency: Histogram::new(LATENCY_BOUNDS),
            forward_latency: Histogram::new(LATENCY_BOUNDS),
            forwards: Default::default(),
            outcomes: Default::default(),
            cache: Default::default(),
            db_errors: Default::default(),
            drops: Default::default(),
            probes: Default::default(),
            quotas: Default::default(),
            coalesced: Counter::default(),
            lookups_shed: Counter::default(),
            clicks_enqueued: Counter::default(),
            clicks_flushed: Counter::default(),
            flushes: Counter::default(),
            lease_grants: Counter::default(),
            api_requests: Counter::default(),
            api_errors: Counter::default(),
            rate_limited: Counter::default(),
            idempotent_replays: Counter::default(),
            permission_denied: Counter::default(),
            csrf_rejected: Counter::default(),
            sign_ins: Counter::default(),
            sign_in_failures: Counter::default(),
            invalidations: Counter::default(),
            kv_writes: Counter::default(),
            kv_deletes: Counter::default(),
            kv_errors: Counter::default(),
            kv_reconciled: Counter::default(),
            edge_invalidations: Counter::default(),
            edge_invalidation_errors: Counter::default(),
            edge_hostnames_added: Counter::default(),
            edge_hostnames_removed: Counter::default(),
            edge_clicks: Counter::default(),
            edge_duplicate_batches: Counter::default(),
            edge_leased_clicks: Counter::default(),
            edge_returned_clicks: Counter::default(),
            certificates_issued: Counter::default(),
            certificate_failures: Counter::default(),
            acme_challenges_served: Counter::default(),
            tls_handshakes: Counter::default(),
            tls_handshake_failures: Counter::default(),
            tls_certificate_errors: Counter::default(),
            late_visitors: Counter::default(),
            schedules_applied: Counter::default(),
            bandit_publications: Counter::default(),
            bandit_republished: Counter::default(),
            schedules_failed: Counter::default(),
            housekeeping_runs: Counter::default(),
            partitions_created: Counter::default(),
            partitions_dropped: Counter::default(),
            events_dropped: Counter::default(),
            batches_replayed: Counter::default(),
            analytics_queries: Counter::default(),
            analytics_refused: Counter::default(),
            analytics_rows: Counter::default(),
            live_sent: Counter::default(),
            live_lagged: Counter::default(),
            live_relayed: Counter::default(),
            live_received: Counter::default(),
            webhook_delivered: Counter::default(),
            webhook_retried: Counter::default(),
            webhook_failed: Counter::default(),
            webhook_expiries: Counter::default(),
            conversions_recorded: Counter::default(),
            conversions_duplicate: Counter::default(),
            conversions_rejected: Counter::default(),
            jobs_succeeded: Counter::default(),
            jobs_failed: Counter::default(),
            job_rows: Counter::default(),
            reputation_updates: Counter::default(),
            reputation_unchanged: Counter::default(),
            reputation_failures: Counter::default(),
            reputation_checks: Counter::default(),
            reputation_blocked: Counter::default(),
            reputation_rechecked: Counter::default(),
            reputation_recheck_takedowns: Counter::default(),
            reputation_recheck_sweeps: Counter::default(),
            lookalike_flagged: Counter::default(),
            lookalike_held: Counter::default(),
            lookalike_hold_failed: Counter::default(),
            velocity_exceeded: Counter::default(),
            velocity_exceeded_probation: Counter::default(),
            abuse_challenges: Counter::default(),
            abuse_reports: Counter::default(),
            abuse_refused: Counter::default(),
            takedowns: Counter::default(),
            takedowns_automatic: Counter::default(),
            takedowns_lifted: Counter::default(),
            chain_link_hops: Counter::default(),
            chain_redirect_hops: Counter::default(),
            chain_unresolved: Counter::default(),
            chain_cut: Counter::default(),
            live_relay_dropped: Counter::default(),
            live_refused: Counter::default(),
            anomalies_rate: Counter::default(),
            anomalies_repeat: Counter::default(),
            anomaly_untracked: Counter::default(),
            backlog: AtomicU64::new(0),
            anomaly_links: AtomicU64::new(0),
        }
    }
}

impl Metrics {
    /// Counts a request refused because the workspace is at a plan limit.
    pub fn quota_exceeded(&self, kind: QuotaKind) {
        self.quotas[kind as usize].inc();
    }
    /// Counts a link refused by the hourly limit.
    pub fn velocity_exceeded(&self, v: &crate::velocity::VelocityExceeded) {
        self.velocity_exceeded.inc();
        if v.probation {
            self.velocity_exceeded_probation.inc();
        }
    }
    pub fn quota_exceeded_count(&self, kind: QuotaKind) -> u64 {
        self.quotas[kind as usize].get()
    }
    pub fn forwarded(&self, o: ForwardOutcome) {
        self.forwards[o as usize].inc();
    }
    pub fn forwarded_count(&self, o: ForwardOutcome) -> u64 {
        self.forwards[o as usize].get()
    }
    pub fn outcome(&self, o: Outcome) {
        self.outcomes[o as usize].inc();
    }
    pub fn outcome_count(&self, o: Outcome) -> u64 {
        self.outcomes[o as usize].get()
    }
    pub fn cache(&self, r: CacheResult) {
        self.cache[r as usize].inc();
    }
    pub fn cache_count(&self, r: CacheResult) -> u64 {
        self.cache[r as usize].get()
    }
    pub fn db_error(&self, op: DbOp) {
        self.db_errors[op as usize].inc();
    }
    pub fn db_error_count(&self, op: DbOp) -> u64 {
        self.db_errors[op as usize].get()
    }
    pub fn dropped(&self, reason: DropReason, n: u64) {
        self.drops[reason as usize].add(n);
    }
    pub fn dropped_count(&self, reason: DropReason) -> u64 {
        self.drops[reason as usize].get()
    }
    pub fn probe(&self, r: ProbeResult) {
        self.probes[r as usize].inc();
    }
    pub fn probe_count(&self, r: ProbeResult) -> u64 {
        self.probes[r as usize].get()
    }

    /// Renders all metrics in the Prometheus text format (version 0.0.4).
    pub fn render(&self, g: &Gauges) -> String {
        let mut out = String::with_capacity(8192);
        self.redirect_latency.render(
            &mut out,
            "relink_redirect_duration_seconds",
            "Time to answer a redirect request, from routing to response.",
        );
        self.api_latency.render(
            &mut out,
            "relink_api_duration_seconds",
            "Time to answer a management API request.",
        );
        self.forward_latency.render(
            &mut out,
            "relink_region_forward_duration_seconds",
            "Time for the primary region's origin to answer a forwarded write.",
        );
        family(
            &mut out,
            "relink_region_forwards_total",
            "API writes forwarded to the primary region's origin, by outcome.",
            "outcome",
            ForwardOutcome::ALL
                .iter()
                .map(|o| (o.label(), self.forwarded_count(*o))),
        );
        family(
            &mut out,
            "relink_redirects_total",
            "Redirect requests by outcome.",
            "outcome",
            Outcome::ALL
                .iter()
                .map(|o| (o.label(), self.outcome_count(*o))),
        );
        family(
            &mut out,
            "relink_cache_requests_total",
            "Link cache lookups by result.",
            "result",
            CacheResult::ALL
                .iter()
                .map(|r| (r.label(), self.cache_count(*r))),
        );
        family(
            &mut out,
            "relink_db_errors_total",
            "Failed database operations.",
            "op",
            DbOp::ALL
                .iter()
                .map(|o| (o.label(), self.db_error_count(*o))),
        );
        family(
            &mut out,
            "relink_clicks_dropped_total",
            "Clicks not recorded, by reason.",
            "reason",
            DropReason::ALL
                .iter()
                .map(|r| (r.label(), self.dropped_count(*r))),
        );
        family(
            &mut out,
            "relink_health_probes_total",
            "Destination health probes by result.",
            "result",
            ProbeResult::ALL
                .iter()
                .map(|r| (r.label(), self.probe_count(*r))),
        );
        family(
            &mut out,
            "relink_quota_exceeded_total",
            "Requests refused because the workspace is at a limit, by limit.",
            "limit",
            [
                QuotaKind::Links,
                QuotaKind::MonthlyClicks,
                QuotaKind::Domains,
                QuotaKind::PendingInvitations,
            ]
            .iter()
            .map(|k| (k.as_str(), self.quota_exceeded_count(*k))),
        );
        let counters: [(&str, &str, u64); 89] = [
            (
                "relink_kv_writes_total",
                "Link and domain records written to Workers KV.",
                self.kv_writes.get(),
            ),
            (
                "relink_kv_deletes_total",
                "Link and domain records deleted from Workers KV.",
                self.kv_deletes.get(),
            ),
            (
                "relink_kv_errors_total",
                "Failed KV sync or reconciliation calls (retried).",
                self.kv_errors.get(),
            ),
            (
                "relink_kv_reconciled_total",
                "KV records queued for sync because KV and the database disagreed.",
                self.kv_reconciled.get(),
            ),
            (
                "relink_edge_invalidations_total",
                "KV keys pushed to the edge's invalidation hub after being written.",
                self.edge_invalidations.get(),
            ),
            (
                "relink_edge_invalidation_errors_total",
                "Failed pushes to the edge's invalidation hub (retried with their records).",
                self.edge_invalidation_errors.get(),
            ),
            (
                "relink_edge_hostnames_added_total",
                "Custom domains registered as custom hostnames of the edge zone.",
                self.edge_hostnames_added.get(),
            ),
            (
                "relink_edge_hostnames_removed_total",
                "Custom hostnames removed from the edge zone after their domain went.",
                self.edge_hostnames_removed.get(),
            ),
            (
                "relink_edge_clicks_total",
                "Clicks reported by the edge worker.",
                self.edge_clicks.get(),
            ),
            (
                "relink_edge_duplicate_batches_total",
                "Edge click batches sent again after being counted, whose clicks were not counted twice.",
                self.edge_duplicate_batches.get(),
            ),
            (
                "relink_edge_leased_clicks_total",
                "Clicks granted in leases to the edge's per-link click counters.",
                self.edge_leased_clicks.get(),
            ),
            (
                "relink_edge_returned_clicks_total",
                "Unspent clicks the edge's click counters handed back.",
                self.edge_returned_clicks.get(),
            ),
            (
                "relink_certificates_issued_total",
                "Certificates issued or renewed for custom domains through ACME.",
                self.certificates_issued.get(),
            ),
            (
                "relink_certificate_failures_total",
                "ACME orders for custom domains that did not end in a certificate.",
                self.certificate_failures.get(),
            ),
            (
                "relink_acme_challenges_served_total",
                "HTTP-01 challenge requests answered with a key authorization.",
                self.acme_challenges_served.get(),
            ),
            (
                "relink_tls_handshakes_total",
                "TLS handshakes completed on the TLS listener.",
                self.tls_handshakes.get(),
            ),
            (
                "relink_tls_handshake_failures_total",
                "TLS handshakes that failed or timed out.",
                self.tls_handshake_failures.get(),
            ),
            (
                "relink_tls_certificate_errors_total",
                "Stored certificates that could not be decrypted or parsed, so were not served.",
                self.tls_certificate_errors.get(),
            ),
            (
                "relink_visitors_dropped_total",
                "Visitor hashes dropped because their day's salt had already been destroyed.",
                self.late_visitors.get(),
            ),
            (
                "relink_schedules_applied_total",
                "Scheduled link changes applied.",
                self.schedules_applied.get(),
            ),
            (
                "relink_bandit_publications_total",
                "Optimised splits whose arms were counted.",
                self.bandit_publications.get(),
            ),
            (
                "relink_bandit_republished_total",
                "Optimised splits republished because their arms had changed.",
                self.bandit_republished.get(),
            ),
            (
                "relink_schedules_failed_total",
                "Scheduled link changes that could not be applied and were marked failed.",
                self.schedules_failed.get(),
            ),
            (
                "relink_webhook_deliveries_total",
                "Webhook deliveries the endpoint accepted with a 2xx answer.",
                self.webhook_delivered.get(),
            ),
            (
                "relink_webhook_retries_total",
                "Webhook tries that failed and were scheduled again.",
                self.webhook_retried.get(),
            ),
            (
                "relink_webhook_failures_total",
                "Webhook deliveries that failed on their last try.",
                self.webhook_failed.get(),
            ),
            (
                "relink_webhook_expiries_total",
                "Link expiries announced as link.expired events.",
                self.webhook_expiries.get(),
            ),
            (
                "relink_jobs_succeeded_total",
                "Imports, exports and bulk patches that finished.",
                self.jobs_succeeded.get(),
            ),
            (
                "relink_jobs_failed_total",
                "Imports, exports and bulk patches that failed.",
                self.jobs_failed.get(),
            ),
            (
                "relink_job_rows_total",
                "Rows (links) background jobs processed, successfully or not.",
                self.job_rows.get(),
            ),
            (
                "relink_reputation_feed_updates_total",
                "Blocklist feed fetches that changed the feed's entries.",
                self.reputation_updates.get(),
            ),
            (
                "relink_reputation_feed_unchanged_total",
                "Blocklist feed fetches answered 304 or with the same entries.",
                self.reputation_unchanged.get(),
            ),
            (
                "relink_reputation_feed_failures_total",
                "Blocklist feed fetches that failed; the feed kept its entries.",
                self.reputation_failures.get(),
            ),
            (
                "relink_reputation_checks_total",
                "Link URLs checked against the blocklist feeds.",
                self.reputation_checks.get(),
            ),
            (
                "relink_reputation_blocked_total",
                "Link URLs refused because a blocklist feed lists them.",
                self.reputation_blocked.get(),
            ),
            (
                "relink_reputation_rechecked_total",
                "Stored links re-screened against the blocklist feeds by the recheck sweep.",
                self.reputation_rechecked.get(),
            ),
            (
                "relink_reputation_recheck_takedowns_total",
                "Links the recheck sweep took down: a feed now lists one of their URLs or a URL their redirect chains reach.",
                self.reputation_recheck_takedowns.get(),
            ),
            (
                "relink_reputation_recheck_sweeps_total",
                "Recheck sweeps finished, each having re-screened every stored link once.",
                self.reputation_recheck_sweeps.get(),
            ),
            (
                "relink_lookalike_flagged_total",
                "Link URLs written whose host looks like a protected brand's.",
                self.lookalike_flagged.get(),
            ),
            (
                "relink_lookalike_held_total",
                "Links held for review: a URL of theirs, or one their redirect chains lead to, newly flagged as a lookalike was added to their open moderation case.",
                self.lookalike_held.get(),
            ),
            (
                "relink_lookalike_hold_failed_total",
                "Lookalike links written but not held for review because the database failed.",
                self.lookalike_hold_failed.get(),
            ),
            (
                "relink_velocity_exceeded_total",
                "Links refused because their workspace created as many as it may in an hour.",
                self.velocity_exceeded.get(),
            ),
            (
                "relink_velocity_exceeded_probation_total",
                "Of those, links refused under the stricter limit of a workspace on probation.",
                self.velocity_exceeded_probation.get(),
            ),
            (
                "relink_chain_link_hops_total",
                "Redirect chain hops through a link on this deployment, scored when links are screened.",
                self.chain_link_hops.get(),
            ),
            (
                "relink_chain_redirect_hops_total",
                "Redirect chain hops through another site's redirect, scored when links are screened.",
                self.chain_redirect_hops.get(),
            ),
            (
                "relink_chain_unresolved_total",
                "Redirect chain URLs whose next hop could not be learnt in time; the chain was scored as far as it was known.",
                self.chain_unresolved.get(),
            ),
            (
                "relink_chain_cut_total",
                "Redirect chain hops not followed because the chain was over 5 hops deep or 32 URLs wide.",
                self.chain_cut.get(),
            ),
            (
                "relink_abuse_challenges_total",
                "Proof-of-work challenges issued for abuse reports.",
                self.abuse_challenges.get(),
            ),
            (
                "relink_abuse_reports_total",
                "Abuse reports filed in the moderation queue.",
                self.abuse_reports.get(),
            ),
            (
                "relink_abuse_reports_refused_total",
                "Abuse reports refused for an unsolved, expired or forged challenge, or the per-address limit.",
                self.abuse_refused.get(),
            ),
            (
                "relink_takedowns_total",
                "Links taken down, by a moderator or automatically.",
                self.takedowns.get(),
            ),
            (
                "relink_takedowns_automatic_total",
                "Links taken down automatically because a blocklist feed lists them: when reported, or when rechecked.",
                self.takedowns_automatic.get(),
            ),
            (
                "relink_takedowns_lifted_total",
                "Takedowns lifted by a moderator.",
                self.takedowns_lifted.get(),
            ),
            (
                "relink_conversions_total",
                "Conversions posted and attributed to their click.",
                self.conversions_recorded.get(),
            ),
            (
                "relink_conversions_duplicate_total",
                "Conversions posted again and answered with the stored one.",
                self.conversions_duplicate.get(),
            ),
            (
                "relink_conversions_rejected_total",
                "Conversions refused: malformed, a click id that is not valid, another workspace's link, no tracking or outside the window.",
                self.conversions_rejected.get(),
            ),
            (
                "relink_housekeeping_runs_total",
                "Housekeeping passes finished: purges, partitions, rollups and reloads, once a minute.",
                self.housekeeping_runs.get(),
            ),
            (
                "relink_click_partitions_created_total",
                "Monthly click event partitions created.",
                self.partitions_created.get(),
            ),
            (
                "relink_click_partitions_dropped_total",
                "Monthly click event partitions dropped because they were older than the retention.",
                self.partitions_dropped.get(),
            ),
            (
                "relink_click_events_dropped_total",
                "Raw click events not stored because the event backlog was full; their clicks still reached the rollups.",
                self.events_dropped.get(),
            ),
            (
                "relink_click_anomalies_rate_total",
                "Link-minutes flagged by click-fraud scoring for a click rate far above the link's baseline.",
                self.anomalies_rate.get(),
            ),
            (
                "relink_click_anomalies_repeat_total",
                "Link-minutes flagged by click-fraud scoring because one visitor clicked again and again.",
                self.anomalies_repeat.get(),
            ),
            (
                "relink_click_anomaly_untracked_total",
                "Clicks not scored for anomalies because the tracker held RELINK_CLICK_ANOMALY_LINKS links.",
                self.anomaly_untracked.get(),
            ),
            (
                "relink_click_batches_replayed_total",
                "Click batches retried after a lost acknowledgement and found already committed.",
                self.batches_replayed.get(),
            ),
            (
                "relink_analytics_queries_total",
                "Analytics queries answered.",
                self.analytics_queries.get(),
            ),
            (
                "relink_analytics_queries_refused_total",
                "Analytics queries refused because they would read more than RELINK_ANALYTICS_MAX_ROWS rows.",
                self.analytics_refused.get(),
            ),
            (
                "relink_analytics_rows_scanned_total",
                "Rollup rows and visitor sketches read by answered analytics queries.",
                self.analytics_rows.get(),
            ),
            (
                "relink_live_clicks_sent_total",
                "Clicks written to live streams.",
                self.live_sent.get(),
            ),
            (
                "relink_live_clicks_lagged_total",
                "Clicks live streams missed because they fell more than RELINK_LIVE_BUFFER behind.",
                self.live_lagged.get(),
            ),
            (
                "relink_live_clicks_relayed_total",
                "Clicks relayed to live streams on other instances.",
                self.live_relayed.get(),
            ),
            (
                "relink_live_clicks_received_total",
                "Clicks received from other instances for live streams here.",
                self.live_received.get(),
            ),
            (
                "relink_live_relay_dropped_total",
                "Clicks not relayed to other instances because the relay queue was full or the notification failed.",
                self.live_relay_dropped.get(),
            ),
            (
                "relink_live_streams_refused_total",
                "Live streams refused at the per-workspace or per-instance limit.",
                self.live_refused.get(),
            ),
            (
                "relink_lookups_coalesced_total",
                "Cache misses that waited for another request's database lookup.",
                self.coalesced.get(),
            ),
            (
                "relink_lookups_shed_total",
                "Cache misses refused because too many lookups were in flight.",
                self.lookups_shed.get(),
            ),
            (
                "relink_clicks_enqueued_total",
                "Clicks accepted into the in-memory queue.",
                self.clicks_enqueued.get(),
            ),
            (
                "relink_clicks_flushed_total",
                "Clicks written to the database.",
                self.clicks_flushed.get(),
            ),
            (
                "relink_click_flushes_total",
                "Successful batch writes of click aggregates.",
                self.flushes.get(),
            ),
            (
                "relink_click_lease_grants_total",
                "Click leases granted by the database for max-click links.",
                self.lease_grants.get(),
            ),
            (
                "relink_api_requests_total",
                "Management API requests.",
                self.api_requests.get(),
            ),
            (
                "relink_api_errors_total",
                "Management API requests answered with an error.",
                self.api_errors.get(),
            ),
            (
                "relink_api_rate_limited_total",
                "Management API requests refused by the per-key rate limit.",
                self.rate_limited.get(),
            ),
            (
                "relink_api_idempotent_replays_total",
                "API v2 writes answered again from the stored answer to their Idempotency-Key.",
                self.idempotent_replays.get(),
            ),
            (
                "relink_api_permission_denied_total",
                "Management API requests refused for a missing scope or role right.",
                self.permission_denied.get(),
            ),
            (
                "relink_api_csrf_rejected_total",
                "Session-cookie requests refused for a missing or wrong CSRF token.",
                self.csrf_rejected.get(),
            ),
            (
                "relink_sign_ins_total",
                "Completed OpenID Connect sign-ins.",
                self.sign_ins.get(),
            ),
            (
                "relink_sign_in_failures_total",
                "OpenID Connect sign-in callbacks that did not start a session.",
                self.sign_in_failures.get(),
            ),
            (
                "relink_cache_invalidations_total",
                "Link cache entries invalidated by change notifications.",
                self.invalidations.get(),
            ),
            (
                "relink_redirect_requests_total",
                "Redirect requests answered.",
                self.redirect_latency.count(),
            ),
        ];
        for (name, help, value) in counters {
            let _ = writeln!(
                out,
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}"
            );
        }
        let gauges: [(&str, &str, u64); 14] = [
            (
                "relink_click_queue_depth",
                "Clicks waiting in the in-memory queue.",
                g.queue_depth as u64,
            ),
            (
                "relink_click_queue_capacity",
                "Capacity of the in-memory click queue.",
                g.queue_capacity as u64,
            ),
            (
                "relink_click_backlog_keys",
                "Aggregated click rows waiting to be written after a failed flush.",
                g.backlog_keys as u64,
            ),
            (
                "relink_cache_entries",
                "Entries in the link cache, including negative entries.",
                g.cache_entries as u64,
            ),
            (
                "relink_click_leases",
                "Max-click links with a local lease.",
                g.leases as u64,
            ),
            (
                "relink_db_pool_connections",
                "Open database connections.",
                g.db_pool_size as u64,
            ),
            (
                "relink_db_pool_idle_connections",
                "Idle database connections.",
                g.db_pool_idle as u64,
            ),
            (
                "relink_tls_certificates",
                "Custom-domain certificates loaded for the TLS listener.",
                g.tls_certificates as u64,
            ),
            (
                "relink_live_streams",
                "Open live click streams.",
                g.live_streams as u64,
            ),
            (
                "relink_reputation_prefixes",
                "Blocklist hash prefixes held in memory, 4 bytes each.",
                g.reputation_prefixes as u64,
            ),
            (
                "relink_click_anomaly_links",
                "Links whose click rate is scored for anomalies, 64 bytes each.",
                g.anomaly_links as u64,
            ),
            (
                "relink_code_filter_ready",
                "1 while the code filter holds every link key and answers made-up codes.",
                g.code_filter.ready as u64,
            ),
            (
                "relink_code_filter_keys",
                "Link keys in the code filter.",
                g.code_filter.keys as u64,
            ),
            (
                "relink_code_filter_bytes",
                "Bytes of fingerprints in the code filter.",
                g.code_filter.bytes as u64,
            ),
        ];
        for (name, help, value) in gauges {
            let _ = writeln!(
                out,
                "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {value}"
            );
        }
        let _ = writeln!(
            out,
            "# HELP relink_code_filter_syncs_total Sync round trips sent to confirm made-up codes.\n\
             # TYPE relink_code_filter_syncs_total counter\n\
             relink_code_filter_syncs_total {}",
            g.code_filter.syncs
        );
        out
    }
}

fn family<'a>(
    out: &mut String,
    name: &str,
    help: &str,
    label: &str,
    values: impl Iterator<Item = (&'a str, u64)>,
) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} counter");
    for (value, n) in values {
        let _ = writeln!(out, "{name}{{{label}=\"{value}\"}} {n}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gauges() -> Gauges {
        Gauges {
            queue_depth: 3,
            queue_capacity: 10,
            backlog_keys: 0,
            cache_entries: 7,
            leases: 1,
            db_pool_size: 2,
            db_pool_idle: 1,
            tls_certificates: 2,
            live_streams: 4,
            reputation_prefixes: 5,
            anomaly_links: 6,
            code_filter: crate::codefilter::FilterStats {
                ready: true,
                keys: 8,
                bytes: 8192,
                syncs: 9,
            },
        }
    }

    #[test]
    fn histogram_buckets_are_cumulative() {
        let h = Histogram::new(&[0.001, 0.01]);
        h.observe(Duration::from_micros(500));
        h.observe(Duration::from_millis(5));
        h.observe(Duration::from_secs(1));
        let mut out = String::new();
        h.render(&mut out, "x", "help");
        assert!(out.contains("x_bucket{le=\"0.001\"} 1\n"));
        assert!(out.contains("x_bucket{le=\"0.01\"} 2\n"));
        assert!(out.contains("x_bucket{le=\"+Inf\"} 3\n"));
        assert!(out.contains("x_count 3\n"));
        assert!(out.contains("x_sum 1.0055"));
    }

    #[test]
    fn renders_every_family() {
        let m = Metrics::default();
        m.outcome(Outcome::Redirect);
        m.outcome(Outcome::Redirect);
        m.cache(CacheResult::StaleOnError);
        m.db_error(DbOp::Flush);
        m.dropped(DropReason::QueueFull, 5);
        m.probe(ProbeResult::Blocked);
        m.redirect_latency.observe(Duration::from_micros(20));
        m.forwarded(ForwardOutcome::Answered);
        m.forwarded(ForwardOutcome::Failed);
        m.forwarded(ForwardOutcome::Failed);
        m.forward_latency.observe(Duration::from_millis(80));
        let text = m.render(&gauges());
        for needle in [
            "relink_redirects_total{outcome=\"redirect\"} 2",
            "relink_cache_requests_total{result=\"stale_on_error\"} 1",
            "relink_db_errors_total{op=\"flush\"} 1",
            "relink_clicks_dropped_total{reason=\"queue_full\"} 5",
            "relink_health_probes_total{result=\"blocked\"} 1",
            "relink_click_queue_depth 3",
            "relink_cache_entries 7",
            "relink_click_anomaly_links 6",
            "relink_code_filter_ready 1",
            "relink_code_filter_keys 8",
            "relink_code_filter_bytes 8192",
            "relink_code_filter_syncs_total 9",
            "relink_cache_requests_total{result=\"filtered\"} 0",
            "relink_redirect_requests_total 1",
            "# TYPE relink_redirect_duration_seconds histogram",
            "relink_region_forwards_total{outcome=\"answered\"} 1",
            "relink_region_forwards_total{outcome=\"unreachable\"} 0",
            "relink_region_forwards_total{outcome=\"failed\"} 2",
            "relink_region_forward_duration_seconds_bucket{le=\"0.1\"} 1",
        ] {
            assert!(text.contains(needle), "missing {needle}");
        }
        // Every non-comment line is "name{labels} value" or "name value".
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let value = line.rsplit(' ').next().unwrap();
            assert!(value.parse::<f64>().is_ok(), "bad line {line}");
        }
    }
}
