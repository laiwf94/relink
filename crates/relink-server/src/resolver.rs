//! Code → link resolution for the redirect path: cache first, then one
//! coalesced database lookup per code, with stale entries served while the
//! database is slow or down.
//!
//! A small circuit breaker keeps an outage from costing every request a
//! timeout: after a failed lookup, for [`BREAKER_COOLDOWN`] expired entries
//! are served stale at once and misses are answered "unavailable" at once.
//! When a lookup is attempted for an expired entry, the request waits at most
//! [`EXPIRED_PATIENCE`] before falling back to the stale entry; the lookup
//! itself carries on in the background.
//!
//! [`Resolver::follow`] walks the redirect chains that start at a link's
//! URLs, at most [`MAX_HOPS`] hops deep: a URL on one of this deployment's
//! domains is resolved here, like a visit, and continues at the URLs of the
//! link it names; any other URL continues at the `Location` of its redirect,
//! when a [`HopFetcher`] is given. src/reputation.rs scores every hop.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use tokio::sync::Semaphore;
use url::Url;

use crate::cache::{Cache, Freshness, Lookup};
use crate::codefilter::CodeFilter;
use crate::health::{SafeResolver, blocked_literal, is_blocked};
use crate::metrics::{CacheResult, DbOp, Metrics};
use crate::model::Link;
use crate::singleflight::SingleFlight;
use crate::store::{Db, DbError};
use crate::util::BoxFuture;

/// Where links come from on a cache miss, by [`link_key`]: the code alone
/// on the default domain, `<domain id>/<code>` on a custom one.
/// Implemented by [`Db`]; benchmarks and tests use an in-memory map.
///
/// [`link_key`]: crate::store::link_key
pub trait LinkSource: Send + Sync {
    fn load<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Link>, DbError>>;

    /// The link was invalidated: the next load must see the change.
    fn changed(&self, _key: &str) {}
}

impl LinkSource for Db {
    fn load<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Link>, DbError>> {
        Box::pin(async move { Ok(self.link_for_redirect(key).await?.map(|s| s.link)) })
    }

    fn changed(&self, key: &str) {
        self.link_changed(key);
    }
}

/// The answer for one code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolved {
    Found(Arc<Link>),
    NotFound,
    /// Nothing cached and the database could not answer.
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoadError {
    Unavailable,
    Shed,
}

type LoadResult = Result<Option<Arc<Link>>, LoadError>;

/// How long a miss waits for a database lookup slot before giving up.
const SHED_AFTER: Duration = Duration::from_millis(250);

/// After a failed lookup, how long lookups are not attempted on the request path.
pub const BREAKER_COOLDOWN: Duration = Duration::from_secs(1);

/// Longest a request with an expired (but usable) entry waits for a refresh.
pub const EXPIRED_PATIENCE: Duration = Duration::from_millis(100);

/// Open/closed state shared with the lookup tasks.
struct Breaker {
    base: Instant,
    open_until_ms: AtomicU64,
}

impl Breaker {
    fn now_ms(&self) -> u64 {
        self.base.elapsed().as_millis() as u64
    }
    fn is_open(&self) -> bool {
        self.now_ms() < self.open_until_ms.load(Ordering::Acquire)
    }
    fn trip(&self) {
        let until = self.now_ms() + BREAKER_COOLDOWN.as_millis() as u64;
        self.open_until_ms.store(until, Ordering::Release);
    }
    fn reset(&self) {
        self.open_until_ms.store(0, Ordering::Release);
    }
}

/// Cache, single flight and lookup concurrency limit around a [`LinkSource`].
pub struct Resolver {
    cache: Arc<Cache<Arc<Link>>>,
    flights: Arc<SingleFlight<String, LoadResult>>,
    source: Arc<dyn LinkSource>,
    permits: Arc<Semaphore>,
    breaker: Arc<Breaker>,
    metrics: Arc<Metrics>,
    /// Answers made-up codes without a lookup, when built (src/codefilter.rs).
    filter: Option<Arc<CodeFilter>>,
}

impl Resolver {
    pub fn new(
        cache: Cache<Arc<Link>>,
        source: Arc<dyn LinkSource>,
        max_concurrent_lookups: usize,
        metrics: Arc<Metrics>,
    ) -> Resolver {
        Resolver {
            cache: Arc::new(cache),
            flights: Arc::default(),
            source,
            permits: Arc::new(Semaphore::new(max_concurrent_lookups)),
            breaker: Arc::new(Breaker {
                base: Instant::now(),
                open_until_ms: AtomicU64::new(0),
            }),
            metrics,
            filter: None,
        }
    }

    /// Consults `filter` before looking up a code nothing is cached for,
    /// and keeps it current with every invalidation.
    pub fn with_filter(mut self, filter: Arc<CodeFilter>) -> Resolver {
        self.filter = Some(filter);
        self
    }

    pub fn filter(&self) -> Option<&Arc<CodeFilter>> {
        self.filter.as_ref()
    }

    /// Whether recent lookups failed and the request path is skipping them.
    pub fn database_suspect(&self) -> bool {
        self.breaker.is_open()
    }

    pub fn cache(&self) -> &Cache<Arc<Link>> {
        &self.cache
    }

    /// Resolves `code`. Never waits on the database when a fresh or
    /// revalidating entry exists, waits at most [`EXPIRED_PATIENCE`] when an
    /// expired one exists, and does not wait at all while the breaker is open.
    pub async fn resolve(&self, code: &str) -> Resolved {
        let to_resolved = |v: Option<Arc<Link>>| v.map_or(Resolved::NotFound, Resolved::Found);
        match self.cache.get(code, Instant::now()) {
            Lookup::Found(v, Freshness::Fresh) => {
                self.metrics.cache(if v.is_some() {
                    CacheResult::Hit
                } else {
                    CacheResult::NegativeHit
                });
                to_resolved(v)
            }
            Lookup::Found(v, Freshness::Stale) => {
                self.metrics.cache(CacheResult::Stale);
                if !self.breaker.is_open() {
                    self.flights
                        .spawn_if_idle(code.to_owned(), self.loader(code));
                }
                to_resolved(v)
            }
            Lookup::Found(v, Freshness::Expired) => {
                if self.breaker.is_open() {
                    self.metrics.cache(CacheResult::StaleOnError);
                    return to_resolved(v);
                }
                match tokio::time::timeout(EXPIRED_PATIENCE, self.load(code)).await {
                    Ok(Ok(fresh)) => {
                        self.metrics.cache(CacheResult::Miss);
                        to_resolved(fresh)
                    }
                    // Failed, or still running: serve what we have.
                    Ok(Err(_)) | Err(_) => {
                        self.metrics.cache(CacheResult::StaleOnError);
                        to_resolved(v)
                    }
                }
            }
            Lookup::Found(v, Freshness::Suspect) => {
                if self.breaker.is_open() {
                    self.metrics.cache(CacheResult::StaleOnError);
                    return to_resolved(v);
                }
                // No patience limit here: this entry may describe a link that
                // has since been disabled, so only a database failure lets us
                // fall back to it.
                match self.load(code).await {
                    Ok(fresh) => {
                        self.metrics.cache(CacheResult::Miss);
                        to_resolved(fresh)
                    }
                    Err(_) => {
                        self.metrics.cache(CacheResult::StaleOnError);
                        to_resolved(v)
                    }
                }
            }
            Lookup::Miss => {
                if let Some(filter) = &self.filter {
                    // Taken first: if the code changes meanwhile, the
                    // negative entry is stored as suspect.
                    let token = self.cache.begin_load();
                    if filter.absent(code).await {
                        self.metrics.cache(CacheResult::Filtered);
                        self.cache.insert(code, None, Instant::now(), token);
                        return Resolved::NotFound;
                    }
                }
                self.metrics.cache(CacheResult::Miss);
                if self.breaker.is_open() {
                    return Resolved::Unavailable;
                }
                match self.load(code).await {
                    Ok(v) => to_resolved(v),
                    Err(_) => Resolved::Unavailable,
                }
            }
        }
    }

    async fn load(&self, code: &str) -> LoadResult {
        match self.flights.run(code.to_owned(), self.loader(code)).await {
            Ok((result, leader)) => {
                if !leader {
                    self.metrics.coalesced.inc();
                }
                result
            }
            Err(_) => Err(LoadError::Unavailable),
        }
    }

    /// The work for one coalesced lookup. Owns everything it needs, because
    /// it runs in its own task.
    fn loader(&self, code: &str) -> impl FnOnce() -> BoxFuture<'static, LoadResult> + use<> {
        let cache = self.cache.clone();
        let source = self.source.clone();
        let permits = self.permits.clone();
        let breaker = self.breaker.clone();
        let metrics = self.metrics.clone();
        let code = code.to_owned();
        move || {
            Box::pin(async move {
                let Ok(Ok(_permit)) =
                    tokio::time::timeout(SHED_AFTER, permits.acquire_owned()).await
                else {
                    metrics.lookups_shed.inc();
                    return Err(LoadError::Shed);
                };
                let token = cache.begin_load();
                match source.load(&code).await {
                    Ok(link) => {
                        breaker.reset();
                        let value = link.map(Arc::new);
                        cache.insert(&code, value.clone(), Instant::now(), token);
                        Ok(value)
                    }
                    Err(e) => {
                        breaker.trip();
                        metrics.db_error(DbOp::Lookup);
                        tracing::warn!(error = %e, "link lookup failed");
                        Err(LoadError::Unavailable)
                    }
                }
            })
        }
    }

    /// Drops the cached entry for a changed link.
    pub fn invalidate(&self, code: &str) {
        self.metrics.invalidations.inc();
        if let Some(filter) = &self.filter {
            filter.insert(code);
        }
        self.source.changed(code);
        self.cache.invalidate(code);
    }
}

// ---------------------------------------------------------------------------
// Redirect chains

/// Most hops followed from a start URL. Browsers give up after about 20;
/// a link that needs more than five to reach a page is hiding something,
/// and is scored on what the first five show.
pub const MAX_HOPS: u8 = 5;

/// Most URLs one walk visits, start URLs included: a link's rules and
/// destinations fan out, so a chain is a tree, and this bounds its size.
pub const MAX_CHAIN_URLS: usize = 32;

/// How a hop was reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// One of the URLs the walk started at.
    Start,
    /// A URL of the link that the previous hop names on this deployment.
    Link,
    /// The `Location` of the previous hop's redirect, with its status.
    Redirect(u16),
}

/// One URL of a chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hop {
    pub url: String,
    /// Hops from the start URL it was reached from: 0 for a start URL.
    pub depth: u8,
    pub via: Via,
    /// The index in [`Chain::hops`] of the hop it was reached from.
    pub parent: Option<usize>,
}

/// The URLs a walk reached, each once, in the order reached (start URLs
/// first, then by depth).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chain {
    pub hops: Vec<Hop>,
    /// URLs whose next hop could not be learnt: the database or the remote
    /// server did not answer, or the time allowed ran out. The chain is
    /// scored as far as it is known.
    pub unresolved: usize,
    /// Next hops not followed because they were more than [`MAX_HOPS`]
    /// deep or the walk already had [`MAX_CHAIN_URLS`] URLs.
    pub cut: usize,
}

impl Chain {
    /// The start URL `index` was reached from.
    pub fn start_of(&self, mut index: usize) -> &Hop {
        while let Some(parent) = self.hops[index].parent {
            index = parent;
        }
        &self.hops[index]
    }
}

/// What a URL is to this deployment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Local {
    /// Somewhere else.
    Foreign,
    /// A link here, by its [`crate::store::link_key`].
    Link(String),
    /// One of this deployment's domains, but not a path that names a link:
    /// nothing to follow.
    Ours,
}

/// Learns where a URL on another site redirects to.
pub trait HopFetcher: Send + Sync {
    /// The status and `Location` of the redirect `url` answers with,
    /// `None` when it does not redirect. `Err` when it could not be asked.
    fn redirect<'a>(&'a self, url: &'a Url) -> BoxFuture<'a, Result<Option<(u16, String)>, ()>>;
}

/// What a walk may do.
pub struct ChainScope<'a> {
    /// Which URLs are this deployment's own.
    pub locate: &'a (dyn Fn(&Url) -> Local + Sync),
    /// Follows redirects on other sites; `None` stops a chain at the first
    /// URL that is not this deployment's.
    pub fetcher: Option<&'a dyn HopFetcher>,
    /// When remote servers stop being asked. Links here are still resolved.
    pub deadline: Instant,
}

/// The next hops of one URL.
enum Next {
    Urls(Vec<(String, Via)>),
    Unresolved,
}

/// A walk over the chains from a set of start URLs, one depth at a time,
/// so a caller can score each depth before the next is asked for.
#[derive(Clone, Debug, Default)]
pub struct Walk {
    chain: Chain,
    level: std::ops::Range<usize>,
}

impl Walk {
    /// The start URLs, each once, at most [`MAX_CHAIN_URLS`].
    pub fn new(starts: &[&str]) -> Walk {
        let mut chain = Chain::default();
        for url in starts {
            if chain.hops.iter().any(|h| h.url == *url) {
                continue;
            }
            if chain.hops.len() >= MAX_CHAIN_URLS {
                chain.cut += 1;
                continue;
            }
            chain.hops.push(Hop {
                url: (*url).to_owned(),
                depth: 0,
                via: Via::Start,
                parent: None,
            });
        }
        let level = 0..chain.hops.len();
        Walk { chain, level }
    }

    pub fn chain(&self) -> &Chain {
        &self.chain
    }

    pub fn into_chain(self) -> Chain {
        self.chain
    }

    /// The indexes in [`Chain::hops`] of the depth reached last: the start
    /// URLs before the first [`Walk::step`].
    pub fn level(&self) -> std::ops::Range<usize> {
        self.level.clone()
    }

    /// Learns the next hops of every URL of the last depth, concurrently.
    /// Returns whether any new URL was reached.
    pub async fn step(&mut self, resolver: &Resolver, scope: &ChainScope<'_>) -> bool {
        let level = self.level.clone();
        if level.is_empty() {
            return false;
        }
        let chain = &mut self.chain;
        let depth = chain.hops[level.start].depth;
        let found = join_all(
            level
                .clone()
                .map(|i| resolver.next(&chain.hops[i].url, scope)),
        )
        .await;
        let end = chain.hops.len();
        for (parent, next) in level.zip(found) {
            let urls = match next {
                Next::Urls(urls) => urls,
                Next::Unresolved => {
                    chain.unresolved += 1;
                    continue;
                }
            };
            for (url, via) in urls {
                if chain.hops.iter().any(|h| h.url == url) {
                    continue;
                }
                if depth >= MAX_HOPS || chain.hops.len() >= MAX_CHAIN_URLS {
                    chain.cut += 1;
                    continue;
                }
                chain.hops.push(Hop {
                    url,
                    depth: depth + 1,
                    via,
                    parent: Some(parent),
                });
            }
        }
        self.level = end..chain.hops.len();
        !self.level.is_empty()
    }
}

impl Resolver {
    /// Walks the chains starting at `starts` to their ends (see [`Walk`]).
    /// Links on this deployment are resolved through the cache, as a visit
    /// would; links that are disabled or do not exist end their chain.
    /// Remote servers are asked concurrently, one depth at a time, until
    /// `scope.deadline`.
    pub async fn follow(&self, starts: &[&str], scope: &ChainScope<'_>) -> Chain {
        let mut walk = Walk::new(starts);
        while walk.step(self, scope).await {}
        walk.into_chain()
    }

    /// Where `url` leads next.
    async fn next(&self, url: &str, scope: &ChainScope<'_>) -> Next {
        let Ok(parsed) = Url::parse(url) else {
            return Next::Urls(Vec::new());
        };
        match (scope.locate)(&parsed) {
            Local::Ours => Next::Urls(Vec::new()),
            Local::Link(key) => match self.resolve(&key).await {
                Resolved::Found(link) if link.enabled => Next::Urls(
                    link.web_urls()
                        .into_iter()
                        .map(|u| (u.to_owned(), Via::Link))
                        .collect(),
                ),
                Resolved::Found(_) | Resolved::NotFound => Next::Urls(Vec::new()),
                Resolved::Unavailable => Next::Unresolved,
            },
            Local::Foreign => {
                let Some(fetcher) = scope.fetcher else {
                    return Next::Urls(Vec::new());
                };
                let left = scope.deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Next::Unresolved;
                }
                match tokio::time::timeout(left, fetcher.redirect(&parsed)).await {
                    Ok(Ok(Some((status, location)))) => Next::Urls(
                        parsed
                            .join(&location)
                            .ok()
                            .filter(|u| matches!(u.scheme(), "http" | "https"))
                            .map(|u| (u.to_string(), Via::Redirect(status)))
                            .into_iter()
                            .collect(),
                    ),
                    Ok(Ok(None)) => Next::Urls(Vec::new()),
                    Ok(Err(())) | Err(_) => Next::Unresolved,
                }
            }
        }
    }
}

/// [`HopFetcher`] over HTTP: one `GET` per URL, redirects not followed and
/// bodies not read, through the health checker's resolver, so a chain can
/// never be walked into a private network (src/health.rs).
pub struct HttpHops {
    client: reqwest::Client,
    resolver: SafeResolver,
}

impl HttpHops {
    pub fn new(allow_private: bool, timeout: Duration) -> Result<HttpHops, reqwest::Error> {
        let resolver = SafeResolver { allow_private };
        let client = reqwest::Client::builder()
            .dns_resolver(resolver)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(timeout)
            .connect_timeout(timeout)
            .pool_max_idle_per_host(0)
            .user_agent("relink-link-check/1.0")
            .build()?;
        Ok(HttpHops { client, resolver })
    }
}

impl HopFetcher for HttpHops {
    fn redirect<'a>(&'a self, url: &'a Url) -> BoxFuture<'a, Result<Option<(u16, String)>, ()>> {
        Box::pin(async move {
            // A host the health checker may not reach is not asked, and
            // not counted as unanswered: that is policy, not an outage.
            if blocked_literal(url, self.resolver) {
                return Ok(None);
            }
            let resp = match self.client.get(url.as_str()).send().await {
                Ok(r) => r,
                Err(e) if is_blocked(&e) => return Ok(None),
                Err(_) => return Err(()),
            };
            let status = resp.status().as_u16();
            if !matches!(status, 301 | 302 | 303 | 307 | 308) {
                return Ok(None);
            }
            Ok(resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .filter(|l| !l.is_empty() && l.len() <= 4096)
                .map(|l| (status, l.to_owned())))
        })
    }
}

#[cfg(test)]
pub mod memory {
    //! An in-memory [`LinkSource`] with failure injection and a call counter.

    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Default)]
    pub struct MemorySource {
        pub links: Mutex<HashMap<String, Link>>,
        pub down: AtomicBool,
        pub calls: AtomicUsize,
        pub delay: Mutex<Duration>,
    }

    impl LinkSource for MemorySource {
        fn load<'a>(&'a self, code: &'a str) -> BoxFuture<'a, Result<Option<Link>, DbError>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let delay = *self.delay.lock().unwrap();
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                if self.down.load(Ordering::SeqCst) {
                    return Err(DbError::Unavailable("down".into()));
                }
                Ok(self.links.lock().unwrap().get(code).cloned())
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::memory::MemorySource;
    use super::*;
    use crate::cache::Config;
    use crate::model::Destination;
    use std::sync::atomic::Ordering;

    pub fn link(code: &str) -> Link {
        Link {
            id: 1,
            code: code.into(),
            destinations: vec![Destination {
                url: "https://example.com/".into(),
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

    fn resolver(source: Arc<MemorySource>, cfg: Config) -> (Resolver, Arc<Metrics>) {
        let metrics = Arc::new(Metrics::default());
        (
            Resolver::new(Cache::new(cfg), source, 4, metrics.clone()),
            metrics,
        )
    }

    fn cfg() -> Config {
        Config {
            capacity: 1000,
            ttl: Duration::from_secs(60),
            negative_ttl: Duration::from_secs(60),
            stale_while_revalidate: Duration::from_secs(60),
            stale_if_error: Duration::from_secs(3600),
        }
    }

    #[tokio::test]
    async fn caches_hits_and_misses() {
        let src = Arc::new(MemorySource::default());
        src.links.lock().unwrap().insert("abc".into(), link("abc"));
        let (r, m) = resolver(src.clone(), cfg());
        assert!(matches!(r.resolve("abc").await, Resolved::Found(_)));
        assert!(matches!(r.resolve("abc").await, Resolved::Found(_)));
        assert_eq!(r.resolve("nope").await, Resolved::NotFound);
        assert_eq!(r.resolve("nope").await, Resolved::NotFound);
        assert_eq!(src.calls.load(Ordering::SeqCst), 2);
        assert_eq!(m.cache_count(CacheResult::Hit), 1);
        assert_eq!(m.cache_count(CacheResult::NegativeHit), 1);
        assert_eq!(m.cache_count(CacheResult::Miss), 2);
    }

    /// The filter's keys, and syncs handed straight back to it.
    struct FilterRig(Arc<MemorySource>, Arc<crate::codefilter::CodeFilter>);

    impl crate::codefilter::KeySource for FilterRig {
        fn estimate(&self) -> BoxFuture<'_, Result<usize, DbError>> {
            Box::pin(async { Ok(0) })
        }
        fn page(&self, after: i64, _: i64) -> BoxFuture<'_, Result<Vec<(i64, String)>, DbError>> {
            Box::pin(async move {
                let links = self.0.links.lock().unwrap();
                if after > 0 {
                    return Ok(Vec::new());
                }
                Ok(links.keys().map(|k| (1, k.clone())).collect())
            })
        }
    }

    impl crate::codefilter::SyncSender for FilterRig {
        fn send<'a>(&'a self, _: &'a str, n: u64) -> BoxFuture<'a, Result<(), DbError>> {
            Box::pin(async move {
                self.1.heard(&n.to_string());
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn the_code_filter_answers_made_up_codes() {
        use crate::codefilter::{CodeFilter, run_builds, run_syncs};
        let src = Arc::new(MemorySource::default());
        src.links.lock().unwrap().insert("abc".into(), link("abc"));
        let filter = Arc::new(CodeFilter::default());
        let metrics = Arc::new(Metrics::default());
        let r = Resolver::new(Cache::new(cfg()), src.clone(), 4, metrics.clone())
            .with_filter(filter.clone());
        assert!(r.filter().is_some());
        let rig = Arc::new(FilterRig(src.clone(), filter.clone()));
        let (_stop, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(run_builds(filter.clone(), rig.clone(), rx.clone()));
        tokio::spawn(run_syncs(filter.clone(), rig, rx));

        // Not built yet: looked up as before.
        assert_eq!(r.resolve("nope").await, Resolved::NotFound);
        assert_eq!(src.calls.load(Ordering::SeqCst), 1);

        filter.feed_up();
        while !filter.is_ready() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // Made up: answered without a lookup, then from the negative cache.
        assert_eq!(r.resolve("madeup").await, Resolved::NotFound);
        assert_eq!(r.resolve("madeup").await, Resolved::NotFound);
        assert_eq!(src.calls.load(Ordering::SeqCst), 1);
        assert_eq!(metrics.cache_count(CacheResult::Filtered), 1);
        assert_eq!(metrics.cache_count(CacheResult::NegativeHit), 1);
        // A real link is still looked up.
        assert!(matches!(r.resolve("abc").await, Resolved::Found(_)));
        assert_eq!(src.calls.load(Ordering::SeqCst), 2);

        // A link created elsewhere: its notification invalidates the code,
        // which puts it in the filter, so the next request looks it up.
        src.links.lock().unwrap().insert("new".into(), link("new"));
        r.invalidate("madeup");
        r.invalidate("new");
        assert!(matches!(r.resolve("new").await, Resolved::Found(_)));
        assert_eq!(src.calls.load(Ordering::SeqCst), 3);
        assert_eq!(filter.stats().keys, 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn miss_storm_hits_the_source_once() {
        let src = Arc::new(MemorySource::default());
        src.links.lock().unwrap().insert("hot".into(), link("hot"));
        *src.delay.lock().unwrap() = Duration::from_millis(50);
        let (r, m) = resolver(src.clone(), cfg());
        let r = Arc::new(r);
        let tasks: Vec<_> = (0..200)
            .map(|_| {
                let r = r.clone();
                tokio::spawn(async move { r.resolve("hot").await })
            })
            .collect();
        for t in tasks {
            assert!(matches!(t.await.unwrap(), Resolved::Found(_)));
        }
        assert_eq!(src.calls.load(Ordering::SeqCst), 1);
        assert_eq!(m.coalesced.get(), 199);
    }

    #[tokio::test]
    async fn serves_stale_when_source_is_down() {
        let src = Arc::new(MemorySource::default());
        src.links.lock().unwrap().insert("abc".into(), link("abc"));
        let (r, m) = resolver(
            src.clone(),
            Config {
                ttl: Duration::ZERO,
                stale_while_revalidate: Duration::ZERO,
                ..cfg()
            },
        );
        assert!(matches!(r.resolve("abc").await, Resolved::Found(_)));
        src.down.store(true, Ordering::SeqCst);
        assert!(matches!(r.resolve("abc").await, Resolved::Found(_)));
        assert_eq!(m.cache_count(CacheResult::StaleOnError), 1);
        assert!(r.database_suspect(), "the failure opens the breaker");
        // While open: no lookups at all, stale served, misses refused at once.
        let calls = src.calls.load(Ordering::SeqCst);
        assert!(matches!(r.resolve("abc").await, Resolved::Found(_)));
        assert_eq!(r.resolve("other").await, Resolved::Unavailable);
        assert_eq!(src.calls.load(Ordering::SeqCst), calls);
        assert_eq!(m.cache_count(CacheResult::StaleOnError), 2);
        // After the cool-down, lookups resume; a failure re-opens it.
        tokio::time::sleep(BREAKER_COOLDOWN).await;
        assert_eq!(r.resolve("other").await, Resolved::Unavailable);
        assert_eq!(m.db_error_count(DbOp::Lookup), 2);
        // Recovery.
        src.down.store(false, Ordering::SeqCst);
        src.links.lock().unwrap().remove("abc");
        tokio::time::sleep(BREAKER_COOLDOWN).await;
        assert_eq!(r.resolve("abc").await, Resolved::NotFound);
        assert!(!r.database_suspect());
    }

    #[tokio::test]
    async fn slow_refresh_of_expired_entry_serves_stale_after_patience() {
        let src = Arc::new(MemorySource::default());
        src.links.lock().unwrap().insert("abc".into(), link("abc"));
        let (r, m) = resolver(
            src.clone(),
            Config {
                ttl: Duration::ZERO,
                stale_while_revalidate: Duration::ZERO,
                ..cfg()
            },
        );
        assert!(matches!(r.resolve("abc").await, Resolved::Found(_)));
        *src.delay.lock().unwrap() = Duration::from_millis(300);
        let mut changed = link("abc");
        changed.enabled = false;
        src.links.lock().unwrap().insert("abc".into(), changed);
        let started = Instant::now();
        match r.resolve("abc").await {
            Resolved::Found(l) => assert!(l.enabled, "the old entry, served after the patience"),
            other => panic!("unexpected {other:?}"),
        }
        let waited = started.elapsed();
        assert!(
            waited >= EXPIRED_PATIENCE && waited < Duration::from_millis(250),
            "{waited:?}"
        );
        assert_eq!(m.cache_count(CacheResult::StaleOnError), 1);
        // The refresh finished in the background.
        tokio::time::sleep(Duration::from_millis(300)).await;
        *src.delay.lock().unwrap() = Duration::ZERO;
        let calls = src.calls.load(Ordering::SeqCst);
        match r.resolve("abc").await {
            Resolved::Found(l) => {
                // Expired again (ttl 0) and refreshed quickly this time.
                assert!(!l.enabled);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(src.calls.load(Ordering::SeqCst), calls + 1);
    }

    #[tokio::test]
    async fn stale_entries_refresh_in_background() {
        let src = Arc::new(MemorySource::default());
        src.links.lock().unwrap().insert("abc".into(), link("abc"));
        let (r, m) = resolver(
            src.clone(),
            Config {
                ttl: Duration::ZERO,
                ..cfg()
            },
        );
        assert!(matches!(r.resolve("abc").await, Resolved::Found(_)));
        src.links.lock().unwrap().remove("abc");
        // Served from cache immediately, refreshed behind the scenes.
        assert!(matches!(r.resolve("abc").await, Resolved::Found(_)));
        assert_eq!(m.cache_count(CacheResult::Stale), 1);
        for _ in 0..100 {
            if src.calls.load(Ordering::SeqCst) == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(r.resolve("abc").await, Resolved::NotFound);
    }

    #[tokio::test]
    async fn invalidate_forces_a_reload() {
        let src = Arc::new(MemorySource::default());
        src.links.lock().unwrap().insert("abc".into(), link("abc"));
        let (r, m) = resolver(src.clone(), cfg());
        assert!(matches!(r.resolve("abc").await, Resolved::Found(_)));
        let mut changed = link("abc");
        changed.enabled = false;
        src.links.lock().unwrap().insert("abc".into(), changed);
        r.invalidate("abc");
        match r.resolve("abc").await {
            Resolved::Found(l) => assert!(!l.enabled),
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(m.invalidations.get(), 1);
        assert_eq!(r.cache().len(), 1);
    }

    #[tokio::test]
    async fn a_load_that_raced_a_disable_is_not_served_without_asking_again() {
        let src = Arc::new(MemorySource::default());
        src.links.lock().unwrap().insert("abc".into(), link("abc"));
        *src.delay.lock().unwrap() = Duration::from_millis(100);
        let (r, _) = resolver(src.clone(), cfg());
        let r = Arc::new(r);
        // A miss starts loading the enabled link...
        let first = {
            let r = r.clone();
            tokio::spawn(async move { r.resolve("abc").await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        // ...the link is disabled and invalidated while that load runs.
        let mut disabled = link("abc");
        disabled.enabled = false;
        src.links.lock().unwrap().insert("abc".into(), disabled);
        r.invalidate("abc");
        assert!(matches!(first.await.unwrap(), Resolved::Found(_)));
        // The raced result is cached as suspect: the next request reloads,
        // even though that takes longer than the expired-entry patience.
        let started = Instant::now();
        match r.resolve("abc").await {
            Resolved::Found(l) => assert!(!l.enabled),
            other => panic!("unexpected {other:?}"),
        }
        assert!(started.elapsed() >= Duration::from_millis(100));
        // When the database is down, the suspect entry is still better than nothing.
        r.cache().bump_epoch();
        src.down.store(true, Ordering::SeqCst);
        assert!(matches!(r.resolve("abc").await, Resolved::Found(_)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sheds_when_lookups_are_saturated() {
        let src = Arc::new(MemorySource::default());
        *src.delay.lock().unwrap() = Duration::from_millis(400);
        let metrics = Arc::new(Metrics::default());
        let r = Arc::new(Resolver::new(
            Cache::new(cfg()),
            src.clone(),
            1,
            metrics.clone(),
        ));
        let slow = {
            let r = r.clone();
            tokio::spawn(async move { r.resolve("aaa").await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(r.resolve("bbb").await, Resolved::Unavailable);
        assert_eq!(metrics.lookups_shed.get(), 1);
        assert_eq!(slow.await.unwrap(), Resolved::NotFound);
    }

    // -----------------------------------------------------------------------
    // Redirect chains

    /// Remote redirects by URL, with a call counter and optional failures.
    #[derive(Default)]
    struct Remote {
        redirects: std::collections::HashMap<String, (u16, String)>,
        failing: Vec<String>,
        delay: Duration,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl HopFetcher for Remote {
        fn redirect<'a>(
            &'a self,
            url: &'a Url,
        ) -> BoxFuture<'a, Result<Option<(u16, String)>, ()>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if !self.delay.is_zero() {
                    tokio::time::sleep(self.delay).await;
                }
                if self.failing.iter().any(|f| f == url.as_str()) {
                    return Err(());
                }
                Ok(self.redirects.get(url.as_str()).cloned())
            })
        }
    }

    /// `s.test/<code>` is a link here; `s.test/` itself is ours too.
    fn locate_test(u: &Url) -> Local {
        if u.host_str() != Some("s.test") {
            return Local::Foreign;
        }
        match u.path().trim_start_matches('/') {
            "" => Local::Ours,
            code => Local::Link(code.to_owned()),
        }
    }

    fn to(code: &str, urls: &[&str]) -> Link {
        let mut l = link(code);
        l.destinations = urls
            .iter()
            .map(|u| Destination {
                url: (*u).into(),
                weight: 1,
            })
            .collect();
        l
    }

    fn put(src: &MemorySource, l: Link) {
        src.links.lock().unwrap().insert(l.code.clone(), l);
    }

    fn urls(c: &Chain) -> Vec<(&str, u8, Via)> {
        c.hops
            .iter()
            .map(|h| (h.url.as_str(), h.depth, h.via))
            .collect()
    }

    async fn walk(r: &Resolver, starts: &[&str], remote: Option<&Remote>) -> Chain {
        let scope = ChainScope {
            locate: &locate_test,
            fetcher: remote.map(|f| f as &dyn HopFetcher),
            deadline: Instant::now() + Duration::from_secs(5),
        };
        r.follow(starts, &scope).await
    }

    #[tokio::test]
    async fn chains_go_through_links_here_and_redirects_elsewhere() {
        let src = Arc::new(MemorySource::default());
        put(
            &src,
            to("a", &["https://s.test/b", "https://plain.example/"]),
        );
        let mut b = to("b", &["https://short.example/x"]);
        b.fallback_url = Some("https://s.test/".into());
        put(&src, b);
        let (r, _) = resolver(src.clone(), cfg());
        let remote = Remote {
            redirects: [
                (
                    "https://short.example/x".to_owned(),
                    (301, "/y?z=1".to_owned()),
                ),
                (
                    "https://short.example/y?z=1".to_owned(),
                    (302, "https://evil.example/login".to_owned()),
                ),
            ]
            .into(),
            ..Remote::default()
        };
        let c = walk(&r, &["https://s.test/a"], Some(&remote)).await;
        assert_eq!(
            urls(&c),
            [
                ("https://s.test/a", 0, Via::Start),
                ("https://s.test/b", 1, Via::Link),
                ("https://plain.example/", 1, Via::Link),
                ("https://short.example/x", 2, Via::Link),
                ("https://s.test/", 2, Via::Link),
                ("https://short.example/y?z=1", 3, Via::Redirect(301)),
                ("https://evil.example/login", 4, Via::Redirect(302)),
            ]
        );
        assert_eq!(c.start_of(6).url, "https://s.test/a");
        assert_eq!(c.hops[6].parent, Some(5));
        assert_eq!((c.unresolved, c.cut), (0, 0));
        // plain.example, short.example twice and evil.example were asked;
        // this deployment's own URLs never are.
        assert_eq!(remote.calls.load(Ordering::SeqCst), 4);

        // Without a fetcher a chain stops at the first other site, and the
        // links here are served from the cache the walk filled.
        let calls = src.calls.load(Ordering::SeqCst);
        let c = walk(&r, &["https://s.test/a"], None).await;
        assert_eq!(c.hops.len(), 5);
        assert_eq!(src.calls.load(Ordering::SeqCst), calls);
    }

    #[tokio::test]
    async fn chains_stop_at_five_hops_and_thirty_two_urls_and_never_loop() {
        let src = Arc::new(MemorySource::default());
        // l0 -> l1 -> ... -> l7, and l7 back to l0.
        for i in 0..8 {
            put(
                &src,
                to(
                    &format!("l{i}"),
                    &[&format!("https://s.test/l{}", (i + 1) % 8)],
                ),
            );
        }
        let (r, _) = resolver(src.clone(), cfg());
        let c = walk(&r, &["https://s.test/l0"], None).await;
        assert_eq!(c.hops.len(), 1 + MAX_HOPS as usize);
        assert_eq!(c.hops.last().unwrap().url, "https://s.test/l5");
        assert_eq!(c.hops.last().unwrap().depth, MAX_HOPS);
        assert_eq!(c.cut, 1, "l6 is one hop too deep");
        // A loop shorter than five hops ends where it closes.
        put(&src, to("x", &["https://s.test/y"]));
        put(&src, to("y", &["https://s.test/x"]));
        let c = walk(&r, &["https://s.test/x"], None).await;
        assert_eq!(c.hops.len(), 2);
        assert_eq!(c.cut, 0);
        // A wide fan-out is bounded.
        let wide: Vec<String> = (0..40).map(|i| format!("https://w{i}.example/")).collect();
        let wide_refs: Vec<&str> = wide.iter().map(String::as_str).collect();
        put(&src, to("wide", &wide_refs));
        let c = walk(&r, &["https://s.test/wide"], None).await;
        assert_eq!(c.hops.len(), MAX_CHAIN_URLS);
        assert_eq!(c.cut, 40 - (MAX_CHAIN_URLS - 1));
        let c = walk(&r, &wide_refs, None).await;
        assert_eq!(c.hops.len(), MAX_CHAIN_URLS);
        assert_eq!(c.cut, 40 - MAX_CHAIN_URLS);
        // Starts are taken once each.
        let c = walk(&r, &["https://a.example/", "https://a.example/"], None).await;
        assert_eq!(c.hops.len(), 1);
    }

    #[tokio::test]
    async fn disabled_missing_and_unreachable_links_end_their_chain() {
        let src = Arc::new(MemorySource::default());
        let mut off = to("off", &["https://evil.example/"]);
        off.enabled = false;
        put(&src, off);
        let (r, m) = resolver(src.clone(), cfg());
        let c = walk(
            &r,
            &["https://s.test/off", "https://s.test/gone", "nonsense"],
            None,
        )
        .await;
        assert_eq!(c.hops.len(), 3);
        assert_eq!(c.unresolved, 0);
        // With the database down a link here cannot be resolved: counted.
        src.down.store(true, Ordering::SeqCst);
        let c = walk(&r, &["https://s.test/other"], None).await;
        assert_eq!((c.hops.len(), c.unresolved), (1, 1));
        assert_eq!(m.db_error_count(DbOp::Lookup), 1);
    }

    #[tokio::test]
    async fn remote_failures_and_the_deadline_leave_hops_unresolved() {
        let src = Arc::new(MemorySource::default());
        let (r, _) = resolver(src.clone(), cfg());
        let remote = Remote {
            redirects: [
                (
                    "https://a.example/".to_owned(),
                    (308, "ftp://files.example/".to_owned()),
                ),
                (
                    "https://b.example/".to_owned(),
                    (302, "http://[::1".to_owned()),
                ),
            ]
            .into(),
            failing: vec!["https://down.example/".to_owned()],
            ..Remote::default()
        };
        let c = walk(
            &r,
            &[
                "https://a.example/",
                "https://b.example/",
                "https://down.example/",
            ],
            Some(&remote),
        )
        .await;
        // Not-web and malformed locations end the chain; a failure is counted.
        assert_eq!(c.hops.len(), 3);
        assert_eq!(c.unresolved, 1);

        let slow = Remote {
            delay: Duration::from_millis(200),
            ..Remote::default()
        };
        let scope = ChainScope {
            locate: &locate_test,
            fetcher: Some(&slow),
            deadline: Instant::now() + Duration::from_millis(50),
        };
        let started = Instant::now();
        let c = r.follow(&["https://slow.example/"], &scope).await;
        assert!(started.elapsed() < Duration::from_millis(180));
        assert_eq!(c.unresolved, 1);
        // Past the deadline nobody is asked at all.
        let calls = slow.calls.load(Ordering::SeqCst);
        let c = r.follow(&["https://late.example/"], &scope).await;
        assert_eq!(c.unresolved, 1);
        assert_eq!(slow.calls.load(Ordering::SeqCst), calls);
    }

    /// One redirect, then a page, then a server that is not listening.
    #[tokio::test]
    async fn http_hops_read_the_location_of_redirects_only() {
        use axum::http::{StatusCode, header};
        use axum::response::IntoResponse;
        let app = axum::Router::new()
            .route(
                "/r",
                axum::routing::get(|| async {
                    (StatusCode::FOUND, [(header::LOCATION, "/page")]).into_response()
                }),
            )
            .route(
                "/empty",
                axum::routing::get(|| async {
                    (StatusCode::MOVED_PERMANENTLY, [(header::LOCATION, "")]).into_response()
                }),
            )
            .route("/page", axum::routing::get(|| async { "hello" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let hops = HttpHops::new(true, Duration::from_secs(2)).unwrap();
        let at = |p: &str| Url::parse(&format!("http://{addr}{p}")).unwrap();
        assert_eq!(
            hops.redirect(&at("/r")).await,
            Ok(Some((302, "/page".to_owned())))
        );
        assert_eq!(hops.redirect(&at("/page")).await, Ok(None));
        assert_eq!(hops.redirect(&at("/empty")).await, Ok(None));
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = Url::parse(&format!("http://{}/", closed.local_addr().unwrap())).unwrap();
        drop(closed);
        assert_eq!(hops.redirect(&dead).await, Err(()));
        // Without private destinations allowed, loopback is never asked:
        // not by address, and not by a name that resolves only to it.
        let strict = HttpHops::new(false, Duration::from_secs(2)).unwrap();
        assert_eq!(strict.redirect(&at("/r")).await, Ok(None));
        let named = Url::parse(&format!("http://localhost:{}/r", addr.port())).unwrap();
        assert_eq!(strict.redirect(&named).await, Ok(None));
    }
}
