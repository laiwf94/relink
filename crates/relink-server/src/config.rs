//! Configuration from environment variables. The full list, with defaults,
//! is in the documentation of the `relink` binary (src/main.rs).

use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;
use std::time::Duration;

use axum::http::HeaderName;

use crate::abuse::{AbuseConfig, DEFAULT_POW_BITS, MAX_POW_BITS};
use crate::acme::AcmeConfig;
use crate::analytics;
use crate::cache;
use crate::clicks::{self, AnomalyConfig, FlushConfig};
use crate::code::{MAX_CODE_LEN, MIN_CODE_LEN};
use crate::destination::Policy;
use crate::live::LiveConfig;
use crate::oidc::OidcConfig;
use crate::partitions;
use crate::ratelimit::Rate;
use crate::reputation::{self, ChainFollow, RecheckConfig, ReputationConfig};
use crate::tls::TlsConfig;
use crate::trust::TrustedProxies;
use crate::util::hex_decode;

/// Most read replicas `RELINK_DATABASE_REPLICA_URLS` may name.
pub const MAX_REPLICAS: usize = 16;
use crate::velocity::VelocityConfig;
use relink_core::lookalike::BrandList;
use relink_core::model::AbuseCategory;

pub const DEFAULT_KV_API_BASE: &str = "https://api.cloudflare.com/client/v4";

/// Where and how to publish link records for the edge.
#[derive(Clone)]
pub struct KvConfig {
    pub api_base: String,
    pub account_id: String,
    pub namespace_id: String,
    pub api_token: String,
    /// The Cloudflare zone whose custom hostnames (Cloudflare for SaaS)
    /// route verified custom domains to the Worker; `None` leaves custom
    /// hostnames to the operator.
    pub zone_id: Option<String>,
    /// The Worker's `/.relink/invalidate`, where each round of written keys
    /// and versions is pushed with the edge token; `None` leaves the edge
    /// to KV's propagation alone.
    pub invalidate_url: Option<String>,
    /// How often the outbox is checked when no change notification arrives.
    pub poll: Duration,
    /// How often KV is compared with the database in full.
    pub reconcile: Duration,
}

impl fmt::Debug for KvConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KvConfig")
            .field("api_base", &self.api_base)
            .field("account_id", &self.account_id)
            .field("namespace_id", &self.namespace_id)
            .field("api_token", &"<redacted>")
            .field("zone_id", &self.zone_id)
            .field("invalidate_url", &self.invalidate_url)
            .field("poll", &self.poll)
            .field("reconcile", &self.reconcile)
            .finish()
    }
}

/// Health worker settings.
#[derive(Clone, Copy, Debug)]
pub struct HealthConfig {
    pub enabled: bool,
    /// How often each link is checked.
    pub interval: Duration,
    /// Probes in flight at once.
    pub concurrency: usize,
    /// Probes per second to any one host.
    pub per_host_rps: f64,
    pub timeout: Duration,
    /// Consecutive failures before a destination is unhealthy.
    pub failure_threshold: i16,
    /// Links claimed per round.
    pub batch: i64,
}

/// Webhook delivery settings (`RELINK_WEBHOOK_*`, src/webhooks.rs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WebhookConfig {
    /// Run the delivery worker on this instance.
    pub enabled: bool,
    /// How often due deliveries are looked for when the last batch was not
    /// full.
    pub poll: Duration,
    /// Deliveries in flight at once.
    pub concurrency: usize,
    /// Bound on one try, connecting included.
    pub timeout: Duration,
    /// Tries before a delivery is failed.
    pub max_attempts: u32,
    /// Wait after the first failed try; doubled after each further one.
    pub retry_base: Duration,
    /// Longest wait between tries.
    pub retry_max: Duration,
    /// Days finished deliveries are kept in the log.
    pub retention_days: u32,
}

/// Background job settings (`RELINK_JOB_*`, src/jobs.rs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobConfig {
    /// Run the job worker on this instance.
    pub enabled: bool,
    /// How often runnable jobs are looked for when none was found.
    pub poll: Duration,
    /// How long a worker holds a job between two of its steps; another
    /// worker takes the job over once it runs out.
    pub lease: Duration,
    /// How long a worker stays on one job before it lets the next one run.
    pub slice: Duration,
    /// Largest import upload, in bytes.
    pub max_upload: u64,
    /// Days finished jobs, and an export's file, are kept.
    pub retention_days: u32,
}

/// Longest retention of hourly click rollups, in days (ten years).
pub const MAX_HOURLY_RETENTION_DAYS: u32 = 3_660;

/// Everything the server needs.
#[derive(Clone)]
pub struct Config {
    pub database_url: String,
    /// Read replicas of `database_url` (`RELINK_DATABASE_REPLICA_URLS`,
    /// comma-separated), for redirect lookups on a cache miss.
    pub database_replica_urls: Vec<String>,
    /// API reads may use the replicas too (`RELINK_REPLICA_API_READS`).
    pub replica_api_reads: bool,
    /// `database_url` (and the replica URLs) reach Postgres through a
    /// transaction-mode pooler (`RELINK_DATABASE_POOLER=transaction`).
    pub database_pooler: bool,
    /// The primary without the pooler (`RELINK_DATABASE_DIRECT_URL`), for
    /// what needs one session: migrations and the change listener. Set
    /// exactly when `database_pooler` is.
    pub database_direct_url: Option<String>,
    /// An origin in the primary database's region that this one forwards
    /// API writes to (`RELINK_PRIMARY_ORIGIN`); `None` writes here.
    pub primary_origin: Option<PrimaryOrigin>,
    /// Answer made-up codes from a cuckoo filter of every link key
    /// (`RELINK_CODE_FILTER`, src/codefilter.rs).
    pub code_filter: bool,
    pub addr: SocketAddr,
    pub admin_addr: SocketAddr,
    pub public_base_url: String,
    /// The host of `public_base_url`, lowercase and without a port: the
    /// default domain, which no workspace can add as a custom one.
    pub default_host: String,
    pub code_length: usize,
    pub cookie_key: Option<[u8; 32]>,
    pub cookie_secure: bool,
    pub country_header: Option<HeaderName>,
    /// Header with the subdivision part of the visitor's ISO 3166-2 region
    /// (`CA` for `US-CA`), read by targeting rules.
    pub region_header: Option<HeaderName>,
    pub client_ip_header: Option<HeaderName>,
    /// Peers whose forwarding headers are believed.
    pub trusted_proxies: TrustedProxies,
    pub destination_policy: Policy,
    pub cache: cache::Config,
    pub lookup_concurrency: usize,
    pub click_queue: usize,
    pub flush: FlushConfig,
    pub max_lease: i64,
    pub health: HealthConfig,
    /// How often the scheduler looks for due link schedules.
    pub schedule_poll: Duration,
    /// How often an optimised split's arms are counted and, when they
    /// changed, republished (src/bandit.rs).
    pub bandit_publish: Duration,
    /// Calendar months of raw click events kept, the current one included.
    pub click_events_retention_months: u32,
    /// Days of hourly click rollups and hourly visitor sketches kept.
    pub click_hourly_retention_days: u32,
    /// Rollup rows and sketches one analytics query may read.
    pub analytics_max_rows: u64,
    /// Live click streams (src/live.rs).
    pub live: LiveConfig,
    /// Webhook deliveries (src/webhooks.rs).
    pub webhooks: WebhookConfig,
    /// Imports, exports and bulk patches (src/jobs.rs).
    pub jobs: JobConfig,
    /// Blocklist feeds (src/reputation.rs).
    pub reputation: ReputationConfig,
    /// Abuse reports and moderation (src/abuse.rs).
    pub abuse: AbuseConfig,
    /// Hourly link limits and probation for new workspaces
    /// (src/velocity.rs).
    pub velocity: VelocityConfig,
    pub api_rate: Rate,
    /// Database lookups per second for API keys not in the auth cache.
    pub auth_lookup_rate: f64,
    /// The same, per client address.
    pub auth_lookup_rate_per_ip: f64,
    pub db_max_connections: u32,
    /// Connections for redirect lookups by code, separate from the main pool.
    pub db_lookup_connections: u32,
    pub db_timeout: Duration,
    pub redirect_max_age: u32,
    /// Shared secret the edge worker uses to post clicks; `None` disables
    /// the endpoint.
    pub edge_token: Option<String>,
    /// Publishing link records to Workers KV; `None` when not configured.
    pub kv: Option<KvConfig>,
    /// OpenID Connect sign-in; `None` when not configured.
    pub oidc: Option<OidcConfig>,
    /// How long a sign-in session lasts.
    pub session_ttl: Duration,
    pub shutdown_timeout: Duration,
    /// Recursive resolvers for domain verification lookups; `None` reads
    /// the system's from /etc/resolv.conf.
    pub dns_servers: Option<Vec<SocketAddr>>,
    /// Bound on each resolver's answer.
    pub dns_timeout: Duration,
    /// Certificates for custom domains from an ACME CA; `None` when not
    /// configured.
    pub acme: Option<AcmeConfig>,
    /// Encrypts certificate and ACME account keys before they are stored;
    /// required with `acme`.
    pub key_encryption_key: Option<[u8; 32]>,
    /// Terminating TLS; `None` when not configured.
    pub tls: Option<TlsConfig>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Secrets are never printed.
        f.debug_struct("Config")
            .field("database_url", &"<redacted>")
            .field(
                "database_replica_urls",
                &vec!["<redacted>"; self.database_replica_urls.len()],
            )
            .field("replica_api_reads", &self.replica_api_reads)
            .field("database_pooler", &self.database_pooler)
            .field(
                "database_direct_url",
                &self.database_direct_url.as_ref().map(|_| "<redacted>"),
            )
            .field("primary_origin", &self.primary_origin)
            .field("code_filter", &self.code_filter)
            .field("addr", &self.addr)
            .field("admin_addr", &self.admin_addr)
            .field("public_base_url", &self.public_base_url)
            .field("default_host", &self.default_host)
            .field("code_length", &self.code_length)
            .field("cookie_key", &self.cookie_key.map(|_| "<redacted>"))
            .field("cookie_secure", &self.cookie_secure)
            .field("country_header", &self.country_header)
            .field("region_header", &self.region_header)
            .field("client_ip_header", &self.client_ip_header)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("destination_policy", &self.destination_policy)
            .field("cache", &self.cache)
            .field("lookup_concurrency", &self.lookup_concurrency)
            .field("click_queue", &self.click_queue)
            .field("flush", &self.flush)
            .field("max_lease", &self.max_lease)
            .field("health", &self.health)
            .field(
                "click_events_retention_months",
                &self.click_events_retention_months,
            )
            .field(
                "click_hourly_retention_days",
                &self.click_hourly_retention_days,
            )
            .field("analytics_max_rows", &self.analytics_max_rows)
            .field("live", &self.live)
            .field("webhooks", &self.webhooks)
            .field("jobs", &self.jobs)
            .field("reputation", &self.reputation)
            .field("abuse", &self.abuse)
            .field("api_rate", &self.api_rate)
            .field("auth_lookup_rate", &self.auth_lookup_rate)
            .field("auth_lookup_rate_per_ip", &self.auth_lookup_rate_per_ip)
            .field("db_max_connections", &self.db_max_connections)
            .field("db_lookup_connections", &self.db_lookup_connections)
            .field("db_timeout", &self.db_timeout)
            .field("redirect_max_age", &self.redirect_max_age)
            .field(
                "edge_token",
                &self.edge_token.as_ref().map(|_| "<redacted>"),
            )
            .field("kv", &self.kv)
            .field("oidc", &self.oidc)
            .field("session_ttl", &self.session_ttl)
            .field("shutdown_timeout", &self.shutdown_timeout)
            .field("dns_servers", &self.dns_servers)
            .field("dns_timeout", &self.dns_timeout)
            .field("acme", &self.acme)
            .field(
                "key_encryption_key",
                &self.key_encryption_key.map(|_| "<redacted>"),
            )
            .field("tls", &self.tls)
            .finish()
    }
}

struct Vars<'a> {
    get: &'a dyn Fn(&str) -> Option<String>,
}

impl Vars<'_> {
    fn raw(&self, name: &str) -> Option<String> {
        (self.get)(name).filter(|v| !v.trim().is_empty())
    }

    fn parse<T>(&self, name: &str, default: T, min: T, max: T) -> Result<T, String>
    where
        T: FromStr + PartialOrd + fmt::Display + Copy,
    {
        let Some(raw) = self.raw(name) else {
            return Ok(default);
        };
        let v: T = raw
            .trim()
            .parse()
            .map_err(|_| format!("{name}: cannot parse {raw:?}"))?;
        // A value comparable to neither bound (a float NaN) is outside too.
        if !(min..=max).contains(&v) {
            return Err(format!("{name}: {v} is outside {min}..={max}"));
        }
        Ok(v)
    }

    /// An hourly link limit: a count up to ten million, or 0 for none.
    fn limit(&self, name: &str, default: u32) -> Result<Option<u32>, String> {
        self.parse(name, default, 0, 10_000_000)
            .map(|n| (n > 0).then_some(n))
    }

    fn millis(&self, name: &str, default: u64, min: u64, max: u64) -> Result<Duration, String> {
        self.parse(name, default, min, max)
            .map(Duration::from_millis)
    }

    fn bool(&self, name: &str, default: bool) -> Result<bool, String> {
        match self.raw(name).as_deref().map(str::trim) {
            None => Ok(default),
            Some("1" | "true" | "yes") => Ok(true),
            Some("0" | "false" | "no") => Ok(false),
            Some(other) => Err(format!("{name}: expected true or false, got {other:?}")),
        }
    }

    fn addr(&self, name: &str, default: &str) -> Result<SocketAddr, String> {
        let raw = self.raw(name).unwrap_or_else(|| default.to_owned());
        raw.trim()
            .parse()
            .map_err(|_| format!("{name}: {raw:?} is not an address like 0.0.0.0:8080"))
    }

    fn header(&self, name: &str, default: Option<&str>) -> Result<Option<HeaderName>, String> {
        let raw = match self.raw(name) {
            Some(v) if v.trim() == "-" => return Ok(None),
            Some(v) => v,
            None => match default {
                Some(d) => d.to_owned(),
                None => return Ok(None),
            },
        };
        HeaderName::from_str(raw.trim())
            .map(Some)
            .map_err(|_| format!("{name}: {raw:?} is not a valid header name"))
    }
}

impl Config {
    /// Reads the process environment.
    pub fn from_env() -> Result<Config, String> {
        Config::from_vars(&|k| std::env::var(k).ok())
    }

    /// Reads configuration through `get`, so tests can supply a map.
    pub fn from_vars(get: &dyn Fn(&str) -> Option<String>) -> Result<Config, String> {
        let v = Vars { get };
        let database_url = v
            .raw("RELINK_DATABASE_URL")
            .ok_or("RELINK_DATABASE_URL is required (postgres://user:pass@host/db)")?;
        let database_replica_urls: Vec<String> = v
            .raw("RELINK_DATABASE_REPLICA_URLS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(str::to_owned)
            .collect();
        if database_replica_urls.len() > MAX_REPLICAS {
            return Err(format!(
                "RELINK_DATABASE_REPLICA_URLS: at most {MAX_REPLICAS} replicas"
            ));
        }
        if let Some(bad) = database_replica_urls.iter().position(|u| {
            !(u.starts_with("postgres://") || u.starts_with("postgresql://"))
                || sqlx::postgres::PgConnectOptions::from_str(u).is_err()
        }) {
            return Err(format!(
                "RELINK_DATABASE_REPLICA_URLS: entry {} is not a valid postgres:// URL",
                bad + 1
            ));
        }
        let replica_api_reads = v.bool("RELINK_REPLICA_API_READS", false)?;
        if replica_api_reads && database_replica_urls.is_empty() {
            return Err("RELINK_REPLICA_API_READS needs RELINK_DATABASE_REPLICA_URLS".into());
        }
        let database_pooler = match v.raw("RELINK_DATABASE_POOLER").as_deref().map(str::trim) {
            None | Some("none") => false,
            Some("transaction") => true,
            Some(other) => {
                return Err(format!(
                    "RELINK_DATABASE_POOLER: expected none or transaction, got {other:?}"
                ));
            }
        };
        let database_direct_url = v
            .raw("RELINK_DATABASE_DIRECT_URL")
            .map(|u| u.trim().to_owned());
        match (&database_direct_url, database_pooler) {
            (None, true) => {
                return Err(
                    "RELINK_DATABASE_POOLER=transaction needs RELINK_DATABASE_DIRECT_URL, \
                     the primary without the pooler, for migrations and LISTEN"
                        .into(),
                );
            }
            (Some(_), false) => {
                return Err(
                    "RELINK_DATABASE_DIRECT_URL is only used with RELINK_DATABASE_POOLER=transaction"
                        .into(),
                );
            }
            (Some(u), true)
                if !(u.starts_with("postgres://") || u.starts_with("postgresql://"))
                    || sqlx::postgres::PgConnectOptions::from_str(u).is_err() =>
            {
                return Err("RELINK_DATABASE_DIRECT_URL is not a valid postgres:// URL".into());
            }
            _ => {}
        }
        let primary_origin = match v.raw("RELINK_PRIMARY_ORIGIN") {
            None => None,
            Some(raw) => Some(PrimaryOrigin {
                base: parse_origin(raw.trim())?,
                timeout: v.millis("RELINK_PRIMARY_ORIGIN_TIMEOUT_MS", 30_000, 100, 600_000)?,
            }),
        };
        let public_base_url = v
            .raw("RELINK_PUBLIC_BASE_URL")
            .unwrap_or_else(|| "http://localhost:8080".into())
            .trim()
            .trim_end_matches('/')
            .to_owned();
        if !(public_base_url.starts_with("http://") || public_base_url.starts_with("https://")) {
            return Err("RELINK_PUBLIC_BASE_URL must start with http:// or https://".into());
        }
        let default_host = url::Url::parse(&public_base_url)
            .ok()
            .and_then(|u| {
                u.host_str()
                    .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
            })
            .filter(|h| !h.is_empty())
            .ok_or("RELINK_PUBLIC_BASE_URL must name a host")?;
        let dns_servers = match v.raw("RELINK_DNS_SERVERS") {
            None => None,
            Some(list) => Some(
                list.split(',')
                    .map(|s| {
                        crate::dns::parse_server(s).ok_or_else(|| {
                            format!(
                                "RELINK_DNS_SERVERS: {:?} is not an IP address or ip:port",
                                s.trim()
                            )
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        };
        let cookie_key = match v.raw("RELINK_COOKIE_KEY") {
            None => None,
            Some(hex) => {
                let bytes = hex_decode(hex.trim())
                    .filter(|b| b.len() >= 32)
                    .ok_or("RELINK_COOKIE_KEY must be at least 64 hex characters (32 bytes)")?;
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes[..32]);
                Some(key)
            }
        };
        let edge_token = match v.raw("RELINK_EDGE_TOKEN") {
            Some(t) if t.trim().len() >= 32 => Some(t.trim().to_owned()),
            Some(_) => return Err("RELINK_EDGE_TOKEN must be at least 32 characters".into()),
            None => None,
        };
        let kv = match (
            v.raw("RELINK_KV_ACCOUNT_ID"),
            v.raw("RELINK_KV_NAMESPACE_ID"),
            v.raw("RELINK_KV_API_TOKEN"),
        ) {
            (None, None, None) => None,
            (Some(account_id), Some(namespace_id), Some(api_token)) => {
                let api_base = v
                    .raw("RELINK_KV_API_BASE")
                    .unwrap_or_else(|| DEFAULT_KV_API_BASE.into())
                    .trim()
                    .trim_end_matches('/')
                    .to_owned();
                // The API token goes to this host on every request.
                let local = api_base.starts_with("http://127.0.0.1:")
                    || api_base.starts_with("http://localhost:");
                if !api_base.starts_with("https://") && !local {
                    return Err(
                        "RELINK_KV_API_BASE must be https (or http on localhost for tests)".into(),
                    );
                }
                let safe_id = |s: &str| {
                    !s.is_empty()
                        && s.len() <= 64
                        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                };
                if !safe_id(account_id.trim()) || !safe_id(namespace_id.trim()) {
                    return Err(
                        "RELINK_KV_ACCOUNT_ID and RELINK_KV_NAMESPACE_ID must be plain identifiers"
                            .into(),
                    );
                }
                let zone_id = v
                    .raw("RELINK_KV_ZONE_ID")
                    .map(|z| z.trim().to_owned())
                    .filter(|z| !z.is_empty());
                if zone_id.as_deref().is_some_and(|z| !safe_id(z)) {
                    return Err("RELINK_KV_ZONE_ID must be a plain identifier".into());
                }
                let invalidate_url = match v.raw("RELINK_EDGE_INVALIDATE_URL") {
                    None => None,
                    Some(url) => {
                        let url = url.trim().to_owned();
                        // The edge token goes to this URL on every push.
                        let local = url.starts_with("http://127.0.0.1:")
                            || url.starts_with("http://localhost:");
                        if !url.starts_with("https://") && !local {
                            return Err("RELINK_EDGE_INVALIDATE_URL must be https (or http on localhost for tests)".into());
                        }
                        if reqwest::Url::parse(&url).is_err() {
                            return Err("RELINK_EDGE_INVALIDATE_URL is not a URL".into());
                        }
                        if edge_token.is_none() {
                            return Err("RELINK_EDGE_INVALIDATE_URL needs RELINK_EDGE_TOKEN".into());
                        }
                        Some(url)
                    }
                };
                Some(KvConfig {
                    api_base,
                    account_id: account_id.trim().to_owned(),
                    namespace_id: namespace_id.trim().to_owned(),
                    api_token: api_token.trim().to_owned(),
                    zone_id,
                    invalidate_url,
                    poll: Duration::from_millis(v.parse("RELINK_KV_POLL_MS", 1_000, 50, 60_000)?),
                    reconcile: Duration::from_secs(v.parse(
                        "RELINK_KV_RECONCILE_S",
                        3_600,
                        10,
                        86_400,
                    )?),
                })
            }
            _ => {
                return Err("set all of RELINK_KV_ACCOUNT_ID, RELINK_KV_NAMESPACE_ID and RELINK_KV_API_TOKEN, or none".into());
            }
        };
        let oidc = match (v.raw("RELINK_OIDC_ISSUER"), v.raw("RELINK_OIDC_CLIENT_ID")) {
            (None, None) => None,
            (Some(issuer), Some(client_id)) => {
                let oidc = OidcConfig {
                    issuer: issuer.trim().to_owned(),
                    client_id: client_id.trim().to_owned(),
                    client_secret: v
                        .raw("RELINK_OIDC_CLIENT_SECRET")
                        .map(|s| s.trim().to_owned()),
                    redirect_url: v
                        .raw("RELINK_OIDC_REDIRECT_URL")
                        .map(|u| u.trim().to_owned())
                        .unwrap_or_else(|| format!("{public_base_url}/v1/auth/callback")),
                    scopes: v
                        .raw("RELINK_OIDC_SCOPES")
                        .unwrap_or_else(|| "openid email profile".into())
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" "),
                    allowed_domains: v
                        .raw("RELINK_OIDC_ALLOWED_DOMAINS")
                        .unwrap_or_default()
                        .split(',')
                        .map(|d| d.trim().to_ascii_lowercase())
                        .filter(|d| !d.is_empty())
                        .collect(),
                };
                oidc.validate()?;
                Some(oidc)
            }
            _ => {
                return Err(
                    "set both RELINK_OIDC_ISSUER and RELINK_OIDC_CLIENT_ID, or neither".into(),
                );
            }
        };
        let acme = match v.raw("RELINK_ACME_DIRECTORY") {
            None => {
                if v.raw("RELINK_ACME_EMAIL").is_some() {
                    return Err("RELINK_ACME_EMAIL needs RELINK_ACME_DIRECTORY".into());
                }
                None
            }
            Some(directory) => {
                let acme = AcmeConfig {
                    directory_url: directory.trim().to_owned(),
                    email: v.raw("RELINK_ACME_EMAIL").map(|e| e.trim().to_owned()),
                    interval: v.millis("RELINK_ACME_INTERVAL_MS", 60_000, 100, 86_400_000)?,
                    order_timeout: Duration::from_secs(v.parse(
                        "RELINK_ACME_ORDER_TIMEOUT_S",
                        300,
                        5,
                        3_600,
                    )?),
                };
                acme.validate()?;
                Some(acme)
            }
        };
        let key_encryption_key = match v.raw("RELINK_KEY_ENCRYPTION_KEY") {
            None => None,
            Some(hex) => {
                let bytes = hex_decode(hex.trim())
                    .filter(|b| b.len() == 32)
                    .ok_or("RELINK_KEY_ENCRYPTION_KEY must be 64 hex characters (32 bytes)")?;
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                Some(key)
            }
        };
        if acme.is_some() && key_encryption_key.is_none() {
            return Err(
                "RELINK_ACME_DIRECTORY needs RELINK_KEY_ENCRYPTION_KEY: certificate \
                        keys are stored encrypted (64 hex characters, e.g. from \
                        `openssl rand -hex 32`)"
                    .into(),
            );
        }
        let tls = match v.raw("RELINK_TLS_ADDR") {
            None => {
                for name in ["RELINK_TLS_CERT_FILE", "RELINK_TLS_KEY_FILE"] {
                    if v.raw(name).is_some() {
                        return Err(format!("{name} needs RELINK_TLS_ADDR"));
                    }
                }
                None
            }
            Some(_) => {
                let file = |name: &str| v.raw(name).map(|p| p.trim().into());
                let tls = TlsConfig {
                    addr: v.addr("RELINK_TLS_ADDR", "0.0.0.0:8443")?,
                    cert_file: file("RELINK_TLS_CERT_FILE"),
                    key_file: file("RELINK_TLS_KEY_FILE"),
                    handshake_timeout: v.millis(
                        "RELINK_TLS_HANDSHAKE_TIMEOUT_MS",
                        10_000,
                        100,
                        120_000,
                    )?,
                };
                if tls.cert_file.is_some() != tls.key_file.is_some() {
                    return Err(
                        "set both RELINK_TLS_CERT_FILE and RELINK_TLS_KEY_FILE, or neither".into(),
                    );
                }
                if tls.cert_file.is_none() && key_encryption_key.is_none() {
                    return Err("RELINK_TLS_ADDR has no certificate to serve: set \
                                RELINK_TLS_CERT_FILE and RELINK_TLS_KEY_FILE, or \
                                RELINK_KEY_ENCRYPTION_KEY to serve custom domains' certificates"
                        .into());
                }
                Some(tls)
            }
        };
        let ttl = v.millis("RELINK_CACHE_TTL_MS", 30_000, 0, 86_400_000)?;
        let cfg = Config {
            database_url,
            database_replica_urls,
            replica_api_reads,
            database_pooler,
            database_direct_url,
            primary_origin,
            code_filter: v.bool("RELINK_CODE_FILTER", true)?,
            addr: v.addr("RELINK_ADDR", "0.0.0.0:8080")?,
            admin_addr: v.addr("RELINK_ADMIN_ADDR", "127.0.0.1:9090")?,
            public_base_url,
            default_host,
            code_length: v.parse("RELINK_CODE_LENGTH", 7, MIN_CODE_LEN, MAX_CODE_LEN)?,
            cookie_key,
            cookie_secure: v.bool("RELINK_COOKIE_SECURE", true)?,
            country_header: v.header("RELINK_COUNTRY_HEADER", None)?,
            region_header: v.header("RELINK_REGION_HEADER", None)?,
            client_ip_header: v.header("RELINK_CLIENT_IP_HEADER", None)?,
            trusted_proxies: TrustedProxies::parse(
                &v.raw("RELINK_TRUSTED_PROXIES").unwrap_or_default(),
            )
            .map_err(|e| format!("RELINK_TRUSTED_PROXIES: {e}"))?,
            destination_policy: Policy {
                allow_ip_literals: v.bool("RELINK_ALLOW_IP_LITERALS", false)?,
                allow_private: v.bool("RELINK_ALLOW_PRIVATE_DESTINATIONS", false)?,
            },
            cache: cache::Config {
                capacity: v.parse("RELINK_CACHE_CAPACITY", 100_000, 0, 50_000_000)?,
                ttl,
                negative_ttl: v.millis("RELINK_CACHE_NEGATIVE_TTL_MS", 10_000, 0, 86_400_000)?,
                stale_while_revalidate: v.millis("RELINK_CACHE_SWR_MS", 300_000, 0, 86_400_000)?,
                stale_if_error: v.millis(
                    "RELINK_CACHE_STALE_IF_ERROR_MS",
                    86_400_000,
                    0,
                    7 * 86_400_000,
                )?,
            },
            lookup_concurrency: v.parse("RELINK_LOOKUP_CONCURRENCY", 32, 1, 10_000)?,
            click_queue: v.parse("RELINK_CLICK_QUEUE", 65_536, 1, 10_000_000)?,
            flush: FlushConfig {
                interval: v.millis("RELINK_CLICK_FLUSH_MS", 1_000, 10, 60_000)?,
                batch: v.parse("RELINK_CLICK_BATCH", 5_000, 1, 1_000_000)?,
                max_backlog: v.parse("RELINK_CLICK_BACKLOG", 200_000, 2, 50_000_000)?,
                max_events: v.parse("RELINK_CLICK_EVENT_BACKLOG", 200_000, 0, 50_000_000)?,
                max_backoff: Duration::from_secs(30),
                anomaly: AnomalyConfig {
                    threshold: v.parse(
                        "RELINK_CLICK_ANOMALY_SCORE",
                        clicks::DEFAULT_ANOMALY_SCORE,
                        1.0,
                        clicks::MAX_SCORE,
                    )?,
                    min_clicks: v.parse(
                        "RELINK_CLICK_ANOMALY_MIN_CLICKS",
                        clicks::DEFAULT_ANOMALY_MIN_CLICKS,
                        2,
                        1_000_000,
                    )?,
                    max_links: v.parse(
                        "RELINK_CLICK_ANOMALY_LINKS",
                        clicks::DEFAULT_ANOMALY_LINKS,
                        0,
                        10_000_000,
                    )?,
                },
            },
            max_lease: v.parse("RELINK_LEASE_MAX", 100, 1, 1_000_000)?,
            health: HealthConfig {
                enabled: v.bool("RELINK_HEALTH_ENABLED", true)?,
                interval: Duration::from_secs(v.parse(
                    "RELINK_HEALTH_INTERVAL_S",
                    300,
                    1,
                    86_400,
                )?),
                concurrency: v.parse("RELINK_HEALTH_CONCURRENCY", 16, 1, 1_000)?,
                per_host_rps: v.parse("RELINK_HEALTH_PER_HOST_RPS", 1.0, 0.01, 1_000.0)?,
                timeout: v.millis("RELINK_HEALTH_TIMEOUT_MS", 5_000, 100, 60_000)?,
                failure_threshold: v.parse("RELINK_HEALTH_FAILURE_THRESHOLD", 2, 1, 100)?,
                batch: v.parse("RELINK_HEALTH_BATCH", 100, 1, 10_000)?,
            },
            schedule_poll: v.millis("RELINK_SCHEDULE_POLL_MS", 1_000, 10, 60_000)?,
            bandit_publish: v.millis("RELINK_BANDIT_PUBLISH_MS", 60_000, 100, 3_600_000)?,
            click_events_retention_months: v.parse(
                "RELINK_CLICK_EVENTS_RETENTION_MONTHS",
                13,
                1,
                partitions::MAX_RETENTION_MONTHS,
            )?,
            click_hourly_retention_days: v.parse(
                "RELINK_CLICK_HOURLY_RETENTION_DAYS",
                92,
                1,
                MAX_HOURLY_RETENTION_DAYS,
            )?,
            analytics_max_rows: v.parse(
                "RELINK_ANALYTICS_MAX_ROWS",
                analytics::DEFAULT_MAX_ROWS,
                analytics::MIN_MAX_ROWS,
                analytics::MAX_MAX_ROWS,
            )?,
            live: LiveConfig {
                max_per_workspace: v.parse("RELINK_LIVE_MAX_PER_WORKSPACE", 50, 1, 100_000)?,
                max_streams: v.parse("RELINK_LIVE_MAX_STREAMS", 10_000, 1, 1_000_000)?,
                buffer: v.parse("RELINK_LIVE_BUFFER", 256, 1, 65_536)?,
                relay_queue: v.parse("RELINK_LIVE_RELAY_QUEUE", 4_096, 1, 1_000_000)?,
                announce: v.millis("RELINK_LIVE_ANNOUNCE_MS", 10_000, 100, 600_000)?,
                keep_alive: v.millis("RELINK_LIVE_KEEPALIVE_MS", 15_000, 100, 600_000)?,
                max_age: Duration::from_secs(v.parse("RELINK_LIVE_MAX_AGE_S", 3_600, 1, 86_400)?),
            },
            webhooks: WebhookConfig {
                enabled: v.bool("RELINK_WEBHOOKS_ENABLED", true)?,
                poll: v.millis("RELINK_WEBHOOK_POLL_MS", 1_000, 10, 60_000)?,
                concurrency: v.parse("RELINK_WEBHOOK_CONCURRENCY", 16, 1, 1_000)?,
                timeout: v.millis("RELINK_WEBHOOK_TIMEOUT_MS", 10_000, 100, 60_000)?,
                max_attempts: v.parse("RELINK_WEBHOOK_MAX_ATTEMPTS", 12, 1, 50)?,
                retry_base: v.millis("RELINK_WEBHOOK_RETRY_BASE_MS", 30_000, 10, 3_600_000)?,
                retry_max: v.millis(
                    "RELINK_WEBHOOK_RETRY_MAX_MS",
                    21_600_000,
                    10,
                    7 * 86_400_000,
                )?,
                retention_days: v.parse("RELINK_WEBHOOK_RETENTION_DAYS", 30, 1, 3_660)?,
            },
            jobs: JobConfig {
                enabled: v.bool("RELINK_JOBS_ENABLED", true)?,
                poll: v.millis("RELINK_JOB_POLL_MS", 1_000, 10, 60_000)?,
                lease: v.millis("RELINK_JOB_LEASE_MS", 60_000, 100, 3_600_000)?,
                slice: v.millis("RELINK_JOB_SLICE_MS", 2_000, 10, 60_000)?,
                max_upload: v.parse::<u64>("RELINK_JOB_MAX_UPLOAD_MB", 256, 1, 4_096)? << 20,
                retention_days: v.parse("RELINK_JOB_RETENTION_DAYS", 7, 1, 3_660)?,
            },
            reputation: ReputationConfig {
                feeds: v
                    .raw("RELINK_REPUTATION_FEEDS")
                    .map(|f| reputation::parse_feeds(&f))
                    .transpose()?,
                fetch: v.bool("RELINK_REPUTATION_FETCH", true)?,
                refresh: Duration::from_secs(v.parse(
                    "RELINK_REPUTATION_REFRESH_S",
                    3_600,
                    1,
                    604_800,
                )?),
                poll: v.millis("RELINK_REPUTATION_POLL_MS", 10_000, 10, 600_000)?,
                timeout: v.millis("RELINK_REPUTATION_TIMEOUT_MS", 120_000, 100, 3_600_000)?,
                max_bytes: v.parse::<u64>("RELINK_REPUTATION_MAX_FEED_MB", 64, 1, 4_096)? << 20,
                max_entries: v.parse("RELINK_REPUTATION_MAX_ENTRIES", 2_000_000, 1, 100_000_000)?,
                brands: v
                    .raw("RELINK_LOOKALIKE_BRANDS")
                    .map(|b| {
                        BrandList::parse(&b).map_err(|e| format!("RELINK_LOOKALIKE_BRANDS: {e}"))
                    })
                    .transpose()?
                    .unwrap_or_default(),
                chain: match v.raw("RELINK_CHAIN_FOLLOW") {
                    None => ChainFollow::default(),
                    Some(raw) => ChainFollow::parse(&raw)
                        .ok_or("RELINK_CHAIN_FOLLOW: must be off, links or all")?,
                },
                chain_timeout: v.millis("RELINK_CHAIN_TIMEOUT_MS", 3_000, 100, 60_000)?,
                recheck: RecheckConfig {
                    interval: match v.parse("RELINK_REPUTATION_RECHECK_S", 86_400u64, 0, 2_592_000)? {
                        0 => None,
                        s => Some(Duration::from_secs(s)),
                    },
                    batch: v.parse("RELINK_REPUTATION_RECHECK_BATCH", 200, 1, 10_000)?,
                    concurrency: v.parse("RELINK_REPUTATION_RECHECK_CONCURRENCY", 4, 1, 64)?,
                    reason: match v.raw("RELINK_REPUTATION_RECHECK_REASON") {
                        None => AbuseCategory::Phishing,
                        Some(raw) => AbuseCategory::parse(raw.trim()).ok_or(
                            "RELINK_REPUTATION_RECHECK_REASON: must be phishing, malware, spam or other",
                        )?,
                    },
                },
            },
            abuse: AbuseConfig {
                pow_bits: v.parse("RELINK_ABUSE_POW_BITS", DEFAULT_POW_BITS, 0, MAX_POW_BITS)?,
                reports_per_hour: v.parse("RELINK_ABUSE_REPORTS_PER_HOUR", 30, 1, 1_000_000)?,
                moderation_token: match v.raw("RELINK_MODERATION_TOKEN") {
                    Some(t) if t.trim().len() >= 32 => Some(t.trim().to_owned()),
                    Some(_) => {
                        return Err("RELINK_MODERATION_TOKEN must be at least 32 characters".into());
                    }
                    None => None,
                },
            },
            velocity: VelocityConfig {
                links_per_hour: v.limit("RELINK_VELOCITY_LINKS_PER_HOUR", 0)?,
                probation_links_per_hour: v.limit("RELINK_PROBATION_LINKS_PER_HOUR", 100)?,
                probation_days: v.parse("RELINK_PROBATION_DAYS", 0, 0, 365)?,
            },
            api_rate: Rate {
                per_second: v.parse("RELINK_API_RATE", 10.0, 0.01, 100_000.0)?,
                burst: v.parse("RELINK_API_BURST", 20.0, 1.0, 1_000_000.0)?,
            },
            auth_lookup_rate: v.parse("RELINK_AUTH_LOOKUP_RATE", 200.0, 1.0, 1_000_000.0)?,
            auth_lookup_rate_per_ip: v.parse(
                "RELINK_AUTH_LOOKUP_RATE_PER_IP",
                5.0,
                0.01,
                1_000_000.0,
            )?,
            db_max_connections: v.parse("RELINK_DB_MAX_CONNECTIONS", 16, 1, 1_000)?,
            db_lookup_connections: v.parse("RELINK_DB_LOOKUP_CONNECTIONS", 8, 1, 1_000)?,
            db_timeout: v.millis("RELINK_DB_TIMEOUT_MS", 2_000, 50, 60_000)?,
            edge_token,
            kv,
            oidc,
            session_ttl: Duration::from_secs(v.parse(
                "RELINK_SESSION_TTL_S",
                43_200,
                300,
                30 * 86_400,
            )?),
            redirect_max_age: v.parse("RELINK_REDIRECT_MAX_AGE_S", 0, 0, 31_536_000)?,
            shutdown_timeout: Duration::from_secs(v.parse(
                "RELINK_SHUTDOWN_TIMEOUT_S",
                10,
                1,
                300,
            )?),
            dns_servers,
            dns_timeout: v.millis("RELINK_DNS_TIMEOUT_MS", 2_000, 50, 30_000)?,
            acme,
            key_encryption_key,
            tls,
        };
        if cfg.webhooks.retry_max < cfg.webhooks.retry_base {
            return Err(
                "RELINK_WEBHOOK_RETRY_MAX_MS must be at least RELINK_WEBHOOK_RETRY_BASE_MS".into(),
            );
        }
        if (cfg.country_header.is_some()
            || cfg.region_header.is_some()
            || cfg.client_ip_header.is_some())
            && cfg.trusted_proxies.is_empty()
        {
            return Err(
                "RELINK_COUNTRY_HEADER, RELINK_REGION_HEADER and RELINK_CLIENT_IP_HEADER are \
                 only read from RELINK_TRUSTED_PROXIES; set it to your CDN or load balancer \
                 addresses"
                    .into(),
            );
        }
        if cfg.primary_origin.is_some() && cfg.client_ip_header.is_none() {
            // Forwarded writes all come from this origin's address; without
            // a header to name the client in, the primary's per-address
            // limits (key lookups, abuse reports) would count every client
            // of the region as one.
            return Err(
                "RELINK_PRIMARY_ORIGIN needs RELINK_CLIENT_IP_HEADER, which forwarded writes \
                 carry the client's address in; list the regional origins in the primary \
                 origins' RELINK_TRUSTED_PROXIES"
                    .into(),
            );
        }
        Ok(cfg)
    }
}

/// Where a regional origin forwards API writes (src/region.rs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrimaryOrigin {
    /// Scheme, host and port, without a trailing slash: `https://eu.example`.
    pub base: String,
    /// Longest wait for the next byte of the primary origin's answer
    /// (`RELINK_PRIMARY_ORIGIN_TIMEOUT_MS`); a write may stream a large
    /// upload, so there is no bound on the whole exchange.
    pub timeout: Duration,
}

/// `RELINK_PRIMARY_ORIGIN`: an http or https URL with a host and nothing
/// after it but an optional `/`.
fn parse_origin(raw: &str) -> Result<String, String> {
    const ERR: &str = "RELINK_PRIMARY_ORIGIN must be an http:// or https:// origin such as \
                       https://origin.eu.example.com, without a path, query or credentials";
    let u = url::Url::parse(raw).map_err(|_| ERR)?;
    if !matches!(u.scheme(), "http" | "https")
        || u.host_str().is_none_or(str::is_empty)
        || !u.username().is_empty()
        || u.password().is_some()
        || u.path() != "/"
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err(ERR.into());
    }
    Ok(u.as_str().trim_end_matches('/').to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn from(pairs: &[(&str, &str)]) -> Result<Config, String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Config::from_vars(&move |k| map.get(k).cloned())
    }

    #[test]
    fn database_pooler() {
        let url = ("RELINK_DATABASE_URL", "postgres://u:p@pooler:6432/relink");
        let c = from(&[url]).unwrap();
        assert!(!c.database_pooler);
        assert_eq!(c.database_direct_url, None);
        let c = from(&[url, ("RELINK_DATABASE_POOLER", "none")]).unwrap();
        assert!(!c.database_pooler);
        let c = from(&[
            url,
            ("RELINK_DATABASE_POOLER", " transaction "),
            (
                "RELINK_DATABASE_DIRECT_URL",
                " postgres://u:secret@db:5432/relink ",
            ),
        ])
        .unwrap();
        assert!(c.database_pooler);
        assert_eq!(
            c.database_direct_url.as_deref(),
            Some("postgres://u:secret@db:5432/relink")
        );
        let debug = format!("{c:?}");
        assert!(debug.contains("database_pooler: true"), "{debug}");
        assert!(!debug.contains("secret"), "{debug}");
        let err = from(&[url, ("RELINK_DATABASE_POOLER", "transaction")]).unwrap_err();
        assert!(err.contains("needs RELINK_DATABASE_DIRECT_URL"), "{err}");
        let err = from(&[url, ("RELINK_DATABASE_DIRECT_URL", "postgres://db/relink")]).unwrap_err();
        assert!(err.contains("only used with"), "{err}");
        let err = from(&[url, ("RELINK_DATABASE_POOLER", "session")]).unwrap_err();
        assert!(err.contains("expected none or transaction"), "{err}");
        for bad in ["mysql://db/relink", "postgres://db:notaport/relink"] {
            let err = from(&[
                url,
                ("RELINK_DATABASE_POOLER", "transaction"),
                ("RELINK_DATABASE_DIRECT_URL", bad),
            ])
            .unwrap_err();
            assert!(err.contains("not a valid postgres:// URL"), "{bad}: {err}");
        }
    }

    #[test]
    fn primary_origin() {
        let base = [
            ("RELINK_DATABASE_URL", "postgres://x/y"),
            ("RELINK_TRUSTED_PROXIES", "10.0.0.0/8"),
            ("RELINK_CLIENT_IP_HEADER", "x-forwarded-for"),
        ];
        assert_eq!(from(&base).unwrap().primary_origin, None);
        let with = |origin: &str, extra: &[(&'static str, &'static str)]| {
            let mut pairs: Vec<(&str, &str)> = base.to_vec();
            pairs.push(("RELINK_PRIMARY_ORIGIN", origin));
            pairs.extend_from_slice(extra);
            from(&pairs)
        };
        let c = with(" https://Origin.EU.example:8443/ ", &[]).unwrap();
        assert_eq!(
            c.primary_origin,
            Some(PrimaryOrigin {
                base: "https://origin.eu.example:8443".into(),
                timeout: Duration::from_secs(30),
            })
        );
        assert!(format!("{c:?}").contains("origin.eu.example"));
        let c = with(
            "http://10.1.2.3",
            &[("RELINK_PRIMARY_ORIGIN_TIMEOUT_MS", "2500")],
        )
        .unwrap();
        let p = c.primary_origin.unwrap();
        assert_eq!(
            (p.base.as_str(), p.timeout),
            ("http://10.1.2.3", Duration::from_millis(2500))
        );
        for bad in [
            "origin.eu.example",
            "ftp://origin.eu.example",
            "https://u:p@origin.eu.example",
            "https://origin.eu.example/v1",
            "https://origin.eu.example/?a=1",
            "https://origin.eu.example/#x",
            "http://",
        ] {
            let err = with(bad, &[]).unwrap_err();
            assert!(
                err.contains("RELINK_PRIMARY_ORIGIN must be"),
                "{bad}: {err}"
            );
        }
        let err = with(
            "https://o.example",
            &[("RELINK_PRIMARY_ORIGIN_TIMEOUT_MS", "50")],
        )
        .unwrap_err();
        assert!(err.contains("RELINK_PRIMARY_ORIGIN_TIMEOUT_MS"), "{err}");
        // The client's address has to travel with the write.
        let err = from(&[
            ("RELINK_DATABASE_URL", "postgres://x/y"),
            ("RELINK_PRIMARY_ORIGIN", "https://o.example"),
        ])
        .unwrap_err();
        assert!(err.contains("needs RELINK_CLIENT_IP_HEADER"), "{err}");
    }

    #[test]
    fn read_replicas() {
        let base = ("RELINK_DATABASE_URL", "postgres://x/y");
        let c = from(&[base]).unwrap();
        assert!(c.database_replica_urls.is_empty());
        assert!(!c.replica_api_reads);
        assert!(c.code_filter);
        assert!(
            !from(&[base, ("RELINK_CODE_FILTER", "false")])
                .unwrap()
                .code_filter
        );
        assert!(from(&[base, ("RELINK_CODE_FILTER", "maybe")]).is_err());
        let c = from(&[
            base,
            (
                "RELINK_DATABASE_REPLICA_URLS",
                " postgres://u:secret@r1/y , ,postgres://r2/y",
            ),
            ("RELINK_REPLICA_API_READS", "true"),
        ])
        .unwrap();
        assert_eq!(
            c.database_replica_urls,
            ["postgres://u:secret@r1/y", "postgres://r2/y"]
        );
        assert!(c.replica_api_reads);
        let printed = format!("{c:?}");
        assert!(!printed.contains("secret") && printed.contains("replica_api_reads: true"));
        let err = from(&[
            base,
            ("RELINK_DATABASE_REPLICA_URLS", "postgres://r1/y,mysql://r2"),
        ])
        .unwrap_err();
        assert!(err.contains("entry 2"), "{err}");
        let err = from(&[base, ("RELINK_REPLICA_API_READS", "true")]).unwrap_err();
        assert!(err.contains("needs RELINK_DATABASE_REPLICA_URLS"), "{err}");
        let many = vec!["postgres://r/y"; MAX_REPLICAS + 1].join(",");
        let err = from(&[base, ("RELINK_DATABASE_REPLICA_URLS", &many)]).unwrap_err();
        assert!(err.contains("at most"), "{err}");
    }

    #[test]
    fn defaults() {
        let c = from(&[("RELINK_DATABASE_URL", "postgres://x/y")]).unwrap();
        assert_eq!(c.addr.to_string(), "0.0.0.0:8080");
        assert_eq!(c.admin_addr.to_string(), "127.0.0.1:9090");
        assert_eq!(c.code_length, 7);
        assert!(
            c.country_header.is_none(),
            "no header is trusted by default"
        );
        assert!(c.client_ip_header.is_none());
        assert!(c.region_header.is_none());
        assert!(c.trusted_proxies.is_empty());
        assert!(c.cookie_secure);
        assert!(c.cookie_key.is_none());
        assert_eq!(c.cache.ttl, Duration::from_secs(30));
        assert!(!c.destination_policy.allow_private);
        let dbg = format!("{c:?}");
        assert!(!dbg.contains("postgres://"), "secrets must not be printed");
        assert!(c.oidc.is_none());
        assert_eq!(c.session_ttl, Duration::from_secs(43_200));
        assert_eq!(c.default_host, "localhost");
        assert_eq!(c.dns_servers, None);
        assert_eq!(c.dns_timeout, Duration::from_secs(2));
        assert_eq!(c.acme, None);
        assert_eq!(c.click_events_retention_months, 13);
        assert_eq!(c.click_hourly_retention_days, 92);
        assert_eq!(c.analytics_max_rows, 1_000_000);
        assert_eq!(c.live, LiveConfig::default());
        assert_eq!(c.flush.max_events, 200_000);
        let c = from(&[
            ("RELINK_DATABASE_URL", "postgres://x/y"),
            ("RELINK_PUBLIC_BASE_URL", "https://Go.Example.com:8443"),
            ("RELINK_DNS_SERVERS", "1.1.1.1, 127.0.0.1:5353"),
        ])
        .unwrap();
        assert_eq!(c.default_host, "go.example.com");
        assert_eq!(
            c.dns_servers,
            Some(vec![
                "1.1.1.1:53".parse().unwrap(),
                "127.0.0.1:5353".parse().unwrap()
            ])
        );
    }

    #[test]
    fn kv_settings() {
        let base = [
            ("RELINK_DATABASE_URL", "postgres://x/y"),
            ("RELINK_KV_ACCOUNT_ID", "acct"),
            ("RELINK_KV_NAMESPACE_ID", "ns"),
            ("RELINK_KV_API_TOKEN", "token"),
        ];
        let kv = from(&base).unwrap().kv.unwrap();
        assert_eq!(kv.zone_id, None);
        assert_eq!(kv.api_base, DEFAULT_KV_API_BASE);
        let with_zone = |zone: &str| {
            let mut vars = base.to_vec();
            vars.push(("RELINK_KV_ZONE_ID", zone));
            from(&vars)
        };
        let kv = with_zone(" zone-1 ").unwrap().kv.unwrap();
        assert_eq!(kv.zone_id.as_deref(), Some("zone-1"));
        assert!(format!("{kv:?}").contains("zone-1"));
        assert!(!format!("{kv:?}").contains("token\""));
        assert_eq!(with_zone("  ").unwrap().kv.unwrap().zone_id, None);
        assert!(
            with_zone("zone/../x")
                .unwrap_err()
                .contains("RELINK_KV_ZONE_ID")
        );
        assert_eq!(kv.invalidate_url, None);
    }

    #[test]
    fn edge_invalidation_settings() {
        let token = "e".repeat(32);
        let with = |url: &str, token: Option<&str>| {
            let mut vars = vec![
                ("RELINK_DATABASE_URL", "postgres://x/y"),
                ("RELINK_KV_ACCOUNT_ID", "acct"),
                ("RELINK_KV_NAMESPACE_ID", "ns"),
                ("RELINK_KV_API_TOKEN", "token"),
                ("RELINK_EDGE_INVALIDATE_URL", url),
            ];
            if let Some(t) = token {
                vars.push(("RELINK_EDGE_TOKEN", t));
            }
            from(&vars)
        };
        let url = "https://edge.example.com/.relink/invalidate";
        let kv = with(&format!(" {url} "), Some(&token)).unwrap().kv.unwrap();
        assert_eq!(kv.invalidate_url.as_deref(), Some(url));
        assert!(format!("{kv:?}").contains(url));
        let local = "http://127.0.0.1:8787/.relink/invalidate";
        assert!(with(local, Some(&token)).is_ok());
        for (bad, why) in [
            ("http://edge.example.com/x", "https"),
            ("https://", "not a URL"),
        ] {
            let err = with(bad, Some(&token)).unwrap_err();
            assert!(err.contains(why), "{bad}: {err}");
        }
        let err = with(url, None).unwrap_err();
        assert!(err.contains("RELINK_EDGE_TOKEN"), "{err}");
    }

    #[test]
    fn acme_settings() {
        let c = from(&[
            ("RELINK_DATABASE_URL", "postgres://x/y"),
            ("RELINK_ACME_DIRECTORY", " https://acme.example.com/dir "),
            ("RELINK_ACME_EMAIL", "ops@example.com"),
            ("RELINK_ACME_INTERVAL_MS", "500"),
            ("RELINK_KEY_ENCRYPTION_KEY", &"0F".repeat(32)),
        ])
        .unwrap();
        assert_eq!(c.key_encryption_key, Some([0x0f; 32]));
        assert!(!format!("{c:?}").contains("0f0f"));
        assert!(format!("{c:?}").contains("key_encryption_key: Some(\"<redacted>\")"));
        let a = c.acme.unwrap();
        assert_eq!(a.directory_url, "https://acme.example.com/dir");
        assert_eq!(a.email.as_deref(), Some("ops@example.com"));
        assert_eq!(a.interval, Duration::from_millis(500));
        assert_eq!(a.order_timeout, Duration::from_secs(300));
    }

    #[test]
    fn tls_settings() {
        let base = ("RELINK_DATABASE_URL", "postgres://x/y");
        let kek = "ab".repeat(32);
        let c = from(&[base]).unwrap();
        assert_eq!((c.tls, c.key_encryption_key), (None, None));
        // Custom domains' certificates only.
        let c = from(&[
            base,
            ("RELINK_TLS_ADDR", "127.0.0.1:0"),
            ("RELINK_KEY_ENCRYPTION_KEY", &kek),
        ])
        .unwrap();
        let t = c.tls.unwrap();
        assert_eq!(t.addr.to_string(), "127.0.0.1:0");
        assert_eq!((t.cert_file, t.key_file), (None, None));
        assert_eq!(t.handshake_timeout, Duration::from_secs(10));
        // A default certificate only.
        let c = from(&[
            base,
            ("RELINK_TLS_ADDR", "[::]:443"),
            ("RELINK_TLS_CERT_FILE", " /etc/relink/cert.pem "),
            ("RELINK_TLS_KEY_FILE", "/etc/relink/key.pem"),
            ("RELINK_TLS_HANDSHAKE_TIMEOUT_MS", "2500"),
        ])
        .unwrap();
        let t = c.tls.unwrap();
        assert_eq!(t.cert_file, Some("/etc/relink/cert.pem".into()));
        assert_eq!(t.key_file, Some("/etc/relink/key.pem".into()));
        assert_eq!(t.handshake_timeout, Duration::from_millis(2500));
        for bad in [
            // Nothing to serve.
            vec![base, ("RELINK_TLS_ADDR", "0.0.0.0:443")],
            vec![
                base,
                ("RELINK_TLS_ADDR", "nope"),
                ("RELINK_KEY_ENCRYPTION_KEY", &kek),
            ],
            vec![
                base,
                ("RELINK_TLS_ADDR", "0.0.0.0:443"),
                ("RELINK_TLS_CERT_FILE", "/etc/relink/cert.pem"),
            ],
            vec![base, ("RELINK_TLS_CERT_FILE", "/etc/relink/cert.pem")],
            vec![base, ("RELINK_TLS_KEY_FILE", "/etc/relink/key.pem")],
            vec![
                base,
                ("RELINK_TLS_ADDR", "0.0.0.0:443"),
                ("RELINK_KEY_ENCRYPTION_KEY", &kek),
                ("RELINK_TLS_HANDSHAKE_TIMEOUT_MS", "10"),
            ],
            vec![base, ("RELINK_KEY_ENCRYPTION_KEY", "abcd")],
            vec![base, ("RELINK_KEY_ENCRYPTION_KEY", &"ab".repeat(33))],
            // Keys are never stored unencrypted.
            vec![
                base,
                ("RELINK_ACME_DIRECTORY", "https://acme.example.com/dir"),
            ],
        ] {
            assert!(from(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn oidc_settings() {
        let base = ("RELINK_DATABASE_URL", "postgres://x/y");
        let c = from(&[
            base,
            ("RELINK_PUBLIC_BASE_URL", "https://s.example.com/"),
            ("RELINK_OIDC_ISSUER", " https://id.example.com "),
            ("RELINK_OIDC_CLIENT_ID", "relink"),
            ("RELINK_OIDC_CLIENT_SECRET", "hunter2"),
            ("RELINK_OIDC_SCOPES", "openid  email"),
            ("RELINK_OIDC_ALLOWED_DOMAINS", "Example.com, ,example.org"),
            ("RELINK_SESSION_TTL_S", "3600"),
        ])
        .unwrap();
        let o = c.oidc.as_ref().unwrap();
        assert_eq!(o.issuer, "https://id.example.com");
        assert_eq!(o.redirect_url, "https://s.example.com/v1/auth/callback");
        assert_eq!(o.scopes, "openid email");
        assert_eq!(o.allowed_domains, ["example.com", "example.org"]);
        assert_eq!(c.session_ttl, Duration::from_secs(3600));
        assert!(!format!("{c:?}").contains("hunter2"));
        let explicit = from(&[
            base,
            ("RELINK_OIDC_ISSUER", "https://id.example.com"),
            ("RELINK_OIDC_CLIENT_ID", "relink"),
            (
                "RELINK_OIDC_REDIRECT_URL",
                "https://console.example.com/v1/auth/callback",
            ),
        ])
        .unwrap();
        let o = explicit.oidc.unwrap();
        assert_eq!(
            o.redirect_url,
            "https://console.example.com/v1/auth/callback"
        );
        assert_eq!(o.client_secret, None);
        assert_eq!(o.scopes, "openid email profile");
        for bad in [
            vec![base, ("RELINK_OIDC_ISSUER", "https://id.example.com")],
            vec![base, ("RELINK_OIDC_CLIENT_ID", "relink")],
            vec![
                base,
                ("RELINK_OIDC_ISSUER", "http://id.example.com"),
                ("RELINK_OIDC_CLIENT_ID", "relink"),
            ],
            vec![
                base,
                ("RELINK_OIDC_ISSUER", "https://id.example.com"),
                ("RELINK_OIDC_CLIENT_ID", "relink"),
                ("RELINK_OIDC_SCOPES", "email"),
            ],
            vec![base, ("RELINK_SESSION_TTL_S", "10")],
        ] {
            assert!(from(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn overrides() {
        let key = "ab".repeat(32);
        let c = from(&[
            ("RELINK_DATABASE_URL", "postgres://x/y"),
            ("RELINK_ADDR", "127.0.0.1:0"),
            ("RELINK_CODE_LENGTH", "10"),
            ("RELINK_COOKIE_KEY", &key),
            ("RELINK_COOKIE_SECURE", "false"),
            ("RELINK_COUNTRY_HEADER", "cf-ipcountry"),
            ("RELINK_REGION_HEADER", "CF-Region-Code"),
            ("RELINK_CLIENT_IP_HEADER", "CF-Connecting-IP"),
            ("RELINK_TRUSTED_PROXIES", "10.0.0.0/8, 2001:db8::/32"),
            ("RELINK_ALLOW_PRIVATE_DESTINATIONS", "1"),
            ("RELINK_PUBLIC_BASE_URL", "https://s.example.com/"),
            ("RELINK_HEALTH_PER_HOST_RPS", "0.5"),
        ])
        .unwrap();
        assert_eq!(c.code_length, 10);
        assert_eq!(c.cookie_key, Some([0xab; 32]));
        assert!(!c.cookie_secure);
        assert_eq!(c.country_header.as_ref().unwrap().as_str(), "cf-ipcountry");
        assert_eq!(c.region_header.as_ref().unwrap().as_str(), "cf-region-code");
        assert!(c.trusted_proxies.contains("10.1.2.3".parse().unwrap()));
        assert_eq!(
            c.client_ip_header.as_ref().unwrap().as_str(),
            "cf-connecting-ip"
        );
        assert!(c.destination_policy.allow_private);
        assert_eq!(c.public_base_url, "https://s.example.com");
        assert_eq!(c.default_host, "s.example.com");
        assert_eq!(c.health.per_host_rps, 0.5);
    }

    #[test]
    fn rejects_bad_values() {
        let base = ("RELINK_DATABASE_URL", "postgres://x/y");
        let hex = "cd".repeat(32);
        let kek = ("RELINK_KEY_ENCRYPTION_KEY", hex.as_str());
        for bad in [
            vec![],
            vec![base, ("RELINK_CODE_LENGTH", "3")],
            vec![base, ("RELINK_CODE_LENGTH", "abc")],
            vec![base, ("RELINK_ADDR", "nope")],
            vec![base, ("RELINK_COOKIE_KEY", "abcd")],
            vec![base, ("RELINK_COOKIE_SECURE", "maybe")],
            vec![base, ("RELINK_COUNTRY_HEADER", "bad header")],
            vec![base, ("RELINK_COUNTRY_HEADER", "cf-ipcountry")],
            vec![base, ("RELINK_REGION_HEADER", "cf-region-code")],
            vec![base, ("RELINK_REGION_HEADER", "bad header")],
            vec![base, ("RELINK_TRUSTED_PROXIES", "10.0.0.0/99")],
            vec![base, ("RELINK_PUBLIC_BASE_URL", "ftp://x")],
            vec![base, ("RELINK_DB_TIMEOUT_MS", "1")],
            vec![base, ("RELINK_DNS_SERVERS", "1.1.1.1,dns.example.com")],
            vec![base, ("RELINK_DNS_TIMEOUT_MS", "10")],
            vec![base, ("RELINK_PUBLIC_BASE_URL", "http://")],
            vec![base, ("RELINK_ACME_EMAIL", "ops@example.com")],
            vec![
                base,
                kek,
                ("RELINK_ACME_DIRECTORY", "http://acme.example.com/dir"),
            ],
            vec![
                base,
                kek,
                ("RELINK_ACME_DIRECTORY", "https://acme.example.com/dir"),
                ("RELINK_ACME_EMAIL", "nobody"),
            ],
            vec![
                base,
                kek,
                ("RELINK_ACME_DIRECTORY", "https://acme.example.com/dir"),
                ("RELINK_ACME_INTERVAL_MS", "10"),
            ],
        ] {
            assert!(from(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn click_anomaly_scoring_is_bounded() {
        let base = ("RELINK_DATABASE_URL", "postgres://x/y");
        let c = from(&[base]).unwrap();
        assert_eq!(c.flush.anomaly, AnomalyConfig::default());
        assert_eq!(c.flush.anomaly.threshold, 6.0);
        assert_eq!(c.flush.anomaly.min_clicks, 20);
        assert_eq!(c.flush.anomaly.max_links, 50_000);
        let c = from(&[
            base,
            ("RELINK_CLICK_ANOMALY_SCORE", " 9.5 "),
            ("RELINK_CLICK_ANOMALY_MIN_CLICKS", "2"),
            ("RELINK_CLICK_ANOMALY_LINKS", "0"),
        ])
        .unwrap();
        assert_eq!(
            c.flush.anomaly,
            AnomalyConfig {
                threshold: 9.5,
                min_clicks: 2,
                max_links: 0,
            }
        );
        for (name, bad) in [
            ("RELINK_CLICK_ANOMALY_SCORE", "0.5"),
            ("RELINK_CLICK_ANOMALY_SCORE", "100"),
            ("RELINK_CLICK_ANOMALY_SCORE", "high"),
            ("RELINK_CLICK_ANOMALY_MIN_CLICKS", "1"),
            ("RELINK_CLICK_ANOMALY_MIN_CLICKS", "1000001"),
            ("RELINK_CLICK_ANOMALY_LINKS", "10000001"),
            ("RELINK_CLICK_ANOMALY_LINKS", "-1"),
        ] {
            let e = from(&[base, (name, bad)]).unwrap_err();
            assert!(e.starts_with(name), "{name}={bad:?}: {e}");
        }
    }

    #[test]
    fn not_a_number_is_out_of_range() {
        let base = ("RELINK_DATABASE_URL", "postgres://x/y");
        for raw in ["NaN", "nan", "-NaN", "inf", "-inf"] {
            let e = from(&[base, ("RELINK_HEALTH_PER_HOST_RPS", raw)]).unwrap_err();
            assert!(e.starts_with("RELINK_HEALTH_PER_HOST_RPS:"), "{raw:?}: {e}");
        }
    }

    #[test]
    fn click_event_retention_is_bounded() {
        let base = ("RELINK_DATABASE_URL", "postgres://x/y");
        let max = partitions::MAX_RETENTION_MONTHS.to_string();
        for (raw, months) in [("1", 1), (" 24 ", 24), (max.as_str(), 120), ("", 13)] {
            let c = from(&[base, ("RELINK_CLICK_EVENTS_RETENTION_MONTHS", raw)]).unwrap();
            assert_eq!(c.click_events_retention_months, months, "{raw:?}");
        }
        for bad in ["0", "121", "-1", "1.5", "a year"] {
            let e = from(&[base, ("RELINK_CLICK_EVENTS_RETENTION_MONTHS", bad)]).unwrap_err();
            assert!(
                e.starts_with("RELINK_CLICK_EVENTS_RETENTION_MONTHS:"),
                "{bad:?}: {e}"
            );
        }
    }

    #[test]
    fn hourly_retention_and_event_backlog_are_bounded() {
        let base = ("RELINK_DATABASE_URL", "postgres://x/y");
        for (raw, days) in [("1", 1), (" 30 ", 30), ("3660", 3660), ("", 92)] {
            let c = from(&[base, ("RELINK_CLICK_HOURLY_RETENTION_DAYS", raw)]).unwrap();
            assert_eq!(c.click_hourly_retention_days, days, "{raw:?}");
        }
        for bad in ["0", "3661", "-1", "1.5", "a week"] {
            let e = from(&[base, ("RELINK_CLICK_HOURLY_RETENTION_DAYS", bad)]).unwrap_err();
            assert!(
                e.starts_with("RELINK_CLICK_HOURLY_RETENTION_DAYS:"),
                "{bad:?}: {e}"
            );
        }
        // 0 turns raw events off; the rollups still get every click.
        for (raw, n) in [("0", 0), ("1000", 1000), ("50000000", 50_000_000)] {
            let c = from(&[base, ("RELINK_CLICK_EVENT_BACKLOG", raw)]).unwrap();
            assert_eq!(c.flush.max_events, n, "{raw:?}");
        }
        for bad in ["-1", "50000001", "many"] {
            let e = from(&[base, ("RELINK_CLICK_EVENT_BACKLOG", bad)]).unwrap_err();
            assert!(e.starts_with("RELINK_CLICK_EVENT_BACKLOG:"), "{bad:?}: {e}");
        }
    }

    #[test]
    fn analytics_cost_limit_is_bounded() {
        let base = ("RELINK_DATABASE_URL", "postgres://x/y");
        for (raw, n) in [("1000", 1_000), ("", 1_000_000), ("100000000", 100_000_000)] {
            let c = from(&[base, ("RELINK_ANALYTICS_MAX_ROWS", raw)]).unwrap();
            assert_eq!(c.analytics_max_rows, n, "{raw:?}");
        }
        for bad in ["999", "100000001", "-5", "lots"] {
            let e = from(&[base, ("RELINK_ANALYTICS_MAX_ROWS", bad)]).unwrap_err();
            assert!(e.starts_with("RELINK_ANALYTICS_MAX_ROWS:"), "{bad:?}: {e}");
        }
    }

    #[test]
    fn live_stream_settings_are_bounded() {
        let base = ("RELINK_DATABASE_URL", "postgres://x/y");
        let c = from(&[
            base,
            ("RELINK_LIVE_MAX_PER_WORKSPACE", "3"),
            ("RELINK_LIVE_MAX_STREAMS", "9"),
            ("RELINK_LIVE_BUFFER", "16"),
            ("RELINK_LIVE_RELAY_QUEUE", "32"),
            ("RELINK_LIVE_ANNOUNCE_MS", "250"),
            ("RELINK_LIVE_KEEPALIVE_MS", "500"),
            ("RELINK_LIVE_MAX_AGE_S", "60"),
        ])
        .unwrap();
        assert_eq!(
            c.live,
            LiveConfig {
                max_per_workspace: 3,
                max_streams: 9,
                buffer: 16,
                relay_queue: 32,
                announce: Duration::from_millis(250),
                keep_alive: Duration::from_millis(500),
                max_age: Duration::from_secs(60),
            }
        );
        for (name, bad) in [
            ("RELINK_LIVE_MAX_PER_WORKSPACE", "0"),
            ("RELINK_LIVE_MAX_STREAMS", "1000001"),
            ("RELINK_LIVE_BUFFER", "65537"),
            ("RELINK_LIVE_RELAY_QUEUE", "0"),
            ("RELINK_LIVE_ANNOUNCE_MS", "99"),
            ("RELINK_LIVE_KEEPALIVE_MS", "soon"),
            ("RELINK_LIVE_MAX_AGE_S", "86401"),
        ] {
            let e = from(&[base, (name, bad)]).unwrap_err();
            assert!(e.starts_with(&format!("{name}:")), "{name}={bad:?}: {e}");
        }
    }

    #[test]
    fn job_settings_are_bounded() {
        let base = ("RELINK_DATABASE_URL", "postgres://x/y");
        let c = from(&[base]).unwrap();
        assert_eq!(
            c.jobs,
            JobConfig {
                enabled: true,
                poll: Duration::from_secs(1),
                lease: Duration::from_secs(60),
                slice: Duration::from_secs(2),
                max_upload: 256 << 20,
                retention_days: 7,
            }
        );
        let c = from(&[
            base,
            ("RELINK_JOBS_ENABLED", "false"),
            ("RELINK_JOB_POLL_MS", "20"),
            ("RELINK_JOB_LEASE_MS", "500"),
            ("RELINK_JOB_SLICE_MS", "50"),
            ("RELINK_JOB_MAX_UPLOAD_MB", "1"),
            ("RELINK_JOB_RETENTION_DAYS", "1"),
        ])
        .unwrap();
        assert!(!c.jobs.enabled);
        assert_eq!(c.jobs.poll, Duration::from_millis(20));
        assert_eq!(c.jobs.lease, Duration::from_millis(500));
        assert_eq!(c.jobs.slice, Duration::from_millis(50));
        assert_eq!(c.jobs.max_upload, 1 << 20);
        assert_eq!(c.jobs.retention_days, 1);
        for (name, bad) in [
            ("RELINK_JOB_POLL_MS", "9"),
            ("RELINK_JOB_LEASE_MS", "99"),
            ("RELINK_JOB_SLICE_MS", "60001"),
            ("RELINK_JOB_MAX_UPLOAD_MB", "0"),
            ("RELINK_JOB_MAX_UPLOAD_MB", "4097"),
            ("RELINK_JOB_RETENTION_DAYS", "soon"),
        ] {
            let e = from(&[base, (name, bad)]).unwrap_err();
            assert!(e.starts_with(&format!("{name}:")), "{name}={bad:?}: {e}");
        }
    }

    #[test]
    fn abuse_settings_are_bounded() {
        let base = ("RELINK_DATABASE_URL", "postgres://x/y");
        let c = from(&[base]).unwrap();
        assert_eq!(c.abuse, AbuseConfig::default());
        assert_eq!(c.abuse.pow_bits, 18);
        assert_eq!(c.abuse.reports_per_hour, 30);
        assert!(c.abuse.moderation_token.is_none());
        let token = "m".repeat(32);
        let c = from(&[
            base,
            ("RELINK_ABUSE_POW_BITS", "0"),
            ("RELINK_ABUSE_REPORTS_PER_HOUR", "500"),
            ("RELINK_MODERATION_TOKEN", &format!(" {token} ")),
        ])
        .unwrap();
        assert_eq!(c.abuse.pow_bits, 0);
        assert_eq!(c.abuse.reports_per_hour, 500);
        assert_eq!(c.abuse.moderation_token.as_deref(), Some(token.as_str()));
        assert!(
            !format!("{c:?}").contains(&token),
            "the token is not printed"
        );
        for (name, bad) in [
            ("RELINK_ABUSE_POW_BITS", "29"),
            ("RELINK_ABUSE_REPORTS_PER_HOUR", "0"),
            ("RELINK_MODERATION_TOKEN", "short"),
        ] {
            let e = from(&[base, (name, bad)]).unwrap_err();
            assert!(e.starts_with(name), "{name}={bad:?}: {e}");
        }
    }

    #[test]
    fn velocity_settings_are_off_until_set_and_bounded() {
        let base = ("RELINK_DATABASE_URL", "postgres://x/y");
        let c = from(&[base]).unwrap();
        assert_eq!(
            c.velocity,
            VelocityConfig {
                links_per_hour: None,
                probation_links_per_hour: Some(100),
                probation_days: 0,
            }
        );
        let c = from(&[
            base,
            ("RELINK_VELOCITY_LINKS_PER_HOUR", "5000"),
            ("RELINK_PROBATION_LINKS_PER_HOUR", "0"),
            ("RELINK_PROBATION_DAYS", " 14 "),
        ])
        .unwrap();
        assert_eq!(c.velocity.links_per_hour, Some(5000));
        assert_eq!(c.velocity.probation_links_per_hour, None);
        assert_eq!(c.velocity.probation_days, 14);
        for (name, bad) in [
            ("RELINK_VELOCITY_LINKS_PER_HOUR", "10000001"),
            ("RELINK_VELOCITY_LINKS_PER_HOUR", "-1"),
            ("RELINK_PROBATION_LINKS_PER_HOUR", "many"),
            ("RELINK_PROBATION_DAYS", "366"),
        ] {
            let e = from(&[base, (name, bad)]).unwrap_err();
            assert!(e.starts_with(name), "{name}={bad:?}: {e}");
        }
    }

    #[test]
    fn reputation_settings_are_bounded() {
        let base = ("RELINK_DATABASE_URL", "postgres://x/y");
        let c = from(&[base]).unwrap();
        assert_eq!(
            c.reputation,
            ReputationConfig {
                feeds: None,
                fetch: true,
                refresh: Duration::from_secs(3600),
                poll: Duration::from_secs(10),
                timeout: Duration::from_secs(120),
                max_bytes: 64 << 20,
                max_entries: 2_000_000,
                brands: BrandList::default(),
                chain: ChainFollow::All,
                chain_timeout: Duration::from_secs(3),
                recheck: RecheckConfig {
                    interval: Some(Duration::from_secs(86_400)),
                    batch: 200,
                    concurrency: 4,
                    reason: AbuseCategory::Phishing,
                },
            }
        );
        let c = from(&[
            base,
            (
                "RELINK_REPUTATION_FEEDS",
                "urlhaus=https://feeds.example/urlhaus.txt?key=secret",
            ),
            ("RELINK_REPUTATION_FETCH", "false"),
            ("RELINK_REPUTATION_REFRESH_S", "60"),
            ("RELINK_REPUTATION_POLL_MS", "50"),
            ("RELINK_REPUTATION_TIMEOUT_MS", "5000"),
            ("RELINK_REPUTATION_MAX_FEED_MB", "2"),
            ("RELINK_REPUTATION_MAX_ENTRIES", "10"),
            ("RELINK_CHAIN_FOLLOW", "links"),
            ("RELINK_CHAIN_TIMEOUT_MS", "250"),
            (
                "RELINK_LOOKALIKE_BRANDS",
                "paypal.com, paypal.me,example-bank.com",
            ),
        ])
        .unwrap();
        assert_eq!(c.reputation.brands.len(), 2);
        assert!(c.reputation.brands.assess("paypa1.com").unwrap().flagged());
        let feeds = c.reputation.feeds.as_deref().unwrap();
        assert_eq!(feeds.len(), 1);
        assert_eq!(feeds[0].name, "urlhaus");
        assert!(!c.reputation.fetch);
        assert_eq!(c.reputation.refresh, Duration::from_secs(60));
        assert_eq!(c.reputation.poll, Duration::from_millis(50));
        assert_eq!(c.reputation.max_bytes, 2 << 20);
        assert_eq!(c.reputation.max_entries, 10);
        assert_eq!(c.reputation.chain, ChainFollow::Links);
        assert_eq!(c.reputation.chain_timeout, Duration::from_millis(250));
        let r = from(&[
            base,
            ("RELINK_REPUTATION_RECHECK_S", "3600"),
            ("RELINK_REPUTATION_RECHECK_BATCH", "50"),
            ("RELINK_REPUTATION_RECHECK_CONCURRENCY", "8"),
            ("RELINK_REPUTATION_RECHECK_REASON", " malware "),
        ])
        .unwrap();
        assert_eq!(
            r.reputation.recheck,
            RecheckConfig {
                interval: Some(Duration::from_secs(3600)),
                batch: 50,
                concurrency: 8,
                reason: AbuseCategory::Malware,
            }
        );
        // 50 links, 8 at a time: 7 rounds of 3 s and 5 s, and a minute.
        assert_eq!(
            r.reputation.recheck.lease(Duration::from_secs(3)),
            Duration::from_secs(7 * 8 + 60)
        );
        let off = from(&[base, ("RELINK_REPUTATION_RECHECK_S", "0")]).unwrap();
        assert_eq!(off.reputation.recheck.interval, None);
        for (name, bad) in [
            ("RELINK_REPUTATION_RECHECK_S", "2592001"),
            ("RELINK_REPUTATION_RECHECK_BATCH", "0"),
            ("RELINK_REPUTATION_RECHECK_CONCURRENCY", "65"),
            ("RELINK_REPUTATION_RECHECK_REASON", "fraud"),
        ] {
            let e = from(&[base, (name, bad)]).unwrap_err();
            assert!(e.starts_with(&format!("{name}:")), "{name}={bad:?}: {e}");
        }
        for (raw, want) in [
            ("off", ChainFollow::Off),
            (" links ", ChainFollow::Links),
            ("all", ChainFollow::All),
        ] {
            let c = from(&[base, ("RELINK_CHAIN_FOLLOW", raw)]).unwrap();
            assert_eq!(c.reputation.chain, want);
        }
        let e = from(&[base, ("RELINK_CHAIN_FOLLOW", "some")]).unwrap_err();
        assert!(e.starts_with("RELINK_CHAIN_FOLLOW:"), "{e}");
        assert!(from(&[base, ("RELINK_CHAIN_TIMEOUT_MS", "50")]).is_err());
        // The feed's path and query may hold a token and are not printed.
        let printed = format!("{c:?}");
        assert!(
            printed.contains("https://feeds.example/<redacted>"),
            "{printed}"
        );
        assert!(!printed.contains("secret"));
        // Blank is unset, as for every variable; `none` removes every
        // stored feed.
        let c = from(&[base, ("RELINK_REPUTATION_FEEDS", " ")]).unwrap();
        assert_eq!(c.reputation.feeds, None);
        let c = from(&[base, ("RELINK_REPUTATION_FEEDS", "none")]).unwrap();
        assert_eq!(c.reputation.feeds, Some(vec![]));
        for (name, bad) in [
            ("RELINK_REPUTATION_FEEDS", "plain"),
            ("RELINK_REPUTATION_REFRESH_S", "0"),
            ("RELINK_REPUTATION_POLL_MS", "9"),
            ("RELINK_REPUTATION_TIMEOUT_MS", "99"),
            ("RELINK_REPUTATION_MAX_FEED_MB", "4097"),
            ("RELINK_REPUTATION_MAX_ENTRIES", "0"),
            ("RELINK_LOOKALIKE_BRANDS", "hp.com"),
            ("RELINK_LOOKALIKE_BRANDS", "not a domain"),
        ] {
            let e = from(&[base, (name, bad)]).unwrap_err();
            assert!(e.starts_with(&format!("{name}:")), "{name}={bad:?}: {e}");
        }
    }

    #[test]
    fn webhook_settings_are_bounded() {
        let base = ("RELINK_DATABASE_URL", "postgres://x/y");
        let c = from(&[base]).unwrap();
        assert_eq!(
            c.webhooks,
            WebhookConfig {
                enabled: true,
                poll: Duration::from_secs(1),
                concurrency: 16,
                timeout: Duration::from_secs(10),
                max_attempts: 12,
                retry_base: Duration::from_secs(30),
                retry_max: Duration::from_secs(6 * 3600),
                retention_days: 30,
            }
        );
        let c = from(&[
            base,
            ("RELINK_WEBHOOKS_ENABLED", "false"),
            ("RELINK_WEBHOOK_POLL_MS", "20"),
            ("RELINK_WEBHOOK_CONCURRENCY", "4"),
            ("RELINK_WEBHOOK_TIMEOUT_MS", "500"),
            ("RELINK_WEBHOOK_MAX_ATTEMPTS", "3"),
            ("RELINK_WEBHOOK_RETRY_BASE_MS", "10"),
            ("RELINK_WEBHOOK_RETRY_MAX_MS", "40"),
            ("RELINK_WEBHOOK_RETENTION_DAYS", "7"),
        ])
        .unwrap();
        assert!(!c.webhooks.enabled);
        assert_eq!(c.webhooks.poll, Duration::from_millis(20));
        assert_eq!(c.webhooks.concurrency, 4);
        assert_eq!(c.webhooks.max_attempts, 3);
        assert_eq!(c.webhooks.retry_max, Duration::from_millis(40));
        assert_eq!(c.webhooks.retention_days, 7);
        for (name, bad) in [
            ("RELINK_WEBHOOK_POLL_MS", "9"),
            ("RELINK_WEBHOOK_CONCURRENCY", "0"),
            ("RELINK_WEBHOOK_TIMEOUT_MS", "60001"),
            ("RELINK_WEBHOOK_MAX_ATTEMPTS", "51"),
            ("RELINK_WEBHOOK_RETRY_BASE_MS", "soon"),
            ("RELINK_WEBHOOK_RETENTION_DAYS", "0"),
        ] {
            let e = from(&[base, (name, bad)]).unwrap_err();
            assert!(e.starts_with(&format!("{name}:")), "{name}={bad:?}: {e}");
        }
        let e = from(&[
            base,
            ("RELINK_WEBHOOK_RETRY_BASE_MS", "1000"),
            ("RELINK_WEBHOOK_RETRY_MAX_MS", "999"),
        ])
        .unwrap_err();
        assert!(e.contains("RELINK_WEBHOOK_RETRY_MAX_MS"), "{e}");
    }
}
