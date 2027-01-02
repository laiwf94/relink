//! The `relink` server and its admin commands.
//!
//! ```text
//! relink                      run the server (same as `relink serve`)
//! relink migrate              apply database migrations and exit
//! relink create-key OWNER [NAME] [--workspace ID] [--scopes LIST] [--expires-in DURATION]
//!                             create an API key for OWNER; prints it once.
//!                             Without --workspace, in OWNER's personal
//!                             workspace; LIST is a comma-separated subset of
//!                             links:read, links:write, stats:read,
//!                             conversions:write (default:
//!                             all) and must be granted by OWNER's role there;
//!                             DURATION is like 90d, 12h, 30m or 45s
//! relink rotate-key ID [--overlap DURATION]
//!                             replace a key with a new one (same owner,
//!                             scopes and lifetime); the old key keeps working
//!                             for the overlap (default 1d, at most 30d)
//! relink revoke-key ID        revoke an API key by its ID
//! relink audit-verify [--workspace ID] [--anchors WORKSPACE:SEQ:HASH,...]
//!                             recompute every audit chain (or one) and
//!                             print each head as WORKSPACE:SEQ:HASH; with
//!                             anchors (heads printed earlier and kept
//!                             elsewhere), also check those entries are
//!                             unchanged. Exits non-zero at the first break
//! relink kv-record CODE       print the JSON the edge would get for CODE
//! relink kv-republish         queue every published link and verified
//!                             domain for writing to KV again, with new
//!                             versions; run it after restoring the
//!                             database or the KV namespace
//! relink plan-set NAME [--links N|unlimited] [--monthly-clicks N|unlimited]
//!                  [--domains N|unlimited]
//!                             create a plan or change its limits (omitted
//!                             limits stay as they are; a new plan starts
//!                             without limits)
//! relink plan-assign WORKSPACE PLAN
//!                             move a workspace to a plan; audited
//! relink plan-list            print every plan and its limits
//! relink workspace-trust WORKSPACE
//!                             end a workspace's probation now: its links
//!                             redirect directly and it gets the ordinary
//!                             hourly link limit; audited
//! ```
//!
//! Configuration is read from the environment:
//!
//! | Variable | Default | Meaning |
//! |---|---|---|
//! | `RELINK_DATABASE_URL` | required | `postgres://user:pass@host:5432/db` |
//! | `RELINK_ADDR` | `0.0.0.0:8080` | Public listener: redirects, API, probes |
//! | `RELINK_ADMIN_ADDR` | `127.0.0.1:9090` | Admin listener: `/metrics`, probes |
//! | `RELINK_PUBLIC_BASE_URL` | `http://localhost:8080` | Prefix for `short_url` in responses; its host is the default domain |
//! | `RELINK_CODE_LENGTH` | `7` | Generated code length, 4 to 32 |
//! | `RELINK_COOKIE_KEY` | random | 64+ hex chars; HMAC key for A/B cookies. Set it so assignments survive restarts and match across instances |
//! | `RELINK_COOKIE_SECURE` | `true` | Add `Secure` to A/B and session cookies |
//! | `RELINK_TRUSTED_PROXIES` | unset | Comma-separated addresses or CIDR blocks of your CDN or load balancer; the three headers below are read only from these peers |
//! | `RELINK_COUNTRY_HEADER` | unset | Header with the visitor's country set by the CDN, e.g. `cf-ipcountry` |
//! | `RELINK_REGION_HEADER` | unset | Header with the subdivision of the visitor's region (`CA` for `US-CA`) set by the CDN, e.g. `cf-region-code`; read by targeting rules on `region` |
//! | `RELINK_CLIENT_IP_HEADER` | unset | Header with the client address chain, e.g. `x-forwarded-for`; the rightmost untrusted hop is used. Unset uses the socket peer |
//! | `RELINK_ALLOW_IP_LITERALS` | `false` | Accept public IP-address destinations |
//! | `RELINK_ALLOW_PRIVATE_DESTINATIONS` | `false` | Accept private/loopback destinations and let health checks reach them (development only) |
//! | `RELINK_CACHE_CAPACITY` | `100000` | Cached links (0 disables the cache) |
//! | `RELINK_CACHE_TTL_MS` | `30000` | Fresh period for a cached link |
//! | `RELINK_CACHE_NEGATIVE_TTL_MS` | `10000` | Fresh period for "no such code" |
//! | `RELINK_CACHE_SWR_MS` | `300000` | Stale-while-revalidate window after the TTL |
//! | `RELINK_CACHE_STALE_IF_ERROR_MS` | `86400000` | How long after the TTL a cached link is served while the database is down |
//! | `RELINK_LOOKUP_CONCURRENCY` | `32` | Database lookups in flight for cache misses |
//! | `RELINK_CLICK_QUEUE` | `65536` | Click queue capacity; clicks beyond it are dropped and counted |
//! | `RELINK_CLICK_FLUSH_MS` | `1000` | Longest time between click flushes |
//! | `RELINK_CLICK_BATCH` | `5000` | Clicks that trigger an early flush |
//! | `RELINK_CLICK_BACKLOG` | `200000` | Aggregated rows kept in memory while the database is down |
//! | `RELINK_CLICK_EVENT_BACKLOG` | `200000` | Raw click events kept in memory while the database is down; past it a click still reaches every rollup and only its raw event is dropped (0 turns raw events off) |
//! | `RELINK_CLICK_ANOMALY_SCORE` | `6` | Click-fraud score (−log₁₀ of a tail bound, 1 to 99) at which a minute's click rate is flagged |
//! | `RELINK_CLICK_ANOMALY_MIN_CLICKS` | `20` | Fewest clicks in a minute flagged for their rate, and fewest clicks of one visitor in a minute flagged as repeats |
//! | `RELINK_CLICK_ANOMALY_LINKS` | `50000` | Most links whose click rate is scored at once, 64 bytes each (0 turns scoring off) |
//! | `RELINK_LEASE_MAX` | `100` | Largest click lease for max-click links |
//! | `RELINK_HEALTH_ENABLED` | `true` | Run the destination health worker |
//! | `RELINK_HEALTH_INTERVAL_S` | `300` | Seconds between checks of one link |
//! | `RELINK_HEALTH_CONCURRENCY` | `16` | Probes in flight |
//! | `RELINK_HEALTH_PER_HOST_RPS` | `1` | Probes per second to one host |
//! | `RELINK_HEALTH_TIMEOUT_MS` | `5000` | Probe timeout |
//! | `RELINK_HEALTH_FAILURE_THRESHOLD` | `2` | Consecutive failures before a destination is unhealthy |
//! | `RELINK_HEALTH_BATCH` | `100` | Links claimed per round |
//! | `RELINK_SCHEDULE_POLL_MS` | `1000` | How often scheduled link changes that are due are looked for and applied |
//! | `RELINK_BANDIT_PUBLISH_MS` | `60000` | How often a split that optimises for conversions has its visitors and conversions counted and, when they changed, republished to every instance and the edge (100 to 3,600,000) |
//! | `RELINK_CLICK_EVENTS_RETENTION_MONTHS` | `13` | Calendar months of raw click events kept, the current one included (1 to 120); older monthly partitions are dropped |
//! | `RELINK_CLICK_HOURLY_RETENTION_DAYS` | `92` | Days of hourly click rollups and hourly visitor sketches kept (1 to 3660); daily rollups are kept as long as their link |
//! | `RELINK_ANALYTICS_MAX_ROWS` | `1000000` | Rollup rows and visitor sketches one `GET /v1/analytics` query may read (1000 to 100000000); a broader query is refused with 422 |
//! | `RELINK_LIVE_MAX_PER_WORKSPACE` | `50` | Live click streams (`GET /v1/links/{code}/live`) one workspace may have open on one instance (1 to 100000); more get 429 |
//! | `RELINK_LIVE_MAX_STREAMS` | `10000` | Live click streams open on one instance (1 to 1000000) |
//! | `RELINK_LIVE_BUFFER` | `256` | Clicks a workspace's live channel holds for streams that fall behind (1 to 65536); a stream further behind is told how many it missed |
//! | `RELINK_LIVE_RELAY_QUEUE` | `4096` | Clicks waiting to be relayed to live streams on other instances; past it they are dropped and counted |
//! | `RELINK_LIVE_ANNOUNCE_MS` | `10000` | How often an instance tells the others which links it streams (100 to 600000) |
//! | `RELINK_LIVE_KEEPALIVE_MS` | `15000` | Comment sent on an idle live stream (100 to 600000) |
//! | `RELINK_LIVE_MAX_AGE_S` | `3600` | A live stream ends after this long and the client reconnects, signing in again (1 to 86400) |
//! | `RELINK_WEBHOOKS_ENABLED` | `true` | Run the webhook delivery worker on this instance (events are queued either way) |
//! | `RELINK_WEBHOOK_POLL_MS` | `1000` | How often due webhook deliveries are looked for, when the last batch was not full (10 to 60000) |
//! | `RELINK_WEBHOOK_CONCURRENCY` | `16` | Webhook deliveries in flight on one instance (1 to 1000) |
//! | `RELINK_WEBHOOK_TIMEOUT_MS` | `10000` | Bound on one delivery try, connecting included (100 to 60000) |
//! | `RELINK_WEBHOOK_MAX_ATTEMPTS` | `12` | Tries before a delivery is failed (1 to 50); it can still be retried through the API |
//! | `RELINK_WEBHOOK_RETRY_BASE_MS` / `RELINK_WEBHOOK_RETRY_MAX_MS` | `30000` / `21600000` | Wait after the first failed try, doubled after each further one up to the maximum, then jittered down by up to half |
//! | `RELINK_WEBHOOK_RETENTION_DAYS` | `30` | Days delivered and failed deliveries stay in the delivery log (1 to 3660) |
//! | `RELINK_JOBS_ENABLED` | `true` | Run the job worker (imports, exports, bulk patches) on this instance (jobs are queued either way) |
//! | `RELINK_JOB_POLL_MS` | `1000` | How often runnable jobs are looked for when there were none (10 to 60000) |
//! | `RELINK_JOB_LEASE_MS` | `60000` | How long a worker holds a job between two steps before another may take it over (100 to 3600000); a step may take half of it |
//! | `RELINK_JOB_SLICE_MS` | `2000` | How long a worker stays on one job before letting the next run (10 to 60000) |
//! | `RELINK_JOB_MAX_UPLOAD_MB` | `256` | Largest import upload (1 to 4096) |
//! | `RELINK_JOB_RETENTION_DAYS` | `7` | Days finished jobs, and an export's file, are kept (1 to 3660) |
//! | `RELINK_REPUTATION_FEEDS` | unset | Blocklist feeds, `name=url` pairs separated by commas or spaces (names 1 to 32 of `a-z0-9_-`, URLs https or http on loopback, at most 32 feeds). Fetching instances make the stored list match it, removing feeds left out (`none` removes them all); unset leaves the stored list alone |
//! | `RELINK_REPUTATION_FETCH` | `true` | Fetch due feeds on this instance; every instance checks links against them either way |
//! | `RELINK_REPUTATION_REFRESH_S` | `3600` | Time between two fetches of a feed (1 to 604800); a failed fetch is retried after 30 s, doubling up to this |
//! | `RELINK_REPUTATION_POLL_MS` | `10000` | How often an instance looks for due feeds and for entries changed elsewhere (10 to 600000); a change notification wakes it sooner |
//! | `RELINK_REPUTATION_TIMEOUT_MS` | `120000` | Bound on one fetch, applying the entries included (100 to 3600000) |
//! | `RELINK_REPUTATION_MAX_FEED_MB` | `64` | Largest feed body (1 to 4096); a larger feed fails and keeps its entries |
//! | `RELINK_REPUTATION_MAX_ENTRIES` | `2000000` | Most distinct entries one feed may have (1 to 100000000) |
//! | `RELINK_LOOKALIKE_BRANDS` | unset | Domains of brands to protect, separated by commas or spaces (at most 256; each brand name, the first label, 3 letters or more). A link URL whose host looks like one of them (homographs, the name on another domain, one or two edits, the name inside a label) or mixes Latin with Cyrillic, Greek or Armenian in one label, or that leads to such a URL, is counted in `relink_lookalike_flagged_total`, logged and held for review in a moderation case |
//! | `RELINK_CHAIN_FOLLOW` | `all` | Redirect chains followed when links are screened: `all` (links on this deployment and other sites' redirects), `links` (this deployment's links only, asking nobody) or `off`. Every hop, five deep and 32 URLs at most, is checked against the feeds and scored for lookalikes |
//! | `RELINK_CHAIN_TIMEOUT_MS` | `3000` | Time one screening may spend asking other sites where they redirect (100 to 60000); hops not learnt in time are counted in `relink_chain_unresolved_total` |
//! | `RELINK_REPUTATION_RECHECK_S` | `86400` | Time from the start of one sweep that re-screens every stored link against the feeds, redirect chains included, to the start of the next (1 to 2592000, or 0 for this instance to take no part); instances share each sweep, and a link a feed now lists is taken down as `blocklist:<feed>` |
//! | `RELINK_REPUTATION_RECHECK_BATCH` | `200` | Links an instance takes from the sweep at a time (1 to 10000) |
//! | `RELINK_REPUTATION_RECHECK_CONCURRENCY` | `4` | Links of a batch screened at once (1 to 64) |
//! | `RELINK_REPUTATION_RECHECK_REASON` | `phishing` | Reason of a recheck takedown when the link's case has no reports to give one: `phishing`, `malware`, `spam` or `other` |
//! | `RELINK_ABUSE_POW_BITS` | `18` | Leading zero bits the proof of work of an abuse report needs (0 to 28): about 2^bits SHA-256 hashes, a second or two in a browser |
//! | `RELINK_ABUSE_REPORTS_PER_HOUR` | `30` | Abuse reports accepted per client address and hour, in bursts of up to 10 (1 to 1000000) |
//! | `RELINK_MODERATION_TOKEN` | unset | Shared secret (32+ characters) of the moderation API (`/v1/moderation/...`): the queue of reported links, takedowns, dismissals and restores; unset disables those routes |
//! | `RELINK_VELOCITY_LINKS_PER_HOUR` | `0` | Links a workspace may create in any hour, counted in one-minute steps across instances, the API and imports (0 for no limit, up to 10000000); over it creation is refused with `velocity_exceeded` (429) and `Retry-After` |
//! | `RELINK_PROBATION_DAYS` | `0` | Days a new workspace is on probation (0 to 365; 0 for none): its links answer visits with a page that shows where they go and asks to continue, and it gets the probation limit below, until the days pass or `relink workspace-trust` |
//! | `RELINK_PROBATION_LINKS_PER_HOUR` | `100` | The hourly link limit of a workspace on probation, never looser than `RELINK_VELOCITY_LINKS_PER_HOUR` (0 for none beyond that) |
//! | `RELINK_API_RATE` / `RELINK_API_BURST` | `10` / `20` | Per-key token bucket for the API |
//! | `RELINK_AUTH_LOOKUP_RATE` | `200` | Database lookups per second for API keys not in the auth cache; excess callers get 429 |
//! | `RELINK_AUTH_LOOKUP_RATE_PER_IP` | `5` | The same per client address (burst twice that) |
//! | `RELINK_DB_MAX_CONNECTIONS` | `16` | Pool size for the API and background work |
//! | `RELINK_DB_LOOKUP_CONNECTIONS` | `8` | Separate pool for redirect lookups by code, which runs as the lookup-only role `relink_redirect` |
//! | `RELINK_DB_TIMEOUT_MS` | `2000` | Bound on every query, including waiting for a connection |
//! | `RELINK_DATABASE_POOLER` | `none` | `transaction` when the database and replica URLs go through a transaction-mode pooler such as PgBouncer: nothing is left in a session (no startup options, the statement timeout set on the role, the redirect role taken per lookup), and the pooler must keep prepared statements per client (PgBouncer 1.21+ with `max_prepared_statements` above 0) |
//! | `RELINK_DATABASE_DIRECT_URL` | unset | The primary without the pooler, for migrations and the change listener; required with `RELINK_DATABASE_POOLER=transaction` and refused without it |
//! | `RELINK_DATABASE_REPLICA_URLS` | unset | Read replicas of the database, comma-separated `postgres://` URLs (up to 16): redirect lookups on a cache miss go to one that has replayed the link's last change, else to the primary; each gets pools sized as the two above |
//! | `RELINK_REPLICA_API_READS` | `false` | API reads of links, tags and folders may use the replicas too, each caller held to its own writes; writes answer with `Relink-Read-After`, which a client sends back to keep that across instances |
//! | `RELINK_PRIMARY_ORIGIN` | unset | Makes this a regional origin: API writes (any method but GET, HEAD and OPTIONS under `/v1/`) are sent as they are to this origin in the primary database's region, such as `https://origin.eu.example.com`, and its answer passed back; one long round trip instead of one per statement. Needs `RELINK_CLIENT_IP_HEADER`, and the primary region's origins must list this one in `RELINK_TRUSTED_PROXIES` |
//! | `RELINK_PRIMARY_ORIGIN_TIMEOUT_MS` | `30000` | Longest wait for the next byte from the primary origin (100 to 600000); then 504, and the write may have been applied |
//! | `RELINK_CODE_FILTER` | `true` | Answer codes that no link has from a cuckoo filter of every link key (2.5 to 5 bytes per link), confirmed by one `pg_notify` round trip shared by every request waiting, instead of a lookup each |
//! | `RELINK_REDIRECT_MAX_AGE_S` | `0` | `Cache-Control: max-age` for redirects that never vary |
//! | `RELINK_SHUTDOWN_TIMEOUT_S` | `10` | One budget for the whole shutdown: draining requests, flushing clicks, returning leases |
//! | `RELINK_EDGE_TOKEN` | unset | Shared secret (32+ characters) the edge worker uses for `POST /v1/edge/clicks` and its click counters for `POST /v1/edge/leases`; unset disables those endpoints |
//! | `RELINK_KV_ACCOUNT_ID`, `RELINK_KV_NAMESPACE_ID`, `RELINK_KV_API_TOKEN` | unset | Publish link records to Workers KV for the edge; all three or none |
//! | `RELINK_KV_API_BASE` | `https://api.cloudflare.com/client/v4` | KV API endpoint; must be https |
//! | `RELINK_KV_ZONE_ID` | unset | Cloudflare zone whose custom hostnames route custom domains to the Worker: each verified domain is registered there and removed when deleted (same API token, which then needs custom hostname edit rights) |
//! | `RELINK_EDGE_INVALIDATE_URL` | unset | The Worker's `/.relink/invalidate` (https): after each round of KV writes the keys and their versions are pushed there with `RELINK_EDGE_TOKEN` (required), so isolates stop serving older copies within seconds; needs KV publishing |
//! | `RELINK_KV_POLL_MS` / `RELINK_KV_RECONCILE_S` | `1000` / `3600` | Outbox poll interval when no change notification arrives / full KV reconciliation interval |
//! | `RELINK_OIDC_ISSUER`, `RELINK_OIDC_CLIENT_ID` | unset | Sign people in with this OpenID Connect provider; both or neither. The issuer must be https |
//! | `RELINK_OIDC_CLIENT_SECRET` | unset | Client secret, sent with HTTP basic authentication; unset for a public client (PKCE only) |
//! | `RELINK_OIDC_REDIRECT_URL` | `<RELINK_PUBLIC_BASE_URL>/v1/auth/callback` | The callback registered with the provider |
//! | `RELINK_OIDC_SCOPES` | `openid email profile` | Scopes requested; must include `openid` |
//! | `RELINK_OIDC_ALLOWED_DOMAINS` | unset | Comma-separated email domains; when set, only verified addresses there may sign in |
//! | `RELINK_SESSION_TTL_S` | `43200` | Lifetime of a sign-in session, 300 to 2592000 seconds |
//! | `RELINK_DNS_SERVERS` | from `/etc/resolv.conf` | Comma-separated recursive resolvers (`ip` or `ip:port`) asked for the TXT records that verify custom domains |
//! | `RELINK_DNS_TIMEOUT_MS` | `2000` | Wait for each resolver's answer |
//! | `RELINK_ACME_DIRECTORY` | unset | ACME directory URL (https) of the CA that issues certificates for verified custom domains; setting it accepts that CA's terms of service. Unset, no certificates are ordered |
//! | `RELINK_ACME_EMAIL` | unset | Contact address given to the CA for the account (expiry notices) |
//! | `RELINK_ACME_INTERVAL_MS` | `60000` | How often to look for domains that need a certificate or a renewal, 100 ms to a day; a newly verified domain is ordered at once |
//! | `RELINK_ACME_ORDER_TIMEOUT_S` | `300` | Longest one order may take, validation and issuance included, 5 to 3600 seconds |
//! | `RELINK_KEY_ENCRYPTION_KEY` | unset | 64 hex characters (32 bytes, e.g. `openssl rand -hex 32`): certificate and ACME account keys are stored encrypted under it. Required with `RELINK_ACME_DIRECTORY`; the same on every instance. Changing it makes stored keys unreadable |
//! | `RELINK_TLS_ADDR` | unset | Terminate TLS on this address (e.g. `0.0.0.0:8443`, which the image exposes, published as 443) and serve the public routes there, each custom domain with its own certificate by SNI. Needs `RELINK_KEY_ENCRYPTION_KEY` or a default certificate |
//! | `RELINK_TLS_CERT_FILE`, `RELINK_TLS_KEY_FILE` | unset | Default certificate chain and key (PEM), for the server's own host, clients without SNI and hosts without a certificate; both or neither. Re-read every minute |
//! | `RELINK_TLS_HANDSHAKE_TIMEOUT_MS` | `10000` | Longest a client may take to finish its TLS handshake, 100 ms to 2 minutes |
//! | `RELINK_LOG` | `info,sqlx::postgres::notice=warn` | Log filter (`tracing` env-filter syntax) |

use std::process::ExitCode;
use std::time::Duration;

use relink_server::audit::Actor;
use relink_server::auth::{generate_key, hash_key};
use relink_server::cli::{AuditVerify, CreateKey, PlanAssign, PlanSet, RotateKey};
use relink_server::config::Config;
use relink_server::quota::Plan;
use relink_server::server::{migrate_with_retry, open_db, start};
use relink_server::store::{KeyInfo, NewApiKey};

const USAGE: &str = "usage: relink [serve | migrate | create-key OWNER [NAME] [--workspace ID] \
                     [--scopes LIST] [--expires-in DURATION] | rotate-key ID [--overlap DURATION] \
                     | revoke-key ID | kv-record CODE | kv-republish \
                     | audit-verify [--workspace ID] [--anchors WORKSPACE:SEQ:HASH,...] \
                     | plan-set NAME [--links N|unlimited] [--monthly-clicks N|unlimited] \
                       [--domains N|unlimited] \
                     | plan-assign WORKSPACE PLAN | plan-list | workspace-trust WORKSPACE]";

#[tokio::main]
async fn main() -> ExitCode {
    init_logging();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        [] | ["serve"] => serve().await,
        ["migrate"] => migrate().await,
        ["create-key", rest @ ..] => create_key(rest).await,
        ["rotate-key", rest @ ..] => rotate_key(rest).await,
        ["revoke-key", id] => revoke_key(id).await,
        ["kv-record", code] => kv_record(code).await,
        ["kv-republish"] => kv_republish().await,
        ["audit-verify", rest @ ..] => audit_verify(rest).await,
        ["plan-set", rest @ ..] => plan_set(rest).await,
        ["plan-assign", rest @ ..] => plan_assign(rest).await,
        ["plan-list"] => plan_list().await,
        ["workspace-trust", rest @ ..] => workspace_trust(rest).await,
        ["-h" | "--help" | "help"] => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(USAGE.to_owned()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "relink failed");
            ExitCode::FAILURE
        }
    }
}

fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_env("RELINK_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,sqlx::postgres::notice=warn"));
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_current_span(true)
        .with_span_list(false)
        .with_writer(std::io::stderr)
        .init();
}

async fn prepare() -> Result<(Config, relink_server::store::Db), String> {
    let cfg = Config::from_env()?;
    let db = open_db(&cfg)?;
    migrate_with_retry(&db, Duration::from_secs(30)).await?;
    Ok((cfg, db))
}

async fn serve() -> Result<(), String> {
    let (cfg, db) = prepare().await?;
    tracing::info!(config = ?cfg, "starting");
    let running = start(cfg, db).await?;
    let stop = running.stopper();
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = stop.send(true);
    });
    running.wait().await;
    Ok(())
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "cannot listen for SIGTERM; only Ctrl-C stops the server");
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

async fn migrate() -> Result<(), String> {
    prepare().await?;
    println!("migrations applied");
    Ok(())
}

fn describe(k: &KeyInfo) -> String {
    let expires = k
        .expires_at
        .map_or_else(|| "never".to_owned(), |t| t.to_rfc3339());
    format!(
        "owner={} workspace={} role={} scopes={} expires_at={expires}",
        k.owner, k.workspace_id, k.role, k.scopes
    )
}

async fn create_key(args: &[&str]) -> Result<(), String> {
    let args = CreateKey::parse(args).map_err(|e| format!("{e}\n{USAGE}"))?;
    let (_, db) = prepare().await?;
    let key = generate_key();
    let info = db
        .create_api_key(&NewApiKey {
            owner: &args.owner,
            name: &args.name,
            hash: hash_key(&key),
            workspace_id: args.workspace_id,
            scopes: args.scopes,
            lifetime: args.lifetime,
        })
        .await
        .map_err(|e| e.to_string())?;
    // The key itself goes to stdout only, never to the log.
    println!("id={} {} key={key}", info.id, describe(&info));
    Ok(())
}

async fn rotate_key(args: &[&str]) -> Result<(), String> {
    let args = RotateKey::parse(args).map_err(|e| format!("{e}\n{USAGE}"))?;
    let (_, db) = prepare().await?;
    let key = generate_key();
    let r = db
        .rotate_api_key(args.id, &hash_key(&key), args.overlap)
        .await
        .map_err(|e| e.to_string())?;
    println!(
        "id={} {} key={key} replaces={} old_expires_at={}",
        r.new.id,
        describe(&r.new),
        r.old_id,
        r.old_expires_at.to_rfc3339()
    );
    Ok(())
}

async fn revoke_key(id: &str) -> Result<(), String> {
    let id: i64 = id.parse().map_err(|_| "ID must be a number")?;
    let (_, db) = prepare().await?;
    if db.revoke_api_key(id).await.map_err(|e| e.to_string())? {
        println!("revoked key {id}");
        Ok(())
    } else {
        Err(format!("no active key with id {id}"))
    }
}

async fn kv_record(code: &str) -> Result<(), String> {
    let (_, db) = prepare().await?;
    let stored = db
        .link_by_code(code)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no link with code {code:?}"))?;
    // What the KV sync would publish: the tombstone for a link that was
    // taken down, a protected link without its password hash.
    let record = relink_server::kvsync::edge_record(&stored.link);
    let json = serde_json::to_string(&record).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(())
}

async fn audit_verify(args: &[&str]) -> Result<(), String> {
    let args = AuditVerify::parse(args).map_err(|e| format!("{e}\n{USAGE}"))?;
    let (_, db) = prepare().await?;
    let heads = db
        .verify_audit(args.workspace_id, &args.anchors)
        .await
        .map_err(|e| e.to_string())?;
    for head in &heads {
        println!("{head}");
    }
    println!("verified {} audit chain(s)", heads.len());
    Ok(())
}

/// One line per plan: `plan=NAME links=N monthly_clicks=N`, with
/// `unlimited` for a limit the plan does not set.
fn describe_plan(plan: &Plan) -> String {
    let limit = |l: Option<i64>| l.map_or_else(|| "unlimited".to_owned(), |n| n.to_string());
    format!(
        "plan={} links={} monthly_clicks={} domains={}",
        plan.name,
        limit(plan.limits.max_links),
        limit(plan.limits.monthly_clicks),
        limit(plan.limits.max_domains)
    )
}

async fn plan_set(args: &[&str]) -> Result<(), String> {
    let args = PlanSet::parse(args).map_err(|e| format!("{e}\n{USAGE}"))?;
    let (_, db) = prepare().await?;
    let plan = db
        .set_plan(&args.name, args.change)
        .await
        .map_err(|e| e.to_string())?;
    println!("{}", describe_plan(&plan));
    Ok(())
}

async fn plan_assign(args: &[&str]) -> Result<(), String> {
    let args = PlanAssign::parse(args).map_err(|e| format!("{e}\n{USAGE}"))?;
    let (_, db) = prepare().await?;
    let (old, new) = db
        .assign_plan(args.workspace_id, &args.plan, &Actor::cli())
        .await
        .map_err(|e| e.to_string())?;
    println!(
        "workspace={} {} previous={}",
        args.workspace_id,
        describe_plan(&new),
        old.name
    );
    Ok(())
}

async fn kv_republish() -> Result<(), String> {
    let (_, db) = prepare().await?;
    let queued = relink_server::kvsync::republish_all(&db)
        .await
        .map_err(|e| e.to_string())?;
    println!("queued={queued}");
    Ok(())
}

async fn workspace_trust(args: &[&str]) -> Result<(), String> {
    let id =
        relink_server::cli::parse_workspace_trust(args).map_err(|e| format!("{e}\n{USAGE}"))?;
    let (_, db) = prepare().await?;
    let trusted = db
        .trust_workspace(id, &Actor::cli())
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("workspace {id} does not exist"))?;
    println!(
        "workspace={id} trusted_at={} newly_trusted={} links_released={}",
        trusted
            .trusted_at
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        trusted.newly,
        trusted.links
    );
    Ok(())
}

async fn plan_list() -> Result<(), String> {
    let (_, db) = prepare().await?;
    for plan in db.plans().await.map_err(|e| e.to_string())? {
        println!("{}", describe_plan(&plan));
    }
    Ok(())
}
