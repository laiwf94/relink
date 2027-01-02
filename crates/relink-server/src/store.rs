//! Postgres access. Every query is a static string with bound parameters.
//!
//! Each call is bounded by a deadline so a database that stops answering
//! (rather than refusing connections) cannot pin request tasks.
//!
//! This module runs the work that crosses workspaces by design: redirect
//! lookups (as [`REDIRECT_ROLE`], through their own pool), click flushes,
//! health checks, the KV outbox and key lookups. Everything done for one
//! tenant goes through [`crate::tenant::Tenant`] instead, inside a
//! transaction that row-level security limits to that tenant's workspace.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgRow};
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, Row, Transaction};

use crate::audit::{self, Action, Actor, Change};
use crate::auth::{Role, Scopes};
use crate::limiter::{LeaseStore, StoreUnavailable};
use crate::model::{AbuseCategory, Destination, GeoMode, GeoRule, Link, Takedown};
use crate::util::BoxFuture;
use relink_core::deeplink::AppLink;
use relink_core::gate::{DEFAULT_MAX_ATTEMPTS, Protection};
use relink_core::hll::Hll;
use relink_core::rules_v2::RuleSet;
use relink_core::wire::{domain_kv_key, host_kv_key, kv_key};

/// Columns read into a [`Link`], as a literal so queries stay `&'static str`.
macro_rules! columns {
    () => {
        "id, code, owner, workspace_id, domain_id, destinations, destinations_version, redirect_status, \
         expires_at, max_clicks, geo_mode, geo_countries, fallback_url, enabled, health_check, \
         health_failures, health_checked_at, created_at, updated_at, rules, app, version, \
         password_hash, password_attempts, consent, conversion_window_days, tags, folder, \
         takedown_reason, takedown_at, probation_until, optimize_conversions, bandit"
    };
}
pub(crate) use columns;

/// [`columns!`] plus the hostname of the link's custom domain, for queries
/// whose rows go back to the API. Not for the redirect role, which cannot
/// read `domains`.
macro_rules! api_columns {
    () => {
        concat!(
            columns!(),
            ", (SELECT d.hostname FROM domains d WHERE d.id = links.domain_id) AS domain_host"
        )
    };
}
pub(crate) use api_columns;

/// Embedded migrations from `migrations/`.
/// Days an edge click batch id is remembered. The origin accepts clicks
/// from yesterday to tomorrow (UTC) only, so a batch sent again after more
/// than two days is refused whether or not its id is known; four leaves a
/// margin for clocks.
pub const EDGE_BATCH_RETENTION_DAYS: i64 = 4;

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// The role a tenant transaction runs as. Row-level security policies
/// (migration 0003) apply to it; the connecting role, which runs system work
/// such as the click flusher, the health worker and key lookups, owns the
/// tables and is not subject to them.
pub const TENANT_ROLE: &str = "relink_tenant";

/// The role the redirect lookup pool runs as: it may only call
/// `relink_link_by_code` (migration 0004) and has no table privileges.
pub const REDIRECT_ROLE: &str = "relink_redirect";

/// How a redirect lookup behind a transaction-mode pooler starts: the role
/// lasts only as long as its transaction (see [`Db::connect`]).
const LOOKUP_BEGIN: &str = "BEGIN READ ONLY; SET LOCAL ROLE relink_redirect";

/// Makes `timeout` the statement timeout of the connected role in the
/// current database, for sessions opened from now on. A role may set its
/// own defaults without any privilege.
fn role_timeout_sql(timeout: Duration) -> String {
    format!(
        "DO $$ BEGIN EXECUTE format('ALTER ROLE CURRENT_USER IN DATABASE %I SET statement_timeout = %L', \
         current_database(), '{}ms'); END $$",
        timeout.as_millis()
    )
}

/// The transaction-local setting naming the workspace a tenant transaction
/// acts for. Unset, a tenant transaction sees no rows.
pub const WORKSPACE_SETTING: &str = "relink.workspace_id";

/// Channel for change notifications. Payload: `<id>:<key>` for a link,
/// where the key is [`link_key`]; [`DOMAINS_CHANGED`] when the set of
/// verified domains changed; `acme_challenges` and `certificates`
/// (src/acme.rs, src/tls.rs) for pending challenges and stored certificates.
pub const CHANGES_CHANNEL: &str = "relink_link_changes";

/// The [`CHANGES_CHANNEL`] payload sent when a domain is verified or deleted.
pub const DOMAINS_CHANGED: &str = "domains";

/// The cache and notification key of a link: its code on the default
/// domain, `<domain id>/<code>` on a custom domain. Codes never contain `/`,
/// so the two forms cannot collide.
pub fn link_key(domain_id: Option<i64>, code: &str) -> String {
    match domain_id {
        None => code.to_owned(),
        Some(d) => format!("{d}/{code}"),
    }
}

/// Splits a [`link_key`] into its domain (None for the default one) and
/// code, if it is well formed.
pub fn split_link_key(key: &str) -> Option<(Option<i64>, &str)> {
    let (domain, code) = match key.split_once('/') {
        None => (None, key),
        Some((d, code)) => {
            // Canonical decimal only, so a key has exactly one spelling.
            if d.is_empty()
                || d.len() > 19
                || d.starts_with('0')
                || !d.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let d: i64 = d.parse().ok().filter(|&d| d > 0)?;
            (Some(d), code)
        }
    };
    crate::code::is_plausible_code(code).then_some((domain, code))
}

/// Database errors as the rest of the service sees them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbError {
    /// The row does not exist (or belongs to another workspace).
    NotFound,
    /// A unique constraint was violated.
    Conflict,
    /// The database could not be reached or did not answer in time.
    Unavailable(String),
    /// Anything else: a bug or a constraint the API should have caught.
    Other(String),
    /// Refused because the workspace is at one of its plan's limits.
    Quota(crate::quota::QuotaExceeded),
    /// Refused because the workspace created as many links as it may
    /// this hour (src/velocity.rs).
    Velocity(crate::velocity::VelocityExceeded),
    /// The request names something it may not use, such as a domain the
    /// workspace has not verified. The message says what.
    Invalid(String),
    /// The request cannot be applied in the current state, such as deleting
    /// a domain that still has links. The message says why.
    Precondition(String),
    /// Something the request names inside an existing resource does not
    /// exist, such as a version of a link. The message says what.
    Missing(String),
    /// The request's `If-Match` does not name the resource's current
    /// ETag (src/api_v2.rs); nothing was changed.
    Stale(String),
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DbError::NotFound => f.write_str("not found"),
            DbError::Conflict => f.write_str("conflict"),
            DbError::Unavailable(m) => write!(f, "database unavailable: {m}"),
            DbError::Other(m) => write!(f, "database error: {m}"),
            DbError::Quota(q) => q.fmt(f),
            DbError::Velocity(v) => v.fmt(f),
            DbError::Invalid(m)
            | DbError::Precondition(m)
            | DbError::Missing(m)
            | DbError::Stale(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for DbError {}

impl From<sqlx::Error> for DbError {
    fn from(e: sqlx::Error) -> Self {
        match &e {
            sqlx::Error::RowNotFound => DbError::NotFound,
            sqlx::Error::Database(db) if db.code().as_deref() == Some("23505") => DbError::Conflict,
            sqlx::Error::Database(db)
                if db.constraint() == Some("links_optimize_needs_tracking") =>
            {
                DbError::Invalid(OPTIMIZE_NEEDS_TRACKING.into())
            }
            sqlx::Error::Io(_)
            | sqlx::Error::Tls(_)
            | sqlx::Error::Protocol(_)
            | sqlx::Error::PoolTimedOut
            | sqlx::Error::PoolClosed
            | sqlx::Error::WorkerCrashed => DbError::Unavailable(e.to_string()),
            sqlx::Error::Database(db) if db.code().is_some_and(|c| unavailable_code(&c)) => {
                DbError::Unavailable(e.to_string())
            }
            sqlx::Error::Database(db)
                if lost_prepared_statement(db.code().as_deref(), db.message()) =>
            {
                static TOLD: std::sync::atomic::AtomicBool =
                    std::sync::atomic::AtomicBool::new(false);
                if !TOLD.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    tracing::error!(
                        error = %e,
                        "a prepared statement was lost between server connections: the \
                         connection pooler in front of Postgres must keep prepared statements \
                         per client (PgBouncer 1.21 or later with max_prepared_statements above 0)"
                    );
                }
                DbError::Unavailable(e.to_string())
            }
            _ => DbError::Other(e.to_string()),
        }
    }
}

/// Why a link cannot optimise its split without tracking conversions:
/// the answer to a change that would leave it so, which the database
/// refuses (`links_optimize_needs_tracking`, migration 0037).
pub const OPTIMIZE_NEEDS_TRACKING: &str = "optimize_conversions needs conversion_window_days: \
     an optimised split learns from conversions, so stop optimising before you stop tracking";

/// Whether an SQLSTATE says the server, not the statement, failed: class
/// 08, connection exceptions, which is also what a pooler such as
/// PgBouncer answers when its server connection died mid-query ("server
/// conn crashed?") or it cannot log in to the server ("server login has
/// been failing"), both 08P01, as while a standby is promoted; and 57P01
/// to 57P03, admin shutdown, crash shutdown and cannot connect now.
fn unavailable_code(code: &str) -> bool {
    code.starts_with("08") || code.starts_with("57P")
}

/// Whether an error is a prepared statement of ours missing on, or already
/// on, the server connection it ran on: what a transaction-mode pooler
/// that does not track prepared statements causes (26000 is
/// `invalid_sql_statement_name`, 42P05 `duplicate_prepared_statement`).
/// sqlx names its statements `sqlx_s_<n>`.
fn lost_prepared_statement(code: Option<&str>, message: &str) -> bool {
    matches!(code, Some("26000" | "42P05")) && message.contains("\"sqlx_s_")
}

impl DbError {
    pub(crate) fn is_fk_violation(e: &sqlx::Error) -> bool {
        matches!(e, sqlx::Error::Database(db) if db.code().as_deref() == Some("23503"))
    }
}

/// A link with the bookkeeping the redirect path does not need.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredLink {
    pub link: Link,
    pub owner: String,
    pub workspace_id: i64,
    /// The custom domain the link is on; `None` for the default domain.
    pub domain_id: Option<i64>,
    /// That domain's hostname, when the query read it ([`api_columns!`]).
    pub domain: Option<String>,
    /// The app targets as written; `link.app` is their compiled form.
    pub app: Option<AppLink>,
    pub health_checked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// The number of the version in the link's history that it matches
    /// (src/schedule.rs).
    pub version: i32,
    /// Tags, normalised ([`normalize_tags`]); organisation only.
    pub tags: Vec<String>,
    /// The folder the link is filed in ([`normalize_folder`]), if any.
    pub folder: Option<String>,
    /// When the link was taken down (`link.takedown` says why), if it is.
    pub takedown_at: Option<DateTime<Utc>>,
}

impl std::ops::Deref for StoredLink {
    type Target = Link;
    fn deref(&self) -> &Link {
        &self.link
    }
}

impl std::ops::DerefMut for StoredLink {
    fn deref_mut(&mut self) -> &mut Link {
        &mut self.link
    }
}

/// Fields for a new link, already validated by the API layer.
#[derive(Clone, Debug)]
pub struct NewLink {
    pub owner: String,
    /// A custom alias, or `None` to generate a random code.
    pub alias: Option<String>,
    pub destinations: Vec<Destination>,
    pub redirect_status: u16,
    pub expires_at: Option<DateTime<Utc>>,
    pub max_clicks: Option<i64>,
    pub geo: Option<GeoRule>,
    pub fallback_url: Option<String>,
    pub enabled: bool,
    pub health_check: bool,
    /// Targeting rules, compiled by the API to validate them.
    pub rules: RuleSet,
    /// App targets for phones, validated by the API.
    pub app: Option<AppLink>,
    /// A password (already hashed) and consent page, validated by the API.
    pub protection: Protection,
    /// Conversion tracking's attribution window in days, `None` for off.
    pub conversion_window_days: Option<u16>,
    /// Moves the split towards the destination that converts best
    /// (src/bandit.rs); needs `conversion_window_days`.
    pub optimize_conversions: bool,
    /// Tags, already normalised ([`normalize_tags`]).
    pub tags: Vec<String>,
    /// A folder, already normalised ([`normalize_folder`]).
    pub folder: Option<String>,
    /// The verified custom domain (hostname) to create the link on, or
    /// `None` for the default domain.
    pub domain: Option<String>,
}

/// A partial update, already validated. The outer `Option` is "change this
/// field", the inner one (where present) is "set or clear".
#[derive(Clone, Debug, Default)]
pub struct LinkPatch {
    pub destinations: Option<Vec<Destination>>,
    pub redirect_status: Option<u16>,
    pub expires_at: Option<Option<DateTime<Utc>>>,
    pub max_clicks: Option<Option<i64>>,
    pub geo: Option<Option<GeoRule>>,
    pub fallback_url: Option<Option<String>>,
    pub enabled: Option<bool>,
    pub health_check: Option<bool>,
    /// The whole new rule list; empty removes the rules.
    pub rules: Option<RuleSet>,
    /// New app targets, or `Some(None)` to remove them.
    pub app: Option<Option<AppLink>>,
    /// Changes to the password and consent page.
    pub protection: Option<ProtectionPatch>,
    /// A new attribution window, or `Some(None)` to stop tracking.
    pub conversion_window_days: Option<Option<u16>>,
    /// Turns optimising the split for conversions on or off.
    pub optimize_conversions: Option<bool>,
    /// The whole new tag list, normalised; empty removes the tags.
    pub tags: Option<Vec<String>>,
    /// A new folder, or `Some(None)` to take the link out of its folder.
    pub folder: Option<Option<String>>,
}

/// A change to a link's [`Protection`]; each field as in [`LinkPatch`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtectionPatch {
    /// A new argon2id hash, or `Some(None)` to remove the password.
    pub password_hash: Option<Option<String>>,
    /// A new attempt limit; ignored while the link has no password.
    pub max_attempts: Option<u32>,
    /// New consent text, or `Some(None)` to remove the consent page.
    pub consent: Option<Option<String>>,
}

impl ProtectionPatch {
    /// Removes the password and the consent page.
    pub const CLEAR: ProtectionPatch = ProtectionPatch {
        password_hash: Some(None),
        max_attempts: None,
        consent: Some(None),
    };

    /// `current` with this change applied. A new password without a limit
    /// gets the default one; removing the password removes its limit.
    pub fn apply(&self, current: &Protection) -> Protection {
        let mut p = current.clone();
        if let Some(h) = &self.password_hash {
            if h.is_some() && p.password_hash.is_none() {
                p.max_attempts = Some(DEFAULT_MAX_ATTEMPTS);
            }
            p.password_hash = h.clone();
        }
        if let Some(n) = self.max_attempts {
            p.max_attempts = Some(n);
        }
        if let Some(c) = &self.consent {
            p.consent = c.clone();
        }
        p.password = p.password_hash.is_some();
        if !p.password {
            p.max_attempts = None;
        }
        p
    }
}

/// Most tags a link may have.
pub const MAX_TAGS: usize = 20;
/// Longest tag, in characters.
pub const MAX_TAG_CHARS: usize = 40;
/// Longest folder name, in characters.
pub const MAX_FOLDER_CHARS: usize = 64;
/// Longest search text (`?q=`), in characters.
pub const MAX_SEARCH_CHARS: usize = 100;
/// Most tags one list request may filter by.
pub const MAX_FILTER_TAGS: usize = 5;
/// Most tags or folders `GET /v1/tags` and `/v1/folders` list.
pub const MAX_LISTED: i64 = 1000;

/// Checks one tag and returns it in stored form: trimmed and lower case.
/// A tag is 1 to [`MAX_TAG_CHARS`] characters of letters, digits and
/// `- _ . : / + #`, so it needs no quoting in a query string, a CSV field
/// or a comma-separated list.
pub fn normalize_tag(raw: &str) -> Result<String, String> {
    let tag = raw.trim().to_lowercase();
    if tag.is_empty() {
        return Err("a tag cannot be empty".into());
    }
    if tag.chars().count() > MAX_TAG_CHARS {
        return Err(format!("{tag:?} is longer than {MAX_TAG_CHARS} characters"));
    }
    if let Some(c) = tag
        .chars()
        .find(|c| !(c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/' | '+' | '#')))
    {
        return Err(format!(
            "{tag:?} has {c:?}; a tag is letters, digits and - _ . : / + #"
        ));
    }
    Ok(tag)
}

/// Checks a link's tags ([`normalize_tag`]) and returns them sorted, each
/// once: `["Launch", "q3", "launch"]` is stored as `["launch", "q3"]`.
pub fn normalize_tags<S: AsRef<str>>(raw: &[S]) -> Result<Vec<String>, String> {
    let mut tags = raw
        .iter()
        .map(|t| normalize_tag(t.as_ref()))
        .collect::<Result<Vec<_>, _>>()?;
    tags.sort();
    tags.dedup();
    if tags.len() > MAX_TAGS {
        return Err(format!("a link has at most {MAX_TAGS} tags"));
    }
    Ok(tags)
}

/// Checks a folder name and returns it trimmed: 1 to [`MAX_FOLDER_CHARS`]
/// characters, no control characters. Case is kept, and folders match
/// exactly. A `/` is an ordinary character: `clients/acme` is one folder.
pub fn normalize_folder(raw: &str) -> Result<String, String> {
    let folder = raw.trim();
    if folder.is_empty() {
        return Err("a folder name cannot be empty".into());
    }
    if folder.chars().count() > MAX_FOLDER_CHARS {
        return Err(format!(
            "a folder name is at most {MAX_FOLDER_CHARS} characters"
        ));
    }
    if folder.chars().any(char::is_control) {
        return Err("a folder name cannot have control characters".into());
    }
    Ok(folder.to_owned())
}

/// Which of a workspace's links a list returns. Every filter given must
/// match; none given lists every link.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkFilter {
    /// Links that have all of these tags (normalised).
    pub tags: Vec<String>,
    /// `Some(Some(f))` for links in folder `f`, `Some(None)` for links in
    /// no folder.
    pub folder: Option<Option<String>>,
    /// A `LIKE` pattern ([`search_pattern`]) matched against the lower-cased
    /// code and destination URLs.
    pub search: Option<String>,
}

/// A `LIKE` pattern that finds `text` anywhere, with `%`, `_` and the
/// escape character `\` in it taken literally. The database lower-cases
/// the pattern as it does the text searched, so the match ignores case.
pub fn search_pattern(text: &str) -> String {
    let mut p = String::with_capacity(text.len() + 2);
    p.push('%');
    for c in text.chars() {
        if matches!(c, '%' | '_' | '\\') {
            p.push('\\');
        }
        p.push(c);
    }
    p.push('%');
    p
}

/// A tag or folder and how many links have it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct LabelCount {
    pub name: String,
    pub links: i64,
}

/// The columns a [`Protection`] is stored in: the hash, the attempt limit
/// and the consent text.
pub(crate) fn protection_columns(p: &Protection) -> (Option<&str>, Option<i32>, Option<&str>) {
    (
        p.password_hash.as_deref(),
        p.password_hash.as_ref().map(|_| p.attempt_limit() as i32),
        p.consent.as_deref(),
    )
}

/// An active API key as stored, with its owner's role in its workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRow {
    pub id: i64,
    pub owner: String,
    pub workspace_id: i64,
    pub hash: Vec<u8>,
    pub scopes: Scopes,
    pub expires_at: Option<DateTime<Utc>>,
    /// None when the owner is no longer a member of the workspace.
    pub role: Option<Role>,
}

impl KeyRow {
    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|e| e <= now)
    }
}

/// A key to create with [`Db::create_api_key`].
#[derive(Clone, Debug)]
pub struct NewApiKey<'a> {
    pub owner: &'a str,
    pub name: &'a str,
    pub hash: [u8; 32],
    /// The workspace; None means the owner's personal workspace, created on
    /// first use.
    pub workspace_id: Option<i64>,
    pub scopes: Scopes,
    /// Time to live from creation; None never expires.
    pub lifetime: Option<Duration>,
}

/// A key as created or rotated (never its secret).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    pub id: i64,
    pub owner: String,
    pub workspace_id: i64,
    pub role: Role,
    pub scopes: Scopes,
    pub expires_at: Option<DateTime<Utc>>,
}

/// The result of [`Db::rotate_api_key`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rotation {
    pub new: KeyInfo,
    pub old_id: i64,
    /// When the old key stops working: the end of the overlap, or its own
    /// expiry if that comes first.
    pub old_expires_at: DateTime<Utc>,
}

/// Why a key could not be created or rotated.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    /// The owner is not a member of the workspace (or it does not exist).
    NotMember {
        owner: String,
        workspace_id: i64,
    },
    /// The scopes asked for are more than the owner's role grants.
    ScopesExceedRole {
        role: Role,
        scopes: Scopes,
    },
    /// No active (unrevoked, unexpired) key has that ID.
    NoSuchKey(i64),
    /// The key was already rotated; rotate its successor instead.
    AlreadyRotated {
        id: i64,
        successor: i64,
    },
    Db(DbError),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::NotMember {
                owner,
                workspace_id,
            } => write!(
                f,
                "{owner} is not a member of workspace {workspace_id}, or it does not exist"
            ),
            KeyError::ScopesExceedRole { role, scopes } => write!(
                f,
                "the {role} role grants only {}, not {scopes}",
                role.grants()
            ),
            KeyError::NoSuchKey(id) => write!(f, "no active key with id {id}"),
            KeyError::AlreadyRotated { id, successor } => write!(
                f,
                "key {id} was already rotated to key {successor}; rotate that one instead"
            ),
            KeyError::Db(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for KeyError {}

impl From<DbError> for KeyError {
    fn from(e: DbError) -> KeyError {
        KeyError::Db(e)
    }
}

impl From<sqlx::Error> for KeyError {
    fn from(e: sqlx::Error) -> KeyError {
        KeyError::Db(e.into())
    }
}

fn row_role(row: &PgRow) -> Result<Option<Role>, sqlx::Error> {
    let role: Option<String> = row.try_get("role")?;
    role.map(|r| {
        Role::parse(&r).ok_or_else(|| sqlx::Error::Decode(format!("unknown role {r:?}").into()))
    })
    .transpose()
}

fn row_scopes(row: &PgRow) -> Result<Scopes, sqlx::Error> {
    let names: Vec<String> = row.try_get("scopes")?;
    Scopes::from_names(&names).map_err(|e| sqlx::Error::Decode(e.into()))
}

/// One aggregated click row for [`Db::flush_clicks`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClickRow {
    pub link_id: i64,
    pub day: i32,
    pub country: [u8; 2],
    pub device: &'static str,
    pub referrer: Option<Box<str>>,
}

/// One aggregated hourly click row: [`ClickRow`] at the resolution of a
/// UTC hour.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HourRow {
    pub link_id: i64,
    /// UTC hours since the Unix epoch.
    pub hour: i32,
    pub country: [u8; 2],
    pub device: &'static str,
    pub referrer: Option<Box<str>>,
}

impl HourRow {
    /// The daily row this hour belongs to.
    pub fn daily(&self) -> ClickRow {
        ClickRow {
            link_id: self.link_id,
            day: self.hour.div_euclid(24),
            country: self.country,
            device: self.device,
            referrer: self.referrer.clone(),
        }
    }
}

/// One click as stored in `click_events`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredEvent {
    /// Milliseconds since the Unix epoch.
    pub at_ms: i64,
    pub link_id: i64,
    pub country: [u8; 2],
    pub device: &'static str,
    /// Whether the client was an automated one (device class `bot`).
    pub bot: bool,
    pub referrer: Option<Box<str>>,
    /// The day's visitor hash; `None` for a bot or if the day's salt was
    /// gone.
    pub visitor: Option<[u8; 16]>,
}

/// Everything one flush writes, in one transaction, under one replay key
/// ([`Db::write_batch`]).
#[derive(Clone, Debug, Default)]
pub struct FlushBatch {
    /// Random; the same on every attempt of this batch.
    pub id: [u8; 16],
    pub daily: Vec<(ClickRow, i64)>,
    pub hourly: Vec<(HourRow, i64)>,
    /// (link, day, visitor hash) for `visitor_daily`.
    pub visitors: Vec<(i64, i32, [u8; 16])>,
    pub events: Vec<StoredEvent>,
    /// Visitor sketches to merge into `visitor_sketch_hourly`, by (link, hour).
    pub hour_sketches: Vec<(i64, i32, Hll)>,
    /// Visitor sketches to merge into `visitor_sketch_daily`, by (link, day).
    pub day_sketches: Vec<(i64, i32, Hll)>,
    /// Minutes flagged by click-fraud scoring, merged by (link, hour), for
    /// `click_anomalies`.
    pub anomalies: Vec<AnomalyRow>,
    /// New visitors a split assigned, as (link, destinations version,
    /// destination index, visitors), to add to `split_visitors`.
    pub arms: Vec<(i64, i32, u8, i64)>,
}

/// The minutes of one link and hour flagged by click-fraud scoring
/// (`crate::clicks::RateTracker`), as merged into `click_anomalies`.
#[derive(Clone, Debug, PartialEq)]
pub struct AnomalyRow {
    pub link_id: i64,
    /// UTC hours since the Unix epoch.
    pub hour: i32,
    /// The highest score of the flagged minutes.
    pub score: f32,
    /// Clicks in the flagged minutes, and what their baselines expected.
    pub clicks: i64,
    pub expected: f32,
    /// Minutes flagged for their rate, and for one visitor's repeats.
    pub rate_minutes: i32,
    pub repeat_minutes: i32,
    /// The most clicks one visitor made in one flagged minute.
    pub peak_visitor_clicks: i32,
}

impl AnomalyRow {
    pub fn empty(link_id: i64, hour: i32) -> AnomalyRow {
        AnomalyRow {
            link_id,
            hour,
            score: 0.0,
            clicks: 0,
            expected: 0.0,
            rate_minutes: 0,
            repeat_minutes: 0,
            peak_visitor_clicks: 0,
        }
    }

    /// Adds one flagged minute.
    pub fn add(&mut self, f: &crate::clicks::Flag) {
        self.score = self.score.max(f.score as f32);
        self.clicks += i64::from(f.clicks);
        self.expected += f.expected as f32;
        self.rate_minutes += i32::from(f.rate);
        self.repeat_minutes += i32::from(f.repeat);
        self.peak_visitor_clicks = self
            .peak_visitor_clicks
            .max(i32::try_from(f.top_visitor).unwrap_or(i32::MAX));
    }
}

/// [`AnomalyRow`]s as columns for UNNEST.
struct AnomalyColumns {
    ids: Vec<i64>,
    hours: Vec<DateTime<Utc>>,
    scores: Vec<f32>,
    clicks: Vec<i64>,
    expected: Vec<f32>,
    rate_minutes: Vec<i32>,
    repeat_minutes: Vec<i32>,
    peaks: Vec<i32>,
}

impl AnomalyColumns {
    fn new(rows: &[AnomalyRow]) -> AnomalyColumns {
        AnomalyColumns {
            ids: rows.iter().map(|r| r.link_id).collect(),
            hours: rows.iter().map(|r| hour_to_time(r.hour)).collect(),
            scores: rows.iter().map(|r| r.score).collect(),
            clicks: rows.iter().map(|r| r.clicks).collect(),
            expected: rows.iter().map(|r| r.expected).collect(),
            rate_minutes: rows.iter().map(|r| r.rate_minutes).collect(),
            repeat_minutes: rows.iter().map(|r| r.repeat_minutes).collect(),
            peaks: rows.iter().map(|r| r.peak_visitor_clicks).collect(),
        }
    }

    /// Merges the rows into the stored ones of the same link and hour,
    /// written by this instance's earlier batches or by other instances.
    /// Rows in key order, so concurrent flushers lock them in the same
    /// order.
    async fn write(&self, tx: &mut Transaction<'_, Postgres>) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO click_anomalies (link_id, workspace_id, hour, score, clicks, expected,
                                          rate_minutes, repeat_minutes, peak_visitor_clicks)
             SELECT u.link_id, l.workspace_id, u.hour, u.score, u.clicks, u.expected,
                    u.rate_minutes, u.repeat_minutes, u.peak
               FROM UNNEST($1::bigint[], $2::timestamptz[], $3::real[], $4::bigint[], $5::real[],
                           $6::integer[], $7::integer[], $8::integer[])
                    AS u(link_id, hour, score, clicks, expected, rate_minutes, repeat_minutes, peak)
               JOIN links l ON l.id = u.link_id
              ORDER BY 1, 3
             ON CONFLICT (link_id, hour) DO UPDATE SET
                score = GREATEST(click_anomalies.score, EXCLUDED.score),
                clicks = click_anomalies.clicks + EXCLUDED.clicks,
                expected = click_anomalies.expected + EXCLUDED.expected,
                rate_minutes = click_anomalies.rate_minutes + EXCLUDED.rate_minutes,
                repeat_minutes = click_anomalies.repeat_minutes + EXCLUDED.repeat_minutes,
                peak_visitor_clicks = GREATEST(click_anomalies.peak_visitor_clicks,
                                               EXCLUDED.peak_visitor_clicks)",
        )
        .bind(&self.ids)
        .bind(&self.hours)
        .bind(&self.scores)
        .bind(&self.clicks)
        .bind(&self.expected)
        .bind(&self.rate_minutes)
        .bind(&self.repeat_minutes)
        .bind(&self.peaks)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
}

impl FlushBatch {
    /// Every link the batch writes a row for, each once, in ascending order.
    pub fn link_ids(&self) -> Vec<i64> {
        let mut ids: Vec<i64> = self
            .daily
            .iter()
            .map(|(r, _)| r.link_id)
            .chain(self.hourly.iter().map(|(r, _)| r.link_id))
            .chain(self.visitors.iter().map(|v| v.0))
            .chain(self.events.iter().map(|e| e.link_id))
            .chain(self.hour_sketches.iter().map(|s| s.0))
            .chain(self.day_sketches.iter().map(|s| s.0))
            .chain(self.anomalies.iter().map(|a| a.link_id))
            .chain(self.arms.iter().map(|a| a.0))
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// Clicks this batch counts.
    pub fn clicks(&self) -> i64 {
        self.hourly.iter().map(|(_, n)| n).sum::<i64>()
            + if self.hourly.is_empty() {
                self.daily.iter().map(|(_, n)| n).sum::<i64>()
            } else {
                0
            }
    }

    /// Rows this batch holds, as counted against the flusher's backlog.
    pub fn size(&self) -> usize {
        self.hourly.len().max(self.daily.len())
            + self.visitors.len()
            + self.anomalies.len()
            + self.arms.len()
    }
}

/// Adds new visitors to `split_visitors`, in key order so concurrent
/// flushers lock rows in the same order. Counts taken under destinations
/// the link no longer has are dropped: the arms start again whenever the
/// destinations change, and only the current version is ever read.
async fn write_arms(
    tx: &mut Transaction<'_, Postgres>,
    arms: &[(i64, i32, u8, i64)],
) -> Result<(), sqlx::Error> {
    let ids: Vec<i64> = arms.iter().map(|a| a.0).collect();
    let versions: Vec<i32> = arms.iter().map(|a| a.1).collect();
    let indexes: Vec<i16> = arms.iter().map(|a| i16::from(a.2)).collect();
    let visitors: Vec<i64> = arms.iter().map(|a| a.3).collect();
    sqlx::query(
        "INSERT INTO split_visitors (link_id, destinations_version, destination, visitors)
         SELECT u.link_id, u.version, u.destination, u.visitors
           FROM UNNEST($1::bigint[], $2::integer[], $3::smallint[], $4::bigint[])
                AS u(link_id, version, destination, visitors)
           JOIN links l ON l.id = u.link_id AND l.destinations_version = u.version
          WHERE u.destination < jsonb_array_length(l.destinations)
          ORDER BY 1, 2, 3
         ON CONFLICT (link_id, destinations_version, destination)
         DO UPDATE SET visitors = split_visitors.visitors + EXCLUDED.visitors",
    )
    .bind(&ids)
    .bind(&versions)
    .bind(&indexes)
    .bind(&visitors)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// What [`Db::write_batch`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    Written,
    /// An earlier attempt of the same batch had committed; nothing changed.
    Replayed,
}

/// How long replay keys are kept. A batch is retried only by the flusher
/// that made it, which gives up at shutdown, so a week is far more than
/// enough.
pub const BATCH_KEY_RETENTION: Duration = Duration::from_secs(7 * 86_400);

fn ms_to_time(ms: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(ms).expect("time within chrono's range")
}

fn hour_to_time(hour: i32) -> DateTime<Utc> {
    ms_to_time(i64::from(hour) * 3_600_000)
}

fn referrer_or_direct(r: &Option<Box<str>>) -> String {
    r.as_deref().unwrap_or(DIRECT).to_owned()
}

/// [`ClickRow`]s as columns for UNNEST, one entry per stored key:
/// `ON CONFLICT DO UPDATE` refuses to touch the same row twice in one
/// statement.
struct DailyColumns {
    ids: Vec<i64>,
    days: Vec<NaiveDate>,
    countries: Vec<String>,
    devices: Vec<&'static str>,
    referrers: Vec<String>,
    counts: Vec<i64>,
}

impl DailyColumns {
    fn new(rows: &[(ClickRow, i64)]) -> DailyColumns {
        let mut merged: HashMap<(i64, i32, [u8; 2], &'static str, String), i64> =
            HashMap::with_capacity(rows.len());
        for (row, n) in rows {
            let key = (
                row.link_id,
                row.day,
                row.country,
                row.device,
                referrer_or_direct(&row.referrer),
            );
            *merged.entry(key).or_insert(0) += *n;
        }
        let mut c = DailyColumns {
            ids: Vec::with_capacity(merged.len()),
            days: Vec::with_capacity(merged.len()),
            countries: Vec::with_capacity(merged.len()),
            devices: Vec::with_capacity(merged.len()),
            referrers: Vec::with_capacity(merged.len()),
            counts: Vec::with_capacity(merged.len()),
        };
        for ((id, day, country, device, referrer), n) in merged {
            c.ids.push(id);
            c.days.push(day_to_date(day));
            c.countries
                .push(String::from_utf8_lossy(&country).into_owned());
            c.devices.push(device);
            c.referrers.push(referrer);
            c.counts.push(n);
        }
        c
    }

    async fn write(&self, tx: &mut Transaction<'_, Postgres>) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO click_daily (link_id, day, country, device, referrer_host, clicks)
             SELECT u.link_id, u.day, u.country, u.device, u.referrer_host, u.clicks
               FROM UNNEST($1::bigint[], $2::date[], $3::text[], $4::text[], $5::text[], $6::bigint[])
                    AS u(link_id, day, country, device, referrer_host, clicks)
               JOIN links l ON l.id = u.link_id
             ON CONFLICT (link_id, day, country, device, referrer_host)
             DO UPDATE SET clicks = click_daily.clicks + EXCLUDED.clicks",
        )
        .bind(&self.ids)
        .bind(&self.days)
        .bind(&self.countries)
        .bind(&self.devices)
        .bind(&self.referrers)
        .bind(&self.counts)
        .execute(&mut **tx)
        .await?;
        // The quota meter (src/quota.rs): the same clicks, summed per
        // workspace and month of the click's day. Rows in a fixed order, so
        // concurrent flushers lock them in the same order.
        sqlx::query(
            "INSERT INTO workspace_usage (workspace_id, month, clicks)
             SELECT l.workspace_id, u.day - (extract(day FROM u.day)::int - 1), sum(u.clicks)::bigint
               FROM UNNEST($1::bigint[], $2::date[], $3::bigint[]) AS u(link_id, day, clicks)
               JOIN links l ON l.id = u.link_id
              GROUP BY 1, 2
              ORDER BY 1, 2
             ON CONFLICT (workspace_id, month)
             DO UPDATE SET clicks = workspace_usage.clicks + EXCLUDED.clicks",
        )
        .bind(&self.ids)
        .bind(&self.days)
        .bind(&self.counts)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
}

/// [`HourRow`]s as columns for UNNEST, one entry per stored key.
struct HourlyColumns {
    ids: Vec<i64>,
    hours: Vec<DateTime<Utc>>,
    countries: Vec<String>,
    devices: Vec<&'static str>,
    referrers: Vec<String>,
    counts: Vec<i64>,
}

impl HourlyColumns {
    fn new(rows: &[(HourRow, i64)]) -> HourlyColumns {
        let mut merged: HashMap<(i64, i32, [u8; 2], &'static str, String), i64> =
            HashMap::with_capacity(rows.len());
        for (row, n) in rows {
            let key = (
                row.link_id,
                row.hour,
                row.country,
                row.device,
                referrer_or_direct(&row.referrer),
            );
            *merged.entry(key).or_insert(0) += *n;
        }
        let mut c = HourlyColumns {
            ids: Vec::with_capacity(merged.len()),
            hours: Vec::with_capacity(merged.len()),
            countries: Vec::with_capacity(merged.len()),
            devices: Vec::with_capacity(merged.len()),
            referrers: Vec::with_capacity(merged.len()),
            counts: Vec::with_capacity(merged.len()),
        };
        for ((id, hour, country, device, referrer), n) in merged {
            c.ids.push(id);
            c.hours.push(hour_to_time(hour));
            c.countries
                .push(String::from_utf8_lossy(&country).into_owned());
            c.devices.push(device);
            c.referrers.push(referrer);
            c.counts.push(n);
        }
        c
    }

    async fn write(&self, tx: &mut Transaction<'_, Postgres>) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO click_hourly (link_id, workspace_id, hour, country, device, referrer_host, clicks)
             SELECT u.link_id, l.workspace_id, u.hour, u.country, u.device, u.referrer_host, u.clicks
               FROM UNNEST($1::bigint[], $2::timestamptz[], $3::text[], $4::text[], $5::text[], $6::bigint[])
                    AS u(link_id, hour, country, device, referrer_host, clicks)
               JOIN links l ON l.id = u.link_id
             ON CONFLICT (link_id, hour, country, device, referrer_host)
             DO UPDATE SET clicks = click_hourly.clicks + EXCLUDED.clicks",
        )
        .bind(&self.ids)
        .bind(&self.hours)
        .bind(&self.countries)
        .bind(&self.devices)
        .bind(&self.referrers)
        .bind(&self.counts)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
}

/// [`StoredEvent`]s as columns for UNNEST.
struct EventColumns {
    ats: Vec<DateTime<Utc>>,
    ids: Vec<i64>,
    countries: Vec<String>,
    devices: Vec<&'static str>,
    bots: Vec<bool>,
    referrers: Vec<String>,
    visitors: Vec<Option<Vec<u8>>>,
}

impl EventColumns {
    fn new(events: &[StoredEvent]) -> EventColumns {
        EventColumns {
            ats: events.iter().map(|e| ms_to_time(e.at_ms)).collect(),
            ids: events.iter().map(|e| e.link_id).collect(),
            countries: events
                .iter()
                .map(|e| String::from_utf8_lossy(&e.country).into_owned())
                .collect(),
            devices: events.iter().map(|e| e.device).collect(),
            bots: events.iter().map(|e| e.bot).collect(),
            referrers: events
                .iter()
                .map(|e| referrer_or_direct(&e.referrer))
                .collect(),
            visitors: events
                .iter()
                .map(|e| e.visitor.map(|v| v.to_vec()))
                .collect(),
        }
    }

    async fn write(&self, tx: &mut Transaction<'_, Postgres>) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO click_events (at, workspace_id, link_id, domain_id, country, device, referrer_host, visitor, bot)
             SELECT u.at, l.workspace_id, u.link_id, l.domain_id, u.country, u.device, u.referrer_host, u.visitor, u.bot
               FROM UNNEST($1::timestamptz[], $2::bigint[], $3::text[], $4::text[], $5::text[], $6::bytea[], $7::boolean[])
                    AS u(at, link_id, country, device, referrer_host, visitor, bot)
               JOIN links l ON l.id = u.link_id",
        )
        .bind(&self.ats)
        .bind(&self.ids)
        .bind(&self.countries)
        .bind(&self.devices)
        .bind(&self.referrers)
        .bind(&self.visitors)
        .bind(&self.bots)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum SketchTable {
    Hourly,
    Daily,
}

/// Merges sketches into the stored ones, by (link, hour) or (link, day).
///
/// A plain upsert cannot merge: the new value depends on the stored one.
/// So the rows are first created empty where missing (in key order, which
/// also waits for any other transaction inserting the same key), then
/// locked and read in key order, merged here, and written back. Concurrent
/// flushers therefore lock the same rows in the same order and never lose
/// each other's visitors. Keys of links deleted meanwhile are skipped.
async fn merge_sketches(
    tx: &mut Transaction<'_, Postgres>,
    table: SketchTable,
    sketches: &[(i64, i32, Hll)],
) -> Result<(), sqlx::Error> {
    if sketches.is_empty() {
        return Ok(());
    }
    let mut incoming: std::collections::BTreeMap<(i64, i32), Hll> = Default::default();
    for (link, period, sketch) in sketches {
        incoming.entry((*link, *period)).or_default().merge(sketch);
    }
    let ids: Vec<i64> = incoming.keys().map(|k| k.0).collect();
    let empty = Hll::new().to_bytes();
    let (create, lock, update) = match table {
        SketchTable::Hourly => (
            "INSERT INTO visitor_sketch_hourly (link_id, hour, sketch)
             SELECT u.link_id, u.hour, $3 FROM UNNEST($1::bigint[], $2::timestamptz[]) AS u(link_id, hour)
               JOIN links l ON l.id = u.link_id
              ORDER BY 1, 2
             ON CONFLICT DO NOTHING",
            "SELECT s.link_id, s.hour AS period, s.sketch FROM visitor_sketch_hourly s
               JOIN UNNEST($1::bigint[], $2::timestamptz[]) AS u(link_id, hour)
                 ON s.link_id = u.link_id AND s.hour = u.hour
              ORDER BY 1, 2
                FOR UPDATE OF s",
            "UPDATE visitor_sketch_hourly s SET sketch = u.sketch
               FROM UNNEST($1::bigint[], $2::timestamptz[], $3::bytea[]) AS u(link_id, hour, sketch)
              WHERE s.link_id = u.link_id AND s.hour = u.hour",
        ),
        SketchTable::Daily => (
            "INSERT INTO visitor_sketch_daily (link_id, day, sketch)
             SELECT u.link_id, u.day, $3 FROM UNNEST($1::bigint[], $2::date[]) AS u(link_id, day)
               JOIN links l ON l.id = u.link_id
              ORDER BY 1, 2
             ON CONFLICT DO NOTHING",
            "SELECT s.link_id, s.day AS period, s.sketch FROM visitor_sketch_daily s
               JOIN UNNEST($1::bigint[], $2::date[]) AS u(link_id, day)
                 ON s.link_id = u.link_id AND s.day = u.day
              ORDER BY 1, 2
                FOR UPDATE OF s",
            "UPDATE visitor_sketch_daily s SET sketch = u.sketch
               FROM UNNEST($1::bigint[], $2::date[], $3::bytea[]) AS u(link_id, day, sketch)
              WHERE s.link_id = u.link_id AND s.day = u.day",
        ),
    };
    macro_rules! with_periods {
        ($q:expr) => {
            match table {
                SketchTable::Hourly => $q.bind(
                    incoming
                        .keys()
                        .map(|k| hour_to_time(k.1))
                        .collect::<Vec<_>>(),
                ),
                SketchTable::Daily => $q.bind(
                    incoming
                        .keys()
                        .map(|k| day_to_date(k.1))
                        .collect::<Vec<_>>(),
                ),
            }
        };
    }
    with_periods!(sqlx::query(create).bind(&ids))
        .bind(&empty)
        .execute(&mut **tx)
        .await?;
    let stored = with_periods!(sqlx::query(lock).bind(&ids))
        .fetch_all(&mut **tx)
        .await?;
    let mut out_ids = Vec::with_capacity(stored.len());
    let mut out_periods = Vec::with_capacity(stored.len());
    let mut out_sketches = Vec::with_capacity(stored.len());
    for row in &stored {
        let link: i64 = row.try_get("link_id")?;
        let period = match table {
            SketchTable::Hourly => {
                let t: DateTime<Utc> = row.try_get("period")?;
                (t.timestamp().div_euclid(3_600)) as i32
            }
            SketchTable::Daily => {
                let d: NaiveDate = row.try_get("period")?;
                (d - NaiveDate::from_ymd_opt(1970, 1, 1).expect("epoch")).num_days() as i32
            }
        };
        let bytes: Vec<u8> = row.try_get("sketch")?;
        let mut merged = Hll::from_bytes(&bytes)
            .map_err(|e| sqlx::Error::Decode(format!("stored visitor sketch: {e}").into()))?;
        let Some(new) = incoming.get(&(link, period)) else {
            continue;
        };
        merged.merge(new);
        out_ids.push(link);
        out_periods.push(period);
        out_sketches.push(merged.to_bytes());
    }
    let q = sqlx::query(update).bind(&out_ids);
    let q = match table {
        SketchTable::Hourly => q.bind(
            out_periods
                .iter()
                .map(|&h| hour_to_time(h))
                .collect::<Vec<_>>(),
        ),
        SketchTable::Daily => q.bind(
            out_periods
                .iter()
                .map(|&d| day_to_date(d))
                .collect::<Vec<_>>(),
        ),
    };
    q.bind(&out_sketches).execute(&mut **tx).await?;
    Ok(())
}

/// A link claimed by the health worker.
#[derive(Clone, Debug)]
pub struct HealthTarget {
    pub id: i64,
    pub domain_id: Option<i64>,
    pub code: String,
    pub destinations: Vec<Destination>,
    pub version: i32,
    pub failures: Vec<i16>,
}

/// Count per value of one dimension.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Bucket {
    pub value: String,
    pub clicks: i64,
}

/// Per-day totals.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct DayStats {
    pub day: NaiveDate,
    pub clicks: i64,
    pub unique_visitors: i64,
}

/// Statistics for one link over a date range.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Stats {
    pub total_clicks: i64,
    pub days: Vec<DayStats>,
    pub countries: Vec<Bucket>,
    pub devices: Vec<Bucket>,
    pub referrers: Vec<Bucket>,
}

/// Rows returned per dimension in stats.
pub(crate) const STATS_TOP_N: i64 = 50;

/// Stored value for clicks without a referrer. Parentheses never occur in a
/// parsed referrer host, so this cannot collide with a real one.
pub const DIRECT: &str = "(direct)";

/// Converts days since the Unix epoch to a date.
pub fn day_to_date(day: i32) -> NaiveDate {
    DateTime::from_timestamp(i64::from(day) * 86_400, 0)
        .expect("day within chrono's range")
        .date_naive()
}

/// Connection settings for [`Db::connect`].
#[derive(Clone, Debug)]
pub struct DbConfig {
    pub max_connections: u32,
    /// Size of the separate pool for redirect lookups by code.
    pub lookup_connections: u32,
    /// Bound on every query, including waiting for a pooled connection.
    pub timeout: Duration,
    /// Consecutive failed health probes before a destination is unhealthy.
    pub health_threshold: i16,
    /// Record link changes in the KV outbox (edge publishing is on).
    pub kv_outbox: bool,
    /// `RELINK_PUBLIC_BASE_URL`, for the short URLs in webhook events
    /// written by system work.
    pub public_base_url: String,
    /// Velocity limits and probation, checked when links are created.
    pub velocity: crate::velocity::VelocityConfig,
    /// Read replicas of the primary, for redirect lookups on a cache miss
    /// and (with `replica_api_reads`) API reads.
    pub replicas: Vec<PgConnectOptions>,
    /// Let API reads go to replicas, holding each session to its own
    /// writes (see [`Db::session_wrote`]).
    pub replica_api_reads: bool,
    /// `Some` when the primary and replica options above reach Postgres
    /// through a transaction-mode pooler: these options reach the primary
    /// directly, for migrations and LISTEN. See [`Db::connect`].
    pub direct: Option<PgConnectOptions>,
}

// ---------------------------------------------------------------------------
// Read replicas

/// A position in the primary's write-ahead log, as bytes from its start
/// (`pg_lsn - '0/0'` in SQL).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lsn(pub u64);

impl Lsn {
    /// No requirement: any replica will do.
    pub const ZERO: Lsn = Lsn(0);
    /// A requirement not known yet (a change has been announced, and the
    /// primary has not yet been asked where its log is): only the primary
    /// can answer until it is resolved.
    pub const PRIMARY: Lsn = Lsn(u64::MAX);

    /// Parses Postgres's text form, `X/Y` with both halves in hex.
    pub fn parse(s: &str) -> Option<Lsn> {
        let (hi, lo) = s.split_once('/')?;
        let valid =
            |h: &str| !h.is_empty() && h.len() <= 8 && h.bytes().all(|b| b.is_ascii_hexdigit());
        if !valid(hi) || !valid(lo) {
            return None;
        }
        let hi = u64::from_str_radix(hi, 16).ok()?;
        let lo = u64::from_str_radix(lo, 16).ok()?;
        Some(Lsn(hi << 32 | lo))
    }
}

impl fmt::Display for Lsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:X}/{:X}", self.0 >> 32, self.0 & 0xFFFF_FFFF)
    }
}

/// Most keys a [`ReadFloors`] remembers before it folds them into one.
pub const READ_FLOOR_CAPACITY: usize = 16_384;

#[derive(Clone, Copy, Debug, Default)]
struct Floor {
    lsn: Lsn,
    /// For [`Lsn::PRIMARY`]: the resolve round the mark belongs to.
    round: u64,
}

impl Floor {
    fn raise(&mut self, lsn: Lsn, round: u64) {
        if lsn > self.lsn {
            *self = Floor { lsn, round };
        } else if lsn == Lsn::PRIMARY {
            // Re-marked: wait for a primary position read after this mark.
            self.round = round;
        }
    }
}

#[derive(Debug, Default)]
struct FloorsInner {
    keys: HashMap<Box<str>, Floor>,
    /// Applies to every key, including the ones not in `keys`.
    all: Floor,
    round: u64,
}

/// The log position each key's next read must see: a session's last write
/// (read-your-writes for the API), or a link's last announced change (a
/// reload after an invalidation must not bring the old row back from a
/// replica that has not replayed the change yet).
///
/// Bounded: when full, entries every replica has already passed are
/// dropped, and if that is not enough the rest are folded into one floor
/// for all keys, which is safe (reads only go to the primary more often)
/// and lasts until the replicas catch up with it.
#[derive(Debug)]
pub struct ReadFloors {
    inner: std::sync::Mutex<FloorsInner>,
    capacity: usize,
}

impl ReadFloors {
    pub fn new(capacity: usize) -> ReadFloors {
        ReadFloors {
            inner: std::sync::Mutex::new(FloorsInner::default()),
            capacity: capacity.max(1),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FloorsInner> {
        // A panic while holding this lock cannot leave it inconsistent:
        // every update is a single assignment.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The position a read for `key` must see.
    pub fn floor(&self, key: &str) -> Lsn {
        let g = self.lock();
        let own = g.keys.get(key).map_or(Lsn::ZERO, |f| f.lsn);
        own.max(g.all.lsn)
    }

    /// Raises `key`'s floor to `lsn` (never lowers it). `applied` is the
    /// least position every replica is known to have replayed, used to make
    /// room when full.
    pub fn require(&self, key: &str, lsn: Lsn, applied: Lsn) {
        let mut g = self.lock();
        let round = g.round;
        if let Some(f) = g.keys.get_mut(key) {
            f.raise(lsn, round);
            return;
        }
        if g.keys.len() >= self.capacity {
            g.keys.retain(|_, f| f.lsn > applied);
            if g.keys.len() >= self.capacity {
                let FloorsInner { keys, all, .. } = &mut *g;
                for (_, f) in keys.drain() {
                    all.raise(f.lsn, f.round.max(all.round));
                }
            }
        }
        let mut f = Floor::default();
        f.raise(lsn, round);
        g.keys.insert(key.into(), f);
    }

    /// Raises the floor of every key, known or not.
    pub fn require_all(&self, lsn: Lsn) {
        let mut g = self.lock();
        let round = g.round;
        g.all.raise(lsn, round);
    }

    /// Whether any floor waits for the primary's position.
    pub fn pending(&self) -> bool {
        let g = self.lock();
        g.all.lsn == Lsn::PRIMARY || g.keys.values().any(|f| f.lsn == Lsn::PRIMARY)
    }

    /// Starts a resolve round: marks made so far are resolved by the
    /// position the caller reads from the primary *after* this call; marks
    /// made later wait for the next round.
    pub fn begin_round(&self) -> u64 {
        let mut g = self.lock();
        let round = g.round;
        g.round += 1;
        round
    }

    /// Replaces the marks of `round` and earlier with `lsn`, read from the
    /// primary after [`ReadFloors::begin_round`] returned `round`.
    pub fn resolve(&self, round: u64, lsn: Lsn) {
        let mut g = self.lock();
        let FloorsInner { keys, all, .. } = &mut *g;
        for f in keys.values_mut().chain(std::iter::once(all)) {
            if f.lsn == Lsn::PRIMARY && f.round <= round {
                f.lsn = lsn;
            }
        }
    }

    /// Forgets floors at or below `applied`, which every replica has
    /// replayed, so they no longer constrain anything.
    pub fn prune(&self, applied: Lsn) {
        let mut g = self.lock();
        g.keys.retain(|_, f| f.lsn > applied);
        if g.all.lsn <= applied {
            g.all.lsn = Lsn::ZERO;
        }
    }

    /// Keys with a floor of their own.
    pub fn len(&self) -> usize {
        self.lock().keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// How long a replica that failed a query is passed over.
pub const REPLICA_COOLDOWN: Duration = Duration::from_secs(1);

/// The replayed position, or on a server that is not in recovery (a
/// promoted replica, or the primary itself named as one) its own, as a
/// literal so queries stay `&'static str`.
macro_rules! applied_sql {
    () => {
        "(CASE WHEN pg_is_in_recovery() THEN pg_last_wal_replay_lsn() \
         ELSE pg_current_wal_lsn() END - '0/0'::pg_lsn)::int8"
    };
}

/// The end of the primary's log; see [`Db::primary_lsn`].
const PRIMARY_LSN_SQL: &str = "SELECT (pg_current_wal_lsn() - '0/0'::pg_lsn)::int8";

/// Why a lookup on a replica did not answer.
enum LookupFailure {
    /// The replica failed; the primary is asked instead.
    Replica(String),
    /// The row could not be read into a link, as on the primary.
    Decode(sqlx::Error),
}

/// One read replica: a pool for API reads and one for redirect lookups,
/// with the last replayed position it reported.
struct Replica {
    pool: PgPool,
    lookup: PgPool,
    applied: std::sync::atomic::AtomicU64,
    /// Milliseconds since `Replicas::epoch` until which it is passed over.
    down_until: std::sync::atomic::AtomicU64,
}

/// Reads by where they were served, for tests and metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplicaStats {
    /// Reads answered by a replica.
    pub replica: u64,
    /// Reads sent to the primary because no replica had replayed far
    /// enough (or none was up).
    pub primary: u64,
    /// Replica queries that failed and were retried on the primary.
    pub errors: u64,
}

/// The read replicas and the floors that decide when each may answer.
struct Replicas {
    list: Vec<Replica>,
    next: std::sync::atomic::AtomicUsize,
    epoch: tokio::time::Instant,
    /// Floors by [`link_key`], from change notifications.
    links: ReadFloors,
    /// Floors by session ([`crate::audit::Via`] as text), from API writes.
    sessions: ReadFloors,
    /// Tenant reads for the API may use replicas.
    api_reads: bool,
    resolving: std::sync::atomic::AtomicBool,
    /// The furthest log position seen from the primary or a replica.
    seen: std::sync::atomic::AtomicU64,
    replica_reads: std::sync::atomic::AtomicU64,
    primary_reads: std::sync::atomic::AtomicU64,
    errors: std::sync::atomic::AtomicU64,
}

impl Replicas {
    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// The least position every replica has reported replaying.
    fn min_applied(&self) -> Lsn {
        use std::sync::atomic::Ordering;
        Lsn(self
            .list
            .iter()
            .map(|r| r.applied.load(Ordering::Acquire))
            .min()
            .unwrap_or(0))
    }

    /// A replica to try for a read that must see `need`, round robin: one
    /// known to have replayed that far if there is one, else (if `need` is
    /// known at all) one that may have by now, to be checked by the query.
    /// `None` sends the read to the primary.
    fn pick(&self, need: Lsn) -> Option<(&Replica, bool)> {
        use std::sync::atomic::Ordering;
        if need == Lsn::PRIMARY {
            return None;
        }
        let now = self.now_ms();
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        let n = self.list.len();
        let up = (0..n)
            .map(|i| &self.list[(start + i) % n])
            .filter(|r| r.down_until.load(Ordering::Acquire) <= now);
        let mut behind = None;
        for r in up {
            if Lsn(r.applied.load(Ordering::Acquire)) >= need {
                return Some((r, true));
            }
            behind.get_or_insert(r);
        }
        behind.map(|r| (r, false))
    }

    fn note_applied(&self, r: &Replica, applied: i64) {
        let applied = u64::try_from(applied).unwrap_or(0);
        r.applied
            .fetch_max(applied, std::sync::atomic::Ordering::AcqRel);
        self.note_seen(Lsn(applied));
    }

    fn note_seen(&self, lsn: Lsn) {
        self.seen
            .fetch_max(lsn.0, std::sync::atomic::Ordering::AcqRel);
    }

    fn pending(&self) -> bool {
        self.links.pending() || self.sessions.pending()
    }

    fn mark_down(&self, r: &Replica, error: &dyn fmt::Display) {
        use std::sync::atomic::Ordering;
        self.errors.fetch_add(1, Ordering::Relaxed);
        r.down_until.store(
            self.now_ms() + REPLICA_COOLDOWN.as_millis() as u64,
            Ordering::Release,
        );
        tracing::warn!(%error, "read replica failed; using the primary for 1 s");
    }

    fn count(&self, replica: bool) {
        let c = if replica {
            &self.replica_reads
        } else {
            &self.primary_reads
        };
        c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// The database handle.
#[derive(Clone)]
pub struct Db {
    pool: PgPool,
    /// Redirect lookups, which run as [`REDIRECT_ROLE`]: for the whole
    /// session, or behind a pooler for each lookup's own transaction.
    lookup: PgPool,
    /// One session on the primary that no pooler shares: migrations take a
    /// session-level advisory lock and the change listener needs LISTEN.
    /// Without a pooler it is the main pool.
    direct: PgPool,
    /// The pools reach Postgres through a transaction-mode pooler, which
    /// hands each transaction (or each statement outside one) to whichever
    /// server connection is free: nothing may rely on session state.
    pooled: bool,
    timeout: Duration,
    health_threshold: i16,
    outbox: bool,
    base_url: Arc<str>,
    velocity: crate::velocity::VelocityConfig,
    /// `None` without replicas: every read goes to the primary.
    replicas: Option<Arc<Replicas>>,
}

impl Db {
    /// Builds a pool. Connections are opened lazily, so this succeeds even if
    /// the database is down; [`Db::migrate`] is the first real round trip.
    ///
    /// With `cfg.direct` set, the options go through a transaction-mode
    /// pooler (PgBouncer and the like), where consecutive statements may
    /// run on different server connections and other clients' statements
    /// run on ours. So nothing is left in a session: no `options` startup
    /// parameter (the pooler refuses it; the statement timeout is set on
    /// the role instead, see [`Db::migrate`]), no `extra_float_digits`
    /// (refused too; binary results do not use it), and the redirect role
    /// is taken per lookup with `SET LOCAL`. Prepared statements stay
    /// named and cached: the pooler must track them per client
    /// (`max_prepared_statements` in PgBouncer 1.21 and later); one that
    /// does not is named in the log on the first error it causes.
    pub fn connect(options: PgConnectOptions, cfg: &DbConfig) -> Db {
        let pooled = cfg.direct.is_some();
        let session = |o: PgConnectOptions, name: &str| {
            let o = o.application_name(name);
            if pooled {
                o.extra_float_digits(None)
            } else {
                o.options([("statement_timeout", cfg.timeout.as_millis().to_string())])
            }
        };
        let options = session(options, "relink");
        let pool_options = |size| {
            PgPoolOptions::new()
                .max_connections(size)
                .acquire_timeout(cfg.timeout)
                // A ping before every query would double miss-path latency; a
                // dead connection instead fails one query and is dropped.
                .test_before_acquire(false)
        };
        let pool = pool_options(cfg.max_connections).connect_lazy_with(options.clone());
        // Session-level SET ROLE, once per connection: the lookup itself
        // stays one round trip. Nothing else runs on these connections, so
        // the role is never reset.
        let lookup_pool = |options: PgConnectOptions| {
            if pooled {
                return pool_options(cfg.lookup_connections).connect_lazy_with(options);
            }
            pool_options(cfg.lookup_connections)
                .after_connect(|conn, _| {
                    Box::pin(async move {
                        sqlx::query("SELECT set_config('role', $1, false)")
                            .bind(REDIRECT_ROLE)
                            .execute(conn)
                            .await
                            .map(|_| ())
                    })
                })
                .connect_lazy_with(options)
        };
        let lookup = lookup_pool(options);
        let replicas = (!cfg.replicas.is_empty()).then(|| {
            let list = cfg
                .replicas
                .iter()
                .map(|o| {
                    let o = session(o.clone(), "relink-replica");
                    Replica {
                        pool: pool_options(cfg.max_connections).connect_lazy_with(o.clone()),
                        lookup: lookup_pool(o),
                        applied: Default::default(),
                        down_until: Default::default(),
                    }
                })
                .collect();
            Arc::new(Replicas {
                list,
                next: Default::default(),
                epoch: tokio::time::Instant::now(),
                links: ReadFloors::new(READ_FLOOR_CAPACITY),
                sessions: ReadFloors::new(READ_FLOOR_CAPACITY),
                api_reads: cfg.replica_api_reads,
                resolving: Default::default(),
                seen: Default::default(),
                replica_reads: Default::default(),
                primary_reads: Default::default(),
                errors: Default::default(),
            })
        });
        let direct = match &cfg.direct {
            Some(o) => PgPoolOptions::new()
                // The listener holds one; migrations take another.
                .max_connections(2)
                .acquire_timeout(cfg.timeout)
                .connect_lazy_with(
                    o.clone()
                        .application_name("relink")
                        .options([("statement_timeout", cfg.timeout.as_millis().to_string())]),
                ),
            None => pool.clone(),
        };
        Db {
            pool,
            lookup,
            direct,
            pooled,
            timeout: cfg.timeout,
            health_threshold: cfg.health_threshold,
            outbox: cfg.kv_outbox,
            base_url: Arc::from(cfg.public_base_url.as_str()),
            velocity: cfg.velocity,
            replicas,
        }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// The pool for work that needs a session of its own (LISTEN): the
    /// direct connection behind a pooler, otherwise the main pool.
    pub fn session_pool(&self) -> &PgPool {
        &self.direct
    }

    /// Whether the pools go through a transaction-mode pooler.
    pub fn pooled(&self) -> bool {
        self.pooled
    }

    /// Begins a transaction on the main pool. Use this, not
    /// `pool().begin()`: see [`begin_on`].
    pub async fn begin(&self) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
        begin_on(&self.pool, None).await
    }

    /// `RELINK_PUBLIC_BASE_URL`, without a final slash.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Velocity limits and probation for new links.
    pub fn velocity(&self) -> &crate::velocity::VelocityConfig {
        &self.velocity
    }

    /// Open and idle connections across all pools, for metrics.
    pub fn pool_stats(&self) -> (u32, usize) {
        let replicas = self.replicas.iter().flat_map(|r| &r.list);
        let pools = [&self.pool, &self.lookup]
            .into_iter()
            .chain(self.pooled.then_some(&self.direct))
            .chain(replicas.flat_map(|r| [&r.pool, &r.lookup]));
        pools.fold((0, 0), |(size, idle), p| {
            (size + p.size(), idle + p.num_idle())
        })
    }

    /// Closes every pool, waiting for checked-out connections to return.
    pub async fn close(&self) {
        let replicas = self.replicas.iter().flat_map(|r| &r.list);
        let pools = [&self.pool, &self.lookup]
            .into_iter()
            .chain(self.pooled.then_some(&self.direct))
            .chain(replicas.flat_map(|r| [&r.pool, &r.lookup]));
        futures_util::future::join_all(pools.map(|p| p.close())).await;
    }

    pub(crate) async fn timed<T>(
        &self,
        f: impl Future<Output = Result<T, sqlx::Error>>,
    ) -> Result<T, DbError> {
        match tokio::time::timeout(self.timeout, f).await {
            Ok(r) => r.map_err(DbError::from),
            Err(_) => Err(DbError::Unavailable("query timed out".into())),
        }
    }

    /// Applies pending migrations.
    /// Behind a pooler they run on the direct connection (the migrator
    /// holds a session-level advisory lock), which then also sets the
    /// statement timeout as the role's default in this database: pooled
    /// connections cannot carry it as a startup parameter. Server
    /// connections the pooler opened before keep the default they had.
    pub async fn migrate(&self) -> Result<(), DbError> {
        MIGRATOR.run(&self.direct).await.map_err(|e| match e {
            sqlx::migrate::MigrateError::Execute(inner) => DbError::from(inner),
            other => DbError::Other(other.to_string()),
        })?;
        if self.pooled {
            let sql = role_timeout_sql(self.timeout);
            self.timed(sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&self.direct))
                .await?;
        }
        Ok(())
    }

    /// Cheap liveness query for readiness checks.
    pub async fn ping(&self) -> Result<(), DbError> {
        self.timed(sqlx::query("SELECT 1").execute(&self.pool))
            .await
            .map(|_| ())
    }

    /// The end of the primary's log. A commit that has returned is before
    /// it: with `synchronous_commit` on (the default), a commit returns only
    /// once its record has been written and flushed.
    pub async fn primary_lsn(&self) -> Result<Lsn, DbError> {
        let v: i64 = self
            .timed(sqlx::query_scalar(PRIMARY_LSN_SQL).fetch_one(&self.pool))
            .await?;
        Ok(Lsn(u64::try_from(v).unwrap_or(0)))
    }

    /// Whether read replicas are configured.
    pub fn has_replicas(&self) -> bool {
        self.replicas.is_some()
    }

    /// Whether API reads may use the replicas (`RELINK_REPLICA_API_READS`),
    /// and so whether callers' writes are tracked at all.
    pub fn replica_api_reads(&self) -> bool {
        self.replicas.as_ref().is_some_and(|r| r.api_reads)
    }

    /// Where reads that could use a replica were served.
    pub fn replica_stats(&self) -> ReplicaStats {
        use std::sync::atomic::Ordering;
        self.replicas
            .as_ref()
            .map_or_else(ReplicaStats::default, |r| ReplicaStats {
                replica: r.replica_reads.load(Ordering::Relaxed),
                primary: r.primary_reads.load(Ordering::Relaxed),
                errors: r.errors.load(Ordering::Relaxed),
            })
    }

    /// The position a redirect lookup of `key` must see, and the one a
    /// session's API reads must see.
    pub fn read_floors(&self, key: &str, session: &str) -> (Lsn, Lsn) {
        self.replicas.as_ref().map_or((Lsn::ZERO, Lsn::ZERO), |r| {
            (r.links.floor(key), r.sessions.floor(session))
        })
    }

    /// Records that the link with `key` changed (a notification, or a change
    /// made here): until the primary has been asked where its log ends,
    /// lookups of `key` go to the primary, and after that to a replica only
    /// once it has replayed that far. Without this, a reload after the
    /// invalidation could bring the old row back from a replica that is
    /// behind and cache it for a TTL.
    pub fn link_changed(&self, key: &str) {
        if let Some(r) = &self.replicas {
            r.links.require(key, Lsn::PRIMARY, r.min_applied());
            self.spawn_resolve();
        }
    }

    /// [`Db::link_changed`] for every link: notifications may have been
    /// missed while the change listener was disconnected.
    pub fn all_links_changed(&self) {
        if let Some(r) = &self.replicas {
            r.links.require_all(Lsn::PRIMARY);
            self.spawn_resolve();
        }
    }

    /// Resolves pending floors in one background task: one query to
    /// the primary covers every change announced before it was sent, so a
    /// burst of notifications costs one round trip. While the primary does
    /// not answer the floors stay pending, which keeps those lookups on the
    /// primary: the safe side.
    fn spawn_resolve(&self) {
        use std::sync::atomic::Ordering;
        let Some(r) = self.replicas.clone() else {
            return;
        };
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if r.resolving.swap(true, Ordering::AcqRel) {
            return;
        }
        let pool = self.pool.clone();
        let timeout = self.timeout;
        rt.spawn(async move {
            let mut wait = Duration::from_millis(50);
            loop {
                if !r.pending() {
                    r.resolving.store(false, Ordering::Release);
                    // A mark made after the check saw no task running and
                    // may not have started one: look once more.
                    if !r.pending() || r.resolving.swap(true, Ordering::AcqRel) {
                        return;
                    }
                }
                let rounds = (r.links.begin_round(), r.sessions.begin_round());
                let query = sqlx::query_scalar::<_, i64>(PRIMARY_LSN_SQL).fetch_one(&pool);
                match tokio::time::timeout(timeout, query).await {
                    Ok(Ok(v)) => {
                        let lsn = Lsn(u64::try_from(v).unwrap_or(0));
                        r.note_seen(lsn);
                        r.links.resolve(rounds.0, lsn);
                        r.sessions.resolve(rounds.1, lsn);
                        let applied = r.min_applied();
                        r.links.prune(applied);
                        r.sessions.prune(applied);
                        wait = Duration::from_millis(50);
                    }
                    Ok(Err(_)) | Err(_) => {
                        tokio::time::sleep(wait).await;
                        wait = (wait * 2).min(Duration::from_secs(2));
                    }
                }
            }
        });
    }

    /// Records a write by `session` (an API key or sign-in session, as
    /// [`crate::audit::Via`] prints it), once the write's transaction has
    /// ended: its later API reads go to a replica only once it has replayed
    /// past this point. Returns the point, for the `Relink-Read-After`
    /// response header, or `None` when API reads do not use replicas (and
    /// nothing is asked of the primary).
    pub async fn session_wrote(&self, session: &str) -> Result<Option<Lsn>, DbError> {
        let Some(r) = self.replicas.as_ref().filter(|r| r.api_reads) else {
            return Ok(None);
        };
        let lsn = self.primary_lsn().await?;
        r.note_seen(lsn);
        r.sessions.require(session, lsn, r.min_applied());
        Ok(Some(lsn))
    }

    /// Holds `session` to a position a client says it wrote up to, from a
    /// `Relink-Read-After` header it got from another instance, or to
    /// [`Lsn::PRIMARY`] when its last write's position is unknown. A
    /// position beyond any this instance has seen is taken as unknown and
    /// resolved by asking the primary, so a made-up one cannot hold the
    /// session's reads (or, once folded, everyone's) to the primary for long.
    pub fn session_seen(&self, session: &str, lsn: Lsn) {
        if let Some(r) = self.replicas.as_ref().filter(|r| r.api_reads) {
            let seen = Lsn(r.seen.load(std::sync::atomic::Ordering::Acquire));
            let lsn = if lsn > seen { Lsn::PRIMARY } else { lsn };
            r.sessions.require(session, lsn, r.min_applied());
            if lsn == Lsn::PRIMARY {
                self.spawn_resolve();
            }
        }
    }

    /// Like [`Db::begin_tenant_untimed`], but read-only, and on a replica
    /// when API reads may use one and a replica has replayed every write
    /// `session` made (see [`Db::session_wrote`]); otherwise, or if the
    /// replica fails to start the transaction, on the primary.
    pub(crate) async fn begin_tenant_read_untimed(
        &self,
        workspace_id: i64,
        session: &str,
    ) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
        let begin = format!(
            "BEGIN READ ONLY; SET LOCAL ROLE {TENANT_ROLE}; SET LOCAL {WORKSPACE_SETTING} = '{workspace_id}'"
        );
        if let Some(r) = self.replicas.as_ref().filter(|r| r.api_reads) {
            let need = r.sessions.floor(session);
            let budget = self.timeout / 2;
            if let Some((rep, known)) = r.pick(need) {
                let ready = known
                    || match tokio::time::timeout(
                        budget,
                        sqlx::query_scalar::<_, i64>(concat!("SELECT ", applied_sql!()))
                            .fetch_one(&rep.pool),
                    )
                    .await
                    {
                        Ok(Ok(applied)) => {
                            r.note_applied(rep, applied);
                            Lsn(u64::try_from(applied).unwrap_or(0)) >= need
                        }
                        Ok(Err(e)) => {
                            r.mark_down(rep, &e);
                            false
                        }
                        Err(_) => {
                            r.mark_down(rep, &"timed out");
                            false
                        }
                    };
                if ready {
                    match tokio::time::timeout(budget, begin_on(&rep.pool, Some(begin.clone())))
                        .await
                    {
                        Ok(Ok(tx)) => {
                            r.count(true);
                            return Ok(tx);
                        }
                        Ok(Err(e)) => r.mark_down(rep, &e),
                        Err(_) => r.mark_down(rep, &"timed out"),
                    }
                }
            }
            r.count(false);
        }
        begin_on(&self.pool, Some(begin)).await
    }

    /// The link for a [`link_key`] on a cache miss of the redirect path: from
    /// a replica that has replayed the link's last announced change (see
    /// [`Db::link_changed`]) when there is one, else as
    /// [`Db::link_by_key`] does, from the primary. The KV sync and
    /// everything else that must see the latest row use `link_by_key`.
    pub async fn link_for_redirect(&self, key: &str) -> Result<Option<StoredLink>, DbError> {
        let Some((domain, code)) = split_link_key(key) else {
            return Ok(None);
        };
        if let Some(r) = &self.replicas {
            let need = r.links.floor(key);
            if let Some((rep, _)) = r.pick(need) {
                match self.lookup_on_replica(r, rep, domain, code, need).await {
                    Ok(Some(found)) => {
                        r.count(true);
                        return Ok(found);
                    }
                    Ok(None) => {}
                    Err(LookupFailure::Decode(e)) => return Err(DbError::from(e)),
                    Err(LookupFailure::Replica(e)) => r.mark_down(rep, &e),
                }
            }
            r.count(false);
        }
        self.lookup_link(domain, code).await
    }

    /// One lookup on `rep`, with the position it has replayed in the same
    /// round trip: `None` when that is short of `need`.
    async fn lookup_on_replica(
        &self,
        r: &Replicas,
        rep: &Replica,
        domain: Option<i64>,
        code: &str,
        need: Lsn,
    ) -> Result<Option<Option<StoredLink>>, LookupFailure> {
        let query = match domain {
            None => sqlx::query(concat!(
                "SELECT ",
                applied_sql!(),
                " AS relink_applied, ",
                columns!(),
                " FROM (SELECT 1 AS relink_one) one LEFT JOIN relink_link_by_code($1) ON true"
            ))
            .bind(code),
            Some(d) => sqlx::query(concat!(
                "SELECT ",
                applied_sql!(),
                " AS relink_applied, ",
                columns!(),
                " FROM (SELECT 1 AS relink_one) one \
                 LEFT JOIN relink_link_by_domain_code($2, $1) ON true"
            ))
            .bind(code)
            .bind(d),
        };
        let query = self.lookup_on(&rep.lookup, query);
        let row = match tokio::time::timeout(self.timeout / 2, query).await {
            Ok(Ok(Some(row))) => row,
            // The query always answers one row.
            Ok(Ok(None)) => return Err(LookupFailure::Replica("no row".into())),
            Ok(Err(e)) => return Err(LookupFailure::Replica(e.to_string())),
            Err(_) => return Err(LookupFailure::Replica("query timed out".into())),
        };
        let applied: i64 = row
            .try_get("relink_applied")
            .map_err(|e| LookupFailure::Replica(e.to_string()))?;
        r.note_applied(rep, applied);
        if Lsn(u64::try_from(applied).unwrap_or(0)) < need {
            return Ok(None);
        }
        let id: Option<i64> = row
            .try_get("id")
            .map_err(|e| LookupFailure::Replica(e.to_string()))?;
        if id.is_none() {
            return Ok(Some(None));
        }
        self.row_to_link(&row)
            .map(|l| Some(Some(l)))
            .map_err(LookupFailure::Decode)
    }

    pub(crate) fn row_to_link(&self, row: &PgRow) -> Result<StoredLink, sqlx::Error> {
        let Json(destinations): Json<Vec<Destination>> = row.try_get("destinations")?;
        let n = destinations.len();
        // The redirect path relies on these; a row edited by hand into
        // another shape is reported as an error, not served.
        if destinations.is_empty() || destinations.iter().any(|d| d.weight == 0) {
            return Err(sqlx::Error::Decode(
                "link has no destinations or a zero weight".into(),
            ));
        }
        let geo_mode: Option<String> = row.try_get("geo_mode")?;
        let countries: Vec<String> = row.try_get("geo_countries")?;
        let geo = geo_mode
            .and_then(|m| GeoMode::parse(&m))
            .map(|mode| GeoRule {
                mode,
                countries: countries
                    .iter()
                    .filter_map(|c| <[u8; 2]>::try_from(c.as_bytes()).ok())
                    .collect(),
            });
        let failures: Vec<i16> = row.try_get("health_failures")?;
        let unhealthy = (0..destinations.len())
            .map(|i| failures.get(i).copied().unwrap_or(0) >= self.health_threshold)
            .collect();
        let status: i16 = row.try_get("redirect_status")?;
        // Compiled here, once per load: the cached link carries its rules
        // ready to evaluate.
        let Json(rules): Json<RuleSet> = row.try_get("rules")?;
        // The app targets too: the cached link carries the locations.
        let app: Option<AppLink> = row
            .try_get::<Option<Json<AppLink>>, _>("app")?
            .map(|Json(a)| a);
        let password_hash: Option<String> = row.try_get("password_hash")?;
        let attempts: Option<i32> = row.try_get("password_attempts")?;
        let protection = Protection {
            password: password_hash.is_some(),
            max_attempts: password_hash
                .as_ref()
                .and(attempts)
                .and_then(|n| u32::try_from(n).ok()),
            consent: row.try_get("consent")?,
            password_hash,
            published_tag: None,
        };
        let link = Link {
            id: row.try_get("id")?,
            code: row.try_get("code")?,
            destinations,
            destinations_version: row.try_get("destinations_version")?,
            redirect_status: status as u16,
            expires_at: row.try_get("expires_at")?,
            max_clicks: row.try_get("max_clicks")?,
            geo,
            fallback_url: row.try_get("fallback_url")?,
            enabled: row.try_get("enabled")?,
            health_check: row.try_get("health_check")?,
            unhealthy,
            rules,
            app: app.as_ref().map(AppLink::compile).unwrap_or_default(),
            protection,
            conversion_window_days: row
                .try_get::<Option<i16>, _>("conversion_window_days")?
                .and_then(|d| u16::try_from(d).ok()),
            takedown: row
                .try_get::<Option<String>, _>("takedown_reason")?
                .map(|r| {
                    AbuseCategory::parse(&r)
                        .map(|reason| Takedown { reason })
                        .ok_or_else(|| sqlx::Error::Decode("unknown takedown reason".into()))
                })
                .transpose()?,
            bandit: crate::bandit::published(row, n)?,
            probation_until_ms: row
                .try_get::<Option<DateTime<Utc>>, _>("probation_until")?
                .map(|t| t.timestamp_millis()),
        };
        Ok(StoredLink {
            link,
            owner: row.try_get("owner")?,
            workspace_id: row.try_get("workspace_id")?,
            domain_id: row.try_get("domain_id")?,
            domain: if row
                .columns()
                .iter()
                .any(|c| sqlx::Column::name(c) == "domain_host")
            {
                row.try_get("domain_host")?
            } else {
                None
            },
            app,
            health_checked_at: row.try_get("health_checked_at")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
            version: row.try_get("version")?,
            tags: row.try_get("tags")?,
            folder: row.try_get("folder")?,
            takedown_at: row.try_get("takedown_at")?,
        })
    }

    /// The link for a code on the default domain, in any workspace
    /// (redirect path and edge publishing). Runs on the lookup pool as
    /// [`REDIRECT_ROLE`], through the one function that role may call for
    /// it. Retried once on an I/O error from a pooled connection that died
    /// while idle (the pool does not ping before use, and a read is safe to
    /// repeat). Both attempts share one deadline.
    pub async fn link_by_code(&self, code: &str) -> Result<Option<StoredLink>, DbError> {
        self.lookup_link(None, code).await
    }

    /// The link for a [`link_key`]: a code on the default domain, or on a
    /// verified custom domain. Same pool, role and retry as
    /// [`Db::link_by_code`]. A link on a domain that is not verified is not
    /// found.
    pub async fn link_by_key(&self, key: &str) -> Result<Option<StoredLink>, DbError> {
        match split_link_key(key) {
            Some((domain, code)) => self.lookup_link(domain, code).await,
            None => Ok(None),
        }
    }

    /// Runs a redirect lookup on a lookup pool as [`REDIRECT_ROLE`]. Without
    /// a pooler the connection holds the role for its whole session: one
    /// round trip. Behind one the role would be left on a server
    /// connection other clients get next, so the lookup takes it in its
    /// own read-only transaction: `BEGIN` and `SET LOCAL` in one round
    /// trip, the lookup, and the commit.
    async fn lookup_on(
        &self,
        pool: &PgPool,
        query: sqlx::query::Query<'_, Postgres, sqlx::postgres::PgArguments>,
    ) -> Result<Option<PgRow>, sqlx::Error> {
        if !self.pooled {
            return query.fetch_optional(pool).await;
        }
        let mut tx = begin_on(pool, Some(LOOKUP_BEGIN.to_owned())).await?;
        let row = query.fetch_optional(&mut *tx).await?;
        tx.commit().await?;
        Ok(row)
    }

    async fn lookup_link(
        &self,
        domain: Option<i64>,
        code: &str,
    ) -> Result<Option<StoredLink>, DbError> {
        let deadline = tokio::time::Instant::now() + self.timeout;
        let mut retried = false;
        loop {
            let query = match domain {
                None => sqlx::query(concat!(
                    "SELECT ",
                    columns!(),
                    " FROM relink_link_by_code($1)"
                ))
                .bind(code),
                Some(d) => sqlx::query(concat!(
                    "SELECT ",
                    columns!(),
                    " FROM relink_link_by_domain_code($2, $1)"
                ))
                .bind(code)
                .bind(d),
            };
            let query = self.lookup_on(&self.lookup, query);
            match tokio::time::timeout_at(deadline, query).await {
                Ok(Ok(row)) => {
                    return row
                        .map(|r| self.row_to_link(&r))
                        .transpose()
                        .map_err(DbError::from);
                }
                Ok(Err(sqlx::Error::Io(_))) if !retried => retried = true,
                Ok(Err(e)) => return Err(DbError::from(e)),
                Err(_) => return Err(DbError::Unavailable("query timed out".into())),
            }
        }
    }

    /// Takes one password attempt for link `id`, which accepts `limit` an
    /// hour (migration 0019): `None` when it may go ahead, otherwise the
    /// seconds until attempts are allowed again. Shared by every instance.
    pub async fn password_attempt(&self, id: i64, limit: u32) -> Result<Option<u32>, DbError> {
        let wait: i32 = self
            .timed(
                sqlx::query_scalar("SELECT relink_password_attempt($1, $2)")
                    .bind(id)
                    .bind(limit as i32)
                    .fetch_one(&self.pool),
            )
            .await?;
        Ok((wait > 0).then_some(wait as u32))
    }

    /// Gives back the attempt a right password took.
    pub async fn password_refund(&self, id: i64) -> Result<(), DbError> {
        self.timed(
            sqlx::query("SELECT relink_password_refund($1)")
                .bind(id)
                .execute(&self.pool),
        )
        .await
        .map(|_| ())
    }

    /// Records that link `code` on `domain_id` changed, inside the caller's
    /// transaction: other instances are told to drop their cached copy, and,
    /// when edge publishing is on, the link's KV key joins the outbox
    /// (`link:<code>`, or `link:<host>/<code>` on a custom domain).
    pub(crate) async fn changed(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: i64,
        domain_id: Option<i64>,
        code: &str,
    ) -> Result<(), sqlx::Error> {
        notify(tx, &format!("{id}:{}", link_key(domain_id, code))).await?;
        if self.outbox {
            let key = match domain_id {
                None => kv_key(code),
                Some(d) => {
                    // The link's own workspace's domain, so visible to the
                    // tenant role too; hostnames never change.
                    let host: String =
                        sqlx::query_scalar("SELECT hostname FROM domains WHERE id = $1")
                            .bind(d)
                            .fetch_one(&mut **tx)
                            .await?;
                    domain_kv_key(&host, code)
                }
            };
            enqueue(tx, &key).await?;
        }
        Ok(())
    }

    /// Tells every instance, when `tx` commits, that the set of verified
    /// domains changed because `hostname` was verified or deleted, and,
    /// when edge publishing is on, queues the domain's KV record.
    pub(crate) async fn domains_changed(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        hostname: &str,
    ) -> Result<(), sqlx::Error> {
        notify(tx, DOMAINS_CHANGED).await?;
        if self.outbox {
            enqueue(tx, &host_kv_key(hostname)).await?;
        }
        Ok(())
    }

    /// Claims up to `limit` outbox entries that are due and pushes their next
    /// attempt back with exponential backoff (1 s doubling to 10 min), so a
    /// failed or crashed sync is retried later without coordination.
    pub async fn claim_outbox(&self, limit: i64) -> Result<Vec<OutboxEntry>, DbError> {
        let rows = self
            .timed(
                sqlx::query(
                    "UPDATE kv_outbox o
                        SET attempts = o.attempts + 1,
                            next_attempt_at = now() + LEAST(interval '10 minutes',
                                interval '1 second' * power(2, LEAST(o.attempts, 20)))
                      WHERE o.key IN (SELECT key FROM kv_outbox WHERE next_attempt_at <= now()
                                      ORDER BY next_attempt_at LIMIT $1 FOR UPDATE SKIP LOCKED)
                  RETURNING o.key, o.enqueued_at, o.version",
                )
                .bind(limit)
                .fetch_all(&self.pool),
            )
            .await?;
        rows.iter()
            .map(|r| {
                Ok(OutboxEntry {
                    key: r.try_get("key")?,
                    enqueued_at: r.try_get("enqueued_at")?,
                    version: r.try_get("version")?,
                })
            })
            .collect::<Result<_, sqlx::Error>>()
            .map_err(DbError::from)
    }

    /// Removes an outbox entry after a successful sync, unless the record
    /// changed again meanwhile (then the newer entry stays).
    pub async fn finish_outbox(
        &self,
        key: &str,
        enqueued_at: DateTime<Utc>,
    ) -> Result<(), DbError> {
        self.timed(
            sqlx::query("DELETE FROM kv_outbox WHERE key = $1 AND enqueued_at = $2")
                .bind(key)
                .bind(enqueued_at)
                .execute(&self.pool),
        )
        .await
        .map(|_| ())
    }

    /// Adds KV keys to the outbox outside any change (reconciliation).
    pub async fn enqueue_outbox(&self, keys: &[String]) -> Result<(), DbError> {
        if keys.is_empty() {
            return Ok(());
        }
        self.timed(
            sqlx::query(
                "INSERT INTO kv_outbox (key) SELECT * FROM UNNEST($1::text[])
                 ON CONFLICT (key) DO UPDATE SET enqueued_at = clock_timestamp(), attempts = 0,
                                                 next_attempt_at = LEAST(
                                                     GREATEST(kv_outbox.next_attempt_at, now()),
                                                     now() + interval '10 seconds'),
                                                 version = nextval('kv_record_version')",
            )
            .bind(keys)
            .execute(&self.pool),
        )
        .await
        .map(|_| ())
    }

    /// Entries waiting in the outbox.
    pub async fn outbox_len(&self) -> Result<i64, DbError> {
        self.timed(sqlx::query_scalar("SELECT count(*) FROM kv_outbox").fetch_one(&self.pool))
            .await
    }

    /// The KV keys of the links the edge serves, `limit` links at a time in
    /// (domain, code) order after `after` (start with `(0, "")`), and the
    /// cursor for the next page, `None` after the last. Links on the
    /// default domain and on verified custom domains are published; a page
    /// may hold fewer keys than links when some are on unverified domains.
    /// Reconciliation walks every published link this way.
    pub async fn published_links_after(
        &self,
        after: &(i64, String),
        limit: i64,
    ) -> Result<(Vec<String>, Option<(i64, String)>), DbError> {
        let rows = self
            .timed(
                sqlx::query(
                    "SELECT COALESCE(l.domain_id, 0) AS d, l.code,
                            CASE WHEN dm.verified_at IS NOT NULL THEN dm.hostname END AS host
                       FROM links l LEFT JOIN domains dm ON dm.id = l.domain_id
                      WHERE (COALESCE(l.domain_id, 0), l.code) > ($1, $2)
                      ORDER BY COALESCE(l.domain_id, 0), l.code LIMIT $3",
                )
                .bind(after.0)
                .bind(&after.1)
                .bind(limit)
                .fetch_all(&self.pool),
            )
            .await?;
        let mut keys = Vec::with_capacity(rows.len());
        let mut last = None;
        for r in &rows {
            let d: i64 = r.try_get("d")?;
            let code: String = r.try_get("code")?;
            let host: Option<String> = r.try_get("host")?;
            match (d, host) {
                (0, _) => keys.push(kv_key(&code)),
                (_, Some(h)) => keys.push(domain_kv_key(&h, &code)),
                (_, None) => {}
            }
            last = Some((d, code));
        }
        let next = last.filter(|_| rows.len() as i64 == limit);
        Ok((keys, next))
    }

    /// The ID of the verified domain with this hostname, if any.
    pub async fn verified_domain_id(&self, hostname: &str) -> Result<Option<i64>, DbError> {
        self.timed(
            sqlx::query_scalar(
                "SELECT id FROM domains WHERE hostname = $1 AND verified_at IS NOT NULL",
            )
            .bind(hostname)
            .fetch_optional(&self.pool),
        )
        .await
    }

    /// Reserves a click lease (see [`crate::limiter`]) through
    /// `relink_reserve_clicks` (migration 0014): the row is locked `FOR NO
    /// KEY UPDATE`, which serialises concurrent reservations for the same
    /// link without queueing behind the key-share locks click flushes hold
    /// through their foreign keys, and then updated on the version locked.
    /// Locking and updating in one self-joined statement deadlocked under
    /// load (#76). Returns the clicks granted, 0 at the limit or for a link
    /// without one.
    pub async fn reserve_clicks(&self, link_id: i64, max_lease: i64) -> Result<i64, DbError> {
        self.timed(
            sqlx::query_scalar("SELECT relink_reserve_clicks($1, $2)")
                .bind(link_id)
                .bind(max_lease)
                .fetch_one(&self.pool),
        )
        .await
    }

    /// Records that the edge click batch `id` has been counted. `false`
    /// when it already was: its clicks must not be queued again.
    pub async fn claim_edge_batch(&self, id: &[u8; 16]) -> Result<bool, DbError> {
        self.timed(
            sqlx::query("INSERT INTO edge_click_batches (id) VALUES ($1) ON CONFLICT DO NOTHING")
                .bind(&id[..])
                .execute(&self.pool),
        )
        .await
        .map(|r| r.rows_affected() == 1)
    }

    /// Forgets edge click batch ids older than [`EDGE_BATCH_RETENTION_DAYS`]:
    /// a batch that old holds clicks the origin refuses anyway. Returns how
    /// many.
    pub async fn purge_edge_batches(&self) -> Result<u64, DbError> {
        self.timed(
            sqlx::query(
                "DELETE FROM edge_click_batches \
                 WHERE received_at < now() - $1::bigint * interval '1 day'",
            )
            .bind(EDGE_BATCH_RETENTION_DAYS)
            .execute(&self.pool),
        )
        .await
        .map(|r| r.rows_affected())
    }

    /// Returns unspent clicks from a lease.
    pub async fn release_clicks(&self, link_id: i64, n: i64) -> Result<(), DbError> {
        self.timed(
            sqlx::query(
                "UPDATE links SET clicks_reserved = GREATEST(0, clicks_reserved - $2) WHERE id = $1",
            )
            .bind(link_id)
            .bind(n)
            .execute(&self.pool),
        )
        .await
        .map(|_| ())
    }

    /// Clicks reserved so far (for tests and the stats endpoint).
    pub async fn clicks_reserved(&self, link_id: i64) -> Result<i64, DbError> {
        self.timed(
            sqlx::query_scalar("SELECT clicks_reserved FROM links WHERE id = $1")
                .bind(link_id)
                .fetch_one(&self.pool),
        )
        .await
    }

    /// The salt for `day`, created on first use. Concurrent instances agree
    /// because the insert is `ON CONFLICT DO NOTHING` followed by a read.
    ///
    /// Salts exist only for `today` and the day before (see
    /// [`Db::maintain_visitors`]); for an older day this returns whatever is
    /// left and never creates one, because a fresh salt for a day whose
    /// hashes were already rolled up would count those visitors twice.
    pub async fn salt_for_day(&self, day: i32, today: i32) -> Result<Option<[u8; 32]>, DbError> {
        let mut fresh = [0u8; 32];
        crate::util::secure_random(&mut fresh);
        let date = day_to_date(day);
        let may_create = day >= today - 1;
        let salt: Option<Vec<u8>> = self
            .timed(async {
                if may_create {
                    sqlx::query(
                        "INSERT INTO visitor_salts (day, salt) VALUES ($1, $2) ON CONFLICT (day) DO NOTHING",
                    )
                    .bind(date)
                    .bind(&fresh[..])
                    .execute(&self.pool)
                    .await?;
                }
                sqlx::query_scalar("SELECT salt FROM visitor_salts WHERE day = $1")
                    .bind(date)
                    .fetch_optional(&self.pool)
                    .await
            })
            .await?;
        salt.map(|s| {
            <[u8; 32]>::try_from(s.as_slice())
                .map_err(|_| DbError::Other("stored salt has the wrong length".into()))
        })
        .transpose()
    }

    /// Adds aggregated click counts and visitor hashes in one transaction, so
    /// a failed flush can be retried without double counting. Rows for links
    /// deleted in the meantime are skipped. A shorthand for
    /// [`Db::write_batch`] with a fresh key and only daily rows.
    pub async fn flush_clicks(
        &self,
        rows: &[(ClickRow, i64)],
        visitors: &[(i64, i32, [u8; 16])],
    ) -> Result<(), DbError> {
        let mut id = [0u8; 16];
        crate::util::secure_random(&mut id);
        let batch = FlushBatch {
            id,
            daily: rows.to_vec(),
            visitors: visitors.to_vec(),
            ..FlushBatch::default()
        };
        self.write_batch(&batch).await.map(|_| ())
    }

    /// Writes one batch of clicks to every rollup and to `click_events` in a
    /// single transaction that starts by recording the batch's key in
    /// `click_batches`. If the key is already there, an earlier attempt of
    /// this batch committed (its acknowledgement was lost), so nothing is
    /// written again and [`Applied::Replayed`] is returned. Rows for links
    /// deleted in the meantime are skipped.
    pub async fn write_batch(&self, batch: &FlushBatch) -> Result<Applied, DbError> {
        let daily = DailyColumns::new(&batch.daily);
        let hourly = HourlyColumns::new(&batch.hourly);
        let v_ids: Vec<i64> = batch.visitors.iter().map(|v| v.0).collect();
        let v_days: Vec<NaiveDate> = batch.visitors.iter().map(|v| day_to_date(v.1)).collect();
        let v_hashes: Vec<Vec<u8>> = batch.visitors.iter().map(|v| v.2.to_vec()).collect();
        let events = EventColumns::new(&batch.events);
        let anomalies = AnomalyColumns::new(&batch.anomalies);
        let link_ids = batch.link_ids();

        let run = || async {
            let mut tx = self.begin().await?;
            let fresh =
                sqlx::query("INSERT INTO click_batches (id) VALUES ($1) ON CONFLICT DO NOTHING")
                    .bind(&batch.id[..])
                    .execute(&mut *tx)
                    .await?
                    .rows_affected()
                    == 1;
            if !fresh {
                tx.rollback().await?;
                return Ok(Applied::Replayed);
            }
            // The batch's links first, in ID order, then their rollup rows:
            // the order a link delete takes them in (the link, then the
            // rows its cascade deletes). Locking a link only through the
            // foreign-key check of a new row, after updating an existing
            // row of the same link, deadlocked with a concurrent delete
            // (#101). KEY SHARE conflicts only with deletes and key
            // changes, so redirects, patches and click reservations do not
            // wait.
            if !link_ids.is_empty() {
                sqlx::query("SELECT id FROM links WHERE id = ANY($1) ORDER BY id FOR KEY SHARE")
                    .bind(&link_ids)
                    .execute(&mut *tx)
                    .await?;
            }
            if !daily.ids.is_empty() {
                daily.write(&mut tx).await?;
            }
            if !hourly.ids.is_empty() {
                hourly.write(&mut tx).await?;
            }
            if !v_ids.is_empty() {
                sqlx::query(
                    "INSERT INTO visitor_daily (link_id, day, visitor)
                     SELECT u.link_id, u.day, u.visitor
                       FROM UNNEST($1::bigint[], $2::date[], $3::bytea[]) AS u(link_id, day, visitor)
                       JOIN links l ON l.id = u.link_id
                     ON CONFLICT DO NOTHING",
                )
                .bind(&v_ids)
                .bind(&v_days)
                .bind(&v_hashes)
                .execute(&mut *tx)
                .await?;
            }
            if !events.ats.is_empty() {
                events.write(&mut tx).await?;
            }
            merge_sketches(&mut tx, SketchTable::Hourly, &batch.hour_sketches).await?;
            merge_sketches(&mut tx, SketchTable::Daily, &batch.day_sketches).await?;
            if !anomalies.ids.is_empty() {
                anomalies.write(&mut tx).await?;
            }
            if !batch.arms.is_empty() {
                write_arms(&mut tx, &batch.arms).await?;
            }
            tx.commit().await?;
            Ok(Applied::Written)
        };
        // A link deleted between the JOIN and the foreign-key check makes the
        // batch fail once; the retry's JOIN no longer sees it.
        match tokio::time::timeout(self.timeout, run()).await {
            Ok(Err(e)) if DbError::is_fk_violation(&e) => self.timed(run()).await,
            Ok(r) => r.map_err(DbError::from),
            Err(_) => Err(DbError::Unavailable("query timed out".into())),
        }
    }

    /// Housekeeping for the rollups: deletes hourly rows, sketches and
    /// click anomalies older than `hourly_retention_days` before `now_ms`,
    /// and replay keys older than [`BATCH_KEY_RETENTION`], at most `limit`
    /// rows per table per call so one run never holds locks for long. Returns the rows deleted.
    pub async fn maintain_rollups(
        &self,
        now_ms: i64,
        hourly_retention_days: u32,
        limit: i64,
    ) -> Result<u64, DbError> {
        let hour_cutoff = ms_to_time(now_ms - i64::from(hourly_retention_days) * 86_400_000);
        let key_cutoff = ms_to_time(now_ms - BATCH_KEY_RETENTION.as_millis() as i64);
        self.timed(async {
            let mut n = 0;
            for (sql, cutoff) in [
                (
                    "DELETE FROM click_hourly WHERE ctid = ANY (ARRAY(
                         SELECT ctid FROM click_hourly WHERE hour < $1 LIMIT $2))",
                    hour_cutoff,
                ),
                (
                    "DELETE FROM visitor_sketch_hourly WHERE ctid = ANY (ARRAY(
                         SELECT ctid FROM visitor_sketch_hourly WHERE hour < $1 LIMIT $2))",
                    hour_cutoff,
                ),
                (
                    "DELETE FROM click_anomalies WHERE ctid = ANY (ARRAY(
                         SELECT ctid FROM click_anomalies WHERE hour < $1 LIMIT $2))",
                    hour_cutoff,
                ),
                (
                    "DELETE FROM click_batches WHERE ctid = ANY (ARRAY(
                         SELECT ctid FROM click_batches WHERE at < $1 LIMIT $2))",
                    key_cutoff,
                ),
            ] {
                n += sqlx::query(sql)
                    .bind(cutoff)
                    .bind(limit)
                    .execute(&self.pool)
                    .await?
                    .rows_affected();
            }
            Ok(n)
        })
        .await
    }

    /// Claims up to `limit` links due for a health check (not checked within
    /// `interval`), marking them checked now. `SKIP LOCKED` lets several
    /// instances share the work without checking a link twice. The lock is
    /// `NO KEY UPDATE` because click flushes hold key-share locks on busy
    /// links (foreign keys from `click_daily`), and `FOR UPDATE` would skip
    /// exactly the links that get the most traffic.
    pub async fn claim_health_targets(
        &self,
        interval: Duration,
        limit: i64,
    ) -> Result<Vec<HealthTarget>, DbError> {
        let rows = self
            .timed(
                sqlx::query(
                    "UPDATE links SET health_checked_at = now()
                      WHERE id IN (
                            SELECT id FROM links
                             WHERE health_check AND enabled
                               AND (health_checked_at IS NULL
                                    OR health_checked_at < now() - make_interval(secs => $1))
                             ORDER BY health_checked_at NULLS FIRST
                             LIMIT $2
                               FOR NO KEY UPDATE SKIP LOCKED)
                  RETURNING id, domain_id, code, destinations, destinations_version,
                            health_failures",
                )
                .bind(interval.as_secs_f64())
                .bind(limit)
                .fetch_all(&self.pool),
            )
            .await?;
        rows.iter()
            .map(|r| {
                let Json(destinations): Json<Vec<Destination>> = r.try_get("destinations")?;
                Ok(HealthTarget {
                    id: r.try_get("id")?,
                    domain_id: r.try_get("domain_id")?,
                    code: r.try_get("code")?,
                    destinations,
                    version: r.try_get("destinations_version")?,
                    failures: r.try_get("health_failures")?,
                })
            })
            .collect::<Result<_, sqlx::Error>>()
            .map_err(DbError::from)
    }

    /// Stores new failure counts unless the destinations changed since the
    /// claim. When health flipped for any destination, notifies other
    /// instances and writes a `health.changed` webhook event in the same
    /// transaction. Returns whether the row was updated.
    pub async fn record_health(
        &self,
        target: &HealthTarget,
        failures: &[i16],
    ) -> Result<bool, DbError> {
        let flipped: Vec<usize> = (0..target.destinations.len())
            .filter(|&i| {
                let before = target.failures.get(i).copied().unwrap_or(0) >= self.health_threshold;
                let after = failures.get(i).copied().unwrap_or(0) >= self.health_threshold;
                before != after
            })
            .collect();
        self.timed(async {
            let mut tx = self.begin().await?;
            let updated = sqlx::query(
                "UPDATE links SET health_failures = $3 WHERE id = $1 AND destinations_version = $2",
            )
            .bind(target.id)
            .bind(target.version)
            .bind(failures)
            .execute(&mut *tx)
            .await?
            .rows_affected()
                == 1;
            if updated && !flipped.is_empty() {
                self.changed(&mut tx, target.id, target.domain_id, &target.code)
                    .await?;
                let row = sqlx::query(concat!(
                    "SELECT ",
                    api_columns!(),
                    " FROM links WHERE id = $1"
                ))
                .bind(target.id)
                .fetch_one(&mut *tx)
                .await?;
                let link = self.row_to_link(&row)?;
                crate::webhooks::emit(
                    &mut tx,
                    link.workspace_id,
                    crate::webhooks::Event::HealthChanged,
                    crate::webhooks::health_changed(&link, &flipped, self.base_url()),
                )
                .await?;
            }
            tx.commit().await?;
            Ok(updated)
        })
        .await
    }

    /// Housekeeping: rolls up visitor hashes for days whose salt is about to
    /// be destroyed, then destroys old salts. `today` is days since epoch.
    pub async fn maintain_visitors(&self, today: i32) -> Result<(), DbError> {
        // Hashes and salts are kept for today and yesterday (late flushes).
        let cutoff = day_to_date(today - 1);
        self.timed(async {
            let mut tx = self.begin().await?;
            sqlx::query(
                "WITH moved AS (
                    DELETE FROM visitor_daily WHERE day < $1 RETURNING link_id, day)
                 INSERT INTO visitor_rollup (link_id, day, visitors)
                 SELECT link_id, day, count(*) FROM moved GROUP BY link_id, day
                 ON CONFLICT (link_id, day)
                 DO UPDATE SET visitors = visitor_rollup.visitors + EXCLUDED.visitors",
            )
            .bind(cutoff)
            .execute(&mut *tx)
            .await?;
            sqlx::query("DELETE FROM visitor_salts WHERE day < $1")
                .bind(cutoff)
                .execute(&mut *tx)
                .await?;
            tx.commit().await
        })
        .await
    }

    /// Stores a new API key hash in the owner's personal workspace (created
    /// on first use), with every scope and no expiry. Returns the key's ID.
    pub async fn insert_api_key(
        &self,
        owner: &str,
        name: &str,
        hash: &[u8; 32],
    ) -> Result<i64, DbError> {
        let key = NewApiKey {
            owner,
            name,
            hash: *hash,
            workspace_id: None,
            scopes: Scopes::ALL,
            lifetime: None,
        };
        match self.create_api_key(&key).await {
            Ok(info) => Ok(info.id),
            Err(KeyError::Db(e)) => Err(e),
            Err(e) => Err(DbError::Other(e.to_string())),
        }
    }

    /// Creates a key for `key.owner` in a workspace they are a member of,
    /// with scopes their role grants. System work: it runs before any
    /// workspace is acting.
    pub async fn create_api_key(&self, key: &NewApiKey<'_>) -> Result<KeyInfo, KeyError> {
        let work = async {
            let mut tx = self.begin().await?;
            let workspace_id = match key.workspace_id {
                Some(id) => id,
                None => personal_workspace(&mut tx, key.owner).await?,
            };
            let row = sqlx::query(
                "SELECT role FROM workspace_members WHERE workspace_id = $1 AND member = $2",
            )
            .bind(workspace_id)
            .bind(key.owner)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(role) = row.as_ref().map(row_role).transpose()?.flatten() else {
                return Err(KeyError::NotMember {
                    owner: key.owner.to_owned(),
                    workspace_id,
                });
            };
            if key.scopes.is_empty() || !key.scopes.is_subset(role.grants()) {
                return Err(KeyError::ScopesExceedRole {
                    role,
                    scopes: key.scopes,
                });
            }
            let row = sqlx::query(
                "INSERT INTO api_keys (owner, name, key_hash, workspace_id, scopes, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, \
                         CASE WHEN $6::float8 IS NULL THEN NULL \
                              ELSE now() + make_interval(secs => $6::float8) END) \
                 RETURNING id, expires_at",
            )
            .bind(key.owner)
            .bind(key.name)
            .bind(&key.hash[..])
            .bind(workspace_id)
            .bind(key.scopes.names())
            .bind(key.lifetime.map(|d| d.as_secs_f64()))
            .fetch_one(&mut *tx)
            .await?;
            let info = KeyInfo {
                id: row.try_get("id")?,
                owner: key.owner.to_owned(),
                workspace_id,
                role,
                scopes: key.scopes,
                expires_at: row.try_get("expires_at")?,
            };
            let change = Change {
                workspace_id,
                action: Action::KeyCreate,
                target: format!("key:{}", info.id),
                before: None,
                after: Some(audit::key_info_state(&info, key.name)),
            };
            audit::record(&mut tx, &Actor::cli(), change).await?;
            tx.commit().await?;
            Ok(info)
        };
        match tokio::time::timeout(self.timeout, work).await {
            Ok(r) => r,
            Err(_) => Err(KeyError::Db(DbError::Unavailable("query timed out".into()))),
        }
    }

    /// Rotates an active key: inserts a successor with a new hash and the
    /// same owner, workspace, name and lifetime, with its scopes narrowed to
    /// what the owner's role grants today, and ends the old key at
    /// `now + overlap` (or its own expiry, if sooner). Both keys work during
    /// the overlap. A key can be rotated once; its successor carries on.
    pub async fn rotate_api_key(
        &self,
        id: i64,
        new_hash: &[u8; 32],
        overlap: Duration,
    ) -> Result<Rotation, KeyError> {
        let work = async {
            let mut tx = self.begin().await?;
            let row = sqlx::query(
                "SELECT k.owner, k.name, k.workspace_id, k.scopes, k.rotated_to, m.role,
                        k.expires_at, k.expires_at - k.created_at AS lifetime
                   FROM api_keys k
                   LEFT JOIN workspace_members m
                          ON m.workspace_id = k.workspace_id AND m.member = k.owner
                  WHERE k.id = $1 AND k.revoked_at IS NULL
                    AND (k.expires_at IS NULL OR k.expires_at > now())
                    FOR UPDATE OF k",
            )
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(KeyError::NoSuchKey(id))?;
            let owner: String = row.try_get("owner")?;
            let workspace_id: i64 = row.try_get("workspace_id")?;
            if let Some(successor) = row.try_get::<Option<i64>, _>("rotated_to")? {
                return Err(KeyError::AlreadyRotated { id, successor });
            }
            let Some(role) = row_role(&row)? else {
                return Err(KeyError::NotMember {
                    owner,
                    workspace_id,
                });
            };
            let old_scopes = row_scopes(&row)?;
            let scopes = old_scopes.intersect(role.grants());
            if scopes.is_empty() {
                return Err(KeyError::ScopesExceedRole {
                    role,
                    scopes: old_scopes,
                });
            }
            let lifetime: Option<sqlx::postgres::types::PgInterval> = row.try_get("lifetime")?;
            let name: String = row.try_get("name")?;
            let new = sqlx::query(
                "INSERT INTO api_keys (owner, name, key_hash, workspace_id, scopes, expires_at)
                 VALUES ($1, $2, $3, $4, $5, now() + $6::interval)
                 RETURNING id, expires_at",
            )
            .bind(&owner)
            .bind(&name)
            .bind(&new_hash[..])
            .bind(workspace_id)
            .bind(scopes.names())
            .bind(lifetime)
            .fetch_one(&mut *tx)
            .await?;
            let new_id: i64 = new.try_get("id")?;
            let old_expires_at: DateTime<Utc> = sqlx::query_scalar(
                "UPDATE api_keys
                    SET rotated_to = $2,
                        expires_at = LEAST(expires_at, now() + make_interval(secs => $3::float8))
                  WHERE id = $1
              RETURNING expires_at",
            )
            .bind(id)
            .bind(new_id)
            .bind(overlap.as_secs_f64())
            .fetch_one(&mut *tx)
            .await?;
            let rotation = Rotation {
                new: KeyInfo {
                    id: new_id,
                    owner,
                    workspace_id,
                    role,
                    scopes,
                    expires_at: new.try_get("expires_at")?,
                },
                old_id: id,
                old_expires_at,
            };
            let old_state = |expires_at| {
                audit::key_state(id, &rotation.new.owner, &name, old_scopes, expires_at)
            };
            let mut before = old_state(row.try_get("expires_at")?);
            before["rotated_to"] = serde_json::Value::Null;
            let mut after = old_state(Some(old_expires_at));
            after["rotated_to"] = audit::key_info_state(&rotation.new, &name);
            let change = Change {
                workspace_id,
                action: Action::KeyRotate,
                target: format!("key:{id}"),
                before: Some(before),
                after: Some(after),
            };
            audit::record(&mut tx, &Actor::cli(), change).await?;
            tx.commit().await?;
            Ok(rotation)
        };
        match tokio::time::timeout(self.timeout, work).await {
            Ok(r) => r,
            Err(_) => Err(KeyError::Db(DbError::Unavailable("query timed out".into()))),
        }
    }

    /// The ID of `owner`'s personal workspace, created (with `owner` as its
    /// owner member) if it does not exist yet.
    pub async fn personal_workspace(&self, owner: &str) -> Result<i64, DbError> {
        self.timed(async {
            let mut tx = self.begin().await?;
            let id = personal_workspace(&mut tx, owner).await?;
            tx.commit().await?;
            Ok(id)
        })
        .await
    }

    /// Starts a transaction that acts for one workspace: it runs as
    /// [`TENANT_ROLE`] with [`WORKSPACE_SETTING`] set, both local to the
    /// transaction, so row-level security limits every statement in it to
    /// that workspace's rows. Both are reset at commit or rollback, so the
    /// pooled connection goes back to the pool unscoped.
    ///
    /// The scoping travels with `BEGIN` in one simple-query message, so a
    /// tenant transaction costs no extra round trip. The values are a
    /// constant and an integer, so formatting them into the text is safe.
    pub async fn begin_tenant(
        &self,
        workspace_id: i64,
    ) -> Result<Transaction<'static, Postgres>, DbError> {
        self.timed(self.begin_tenant_untimed(workspace_id)).await
    }

    /// [`Db::begin_tenant`] without its own deadline, for callers that bound
    /// the whole transaction with one.
    pub(crate) async fn begin_tenant_untimed(
        &self,
        workspace_id: i64,
    ) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
        let begin = format!(
            "BEGIN; SET LOCAL ROLE {TENANT_ROLE}; SET LOCAL {WORKSPACE_SETTING} = '{workspace_id}'"
        );
        begin_on(&self.pool, Some(begin)).await
    }

    /// Like [`Db::begin_tenant_untimed`], but read-only and at `REPEATABLE
    /// READ`, so several queries see one snapshot (src/analytics.rs). JIT
    /// is off: the planner's estimates for scans under row-level security
    /// cross its threshold, and compiling takes longer (about 300 ms) than
    /// the queries it would speed up.
    pub(crate) async fn begin_tenant_snapshot_untimed(
        &self,
        workspace_id: i64,
    ) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
        let begin = format!(
            "BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY; SET LOCAL ROLE {TENANT_ROLE}; \
             SET LOCAL jit = off; SET LOCAL {WORKSPACE_SETTING} = '{workspace_id}'"
        );
        begin_on(&self.pool, Some(begin)).await
    }

    /// The tenant-scoped queries for one workspace.
    pub fn tenant(&self, workspace_id: i64) -> crate::tenant::Tenant<'_> {
        crate::tenant::Tenant::new(self, workspace_id)
    }

    /// Finds an active (unrevoked, unexpired) key by hash, with its owner's
    /// role in its workspace. Runs before the caller's workspace is known, so
    /// it is system work, not a tenant query. One round trip: the role comes
    /// from a primary-key probe of `workspace_members` in the same query.
    pub async fn api_key_by_hash(&self, hash: &[u8; 32]) -> Result<Option<KeyRow>, DbError> {
        let row = self
            .timed(
                sqlx::query(
                    "SELECT k.id, k.owner, k.workspace_id, k.key_hash, k.scopes, k.expires_at, m.role \
                       FROM api_keys k \
                       LEFT JOIN workspace_members m \
                              ON m.workspace_id = k.workspace_id AND m.member = k.owner \
                      WHERE k.key_hash = $1 AND k.revoked_at IS NULL \
                        AND (k.expires_at IS NULL OR k.expires_at > now())",
                )
                .bind(&hash[..])
                .fetch_optional(&self.pool),
            )
            .await?;
        row.map(|r| {
            Ok(KeyRow {
                id: r.try_get("id")?,
                owner: r.try_get("owner")?,
                workspace_id: r.try_get("workspace_id")?,
                hash: r.try_get("key_hash")?,
                scopes: row_scopes(&r)?,
                expires_at: r.try_get("expires_at")?,
                role: row_role(&r)?,
            })
        })
        .transpose()
        .map_err(|e: sqlx::Error| DbError::from(e))
    }

    /// Revokes a key. Returns false if no active key has that ID.
    pub async fn revoke_api_key(&self, id: i64) -> Result<bool, DbError> {
        self.timed(async {
            let mut tx = self.begin().await?;
            let Some(row) = sqlx::query(
                "UPDATE api_keys SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL \
                 RETURNING owner, name, workspace_id, scopes, expires_at, revoked_at",
            )
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
            else {
                return Ok(false);
            };
            let workspace_id: i64 = row.try_get("workspace_id")?;
            let name: String = row.try_get("name")?;
            let owner: String = row.try_get("owner")?;
            let before = audit::key_state(
                id,
                &owner,
                &name,
                row_scopes(&row)?,
                row.try_get("expires_at")?,
            );
            let mut after = before.clone();
            after["revoked_at"] =
                serde_json::to_value(row.try_get::<DateTime<Utc>, _>("revoked_at")?)
                    .unwrap_or_default();
            let change = Change {
                workspace_id,
                action: Action::KeyRevoke,
                target: format!("key:{id}"),
                before: Some(before),
                after: Some(after),
            };
            audit::record(&mut tx, &Actor::cli(), change).await?;
            tx.commit().await?;
            Ok(true)
        })
        .await
    }
}

/// Begins a transaction on `pool`, with `statement` instead of a plain
/// `BEGIN` when given, in a task of its own, so that it is never
/// abandoned half done (#93). sqlx counts a transaction only once its
/// `BEGIN` has been answered; a caller dropped while waiting for that
/// answer (a client that went away, a timeout) would return the
/// connection to the pool inside a transaction sqlx does not know about,
/// and, for a tenant transaction, still acting as the tenant role. In a
/// task the begin always finishes, and a transaction nobody is waiting for
/// any more is dropped, which rolls it back before the connection is used
/// again.
pub(crate) async fn begin_on(
    pool: &PgPool,
    statement: Option<String>,
) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    let pool = pool.clone();
    let task = tokio::spawn(async move {
        match statement {
            None => pool.begin().await,
            Some(s) => pool.begin_with(sqlx::AssertSqlSafe(s)).await,
        }
    });
    // A join error is only a panic inside sqlx, or a runtime shutting down.
    task.await.unwrap_or_else(|e| {
        tracing::error!(error = %e, "transaction begin task failed");
        Err(sqlx::Error::WorkerCrashed)
    })
}

/// Scopes an open transaction to `workspace_id` (see [`Db::begin_tenant`]).
/// One round trip: `set_config('role', ..)` is `SET LOCAL ROLE`, and unlike
/// `SET` it takes the workspace as a bound parameter.
pub async fn scope_to_workspace(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT set_config('role', $1, true), set_config($2, $3, true)")
        .bind(TENANT_ROLE)
        .bind(WORKSPACE_SETTING)
        .bind(workspace_id.to_string())
        .execute(&mut **tx)
        .await
        .map(|_| ())
}

/// Finds or creates `owner`'s personal workspace inside the caller's
/// transaction. The common case is one indexed read. A concurrent creator
/// makes our insert do nothing and its row invisible to that statement's
/// snapshot, so the read is repeated as a new statement, which sees it.
pub(crate) async fn personal_workspace(
    tx: &mut Transaction<'_, Postgres>,
    owner: &str,
) -> Result<i64, sqlx::Error> {
    const FIND: &str = "SELECT id FROM workspaces WHERE personal_owner = $1";
    if let Some(id) = sqlx::query_scalar(FIND)
        .bind(owner)
        .fetch_optional(&mut **tx)
        .await?
    {
        return Ok(id);
    }
    let created: Option<i64> = sqlx::query_scalar(
        "WITH w AS (INSERT INTO workspaces (name, personal_owner) VALUES ($1, $1)
                    ON CONFLICT (personal_owner) DO NOTHING RETURNING id),
              m AS (INSERT INTO workspace_members (workspace_id, member, role)
                    SELECT id, $1, 'owner' FROM w)
         SELECT id FROM w",
    )
    .bind(owner)
    .fetch_optional(&mut **tx)
    .await?;
    match created {
        Some(id) => {
            let change = Change {
                workspace_id: id,
                action: Action::WorkspaceCreate,
                target: format!("workspace:{id}"),
                before: None,
                after: Some(serde_json::json!({
                    "id": id,
                    "name": owner,
                    "personal_owner": owner,
                    "members": [{"member": owner, "role": "owner"}],
                })),
            };
            audit::record(tx, &Actor::system(), change).await?;
            Ok(id)
        }
        None => {
            sqlx::query_scalar(FIND)
                .bind(owner)
                .fetch_one(&mut **tx)
                .await
        }
    }
}

/// A due KV outbox entry ([`Db::claim_outbox`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxEntry {
    /// The KV key to rewrite or delete.
    pub key: String,
    /// When it was last queued: [`Db::finish_outbox`] removes it only if
    /// it was not queued again since.
    pub enqueued_at: DateTime<Utc>,
    /// The version the record is published with: a number from the
    /// `kv_record_version` sequence, taken each time the key is queued, so
    /// a later change always has a larger one.
    pub version: i64,
}

async fn enqueue(tx: &mut Transaction<'_, Postgres>, key: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO kv_outbox (key) VALUES ($1)
         ON CONFLICT (key) DO UPDATE SET enqueued_at = clock_timestamp(), attempts = 0,
                                         next_attempt_at = LEAST(
                                             GREATEST(kv_outbox.next_attempt_at, now()),
                                             now() + interval '10 seconds'),
                                         version = nextval('kv_record_version')",
    )
    .bind(key)
    .execute(&mut **tx)
    .await
    .map(|_| ())
}

async fn notify(tx: &mut Transaction<'_, Postgres>, payload: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(CHANGES_CHANNEL)
        .bind(payload)
        .execute(&mut **tx)
        .await
        .map(|_| ())
}

pub(crate) fn geo_columns(geo: Option<&GeoRule>) -> (Option<&'static str>, Vec<String>) {
    match geo {
        Some(g) => (Some(g.mode.as_str()), g.country_strings()),
        None => (None, Vec::new()),
    }
}

/// Parses a link change notification payload `<id>:<key>`, returning the
/// link ID and its [`link_key`].
pub fn parse_change(payload: &str) -> Option<(i64, &str)> {
    let (id, key) = payload.split_once(':')?;
    let id: i64 = id.parse().ok()?;
    if id <= 0 || split_link_key(key).is_none() {
        return None;
    }
    Some((id, key))
}

impl LeaseStore for Db {
    fn reserve(
        &self,
        link_id: i64,
        max_lease: i64,
    ) -> BoxFuture<'_, Result<i64, StoreUnavailable>> {
        Box::pin(async move {
            self.reserve_clicks(link_id, max_lease)
                .await
                .map_err(|_| StoreUnavailable)
        })
    }
    fn release(&self, link_id: i64, n: i64) -> BoxFuture<'_, Result<(), StoreUnavailable>> {
        Box::pin(async move {
            self.release_clicks(link_id, n)
                .await
                .map_err(|_| StoreUnavailable)
        })
    }
}

pub(crate) const STATS_COUNTRY: &str = "SELECT country AS value, sum(clicks)::bigint AS clicks FROM click_daily \
     WHERE link_id = $1 AND day BETWEEN $2 AND $3 GROUP BY country ORDER BY clicks DESC, value LIMIT $4";
pub(crate) const STATS_DEVICE: &str = "SELECT device AS value, sum(clicks)::bigint AS clicks FROM click_daily \
     WHERE link_id = $1 AND day BETWEEN $2 AND $3 GROUP BY device ORDER BY clicks DESC, value LIMIT $4";
pub(crate) const STATS_REFERRER: &str = "SELECT referrer_host AS value, sum(clicks)::bigint AS clicks FROM click_daily \
     WHERE link_id = $1 AND day BETWEEN $2 AND $3 GROUP BY referrer_host ORDER BY clicks DESC, value LIMIT $4";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limiter::grant_size;

    #[test]
    fn lsns_read_and_print_as_postgres_does() {
        assert_eq!(Lsn::parse("0/0"), Some(Lsn::ZERO));
        assert_eq!(Lsn::parse("16/B374D848"), Some(Lsn(0x16_B374_D848)));
        assert_eq!(Lsn::parse("16/b374d848"), Some(Lsn(0x16_B374_D848)));
        assert_eq!(Lsn(0x16_B374_D848).to_string(), "16/B374D848");
        assert_eq!(Lsn::parse("FFFFFFFF/FFFFFFFF"), Some(Lsn::PRIMARY));
        for bad in [
            "",
            "/",
            "1/",
            "/1",
            "1",
            "1/2/3",
            "123456789/0",
            "x/1",
            "+1/1",
            " 1/1",
        ] {
            assert_eq!(Lsn::parse(bad), None, "{bad:?}");
        }
        for v in [0, 1, 0xFFFF_FFFF, 1 << 32, u64::MAX - 1] {
            assert_eq!(Lsn::parse(&Lsn(v).to_string()), Some(Lsn(v)));
        }
    }

    #[test]
    fn floors_only_rise_and_cover_every_key() {
        let f = ReadFloors::new(8);
        assert!(f.is_empty());
        assert_eq!(f.floor("a"), Lsn::ZERO);
        f.require("a", Lsn(10), Lsn::ZERO);
        f.require("a", Lsn(5), Lsn::ZERO);
        assert_eq!(f.floor("a"), Lsn(10));
        assert_eq!(f.floor("b"), Lsn::ZERO);
        f.require_all(Lsn(7));
        f.require_all(Lsn(3));
        assert_eq!(f.floor("a"), Lsn(10));
        assert_eq!(f.floor("b"), Lsn(7));
        assert!(!f.pending());
        // Replayed everywhere: forgotten.
        f.prune(Lsn(9));
        assert_eq!(
            (f.floor("a"), f.floor("b"), f.len()),
            (Lsn(10), Lsn::ZERO, 1)
        );
        f.prune(Lsn(10));
        assert!(f.is_empty());
    }

    #[test]
    fn marks_wait_for_a_position_read_after_them() {
        let f = ReadFloors::new(8);
        f.require("a", Lsn(10), Lsn::ZERO);
        f.require("a", Lsn::PRIMARY, Lsn::ZERO);
        assert!(f.pending());
        assert_eq!(f.floor("a"), Lsn::PRIMARY);
        let round = f.begin_round();
        // Marked again while the primary is being asked: the answer may
        // predate this change, so it does not resolve it.
        f.require("a", Lsn::PRIMARY, Lsn::ZERO);
        f.require("b", Lsn::PRIMARY, Lsn::ZERO);
        f.require_all(Lsn::PRIMARY);
        f.resolve(round, Lsn(20));
        assert_eq!(f.floor("a"), Lsn::PRIMARY);
        assert_eq!(f.floor("c"), Lsn::PRIMARY);
        let next = f.begin_round();
        f.resolve(next, Lsn(30));
        assert!(!f.pending());
        assert_eq!(
            (f.floor("a"), f.floor("b"), f.floor("c")),
            (Lsn(30), Lsn(30), Lsn(30))
        );
        // A mark from before a round is resolved by it.
        f.require("d", Lsn::PRIMARY, Lsn::ZERO);
        let round = f.begin_round();
        f.resolve(round, Lsn(40));
        assert_eq!(f.floor("d"), Lsn(40));
    }

    #[test]
    fn a_full_set_of_floors_drops_replayed_ones_then_folds() {
        let f = ReadFloors::new(2);
        f.require("a", Lsn(1), Lsn::ZERO);
        f.require("b", Lsn(5), Lsn::ZERO);
        // "a" has been replayed everywhere: dropped to make room.
        f.require("c", Lsn(3), Lsn(1));
        assert_eq!(f.len(), 2);
        assert_eq!(f.floor("a"), Lsn::ZERO);
        assert_eq!(f.floor("b"), Lsn(5));
        // Nothing replayed: everything folds into one floor for all keys,
        // which keeps every requirement (and is stricter for the rest).
        f.require("d", Lsn(2), Lsn(1));
        assert_eq!(f.len(), 1);
        assert_eq!(
            (f.floor("b"), f.floor("c"), f.floor("x")),
            (Lsn(5), Lsn(5), Lsn(5))
        );
        assert_eq!(f.floor("d"), Lsn(5));
        // A pending mark folds as pending, resolved by its own round.
        f.require("e", Lsn::PRIMARY, Lsn::ZERO);
        f.require("f", Lsn(1), Lsn::ZERO);
        assert_eq!(f.floor("x"), Lsn::PRIMARY);
        let round = f.begin_round();
        f.resolve(round, Lsn(9));
        assert_eq!((f.floor("x"), f.floor("f")), (Lsn(9), Lsn(9)));
        f.prune(Lsn(9));
        assert_eq!((f.floor("x"), f.len()), (Lsn::ZERO, 0));
        assert_eq!(ReadFloors::new(0).capacity, 1);
    }

    #[test]
    fn pooler_helpers() {
        assert!(LOOKUP_BEGIN.ends_with(&format!("SET LOCAL ROLE {REDIRECT_ROLE}")));
        assert_eq!(
            role_timeout_sql(Duration::from_millis(2500)),
            "DO $$ BEGIN EXECUTE format('ALTER ROLE CURRENT_USER IN DATABASE %I SET \
             statement_timeout = %L', current_database(), '2500ms'); END $$"
        );
        let lost = r#"prepared statement "sqlx_s_12" does not exist"#;
        assert!(lost_prepared_statement(Some("26000"), lost));
        let dup = r#"prepared statement "sqlx_s_1" already exists"#;
        assert!(lost_prepared_statement(Some("42P05"), dup));
        // Someone else's statement, or another error with that name in it.
        let theirs = r#"prepared statement "mine" does not exist"#;
        assert!(!lost_prepared_statement(Some("26000"), theirs));
        assert!(!lost_prepared_statement(Some("42P01"), lost));
        assert!(!lost_prepared_statement(None, lost));
    }

    #[tokio::test]
    async fn behind_a_pooler_sessions_go_direct() {
        let opts = PgConnectOptions::new().host("127.0.0.1").port(1);
        let cfg = |direct| DbConfig {
            max_connections: 1,
            lookup_connections: 1,
            timeout: Duration::from_millis(50),
            health_threshold: 2,
            kv_outbox: false,
            public_base_url: "http://x".into(),
            velocity: Default::default(),
            replicas: vec![opts.clone()],
            replica_api_reads: false,
            direct,
        };
        let plain = Db::connect(opts.clone(), &cfg(None));
        assert!(!plain.pooled());
        // Without a pooler, LISTEN and migrations use the main pool.
        assert_eq!(plain.session_pool().connect_options().get_port(), 1);
        let direct = PgConnectOptions::new().host("127.0.0.1").port(2);
        let pooled = Db::connect(opts.clone(), &cfg(Some(direct)));
        assert!(pooled.pooled());
        assert_eq!(pooled.session_pool().connect_options().get_port(), 2);
        // Nothing connects until a query, and nothing can here.
        assert_eq!(pooled.pool_stats(), (0, 0));
        assert!(matches!(
            pooled.link_by_code("abc").await,
            Err(DbError::Unavailable(_))
        ));
        assert!(matches!(
            pooled.migrate().await,
            Err(DbError::Unavailable(_))
        ));
        pooled.close().await;
    }

    #[tokio::test]
    async fn without_replicas_nothing_is_tracked() {
        let db = Db::connect(
            PgConnectOptions::new().host("127.0.0.1").port(1),
            &DbConfig {
                max_connections: 1,
                lookup_connections: 1,
                timeout: Duration::from_millis(50),
                health_threshold: 2,
                kv_outbox: false,
                public_base_url: "http://x".into(),
                velocity: Default::default(),
                replicas: Vec::new(),
                replica_api_reads: false,
                direct: None,
            },
        );
        assert!(!db.has_replicas());
        db.link_changed("abc");
        db.all_links_changed();
        db.session_seen("key:1", Lsn(5));
        assert_eq!(db.read_floors("abc", "key:1"), (Lsn::ZERO, Lsn::ZERO));
        assert_eq!(db.replica_stats(), ReplicaStats::default());
        assert_eq!(db.pool_stats(), (0, 0));
    }

    #[tokio::test]
    async fn replicas_are_picked_by_what_they_have_replayed() {
        let opts = PgConnectOptions::new().host("127.0.0.1").port(1);
        let db = Db::connect(
            opts.clone(),
            &DbConfig {
                max_connections: 1,
                lookup_connections: 1,
                timeout: Duration::from_millis(50),
                health_threshold: 2,
                kv_outbox: false,
                public_base_url: "http://x".into(),
                velocity: Default::default(),
                replicas: vec![opts.clone(), opts],
                replica_api_reads: false,
                direct: None,
            },
        );
        let r = db.replicas.as_ref().unwrap();
        r.note_applied(&r.list[0], 100);
        r.note_applied(&r.list[1], 50);
        r.note_applied(&r.list[1], 40);
        assert_eq!(r.min_applied(), Lsn(50));
        assert_eq!(r.seen.load(std::sync::atomic::Ordering::Relaxed), 100);
        for _ in 0..4 {
            let (rep, known) = r.pick(Lsn(80)).unwrap();
            assert!(known && std::ptr::eq(rep, &r.list[0]));
        }
        // Both qualify: taken in turn.
        let a = r.pick(Lsn(10)).unwrap().0 as *const Replica;
        let b = r.pick(Lsn(10)).unwrap().0 as *const Replica;
        assert_ne!(a, b);
        // None has replayed it: one is tried, to be checked by the query.
        assert!(!r.pick(Lsn(200)).unwrap().1);
        assert!(r.pick(Lsn::PRIMARY).is_none());
        r.mark_down(&r.list[0], &"test");
        assert!(!r.pick(Lsn(80)).unwrap().1);
        r.mark_down(&r.list[1], &"test");
        assert!(r.pick(Lsn::ZERO).is_none());
        // API reads are off: a session's write asks nothing of the primary.
        assert_eq!(db.session_wrote("key:1").await.unwrap(), None);
        db.session_seen("key:1", Lsn(5));
        assert_eq!(db.read_floors("", "key:1").1, Lsn::ZERO);
        // The primary is unreachable: a change stays pending.
        db.link_changed("abc");
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(db.read_floors("abc", "").0, Lsn::PRIMARY);
        assert!(db.primary_lsn().await.is_err());
    }

    #[test]
    fn tags_are_lower_case_sorted_and_unique() {
        assert_eq!(
            normalize_tags(&["Launch", " q3 ", "launch", "Été", "team/web", "a+b#1"]).unwrap(),
            ["a+b#1", "launch", "q3", "team/web", "été"]
        );
        assert_eq!(normalize_tags::<&str>(&[]).unwrap(), Vec::<String>::new());
        let longest = "x".repeat(MAX_TAG_CHARS);
        assert_eq!(normalize_tag(&longest).unwrap(), longest);
        // Characters, not bytes.
        assert!(normalize_tag(&"é".repeat(MAX_TAG_CHARS)).is_ok());
        for (raw, why) in [
            ("", "a tag cannot be empty"),
            ("  ", "a tag cannot be empty"),
            (
                "a,b",
                "\"a,b\" has ','; a tag is letters, digits and - _ . : / + #",
            ),
            (
                "two words",
                "\"two words\" has ' '; a tag is letters, digits and - _ . : / + #",
            ),
            (
                "100%",
                "\"100%\" has '%'; a tag is letters, digits and - _ . : / + #",
            ),
        ] {
            assert_eq!(normalize_tag(raw).unwrap_err(), why, "{raw:?}");
        }
        assert_eq!(
            normalize_tag(&"x".repeat(MAX_TAG_CHARS + 1)).unwrap_err(),
            format!("{:?} is longer than 40 characters", "x".repeat(41))
        );
        // Twenty distinct tags fit; duplicates do not count against it.
        let twenty: Vec<String> = (0..MAX_TAGS).map(|i| format!("t{i}")).collect();
        let mut with_dupes = twenty.clone();
        with_dupes.extend(twenty.iter().map(|t| t.to_uppercase()));
        assert_eq!(normalize_tags(&with_dupes).unwrap().len(), MAX_TAGS);
        let mut too_many = twenty;
        too_many.push("one-more".into());
        assert_eq!(
            normalize_tags(&too_many).unwrap_err(),
            "a link has at most 20 tags"
        );
    }

    #[test]
    fn folders_keep_case_and_refuse_control_characters() {
        assert_eq!(normalize_folder("  Clients/Acme ").unwrap(), "Clients/Acme");
        assert_eq!(normalize_folder("Q3 launch").unwrap(), "Q3 launch");
        assert!(normalize_folder(&"é".repeat(MAX_FOLDER_CHARS)).is_ok());
        assert_eq!(
            normalize_folder(" ").unwrap_err(),
            "a folder name cannot be empty"
        );
        assert_eq!(
            normalize_folder(&"x".repeat(MAX_FOLDER_CHARS + 1)).unwrap_err(),
            "a folder name is at most 64 characters"
        );
        assert_eq!(
            normalize_folder("a\nb").unwrap_err(),
            "a folder name cannot have control characters"
        );
    }

    #[test]
    fn search_patterns_take_wildcards_literally() {
        assert_eq!(search_pattern("spring"), "%spring%");
        assert_eq!(search_pattern("50%_off"), "%50\\%\\_off%");
        assert_eq!(search_pattern("a\\b"), "%a\\\\b%");
        assert_eq!(search_pattern(""), "%%");
    }

    #[test]
    fn change_payloads() {
        assert_eq!(parse_change("12:abc"), Some((12, "abc")));
        assert_eq!(parse_change("12:a:b"), None);
        assert_eq!(parse_change("x:abc"), None);
        assert_eq!(parse_change("0:abc"), None);
        assert_eq!(parse_change("-1:abc"), None);
        assert_eq!(parse_change("12"), None);
        assert_eq!(parse_change("12:"), None);
        assert_eq!(parse_change("12:7/abc"), Some((12, "7/abc")));
        assert_eq!(parse_change("12:0/abc"), None);
        assert_eq!(parse_change(DOMAINS_CHANGED), None);
    }

    #[test]
    fn link_keys_round_trip() {
        assert_eq!(link_key(None, "abc"), "abc");
        assert_eq!(link_key(Some(42), "abc"), "42/abc");
        assert_eq!(split_link_key("abc"), Some((None, "abc")));
        assert_eq!(split_link_key("42/abc"), Some((Some(42), "abc")));
        for bad in [
            "",
            "/abc",
            "x/abc",
            "-1/abc",
            "0/abc",
            "42/",
            "42/a/b",
            "42/a b",
            "99999999999999999999/abc",
            "+4/abc",
        ] {
            assert_eq!(split_link_key(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn days_convert() {
        assert_eq!(day_to_date(0).to_string(), "1970-01-01");
        assert_eq!(day_to_date(19_000).to_string(), "2022-01-08");
    }

    #[test]
    fn grant_rule_matches_sql_comment() {
        // The SQL in reserve_clicks implements limiter::grant_size.
        assert_eq!(grant_size(100, 0, 1000), 12);
    }

    #[test]
    fn connection_failures_are_unavailable() {
        for code in [
            "08000", "08003", "08006", "08001", "08004", "08P01", "57P01", "57P03",
        ] {
            assert!(unavailable_code(code), "{code}");
        }
        // A statement's own failures are not.
        for code in [
            "23505", "23503", "42P01", "40001", "22P02", "57014", "0A000",
        ] {
            assert!(!unavailable_code(code), "{code}");
        }
    }

    #[test]
    fn errors_classify() {
        assert_eq!(DbError::from(sqlx::Error::RowNotFound), DbError::NotFound);
        assert!(matches!(
            DbError::from(sqlx::Error::PoolTimedOut),
            DbError::Unavailable(_)
        ));
        assert!(matches!(
            DbError::from(sqlx::Error::ColumnNotFound("x".into())),
            DbError::Other(_)
        ));
        for e in [
            DbError::NotFound,
            DbError::Conflict,
            DbError::Unavailable("x".into()),
            DbError::Other("y".into()),
            DbError::Invalid("z".into()),
            DbError::Precondition("w".into()),
        ] {
            assert!(!e.to_string().is_empty());
        }
    }
}
