//! Abuse reports, the moderation queue and takedowns (docs/DESIGN.md,
//! "Reports and takedowns").
//!
//! Anyone may report a short link: `GET /v1/abuse/challenge` hands out a
//! signed proof-of-work challenge, and `POST /v1/abuse/reports` takes a
//! report with a nonce that solves it. A challenge is spent by the first
//! report that uses it, expires after ten minutes and costs its solver
//! about 2^bits hashes, so a flood of reports costs the flooder CPU time
//! while one honest report costs a browser a second or two. Reports are
//! also limited per address.
//!
//! Reports on one link gather in one open moderation case. The operator's
//! moderators, holding `RELINK_MODERATION_TOKEN`, list the queue, read a
//! case's reports and take the link down, dismiss the case, or later
//! restore a link that was taken down. A report on a link whose URLs a
//! blocklist feed now lists takes it down at once.
//!
//! A takedown is a column on the link, written in the same transaction as
//! the case's decision, a change notification and a KV outbox entry. Every
//! instance drops the link from its cache and answers visits with the
//! warning page, and the KV sync publishes the link's tombstone
//! ([`relink_core::model::Link::tombstone`]), which the edge answers with
//! the same page. A workspace sees the takedown on its link and in its audit
//! log, and cannot lift it: Postgres refuses the change from a tenant
//! transaction (migration 0028).
//!
//! A link written with a URL that looks like a protected brand, or whose
//! redirect chain leads to one, is held for review ([`hold`]): it stays
//! written and keeps redirecting, and its open case, opened if it has none,
//! shows each suspicious URL with its signal and score (migration 0032).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::Response;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use sqlx::postgres::PgRow;
use subtle::ConstantTimeEq;
use url::Url;

use crate::abtest::Signer;
use crate::api::{
    self, ApiError, StrictJson, StrictQuery, client_addr, decode_cursor, encode_cursor,
};
use crate::audit::{self, Action, Actor, Change};
use crate::metrics::DbOp;
use crate::model::AbuseCategory;
use crate::reputation::{self, Flags};
use crate::resolver::Local;
use crate::server::App;
use crate::store::{Db, DbError, StoredLink, api_columns, columns};
use crate::util::{b64url_decode, b64url_encode, now_ms, secure_random};

/// Operator settings for reports and moderation.
#[derive(Clone, PartialEq)]
pub struct AbuseConfig {
    /// Leading zero bits a report's proof of work needs
    /// (`RELINK_ABUSE_POW_BITS`).
    pub pow_bits: u8,
    /// Reports accepted per client address and hour
    /// (`RELINK_ABUSE_REPORTS_PER_HOUR`).
    pub reports_per_hour: u32,
    /// The bearer token of the moderation API (`RELINK_MODERATION_TOKEN`);
    /// without one the moderation routes do not exist.
    pub moderation_token: Option<String>,
}

impl std::fmt::Debug for AbuseConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbuseConfig")
            .field("pow_bits", &self.pow_bits)
            .field("reports_per_hour", &self.reports_per_hour)
            .field(
                "moderation_token",
                &self.moderation_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl Default for AbuseConfig {
    fn default() -> AbuseConfig {
        AbuseConfig {
            pow_bits: DEFAULT_POW_BITS,
            reports_per_hour: 30,
            moderation_token: None,
        }
    }
}

impl AbuseConfig {
    /// The per-address limiter's rate: the hourly allowance, in bursts of
    /// up to ten.
    pub fn report_rate(&self) -> crate::ratelimit::Rate {
        let n = f64::from(self.reports_per_hour.max(1));
        crate::ratelimit::Rate {
            per_second: n / 3600.0,
            burst: n.min(10.0),
        }
    }
}

/// About a second of SHA-256 in a browser, a few milliseconds natively.
pub const DEFAULT_POW_BITS: u8 = 18;
/// The most work a challenge may ask for.
pub const MAX_POW_BITS: u8 = 28;
/// How long a challenge may be used for.
pub const CHALLENGE_TTL_S: i64 = 600;
/// Longest reported URL, comment and contact, in characters.
pub const MAX_URL: usize = 2048;
pub const MAX_COMMENT: usize = 2000;
pub const MAX_CONTACT: usize = 254;
/// Longest moderator name and note.
pub const MAX_MODERATOR: usize = 64;
pub const MAX_NOTE: usize = 2000;
/// Reports shown with one case, newest first.
pub const CASE_REPORTS: i64 = 100;
/// Signals shown with one case, highest score first.
pub const CASE_SIGNALS: i64 = 20;
/// Client addresses the report limiter tracks at once.
pub const MAX_REPORTERS_TRACKED: usize = 100_000;

// ---------------------------------------------------------------------------
// Proof of work

const CHALLENGE_VERSION: u8 = 1;
const CHALLENGE_LABEL: &[u8] = b"relink-abuse-challenge";
const REPORTER_LABEL: &[u8] = b"relink-abuse-reporter";
/// Version, expiry (Unix seconds), bits and a random ID.
const PAYLOAD_LEN: usize = 1 + 8 + 1 + 16;
const TAG_LEN: usize = 16;
/// Longest nonce, in characters of `[0-9A-Za-z]`.
pub const MAX_NONCE: usize = 32;

/// A challenge as handed out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    /// 56 characters of base64url: the payload and its tag.
    pub token: String,
    pub bits: u8,
    /// Unix seconds.
    pub expires_at: i64,
}

/// Why a solution was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChallengeError {
    /// Not a challenge this service could have issued.
    Malformed,
    /// Well formed, but the tag is wrong: issued under another key, or
    /// altered (to ask for less work, or to live longer).
    Forged,
    Expired,
    /// The nonce is malformed or its hash has too few leading zero bits.
    Unsolved,
}

impl ChallengeError {
    fn message(self) -> &'static str {
        match self {
            ChallengeError::Malformed | ChallengeError::Forged => {
                "challenge is not one this service issued; get a new one from \
                 GET /v1/abuse/challenge"
            }
            ChallengeError::Expired => {
                "challenge has expired; get a new one from GET /v1/abuse/challenge"
            }
            ChallengeError::Unsolved => {
                "nonce does not solve the challenge: SHA-256 of challenge, ':' and nonce \
                 must start with the challenge's number of zero bits"
            }
        }
    }
}

/// Issues a challenge for `bits` of work, valid until `now_s` plus
/// [`CHALLENGE_TTL_S`], with the random `id` that makes it single use.
pub fn issue(signer: &Signer, bits: u8, now_s: i64, id: [u8; 16]) -> Challenge {
    let expires_at = now_s + CHALLENGE_TTL_S;
    let mut raw = Vec::with_capacity(PAYLOAD_LEN + TAG_LEN);
    raw.push(CHALLENGE_VERSION);
    raw.extend_from_slice(&expires_at.to_be_bytes());
    raw.push(bits);
    raw.extend_from_slice(&id);
    let tag = signer.tag(CHALLENGE_LABEL, &raw);
    raw.extend_from_slice(&tag[..TAG_LEN]);
    Challenge {
        token: b64url_encode(&raw),
        bits,
        expires_at,
    }
}

/// Checks that `nonce` solves `token` at `now_s`, and returns the
/// challenge's ID, which the caller must spend.
pub fn verify(
    signer: &Signer,
    token: &str,
    nonce: &str,
    now_s: i64,
) -> Result<[u8; 16], ChallengeError> {
    let raw = b64url_decode(token).ok_or(ChallengeError::Malformed)?;
    if raw.len() != PAYLOAD_LEN + TAG_LEN || raw[0] != CHALLENGE_VERSION {
        return Err(ChallengeError::Malformed);
    }
    let (payload, tag) = raw.split_at(PAYLOAD_LEN);
    let want = signer.tag(CHALLENGE_LABEL, payload);
    if !bool::from(want[..TAG_LEN].ct_eq(tag)) {
        return Err(ChallengeError::Forged);
    }
    let expires_at = i64::from_be_bytes(payload[1..9].try_into().expect("8 bytes"));
    if now_s >= expires_at {
        return Err(ChallengeError::Expired);
    }
    let bits = payload[9];
    let nonce_ok = !nonce.is_empty()
        && nonce.len() <= MAX_NONCE
        && nonce.bytes().all(|b| b.is_ascii_alphanumeric());
    if !nonce_ok || work(token, nonce) < u32::from(bits) {
        return Err(ChallengeError::Unsolved);
    }
    Ok(payload[10..26].try_into().expect("16 bytes"))
}

/// The leading zero bits of SHA-256(`token` `:` `nonce`).
pub fn work(token: &str, nonce: &str) -> u32 {
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    h.update(b":");
    h.update(nonce.as_bytes());
    leading_zero_bits(&h.finalize())
}

fn leading_zero_bits(bytes: &[u8]) -> u32 {
    let mut n = 0;
    for &b in bytes {
        if b == 0 {
            n += 8;
        } else {
            return n + b.leading_zeros();
        }
    }
    n
}

/// The first decimal nonce that solves `token` for `bits`: what a client
/// does, here for tests and tools.
pub fn solve(token: &str, bits: u8) -> String {
    (0u64..)
        .map(|n| n.to_string())
        .find(|n| work(token, n) >= u32::from(bits))
        .expect("some nonce solves any challenge of at most 64 bits")
}

// ---------------------------------------------------------------------------
// Reporting

/// `GET /v1/abuse/challenge`: a fresh challenge. Public; issuing one
/// costs an HMAC and stores nothing.
pub async fn challenge(State(app): State<Arc<App>>) -> Response {
    let mut id = [0u8; 16];
    secure_random(&mut id);
    let c = issue(&app.signer, app.cfg.abuse.pow_bits, now_ms() / 1000, id);
    app.metrics.abuse_challenges.inc();
    let expires_at = DateTime::<Utc>::from_timestamp(c.expires_at, 0).unwrap_or_default();
    let mut resp = api::json(
        StatusCode::OK,
        &json!({"challenge": c.token, "bits": c.bits, "expires_at": expires_at}),
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    resp
}

/// `POST /v1/abuse/reports` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportRequest {
    /// The short URL, as the reporter saw it.
    pub url: String,
    pub category: AbuseCategory,
    #[serde(default)]
    pub comment: Option<String>,
    /// How to reach the reporter, if they want to be reached.
    #[serde(default)]
    pub contact: Option<String>,
    pub challenge: String,
    pub nonce: String,
}

/// The reporter's address, as [`client_addr`] reads it.
pub struct Reporter(pub IpAddr);

impl FromRequestParts<Arc<App>> for Reporter {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, ApiError> {
        Ok(Reporter(client_addr(app, parts)))
    }
}

/// `POST /v1/abuse/reports`: a report on a short link. Public, behind the
/// proof of work and the per-address limit.
pub async fn report(
    State(app): State<Arc<App>>,
    Reporter(addr): Reporter,
    StrictJson(req): StrictJson<ReportRequest>,
) -> Result<Response, ApiError> {
    check_len("url", &req.url, MAX_URL)?;
    if let Some(c) = &req.comment {
        check_len("comment", c, MAX_COMMENT)?;
    }
    if let Some(c) = &req.contact {
        check_len("contact", c, MAX_CONTACT)?;
        if c.chars().any(char::is_control) {
            return Err(ApiError::invalid("contact must be one line"));
        }
    }
    let challenge =
        verify(&app.signer, &req.challenge, &req.nonce, now_ms() / 1000).map_err(|e| {
            app.metrics.abuse_refused.inc();
            ApiError::new(StatusCode::FORBIDDEN, "challenge_failed", e.message())
        })?;
    if let Err(wait) = app.report_limiter.check(&addr, Instant::now()) {
        app.metrics.abuse_refused.inc();
        return Err(ApiError {
            message: "too many reports from this address; try again later".into(),
            ..ApiError::rate_limited(wait.as_secs().max(1))
        });
    }
    let stored = find_link(&app, &req.url).await?;
    let reporter = reporter_hash(&app.signer, addr);
    let report = NewReport {
        category: req.category,
        url: &req.url,
        comment: req.comment.as_deref().filter(|c| !c.trim().is_empty()),
        contact: req
            .contact
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty()),
        reporter,
        challenge,
    };
    let filed = file_report(&app.db, &stored, &report)
        .await
        .inspect_err(|e| db_error(&app, e))
        .map_err(|e| match e {
            DbError::Conflict => {
                app.metrics.abuse_refused.inc();
                ApiError::new(
                    StatusCode::FORBIDDEN,
                    "challenge_failed",
                    "challenge was already used; get a new one from GET /v1/abuse/challenge",
                )
            }
            e => e.into(),
        })?;
    app.metrics.abuse_reports.inc();
    tracing::info!(
        case = filed.case_id,
        link = stored.id,
        category = req.category.as_str(),
        "abuse report filed"
    );
    // A link a feed now lists, reported: no need to wait for a moderator.
    if filed.open {
        auto_takedown(&app, &stored, filed.case_id, req.category).await;
    }
    Ok(api::json(
        StatusCode::ACCEPTED,
        &json!({"status": "received"}),
    ))
}

fn check_len(field: &str, value: &str, max: usize) -> Result<(), ApiError> {
    if value.chars().count() > max {
        return Err(ApiError::invalid(format!(
            "{field} must be at most {max} characters"
        )));
    }
    Ok(())
}

/// The link a reported or moderated URL names, routed the way a visit is.
async fn find_link(app: &App, raw: &str) -> Result<StoredLink, ApiError> {
    let trimmed = raw.trim();
    let not_ours = || ApiError::not_found_msg("url is not a short link on this service");
    // People paste short links without their scheme; `host:port/code`
    // would otherwise parse with the host as its scheme.
    let parsed = if trimmed.contains("://") {
        Url::parse(trimmed)
    } else {
        Url::parse(&format!("https://{trimmed}"))
    }
    .map_err(|_| ApiError::invalid("url must be a short link on this service"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ApiError::invalid("url must be an http or https URL"));
    }
    let Local::Link(key) = reputation::locate(app, &parsed) else {
        return Err(not_ours());
    };
    app.db
        .link_by_key(&key)
        .await
        .inspect_err(|e| db_error(app, e))?
        .ok_or_else(not_ours)
}

/// A keyed hash of the reporter's address: reports from one address are
/// counted as one reporter, and the address itself is not stored.
pub fn reporter_hash(signer: &Signer, addr: IpAddr) -> [u8; 16] {
    let bytes = match addr {
        IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
        IpAddr::V6(a) => a.octets(),
    };
    signer.tag(REPORTER_LABEL, &bytes)[..16]
        .try_into()
        .expect("16 bytes")
}

/// One report, checked.
pub struct NewReport<'a> {
    pub category: AbuseCategory,
    pub url: &'a str,
    pub comment: Option<&'a str>,
    pub contact: Option<&'a str>,
    pub reporter: [u8; 16],
    pub challenge: [u8; 16],
}

/// Where a report went.
#[derive(Debug, PartialEq, Eq)]
pub struct Filed {
    pub case_id: i64,
    /// The case is open (not the case of a link already taken down).
    pub open: bool,
}

/// Files `report` on `link`: in the case of its takedown when it is down,
/// otherwise in its open case, opened if there is none. The challenge is
/// spent in the same transaction ([`DbError::Conflict`] if it already was).
pub async fn file_report(
    db: &Db,
    link: &StoredLink,
    report: &NewReport<'_>,
) -> Result<Filed, DbError> {
    db.timed(async {
        let mut tx = db.begin().await?;
        let down: Option<i64> = if link.takedown.is_some() {
            sqlx::query_scalar(
                "SELECT id FROM moderation_cases WHERE link_id = $1 AND status = 'taken_down' \
                 ORDER BY id DESC LIMIT 1",
            )
            .bind(link.id)
            .fetch_optional(&mut *tx)
            .await?
        } else {
            None
        };
        let (case_id, open) = match down {
            Some(id) => (id, false),
            None => {
                let id: i64 = sqlx::query_scalar(
                    "INSERT INTO moderation_cases (link_id) VALUES ($1) \
                     ON CONFLICT (link_id) WHERE status = 'open' \
                     DO UPDATE SET reported_at = now() RETURNING id",
                )
                .bind(link.id)
                .fetch_one(&mut *tx)
                .await?;
                (id, true)
            }
        };
        sqlx::query(
            "INSERT INTO abuse_reports (case_id, category, url, comment, contact, reporter, \
                                        challenge) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(case_id)
        .bind(report.category.as_str())
        .bind(report.url)
        .bind(report.comment)
        .bind(report.contact)
        .bind(&report.reporter[..])
        .bind(&report.challenge[..])
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE moderation_cases SET reported_at = now(), \
                 reporters = (SELECT count(DISTINCT reporter) FROM abuse_reports WHERE case_id = $1), \
                 phishing = phishing + ($2 = 'phishing')::int, \
                 malware = malware + ($2 = 'malware')::int, \
                 spam = spam + ($2 = 'spam')::int, \
                 other = other + ($2 = 'other')::int \
             WHERE id = $1",
        )
        .bind(case_id)
        .bind(report.category.as_str())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Filed { case_id, open })
    })
    .await
}

/// Takes `link` down at once if a blocklist feed lists one of its URLs:
/// the link was written before the feed listed it, and now a person
/// reports it too. Failures leave the case open for a moderator.
async fn auto_takedown(app: &App, link: &StoredLink, case_id: i64, category: AbuseCategory) {
    for url in link.web_urls() {
        let hit = match app.reputation.check(&app.db, url).await {
            Ok(Some(hit)) => hit,
            Ok(None) => continue,
            Err(e) => {
                db_error(app, &e);
                return;
            }
        };
        let by = format!("blocklist:{}", hit.feed);
        let note = clip_note(format!(
            "{url} is on the {} blocklist (as {})",
            hit.feed, hit.expression
        ));
        match take_down(&app.db, case_id, category, &by, Some(&note)).await {
            Ok(()) => {
                app.metrics.takedowns.inc();
                app.metrics.takedowns_automatic.inc();
                tracing::info!(case = case_id, link = link.id, feed = %hit.feed,
                    "link taken down: reported and on a blocklist");
            }
            // A moderator decided first.
            Err(DbError::Precondition(_)) => {}
            Err(e) => db_error(app, &e),
        }
        return;
    }
}

/// `note` cut to [`MAX_NOTE`] characters, which is all a case keeps: a
/// note written by the service names URLs and expressions of up to 2 KB
/// each, and one over the limit would fail the decision it explains.
pub(crate) fn clip_note(mut note: String) -> String {
    if let Some((at, _)) = note.char_indices().nth(MAX_NOTE) {
        note.truncate(at);
    }
    note
}

/// Takes link `link_id` down because a blocklist feed lists one of its
/// URLs, or a URL its redirect chains reach, found when stored links are
/// rechecked ([`reputation::Recheck`]): through its open case (opened if it
/// has none), decided by `by` (`blocklist:<feed>`), as a report on it would
/// have been. The reason is the one its reports give most, or `fallback`
/// when it has none. `None` when the link is gone or already down, or a
/// moderator decided the case first.
pub(crate) async fn take_down_listed(
    db: &Db,
    link_id: i64,
    by: &str,
    note: String,
    fallback: AbuseCategory,
) -> Result<Option<i64>, DbError> {
    let row = db
        .timed(
            sqlx::query(
                "INSERT INTO moderation_cases (link_id) \
                 SELECT id FROM links WHERE id = $1 AND takedown_reason IS NULL \
                 ON CONFLICT (link_id) WHERE status = 'open' DO UPDATE SET link_id = EXCLUDED.link_id \
                 RETURNING id, phishing, malware, spam, other",
            )
            .bind(link_id)
            .fetch_optional(db.pool()),
        )
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let case_id: i64 = row.try_get("id").map_err(DbError::from)?;
    let mut counts = [0i32; 4];
    for (n, c) in counts.iter_mut().zip(AbuseCategory::ALL) {
        *n = row.try_get(c.as_str()).map_err(DbError::from)?;
    }
    let reason = leading_category(counts, fallback);
    match take_down(db, case_id, reason, by, Some(&clip_note(note))).await {
        Ok(()) => Ok(Some(case_id)),
        Err(DbError::Precondition(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The category reported most often (`counts` in [`AbuseCategory::ALL`]
/// order, ties to the earlier one), or `fallback` without reports.
fn leading_category(counts: [i32; 4], fallback: AbuseCategory) -> AbuseCategory {
    let (i, n) = counts
        .iter()
        .enumerate()
        .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(&a.0)))
        .unwrap_or((0, &0));
    if *n > 0 {
        AbuseCategory::ALL[i]
    } else {
        fallback
    }
}

fn db_error(app: &App, e: &DbError) {
    if matches!(e, DbError::Unavailable(_) | DbError::Other(_)) {
        app.metrics.db_error(DbOp::Abuse);
    }
}

// ---------------------------------------------------------------------------
// Holding links for review

/// Holds link `link_id` for review because of `flags`, the URLs that looked
/// like a protected brand when it was screened: each URL it was not held
/// for before becomes a signal on its open case, opened if it has none.
/// The link is left as it is. A URL already held, even in a case a
/// moderator has since dismissed, is not held again, so rewriting a link
/// with the same URLs, or re-screening it, opens nothing. Returns the case
/// when a signal was added; `None` when there was none to add or the link
/// is gone or taken down.
pub(crate) async fn hold(db: &Db, link_id: i64, flags: &Flags) -> Result<Option<i64>, DbError> {
    if flags.is_empty() {
        return Ok(None);
    }
    let mut fields = Vec::new();
    let mut urls = Vec::new();
    let mut hops = Vec::new();
    let mut signals = Vec::new();
    let mut brands = Vec::new();
    let mut labels = Vec::new();
    let mut scores = Vec::new();
    for f in flags.iter() {
        fields.push(f.field.as_str());
        urls.push(f.url.as_str());
        hops.push(i16::from(f.hop));
        signals.push(f.finding.signal.as_str());
        brands.push(f.finding.brand.as_deref());
        labels.push(f.finding.label.as_str());
        scores.push(i16::from(f.finding.score));
    }
    db.timed(async {
        let mut tx = db.begin().await?;
        // The case first, as a decision locks it first, then the link.
        let case_id: Option<i64> = sqlx::query_scalar(
            "INSERT INTO moderation_cases (link_id) \
             SELECT id FROM links WHERE id = $1 AND takedown_reason IS NULL \
             ON CONFLICT (link_id) WHERE status = 'open' DO UPDATE SET link_id = EXCLUDED.link_id \
             RETURNING id",
        )
        .bind(link_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(case_id) = case_id else {
            return Ok(None);
        };
        let added = sqlx::query(
            "INSERT INTO moderation_signals \
                    (case_id, link_id, kind, field, url, hop, signal, brand, label, score) \
             SELECT $1, $2, 'lookalike', f, u, h, s, b, l, sc \
               FROM unnest($3::text[], $4::text[], $5::int2[], $6::text[], $7::text[], \
                           $8::text[], $9::int2[]) AS t(f, u, h, s, b, l, sc) \
             ON CONFLICT (link_id, kind, url, signal) DO NOTHING",
        )
        .bind(case_id)
        .bind(link_id)
        .bind(&fields)
        .bind(&urls)
        .bind(&hops)
        .bind(&signals)
        .bind(&brands)
        .bind(&labels)
        .bind(&scores)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if added == 0 {
            // Every URL was held before; a case opened just now goes too.
            tx.rollback().await?;
            return Ok(None);
        }
        sqlx::query(
            "UPDATE moderation_cases SET flagged_at = now(), \
                    signals = (SELECT count(*) FROM moderation_signals WHERE case_id = $1), \
                    score = (SELECT max(score) FROM moderation_signals WHERE case_id = $1) \
              WHERE id = $1",
        )
        .bind(case_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(case_id))
    })
    .await
}

/// Holds each of `links` for review because of `flags` ([`hold`]), once
/// they are written. A hold that fails is counted and logged; the links
/// are written either way.
pub(crate) async fn hold_links(app: &App, links: &[i64], flags: &Flags) {
    if flags.is_empty() {
        return;
    }
    for &link in links {
        match hold(&app.db, link, flags).await {
            Ok(Some(case)) => {
                app.metrics.lookalike_held.inc();
                tracing::info!(
                    case,
                    link,
                    urls = flags.iter().count(),
                    "link held for review: it looks like a protected brand"
                );
            }
            Ok(None) => {}
            Err(e) => {
                db_error(app, &e);
                app.metrics.lookalike_hold_failed.inc();
                tracing::warn!(link, error = %e, "a lookalike link could not be held for review");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Decisions

/// Takes the link of open case `case_id` down for `reason`, as `by`.
/// [`DbError::NotFound`] for no such case, [`DbError::Precondition`] when
/// it is not open.
pub async fn take_down(
    db: &Db,
    case_id: i64,
    reason: AbuseCategory,
    by: &str,
    note: Option<&str>,
) -> Result<(), DbError> {
    decide(db, case_id, Decision::TakeDown(reason), by, note).await
}

/// What a moderator decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    TakeDown(AbuseCategory),
    Dismiss,
    Restore,
}

impl Decision {
    /// The status a case must have for this decision.
    fn required_status(self) -> &'static str {
        match self {
            Decision::TakeDown(_) | Decision::Dismiss => "open",
            Decision::Restore => "taken_down",
        }
    }

    fn new_status(self) -> &'static str {
        match self {
            Decision::TakeDown(_) => "taken_down",
            Decision::Dismiss => "dismissed",
            Decision::Restore => "restored",
        }
    }
}

/// Applies `decision` to case `case_id` in one transaction: the case, the
/// link's takedown, the change notification and KV outbox entry that carry
/// it to every instance and the edge, and the workspace's audit log.
pub async fn decide(
    db: &Db,
    case_id: i64,
    decision: Decision,
    by: &str,
    note: Option<&str>,
) -> Result<(), DbError> {
    db.timed(async {
        let mut tx = db.begin().await?;
        let row = sqlx::query(
            "SELECT c.status, l.id, l.domain_id, l.code, l.workspace_id, l.takedown_reason \
               FROM moderation_cases c JOIN links l ON l.id = c.link_id \
              WHERE c.id = $1 FOR UPDATE OF c, l",
        )
        .bind(case_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(Err(DbError::NotFound));
        };
        let status: String = row.try_get("status")?;
        if status != decision.required_status() {
            return Ok(Err(DbError::Precondition(format!(
                "the case is {status}; only a case that is {} can be {}",
                decision.required_status(),
                decision.new_status()
            ))));
        }
        let link_id: i64 = row.try_get("id")?;
        let domain_id: Option<i64> = row.try_get("domain_id")?;
        let code: String = row.try_get("code")?;
        let workspace_id: i64 = row.try_get("workspace_id")?;
        let current: Option<String> = row.try_get("takedown_reason")?;
        // A link already down through another case stays as it is.
        if matches!(decision, Decision::TakeDown(_)) && current.is_some() {
            return Ok(Err(DbError::Precondition(
                "the link is already taken down".into(),
            )));
        }
        let reason = match decision {
            Decision::TakeDown(r) => Some(r),
            _ => None,
        };
        sqlx::query(
            "UPDATE moderation_cases SET status = $2, decided_at = now(), decided_by = $3, \
                    reason = COALESCE($4, reason), note = $5 WHERE id = $1",
        )
        .bind(case_id)
        .bind(decision.new_status())
        .bind(by)
        .bind(reason.map(AbuseCategory::as_str))
        .bind(note)
        .execute(&mut *tx)
        .await?;
        let action = match decision {
            Decision::TakeDown(r) => {
                sqlx::query(
                    "UPDATE links SET takedown_reason = $2, takedown_at = now() WHERE id = $1",
                )
                .bind(link_id)
                .bind(r.as_str())
                .execute(&mut *tx)
                .await?;
                Some(Action::LinkTakedown)
            }
            Decision::Restore => {
                sqlx::query(
                    "UPDATE links SET takedown_reason = NULL, takedown_at = NULL WHERE id = $1",
                )
                .bind(link_id)
                .execute(&mut *tx)
                .await?;
                Some(Action::LinkRestore)
            }
            Decision::Dismiss => None,
        };
        if let Some(action) = action {
            db.changed(&mut tx, link_id, domain_id, &code).await?;
            let takedown = |r: &str| json!({"takedown": {"reason": r, "case": case_id}});
            let change = Change {
                workspace_id,
                action,
                target: format!("link:{link_id}"),
                before: current.as_deref().map(takedown),
                after: reason.map(|r| takedown(r.as_str())),
            };
            audit::record(&mut tx, &Actor::system(), change).await?;
        }
        tx.commit().await?;
        Ok(Ok(()))
    })
    .await?
}

// ---------------------------------------------------------------------------
// The moderation API

/// A moderator, by the shared `RELINK_MODERATION_TOKEN`. The routes do not
/// exist (404) unless it is set.
pub struct Moderator;

impl FromRequestParts<Arc<App>> for Moderator {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, ApiError> {
        let Some(expected) = &app.cfg.abuse.moderation_token else {
            return Err(ApiError::not_found());
        };
        let given = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or_default();
        // Digests, so the comparison is constant time whatever the lengths.
        let a = Sha256::digest(given.as_bytes());
        let b = Sha256::digest(expected.as_bytes());
        if bool::from(a.as_slice().ct_eq(b.as_slice())) {
            Ok(Moderator)
        } else {
            Err(ApiError::unauthenticated_msg(
                "the moderation token is required: Authorization: Bearer <RELINK_MODERATION_TOKEN>",
            ))
        }
    }
}

/// A case's link, as a moderator sees it.
#[derive(Debug, Serialize)]
pub struct CaseLink {
    pub id: i64,
    pub workspace_id: i64,
    pub code: String,
    pub domain: Option<String>,
    pub short_url: String,
    /// Every web URL the link can send a visitor to.
    pub urls: Vec<String>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub takedown: Option<TakedownView>,
}

/// A takedown, as the API shows it.
#[derive(Clone, Debug, Serialize)]
pub struct TakedownView {
    pub reason: AbuseCategory,
    pub at: DateTime<Utc>,
}

impl TakedownView {
    pub fn of(link: &StoredLink) -> Option<TakedownView> {
        Some(TakedownView {
            reason: link.takedown?.reason,
            at: link.takedown_at?,
        })
    }
}

/// One moderation case.
#[derive(Debug, Serialize)]
pub struct CaseView {
    pub id: i64,
    pub status: String,
    pub link: CaseLink,
    /// Distinct reporters.
    pub reporters: i32,
    /// Reports by category.
    pub reports: Value,
    pub opened_at: DateTime<Utc>,
    pub reported_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decided_by: Option<String>,
    pub reason: Option<AbuseCategory>,
    pub note: Option<String>,
    /// Suspicious URLs the link was held for, and the highest score among
    /// them (`None` without any).
    pub signal_count: i32,
    pub score: Option<u8>,
    pub flagged_at: Option<DateTime<Utc>>,
    /// The [`CASE_SIGNALS`] highest-scoring of them.
    pub signals: Vec<SignalView>,
    /// The newest reports, on `GET /v1/moderation/cases/{id}` only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recent_reports: Option<Vec<ReportView>>,
}

/// One URL a link was held for.
#[derive(Debug, Serialize)]
pub struct SignalView {
    /// `lookalike`.
    pub kind: String,
    /// The field whose URL, or whose redirect chain, it is.
    pub field: String,
    pub url: String,
    /// Hops along the field's chain: 0 for the field's own URL.
    pub hop: u8,
    /// `homograph`, `name`, `typo`, `embedded` or `mixed_script`.
    pub signal: String,
    pub brand: Option<String>,
    pub label: String,
    pub score: u8,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct ReportView {
    pub id: i64,
    pub category: AbuseCategory,
    pub url: String,
    pub comment: Option<String>,
    pub contact: Option<String>,
    pub created_at: DateTime<Utc>,
}

const CASE_COLUMNS: &str = "id, link_id, status, reporters, phishing, malware, spam, other, \
                            opened_at, reported_at, decided_at, decided_by, reason, note, \
                            signals, score, flagged_at";

fn category(raw: Option<String>) -> Result<Option<AbuseCategory>, sqlx::Error> {
    raw.map(|r| {
        AbuseCategory::parse(&r).ok_or_else(|| sqlx::Error::Decode("unknown category".into()))
    })
    .transpose()
}

fn case_view(row: &PgRow, link: &StoredLink, base_url: &str) -> Result<CaseView, sqlx::Error> {
    let short_url = match &link.domain {
        None => format!("{base_url}/{}", link.code),
        Some(host) => {
            let scheme = base_url.split_once("://").map_or("https", |(s, _)| s);
            format!("{scheme}://{host}/{}", link.code)
        }
    };
    let count = |c: &str| row.try_get::<i32, _>(c);
    Ok(CaseView {
        id: row.try_get("id")?,
        status: row.try_get("status")?,
        link: CaseLink {
            id: link.id,
            workspace_id: link.workspace_id,
            code: link.code.clone(),
            domain: link.domain.clone(),
            short_url,
            urls: link.web_urls().into_iter().map(str::to_owned).collect(),
            enabled: link.enabled,
            created_at: link.created_at,
            takedown: TakedownView::of(link),
        },
        reporters: count("reporters")?,
        reports: json!({
            "phishing": count("phishing")?,
            "malware": count("malware")?,
            "spam": count("spam")?,
            "other": count("other")?,
        }),
        opened_at: row.try_get("opened_at")?,
        reported_at: row.try_get("reported_at")?,
        decided_at: row.try_get("decided_at")?,
        decided_by: row.try_get("decided_by")?,
        reason: category(row.try_get("reason")?)?,
        note: row.try_get("note")?,
        signal_count: row.try_get("signals")?,
        score: row
            .try_get::<Option<i16>, _>("score")?
            .map(|s| u8::try_from(s).unwrap_or(u8::MAX)),
        flagged_at: row.try_get("flagged_at")?,
        signals: Vec::new(),
        recent_reports: None,
    })
}

/// Case rows with their links, in the rows' order.
async fn views(db: &Db, rows: &[PgRow]) -> Result<Vec<CaseView>, DbError> {
    let ids: Vec<i64> = rows
        .iter()
        .map(|r| r.try_get("link_id"))
        .collect::<Result<_, _>>()
        .map_err(DbError::from)?;
    let links = db
        .timed(
            sqlx::query(concat!(
                "SELECT ",
                api_columns!(),
                " FROM links WHERE id = ANY($1)"
            ))
            .bind(&ids)
            .fetch_all(db.pool()),
        )
        .await?
        .iter()
        .map(|r| db.row_to_link(r))
        .collect::<Result<Vec<_>, _>>()
        .map_err(DbError::from)?;
    let mut views: Vec<CaseView> = rows
        .iter()
        .zip(&ids)
        .map(|(row, id)| {
            let link = links
                .iter()
                .find(|l| l.id == *id)
                .ok_or_else(|| DbError::Other(format!("link {id} of a case is gone")))?;
            case_view(row, link, db.base_url()).map_err(DbError::from)
        })
        .collect::<Result<_, DbError>>()?;
    let held: Vec<i64> = views
        .iter()
        .filter(|v| v.signal_count > 0)
        .map(|v| v.id)
        .collect();
    if held.is_empty() {
        return Ok(views);
    }
    let signals = db
        .timed(
            sqlx::query(
                "SELECT s.* FROM unnest($1::bigint[]) AS c(id) CROSS JOIN LATERAL \
                   (SELECT case_id, kind, field, url, hop, signal, brand, label, score, created_at \
                      FROM moderation_signals WHERE case_id = c.id \
                     ORDER BY score DESC, id LIMIT $2) AS s",
            )
            .bind(&held)
            .bind(CASE_SIGNALS)
            .fetch_all(db.pool()),
        )
        .await?;
    for r in &signals {
        let (case_id, signal) = signal_view(r).map_err(DbError::from)?;
        if let Some(v) = views.iter_mut().find(|v| v.id == case_id) {
            v.signals.push(signal);
        }
    }
    Ok(views)
}

/// One row of `moderation_signals`, with its case.
fn signal_view(r: &PgRow) -> Result<(i64, SignalView), sqlx::Error> {
    let small = |c: &str| -> Result<u8, sqlx::Error> {
        let v: i16 = r.try_get(c)?;
        u8::try_from(v).map_err(|_| sqlx::Error::Decode(format!("{c} out of range").into()))
    };
    Ok((
        r.try_get("case_id")?,
        SignalView {
            kind: r.try_get("kind")?,
            field: r.try_get("field")?,
            url: r.try_get("url")?,
            hop: small("hop")?,
            signal: r.try_get("signal")?,
            brand: r.try_get("brand")?,
            label: r.try_get("label")?,
            score: small("score")?,
            created_at: r.try_get("created_at")?,
        },
    ))
}

/// `GET /v1/moderation/cases` query.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseQuery {
    /// `open` (the default), `taken_down`, `dismissed` or `restored`.
    pub status: Option<String>,
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

const STATUSES: [&str; 4] = ["open", "taken_down", "dismissed", "restored"];

/// `GET /v1/moderation/cases`: the queue, oldest case first.
pub async fn list_cases(
    State(app): State<Arc<App>>,
    _: Moderator,
    StrictQuery(q): StrictQuery<CaseQuery>,
) -> Result<Response, ApiError> {
    let status = q.status.as_deref().unwrap_or("open");
    if !STATUSES.contains(&status) {
        return Err(ApiError::invalid(
            "status must be open, taken_down, dismissed or restored",
        ));
    }
    let limit = q.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(ApiError::invalid("limit must be 1 to 100"));
    }
    let after = match q.cursor.as_deref() {
        None => 0,
        Some(c) => decode_cursor(c).ok_or_else(|| ApiError::invalid("cursor is malformed"))?,
    };
    let rows = app
        .db
        .timed(
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT {CASE_COLUMNS} FROM moderation_cases \
                  WHERE status = $1 AND id > $2 ORDER BY id LIMIT $3"
            )))
            .bind(status)
            .bind(after)
            .bind(i64::from(limit) + 1)
            .fetch_all(app.db.pool()),
        )
        .await
        .inspect_err(|e| db_error(&app, e))?;
    let more = rows.len() > limit as usize;
    let rows = &rows[..rows.len().min(limit as usize)];
    let cases = views(&app.db, rows)
        .await
        .inspect_err(|e| db_error(&app, e))?;
    let next_cursor = more.then(|| encode_cursor(cases.last().map_or(0, |c| c.id)));
    Ok(api::json(
        StatusCode::OK,
        &json!({"cases": cases, "next_cursor": next_cursor}),
    ))
}

/// One case with its newest reports.
async fn read_case(db: &Db, id: i64) -> Result<CaseView, DbError> {
    let row = db
        .timed(
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT {CASE_COLUMNS} FROM moderation_cases WHERE id = $1"
            )))
            .bind(id)
            .fetch_optional(db.pool()),
        )
        .await?
        .ok_or(DbError::NotFound)?;
    let mut view = views(db, std::slice::from_ref(&row))
        .await?
        .pop()
        .expect("one row, one view");
    let reports = db
        .timed(
            sqlx::query(
                "SELECT id, category, url, comment, contact, created_at FROM abuse_reports \
                  WHERE case_id = $1 ORDER BY id DESC LIMIT $2",
            )
            .bind(id)
            .bind(CASE_REPORTS)
            .fetch_all(db.pool()),
        )
        .await?;
    view.recent_reports = Some(
        reports
            .iter()
            .map(|r| {
                Ok(ReportView {
                    id: r.try_get("id")?,
                    category: category(r.try_get("category")?)?.unwrap_or(AbuseCategory::Other),
                    url: r.try_get("url")?,
                    comment: r.try_get("comment")?,
                    contact: r.try_get("contact")?,
                    created_at: r.try_get("created_at")?,
                })
            })
            .collect::<Result<_, sqlx::Error>>()
            .map_err(DbError::from)?,
    );
    Ok(view)
}

fn case_not_found(e: DbError) -> ApiError {
    match e {
        DbError::NotFound => ApiError::not_found_msg("no such case"),
        e => e.into(),
    }
}

/// `GET /v1/moderation/cases/{id}`.
pub async fn get_case(
    State(app): State<Arc<App>>,
    _: Moderator,
    Path(id): Path<i64>,
) -> Result<Response, ApiError> {
    let view = read_case(&app.db, id)
        .await
        .inspect_err(|e| db_error(&app, e))
        .map_err(case_not_found)?;
    Ok(api::json(StatusCode::OK, &view))
}

/// The body of a decision.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionRequest {
    /// Required to take a link down; not taken otherwise.
    #[serde(default)]
    pub reason: Option<AbuseCategory>,
    /// Who decided, for the record.
    pub moderator: String,
    #[serde(default)]
    pub note: Option<String>,
}

impl DecisionRequest {
    fn checked(&self) -> Result<(&str, Option<&str>), ApiError> {
        let moderator = self.moderator.trim();
        if moderator.is_empty()
            || moderator.chars().count() > MAX_MODERATOR
            || moderator.chars().any(char::is_control)
        {
            return Err(ApiError::invalid(format!(
                "moderator must be 1 to {MAX_MODERATOR} characters on one line"
            )));
        }
        // Names that read like the automatic decisions are theirs alone.
        if moderator.starts_with("blocklist:") {
            return Err(ApiError::invalid(
                "moderator must not start with blocklist:",
            ));
        }
        let note = self.note.as_deref().filter(|n| !n.trim().is_empty());
        if let Some(n) = note {
            check_len("note", n, MAX_NOTE)?;
        }
        Ok((moderator, note))
    }
}

async fn apply(
    app: &App,
    id: i64,
    req: &DecisionRequest,
    decision: impl FnOnce(Option<AbuseCategory>) -> Result<Decision, ApiError>,
) -> Result<Response, ApiError> {
    let (moderator, note) = req.checked()?;
    let decision = decision(req.reason)?;
    decide(&app.db, id, decision, moderator, note)
        .await
        .inspect_err(|e| db_error(app, e))
        .map_err(case_not_found)?;
    match decision {
        Decision::TakeDown(_) => app.metrics.takedowns.inc(),
        Decision::Restore => app.metrics.takedowns_lifted.inc(),
        Decision::Dismiss => {}
    }
    tracing::info!(
        case = id,
        moderator,
        decision = decision.new_status(),
        "moderation decision"
    );
    let view = read_case(&app.db, id)
        .await
        .inspect_err(|e| db_error(app, e))
        .map_err(case_not_found)?;
    Ok(api::json(StatusCode::OK, &view))
}

fn needs_reason(reason: Option<AbuseCategory>) -> Result<Decision, ApiError> {
    reason
        .map(Decision::TakeDown)
        .ok_or_else(|| ApiError::invalid("reason is required: phishing, malware, spam or other"))
}

fn no_reason(d: Decision) -> impl FnOnce(Option<AbuseCategory>) -> Result<Decision, ApiError> {
    move |reason| match reason {
        Some(_) => Err(ApiError::invalid("reason is only taken by a takedown")),
        None => Ok(d),
    }
}

/// `POST /v1/moderation/cases/{id}/takedown`.
pub async fn takedown_case(
    State(app): State<Arc<App>>,
    _: Moderator,
    Path(id): Path<i64>,
    StrictJson(req): StrictJson<DecisionRequest>,
) -> Result<Response, ApiError> {
    apply(&app, id, &req, needs_reason).await
}

/// `POST /v1/moderation/cases/{id}/dismiss`.
pub async fn dismiss_case(
    State(app): State<Arc<App>>,
    _: Moderator,
    Path(id): Path<i64>,
    StrictJson(req): StrictJson<DecisionRequest>,
) -> Result<Response, ApiError> {
    apply(&app, id, &req, no_reason(Decision::Dismiss)).await
}

/// `POST /v1/moderation/cases/{id}/restore`.
pub async fn restore_case(
    State(app): State<Arc<App>>,
    _: Moderator,
    Path(id): Path<i64>,
    StrictJson(req): StrictJson<DecisionRequest>,
) -> Result<Response, ApiError> {
    apply(&app, id, &req, no_reason(Decision::Restore)).await
}

/// `POST /v1/moderation/takedowns` body: a link a moderator found without
/// a report.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TakedownRequest {
    pub url: String,
    pub reason: AbuseCategory,
    pub moderator: String,
    #[serde(default)]
    pub note: Option<String>,
}

/// `POST /v1/moderation/takedowns`: takes the link at `url` down, through
/// its open case (opened if it has none).
pub async fn takedown_url(
    State(app): State<Arc<App>>,
    _: Moderator,
    StrictJson(req): StrictJson<TakedownRequest>,
) -> Result<Response, ApiError> {
    check_len("url", &req.url, MAX_URL)?;
    let decision = DecisionRequest {
        reason: Some(req.reason),
        moderator: req.moderator,
        note: req.note,
    };
    decision.checked()?;
    let link = find_link(&app, &req.url).await?;
    if link.takedown.is_some() {
        return Err(ApiError::failed_precondition(
            "the link is already taken down",
        ));
    }
    let id = open_case(&app.db, link.id)
        .await
        .inspect_err(|e| db_error(&app, e))?;
    apply(&app, id, &decision, needs_reason).await
}

/// The open case of link `link_id`, opened if it has none.
async fn open_case(db: &Db, link_id: i64) -> Result<i64, DbError> {
    db.timed(
        sqlx::query_scalar(
            "INSERT INTO moderation_cases (link_id) VALUES ($1) \
             ON CONFLICT (link_id) WHERE status = 'open' DO UPDATE SET link_id = EXCLUDED.link_id \
             RETURNING id",
        )
        .bind(link_id)
        .fetch_one(db.pool()),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer() -> Signer {
        Signer::new([7; 32])
    }

    #[test]
    fn a_recheck_takedown_gives_the_reason_reported_most() {
        let f = AbuseCategory::Other;
        assert_eq!(leading_category([0, 0, 0, 0], f), AbuseCategory::Other);
        assert_eq!(
            leading_category([0, 0, 0, 0], AbuseCategory::Phishing),
            AbuseCategory::Phishing
        );
        assert_eq!(leading_category([1, 3, 0, 0], f), AbuseCategory::Malware);
        assert_eq!(leading_category([0, 0, 2, 1], f), AbuseCategory::Spam);
        // Ties go to the earlier, more harmful category.
        assert_eq!(leading_category([2, 2, 2, 2], f), AbuseCategory::Phishing);
        assert_eq!(leading_category([0, 1, 0, 1], f), AbuseCategory::Malware);
    }

    #[test]
    fn service_notes_are_clipped_to_what_a_case_keeps() {
        assert_eq!(clip_note("short".into()), "short");
        let exact = "a".repeat(MAX_NOTE);
        assert_eq!(clip_note(exact.clone()), exact);
        // Characters, not bytes, as the column counts them.
        let long = "é".repeat(MAX_NOTE + 5);
        let clipped = clip_note(long);
        assert_eq!(clipped.chars().count(), MAX_NOTE);
        assert!(clipped.chars().all(|c| c == 'é'));
    }

    #[test]
    fn leading_zero_bits_count_across_bytes() {
        assert_eq!(leading_zero_bits(&[0x80]), 0);
        assert_eq!(leading_zero_bits(&[0x01]), 7);
        assert_eq!(leading_zero_bits(&[0, 0x40, 0xff]), 9);
        assert_eq!(leading_zero_bits(&[0, 0, 0]), 24);
        assert_eq!(leading_zero_bits(&[]), 0);
    }

    #[test]
    fn a_solved_challenge_verifies_once_its_work_is_done() {
        let s = signer();
        let c = issue(&s, 12, 1_000, [9; 16]);
        assert_eq!(c.token.len(), 56);
        assert_eq!((c.bits, c.expires_at), (12, 1_600));
        let nonce = solve(&c.token, c.bits);
        assert!(work(&c.token, &nonce) >= 12);
        assert_eq!(verify(&s, &c.token, &nonce, 1_000), Ok([9; 16]));
        assert_eq!(verify(&s, &c.token, &nonce, 1_599), Ok([9; 16]));
        assert_eq!(
            verify(&s, &c.token, &nonce, 1_600),
            Err(ChallengeError::Expired)
        );
        // A nonce that does not do the work, and malformed nonces.
        let lazy = (0u64..)
            .map(|n| n.to_string())
            .find(|n| work(&c.token, n) < 12)
            .unwrap();
        for bad in [lazy.as_str(), "", "a-b", &"1".repeat(MAX_NONCE + 1), "é"] {
            assert_eq!(
                verify(&s, &c.token, bad, 1_000),
                Err(ChallengeError::Unsolved),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn challenges_cannot_be_forged_or_altered() {
        let s = signer();
        let c = issue(&s, 20, 1_000, [1; 16]);
        // Another key.
        let other = issue(&Signer::new([8; 32]), 20, 1_000, [1; 16]);
        assert_eq!(
            verify(&s, &other.token, "0", 1_000),
            Err(ChallengeError::Forged)
        );
        // Asking for no work, or a later expiry, breaks the tag.
        let mut raw = b64url_decode(&c.token).unwrap();
        raw[9] = 0;
        assert_eq!(
            verify(&s, &b64url_encode(&raw), "0", 1_000),
            Err(ChallengeError::Forged)
        );
        let mut raw = b64url_decode(&c.token).unwrap();
        raw[1..9].copy_from_slice(&i64::MAX.to_be_bytes());
        assert_eq!(
            verify(&s, &b64url_encode(&raw), "0", 1_000),
            Err(ChallengeError::Forged)
        );
        // Not a challenge at all.
        let mut wrong_version = b64url_decode(&c.token).unwrap();
        wrong_version[0] = 2;
        for bad in [
            String::new(),
            "!!!".into(),
            b64url_encode(&[0; 41]),
            b64url_encode(&wrong_version),
            c.token[..55].to_owned(),
        ] {
            assert_eq!(
                verify(&s, &bad, "0", 1_000),
                Err(ChallengeError::Malformed),
                "{bad:?}"
            );
        }
        // Every refusal tells the client what to do next.
        for e in [
            ChallengeError::Malformed,
            ChallengeError::Forged,
            ChallengeError::Expired,
            ChallengeError::Unsolved,
        ] {
            assert!(e.message().contains("challenge"));
        }
    }

    #[test]
    fn zero_bits_need_any_wellformed_nonce() {
        let s = signer();
        let c = issue(&s, 0, 0, [2; 16]);
        assert_eq!(solve(&c.token, 0), "0");
        assert_eq!(verify(&s, &c.token, "anything1", 5), Ok([2; 16]));
    }

    #[test]
    fn reporters_are_told_apart_without_their_addresses() {
        let s = signer();
        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
        let other: IpAddr = "203.0.113.8".parse().unwrap();
        assert_eq!(reporter_hash(&s, v4), reporter_hash(&s, mapped));
        assert_ne!(reporter_hash(&s, v4), reporter_hash(&s, other));
        assert_ne!(
            reporter_hash(&s, v4),
            reporter_hash(&Signer::new([8; 32]), v4)
        );
    }

    #[test]
    fn decisions_move_cases_between_statuses() {
        assert_eq!(
            Decision::TakeDown(AbuseCategory::Spam).required_status(),
            "open"
        );
        assert_eq!(Decision::Dismiss.new_status(), "dismissed");
        assert_eq!(Decision::Restore.required_status(), "taken_down");
        assert_eq!(Decision::Restore.new_status(), "restored");
        assert!(needs_reason(None).is_err());
        assert_eq!(
            needs_reason(Some(AbuseCategory::Malware)).unwrap(),
            Decision::TakeDown(AbuseCategory::Malware)
        );
        assert!(no_reason(Decision::Dismiss)(Some(AbuseCategory::Spam)).is_err());
        assert_eq!(
            no_reason(Decision::Restore)(None).unwrap(),
            Decision::Restore
        );
    }

    #[test]
    fn decision_requests_are_checked() {
        let req = |moderator: &str, note: Option<&str>| DecisionRequest {
            reason: None,
            moderator: moderator.into(),
            note: note.map(Into::into),
        };
        assert_eq!(req(" ana ", None).checked().unwrap(), ("ana", None));
        assert_eq!(req("ana", Some("  ")).checked().unwrap(), ("ana", None));
        assert_eq!(
            req("ana", Some("seen it")).checked().unwrap(),
            ("ana", Some("seen it"))
        );
        for bad in [
            "",
            "  ",
            "a\nb",
            "blocklist:urlhaus",
            &"m".repeat(MAX_MODERATOR + 1),
        ] {
            assert!(req(bad, None).checked().is_err(), "{bad:?}");
        }
        assert!(
            req("ana", Some(&"n".repeat(MAX_NOTE + 1)))
                .checked()
                .is_err()
        );
        let cfg = AbuseConfig::default();
        let rate = cfg.report_rate();
        assert!((rate.per_second - 30.0 / 3600.0).abs() < 1e-12);
        assert_eq!(rate.burst, 10.0);
        let printed = format!(
            "{:?}",
            AbuseConfig {
                moderation_token: Some("secret".into()),
                ..cfg
            }
        );
        assert!(printed.contains("<redacted>") && !printed.contains("secret"));
    }
}
