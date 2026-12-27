//! API v2 (docs/DESIGN.md, "API v2"): the management API under `/v2/`,
//! with idempotency keys, ETags and `If-Match`; and the deprecation of v1.
//!
//! v2 has the same resources, bodies and errors as v1, served by the same
//! handlers: [`layer`] rewrites `/v2/...` to `/v1/...` before routing (the
//! edge's routes stay v1 only), points `Location` headers back at `/v2/`,
//! and adds two things v1 does not have.
//!
//! - **Idempotency keys.** A write (any method but GET, HEAD and OPTIONS)
//!   may carry `Idempotency-Key`: 1 to 255 visible ASCII characters. The
//!   first request with a key claims it in the `idempotency_keys` table
//!   (migration 0035) before it runs, and stores its answer once it has
//!   one. A retry of the same request (same method, path, query,
//!   `If-Match` and body) with the same key gets the stored answer again,
//!   marked `Idempotent-Replayed: true`, without running; a different
//!   request with the key is refused (422 `idempotency_key_reused`), and
//!   one that arrives while the first is still running gets 409
//!   `idempotency_in_progress` with `Retry-After`. Keys belong to their
//!   caller (an API key or a session) in one workspace, and last
//!   [`KEY_TTL_HOURS`] hours. Answers that a retry may change are not
//!   stored, and release the key: server errors (5xx), 401, 408 and 429.
//!   A claim whose request never finished (the process died) is taken
//!   over after [`RUNNING_TTL_SECS`] seconds.
//! - **`If-Match` is checked.** On `PATCH` and `DELETE` of a link, domain,
//!   template or webhook, `If-Match` names the ETags the change was made
//!   against (or `*`); the store compares it with the row it has locked,
//!   in the transaction that makes the change, so no other write can come
//!   between the check and the change. A mismatch is 412
//!   `precondition_failed` and changes nothing. Elsewhere v2 refuses
//!   `If-Match` rather than ignore it.
//!
//! Every response that returns one of those four resources carries its
//! `ETag` (on v1 too: they are the same handlers), and a `GET` with a
//! matching `If-None-Match` is answered 304. A link's ETag is its version
//! (and creation time, so a link deleted and made again with the same
//! code does not match); a domain's, template's or webhook's is the time
//! of its last change. v1 also honours `If-Match` on those routes, and
//! ignores it elsewhere as it always did.
//!
//! Every v1 management answer carries `Deprecation` (RFC 9745), `Sunset`
//! (RFC 8594) and a `Link` to its v2 successor. The edge's routes, the
//! sign-in redirects and invitation links (which are in emails already
//! sent) are not deprecated.

use std::cell::RefCell;
use std::sync::Arc;

use axum::body::{Body, Bytes, HttpBody, to_bytes};
use axum::extract::{FromRequestParts, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::api::{ApiError, ErrorInfo, MAX_BODY, PreAuthed};
use crate::audit::Actor;
use crate::server::App;
use crate::store::{Db, DbError};
use crate::tenant::{Tenant, Workspace};

/// When v1 was deprecated, as seconds since the epoch: 2027-01-04, the
/// day v2 shipped.
pub const V1_DEPRECATED_AT: i64 = 1_799_020_800;
/// When v1 may stop answering (RFC 8594 `Sunset`, an HTTP-date): six
/// months after v2 shipped.
pub const V1_SUNSET: &str = "Mon, 05 Jul 2027 00:00:00 GMT";

/// Request header with a write's idempotency key.
pub const IDEMPOTENCY_KEY: &str = "idempotency-key";
/// Response header on a stored answer given again.
pub const REPLAYED: &str = "idempotent-replayed";
/// How long a key is remembered.
pub const KEY_TTL_HOURS: i64 = 24;
/// How long a claim may stay unanswered before another request with the
/// key may take it over: longer than any request is allowed to run.
pub const RUNNING_TTL_SECS: i64 = 300;
/// Largest answer stored for replay; a larger one releases the key.
pub const MAX_STORED_BODY: usize = 1024 * 1024;
/// Longest idempotency key.
pub const MAX_KEY_LEN: usize = 255;
/// Rows the maintenance loop deletes per round.
pub const PURGE_BATCH: i64 = 10_000;

/// Response headers kept with a stored answer.
const STORED_HEADERS: [HeaderName; 3] = [header::CONTENT_TYPE, header::LOCATION, header::ETAG];

/// Which API version a request came in on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    V1,
    V2,
}

/// The `If-Match` of the request being handled, if it names a resource
/// that checks one. Taken by the first check, so the writes a change
/// causes after it (holding a link for review, say) are not held to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IfMatch {
    /// `*`: any current version.
    Any,
    /// The entity tags listed, quotes included. Weak ones are kept but
    /// never match: `If-Match` uses the strong comparison.
    Tags(Vec<String>),
}

impl IfMatch {
    /// Parses an `If-Match` or `If-None-Match` value (RFC 9110, 13.1.1).
    pub fn parse(raw: &str) -> Option<IfMatch> {
        let raw = raw.trim();
        if raw == "*" {
            return Some(IfMatch::Any);
        }
        let mut tags = Vec::new();
        for part in raw.split(',') {
            let tag = part.trim();
            let opaque = tag.strip_prefix("W/").unwrap_or(tag);
            let ok = opaque.len() >= 2
                && opaque.starts_with('"')
                && opaque.ends_with('"')
                && opaque[1..opaque.len() - 1]
                    .bytes()
                    .all(|b| b == 0x21 || (0x23..=0x7e).contains(&b) || b >= 0x80);
            if !ok {
                return None;
            }
            tags.push(tag.to_owned());
        }
        (!tags.is_empty()).then_some(IfMatch::Tags(tags))
    }

    /// Strong comparison, for `If-Match`.
    pub fn matches(&self, etag: &str) -> bool {
        match self {
            IfMatch::Any => true,
            IfMatch::Tags(tags) => tags.iter().any(|t| t == etag),
        }
    }

    /// Weak comparison, for `If-None-Match`.
    pub fn matches_weak(&self, etag: &str) -> bool {
        let strip = |t: &str| t.strip_prefix("W/").unwrap_or(t).to_owned();
        match self {
            IfMatch::Any => true,
            IfMatch::Tags(tags) => tags.iter().any(|t| strip(t) == strip(etag)),
        }
    }
}

tokio::task_local! {
    static IF_MATCH: RefCell<Option<IfMatch>>;
}

/// Checks the request's `If-Match`, if it has one that has not been
/// checked yet, against `etag`: the ETag of the row the caller holds
/// locked. A mismatch is [`DbError::Stale`]. Outside a request, or for
/// a request without one, there is nothing to check.
pub fn check_if_match(etag: impl FnOnce() -> String) -> Result<(), DbError> {
    let Ok(Some(want)) = IF_MATCH.try_with(|c| c.borrow_mut().take()) else {
        return Ok(());
    };
    let etag = etag();
    if want.matches(&etag) {
        Ok(())
    } else {
        Err(DbError::Stale(format!(
            "the resource changed: its ETag is now {etag}, not what If-Match names; \
             read it again and make the change against its new ETag"
        )))
    }
}

/// A link's ETag: its creation time (so a link deleted and made again
/// with the same code does not match) and its version.
pub fn link_etag(created_at: DateTime<Utc>, version: i32) -> String {
    format!("\"{:x}.{version}\"", created_at.timestamp_micros())
}

/// The ETag of a resource that changes its `updated_at` with every write.
pub fn stamp_etag(updated_at: DateTime<Utc>) -> String {
    format!("\"{:x}\"", updated_at.timestamp_micros())
}

/// Adds `etag` to `resp`.
pub fn with_etag(mut resp: Response, etag: &str) -> Response {
    if let Ok(v) = HeaderValue::from_str(etag) {
        resp.headers_mut().insert(header::ETAG, v);
    }
    resp
}

/// Whether `path` (under `/v1/`) is one of the four resources whose
/// `PATCH` and `DELETE` check `If-Match`.
fn conditional_resource(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/v1/") else {
        return false;
    };
    let mut parts = rest.split('/');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some("links" | "domains" | "templates" | "webhooks"), Some(id), None) if !id.is_empty()
    )
}

/// Whether a v1 path is deprecated: everything but the edge's routes,
/// the sign-in redirects and invitation links.
fn deprecated(path: &str) -> bool {
    path.starts_with("/v1/")
        && !["/v1/edge/", "/v1/auth/", "/v1/invites/"]
            .iter()
            .any(|p| path.starts_with(p))
}

/// The middleware in front of the router (see the module docs).
pub async fn layer(State(app): State<Arc<App>>, mut req: Request, next: Next) -> Response {
    let path = req.uri().path();
    if let Some(rest) = path.strip_prefix("/v2/") {
        if rest == "edge" || rest.starts_with("edge/") {
            return ApiError::not_found().into_response();
        }
        let rewritten = match req.uri().query() {
            Some(q) => format!("/v1/{rest}?{q}"),
            None => format!("/v1/{rest}"),
        };
        match rewritten.parse::<Uri>() {
            Ok(uri) => *req.uri_mut() = uri,
            Err(_) => return ApiError::not_found().into_response(),
        }
        let mut resp = v2(&app, req, next).await;
        relocate(resp.headers_mut());
        resp
    } else if path == "/v2" {
        ApiError::not_found().into_response()
    } else if deprecated(path) {
        let successor = format!("</v2/{}>; rel=\"successor-version\"", &path[4..]);
        let mut resp = conditional(Version::V1, req, next).await;
        let h = resp.headers_mut();
        h.insert(
            "deprecation",
            HeaderValue::from_str(&format!("@{V1_DEPRECATED_AT}")).expect("ASCII"),
        );
        h.insert("sunset", HeaderValue::from_static(V1_SUNSET));
        if let Ok(v) = HeaderValue::from_str(&successor) {
            h.append(header::LINK, v);
        }
        resp
    } else {
        next.run(req).await
    }
}

/// Points a `Location` under `/v1/` at `/v2/`.
fn relocate(headers: &mut HeaderMap) {
    let Some(loc) = headers.get(header::LOCATION).and_then(|v| v.to_str().ok()) else {
        return;
    };
    if let Some(rest) = loc.strip_prefix("/v1/")
        && let Ok(v) = HeaderValue::from_str(&format!("/v2/{rest}"))
    {
        headers.insert(header::LOCATION, v);
    }
}

/// Runs a request with its `If-Match` in scope for the store, and answers
/// a `GET` whose `If-None-Match` matches with 304.
async fn conditional(version: Version, req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let headers = req.headers();
    let if_match = match headers.get(header::IF_MATCH) {
        None => None,
        Some(v) => match v.to_str().ok().and_then(IfMatch::parse) {
            Some(m) => Some(m),
            None => {
                return ApiError::invalid(
                    "If-Match must be * or a list of quoted entity tags, as ETag gives them",
                )
                .into_response();
            }
        },
    };
    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .and_then(IfMatch::parse);
    let supported =
        matches!(method, Method::PATCH | Method::DELETE) && conditional_resource(req.uri().path());
    let if_match = match if_match {
        Some(_) if !supported && version == Version::V2 => {
            return ApiError::invalid(
                "If-Match is checked on PATCH and DELETE of a link, domain, template or \
                 webhook, and nowhere else",
            )
            .into_response();
        }
        m if supported => m,
        _ => None,
    };
    let resp = IF_MATCH.scope(RefCell::new(if_match), next.run(req)).await;
    match (method, if_none_match) {
        (Method::GET | Method::HEAD, Some(inm)) if resp.status() == StatusCode::OK => {
            let etag = resp.headers().get(header::ETAG).cloned();
            match etag {
                Some(etag) if etag.to_str().is_ok_and(|e| inm.matches_weak(e)) => {
                    let mut not_modified = StatusCode::NOT_MODIFIED.into_response();
                    not_modified.headers_mut().insert(header::ETAG, etag);
                    not_modified
                }
                _ => resp,
            }
        }
        _ => resp,
    }
}

/// A v2 request, after the rewrite: idempotency, then [`conditional`].
async fn v2(app: &Arc<App>, req: Request, next: Next) -> Response {
    let Some(key) = req.headers().get(IDEMPOTENCY_KEY).cloned() else {
        return conditional(Version::V2, req, next).await;
    };
    if req.method().is_safe() {
        return ApiError::invalid(
            "Idempotency-Key is for writes; GET, HEAD and OPTIONS repeat safely",
        )
        .into_response();
    }
    let key = match key.to_str() {
        Ok(k) if valid_key(k) => k.to_owned(),
        _ => {
            return ApiError::invalid(format!(
                "Idempotency-Key must be 1 to {MAX_KEY_LEN} visible ASCII characters"
            ))
            .into_response();
        }
    };
    if req.uri().path() == "/v1/jobs/import" {
        // Uploads are streamed and may be far larger than an answer worth
        // keeping a copy of the request for; an import is a job, which the
        // caller can look for before starting another.
        return ApiError::invalid(
            "imports do not take an Idempotency-Key; list /v2/jobs to see whether one started",
        )
        .into_response();
    }
    let (mut parts, body) = req.into_parts();
    // The caller, once: the handler's own extractor finds it in the
    // request rather than authenticating (and counting) it again.
    let ws = match Workspace::from_request_parts(&mut parts, app).await {
        Ok(ws) => ws,
        Err(e) => return e.into_response(),
    };
    parts.extensions.insert(PreAuthed(ws.principal.clone()));
    let body = match to_bytes(body, MAX_BODY).await {
        Ok(b) => b,
        Err(_) => return ApiError::too_large().into_response(),
    };
    let claim = Claim {
        workspace_id: ws.id,
        caller: Actor::from(&ws.principal).via.to_string(),
        key,
        fingerprint: fingerprint(&parts.method, &parts.uri, &parts.headers, &body),
    };
    let tenant = Tenant::new(&app.db, ws.id);
    match claim.claim(&tenant).await {
        Err(e) => return ApiError::from(e).into_response(),
        Ok(Claimed::Replay(stored)) => {
            app.metrics.idempotent_replays.inc();
            return stored.into_response();
        }
        Ok(Claimed::Reused) => {
            return ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "idempotency_key_reused",
                "this Idempotency-Key was used for a different request; use a new key for each \
                 change",
            )
            .into_response();
        }
        Ok(Claimed::Running) => {
            return ApiError {
                retry_after: Some(1),
                ..ApiError::new(
                    StatusCode::CONFLICT,
                    "idempotency_in_progress",
                    "a request with this Idempotency-Key is still running; retry for its answer",
                )
            }
            .into_response();
        }
        Ok(Claimed::Mine) => {}
    }
    let mut guard = Release {
        db: app.db.clone(),
        claim: Some(claim),
    };
    let req = Request::from_parts(parts, Body::from(body));
    let mut resp = conditional(Version::V2, req, next).await;
    relocate(resp.headers_mut());
    let claim = guard.claim.take().expect("claimed above");
    if !storable(resp.status()) {
        claim.release(&tenant).await;
        return resp;
    }
    // Answers are JSON made in memory, of a known size; anything else, or
    // anything larger than is worth keeping, is passed on as it is and
    // releases the key, so a retry runs again.
    let small = HttpBody::size_hint(resp.body())
        .upper()
        .is_some_and(|n| n <= MAX_STORED_BODY as u64);
    if !small {
        claim.release(&tenant).await;
        return resp;
    }
    let (head, body) = resp.into_parts();
    let body = match to_bytes(body, MAX_STORED_BODY).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "answer body failed for an idempotency key");
            claim.release(&tenant).await;
            return ApiError::internal().into_response();
        }
    };
    let stored = Stored::new(head.status, &head.headers, head.extensions.get(), body);
    if let Err(e) = claim.store(&tenant, &stored).await {
        // The change was made: answer it. A retry will find the key
        // running until RUNNING_TTL_SECS passes, then run again.
        tracing::warn!(error = %e, "could not store the answer for an idempotency key");
    }
    Response::from_parts(head, Body::from(stored.body))
}

/// Whether an answer is kept for replay (see the module docs).
fn storable(status: StatusCode) -> bool {
    !(status.is_server_error()
        || status == StatusCode::UNAUTHORIZED
        || status == StatusCode::REQUEST_TIMEOUT
        || status == StatusCode::TOO_MANY_REQUESTS)
}

/// Whether an idempotency key is well formed.
pub fn valid_key(k: &str) -> bool {
    (1..=MAX_KEY_LEN).contains(&k.len()) && k.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// SHA-256 of what makes two requests the same request.
fn fingerprint(method: &Method, uri: &Uri, headers: &HeaderMap, body: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in [
        method.as_str().as_bytes(),
        uri.path().as_bytes(),
        uri.query().unwrap_or("").as_bytes(),
        headers
            .get(header::IF_MATCH)
            .map_or(&b""[..], HeaderValue::as_bytes),
    ] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.update(body);
    h.finalize().into()
}

/// A key's row: fingerprint, and the stored status, headers and body.
type StoredRow = (Vec<u8>, Option<i16>, Option<Value>, Option<Vec<u8>>);

/// A key being claimed or held by this request.
struct Claim {
    workspace_id: i64,
    caller: String,
    key: String,
    fingerprint: [u8; 32],
}

/// What claiming a key found.
enum Claimed {
    /// The key is this request's now: run it.
    Mine,
    /// The same request was answered before: this is the answer.
    Replay(Stored),
    /// The key was used for a different request.
    Reused,
    /// The same request is running now.
    Running,
}

impl Claim {
    async fn claim(&self, tenant: &Tenant<'_>) -> Result<Claimed, DbError> {
        tenant
            .db()
            .timed(async {
                let mut tx = tenant.begin().await?;
                // A new key, or one whose time has run out (answered and
                // older than a day, or a claim nobody finished), becomes
                // this request's.
                let mine: Option<i32> = sqlx::query_scalar(
                    "INSERT INTO idempotency_keys (caller, key, fingerprint) VALUES ($1, $2, $3) \
                     ON CONFLICT (workspace_id, caller, key) DO UPDATE \
                        SET fingerprint = EXCLUDED.fingerprint, status = NULL, headers = NULL, \
                            body = NULL, created_at = now() \
                      WHERE idempotency_keys.created_at < now() - $4::bigint * interval '1 hour' \
                         OR (idempotency_keys.status IS NULL \
                             AND idempotency_keys.created_at < now() - $5::bigint * interval '1 second') \
                     RETURNING 1",
                )
                .bind(&self.caller)
                .bind(&self.key)
                .bind(&self.fingerprint[..])
                .bind(KEY_TTL_HOURS)
                .bind(RUNNING_TTL_SECS)
                .fetch_optional(&mut *tx)
                .await?;
                if mine.is_some() {
                    tx.commit().await?;
                    return Ok(Claimed::Mine);
                }
                let row: Option<StoredRow> = sqlx::query_as(
                        "SELECT fingerprint, status, headers, body FROM idempotency_keys \
                         WHERE caller = $1 AND key = $2",
                    )
                    .bind(&self.caller)
                    .bind(&self.key)
                    .fetch_optional(&mut *tx)
                    .await?;
                tx.commit().await?;
                Ok(match row {
                    // Purged between the two statements: as good as running;
                    // the retry claims it.
                    None => Claimed::Running,
                    Some((fp, _, _, _)) if fp[..] != self.fingerprint[..] => Claimed::Reused,
                    Some((_, Some(status), Some(headers), Some(body))) => {
                        Claimed::Replay(Stored::load(status, &headers, body))
                    }
                    Some(_) => Claimed::Running,
                })
            })
            .await
    }

    async fn store(&self, tenant: &Tenant<'_>, stored: &Stored) -> Result<(), DbError> {
        tenant
            .db()
            .timed(async {
                let mut tx = tenant.begin().await?;
                sqlx::query(
                    "UPDATE idempotency_keys SET status = $4, headers = $5, body = $6 \
                     WHERE caller = $1 AND key = $2 AND fingerprint = $3 AND status IS NULL",
                )
                .bind(&self.caller)
                .bind(&self.key)
                .bind(&self.fingerprint[..])
                .bind(stored.status.as_u16() as i16)
                .bind(&stored.headers)
                .bind(&stored.body[..])
                .execute(&mut *tx)
                .await?;
                tx.commit().await
            })
            .await
    }

    /// Gives the key up, so a retry runs the request again.
    async fn release(&self, tenant: &Tenant<'_>) {
        let result = tenant
            .db()
            .timed(async {
                let mut tx = tenant.begin().await?;
                sqlx::query(
                    "DELETE FROM idempotency_keys \
                     WHERE caller = $1 AND key = $2 AND fingerprint = $3 AND status IS NULL",
                )
                .bind(&self.caller)
                .bind(&self.key)
                .bind(&self.fingerprint[..])
                .execute(&mut *tx)
                .await?;
                tx.commit().await
            })
            .await;
        if let Err(e) = result {
            tracing::warn!(error = %e, "could not release an idempotency key");
        }
    }
}

/// Releases a claim whose request was dropped before it answered (the
/// client went away mid-request), so a retry need not wait for
/// [`RUNNING_TTL_SECS`].
struct Release {
    db: Db,
    claim: Option<Claim>,
}

impl Drop for Release {
    fn drop(&mut self) {
        if let Some(claim) = self.claim.take() {
            let db = self.db.clone();
            tokio::spawn(async move {
                claim.release(&Tenant::new(&db, claim.workspace_id)).await;
            });
        }
    }
}

/// An answer as kept for replay.
struct Stored {
    status: StatusCode,
    /// Kept headers by name, and `error` with the code and message of an
    /// error answer, which the request middleware renders with the new
    /// request's ID.
    headers: Value,
    body: Bytes,
}

impl Stored {
    fn new(
        status: StatusCode,
        headers: &HeaderMap,
        error: Option<&ErrorInfo>,
        body: Bytes,
    ) -> Stored {
        let mut kept = Map::new();
        for name in &STORED_HEADERS {
            if let Some(v) = headers.get(name).and_then(|v| v.to_str().ok()) {
                kept.insert(name.as_str().to_owned(), Value::String(v.to_owned()));
            }
        }
        if let Some(e) = error {
            kept.insert(
                "error".into(),
                serde_json::json!({"code": e.code, "message": e.message}),
            );
        }
        Stored {
            status,
            headers: Value::Object(kept),
            body,
        }
    }

    fn load(status: i16, headers: &Value, body: Vec<u8>) -> Stored {
        Stored {
            status: StatusCode::from_u16(status as u16).unwrap_or(StatusCode::OK),
            headers: headers.clone(),
            body: Bytes::from(body),
        }
    }
}

impl IntoResponse for Stored {
    fn into_response(self) -> Response {
        let mut resp = Response::new(Body::from(self.body));
        *resp.status_mut() = self.status;
        let h = resp.headers_mut();
        for name in &STORED_HEADERS {
            if let Some(v) = self.headers[name.as_str()]
                .as_str()
                .and_then(|v| HeaderValue::from_str(v).ok())
            {
                h.insert(name.clone(), v);
            }
        }
        h.insert(REPLAYED, HeaderValue::from_static("true"));
        if let Some(code) = self.headers["error"]["code"].as_str() {
            let message = self.headers["error"]["message"].as_str().unwrap_or("");
            resp.extensions_mut()
                .insert(ErrorInfo::owned(code.to_owned(), message.to_owned()));
        }
        resp
    }
}

impl Db {
    /// Deletes up to `limit` idempotency keys past their 24 hours.
    pub async fn purge_idempotency_keys(&self, limit: i64) -> Result<u64, DbError> {
        self.timed(
            sqlx::query(
                "DELETE FROM idempotency_keys WHERE ctid = ANY (ARRAY( \
                   SELECT ctid FROM idempotency_keys \
                    WHERE created_at < now() - $1::bigint * interval '1 hour' LIMIT $2))",
            )
            .bind(KEY_TTL_HOURS)
            .bind(limit)
            .execute(self.pool()),
        )
        .await
        .map(|r| r.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn if_match_parses_lists_and_star() {
        assert_eq!(IfMatch::parse("*"), Some(IfMatch::Any));
        assert_eq!(
            IfMatch::parse(r#""a", W/"b" ,"c""#),
            Some(IfMatch::Tags(vec![
                "\"a\"".into(),
                "W/\"b\"".into(),
                "\"c\"".into()
            ]))
        );
        for bad in ["", "a", "\"a", "\"a\"b\"", "\"a\",", "W/", "**"] {
            assert_eq!(IfMatch::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn strong_and_weak_comparison() {
        let m = IfMatch::parse(r#"W/"a", "b""#).unwrap();
        assert!(!m.matches("\"a\""), "weak tags never match strongly");
        assert!(m.matches("\"b\""));
        assert!(m.matches_weak("\"a\""));
        assert!(m.matches_weak("W/\"b\""));
        assert!(!m.matches_weak("\"c\""));
        assert!(IfMatch::Any.matches("\"anything\""));
    }

    #[test]
    fn check_outside_a_request_passes() {
        assert_eq!(check_if_match(|| unreachable!()), Ok(()));
    }

    #[tokio::test]
    async fn check_is_taken_once() {
        let m = IfMatch::parse("\"x\"");
        IF_MATCH
            .scope(RefCell::new(m), async {
                assert!(matches!(
                    check_if_match(|| "\"y\"".into()),
                    Err(DbError::Stale(_))
                ));
                assert_eq!(check_if_match(|| unreachable!()), Ok(()), "already taken");
            })
            .await;
    }

    #[test]
    fn etags_differ_by_creation_and_version() {
        let t: DateTime<Utc> = "2027-01-04T10:00:00.123456Z".parse().unwrap();
        let u: DateTime<Utc> = "2027-01-04T10:00:00.123457Z".parse().unwrap();
        assert_ne!(link_etag(t, 1), link_etag(t, 2));
        assert_ne!(link_etag(t, 1), link_etag(u, 1));
        assert_ne!(stamp_etag(t), stamp_etag(u));
        assert!(IfMatch::parse(&link_etag(t, 7)).is_some());
        assert!(IfMatch::parse(&stamp_etag(t)).is_some());
    }

    #[test]
    fn keys_and_paths() {
        assert!(valid_key("a"));
        assert!(valid_key(&"k".repeat(255)));
        assert!(!valid_key(&"k".repeat(256)));
        assert!(!valid_key(""));
        assert!(!valid_key("has space"));
        assert!(!valid_key("é"));
        assert!(conditional_resource("/v1/links/abc"));
        assert!(conditional_resource("/v1/webhooks/12"));
        assert!(!conditional_resource("/v1/links"));
        assert!(!conditional_resource("/v1/links/abc/rollback"));
        assert!(!conditional_resource("/v1/jobs/1"));
        assert!(deprecated("/v1/links"));
        assert!(!deprecated("/v1/edge/clicks"));
        assert!(!deprecated("/v1/auth/callback"));
        assert!(!deprecated("/v1/invites/rli_x"));
        assert!(storable(StatusCode::CREATED));
        assert!(storable(StatusCode::UNPROCESSABLE_ENTITY));
        assert!(!storable(StatusCode::TOO_MANY_REQUESTS));
        assert!(!storable(StatusCode::SERVICE_UNAVAILABLE));
    }

    #[test]
    fn fingerprints_cover_query_if_match_and_body() {
        let m = Method::POST;
        let u: Uri = "/v1/links?x=1".parse().unwrap();
        let v: Uri = "/v1/links?x=2".parse().unwrap();
        let none = HeaderMap::new();
        let mut im = HeaderMap::new();
        im.insert(header::IF_MATCH, HeaderValue::from_static("\"a\""));
        let base = fingerprint(&m, &u, &none, b"{}");
        assert_eq!(base, fingerprint(&m, &u, &none, b"{}"));
        assert_ne!(base, fingerprint(&m, &v, &none, b"{}"));
        assert_ne!(base, fingerprint(&m, &u, &im, b"{}"));
        assert_ne!(base, fingerprint(&m, &u, &none, b"{ }"));
        assert_ne!(base, fingerprint(&Method::PATCH, &u, &none, b"{}"));
    }
}
