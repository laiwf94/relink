//! Management API: links CRUD and stats under `/v1`, plus the shared HTTP
//! plumbing (errors, strict JSON, request IDs, access logs).
//!
//! Errors are always `{"error":{"code","message","request_id"}}` with a
//! stable `code`.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use axum::body::{Body, Bytes};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use tracing::Instrument;

use relink_core::conversion;
use relink_core::deeplink::{self, AppLink};
use relink_core::gate::{self, Protection};
use relink_core::lease::{LeaseGrant, LeaseRelease, LeaseRequest};
use relink_core::rules_v2::{self, Rule, RuleSet};
use relink_core::wire::{ClickBatch, MAX_BATCH, WireClick, parse_batch_id};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::analytics;
use crate::auth::Principal;
use crate::classify::{self, Device, UNKNOWN_COUNTRY};
use crate::clicks::ClickEvent;
use crate::code::validate_alias;
use crate::destination::normalize;
use crate::live::{self, Refused};
use crate::model::{Destination, GeoMode, GeoRule};
use crate::reputation::{self, Flags};
use crate::server::App;
use crate::session;
use crate::store::{
    self, DbError, LabelCount, LinkFilter, LinkPatch, NewLink, ProtectionPatch, Stats, StoredLink,
    link_key,
};
use crate::tenant::{Allowed, LinksRead, LinksWrite, StatsRead, Workspace};
use crate::util::{fast_random, hex_decode, hex_encode, now_ms, utc_day};

/// Largest accepted request body.
pub const MAX_BODY: usize = 64 * 1024;
/// Most destinations in one A/B split.
pub const MAX_DESTINATIONS: usize = 10;
/// Largest weight of one destination.
pub const MAX_WEIGHT: u32 = 1000;
/// Most countries in a geo rule (there are 249 ISO 3166-1 codes).
pub const MAX_COUNTRIES: usize = 300;
/// Largest max_clicks value.
pub const MAX_CLICKS_LIMIT: i64 = 1_000_000_000_000;
/// Furthest expiry accepted, in days from now.
pub const MAX_EXPIRY_DAYS: i64 = 3653;
/// Longest stats range, in days.
pub const MAX_STATS_DAYS: i64 = 366;
/// Page size bounds for listing.
pub const DEFAULT_PAGE: u32 = 50;
pub const MAX_PAGE: u32 = 100;

/// An API error with a stable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub retry_after: Option<u64>,
}

impl ApiError {
    pub(crate) fn new(
        status: StatusCode,
        code: &'static str,
        message: impl Into<String>,
    ) -> ApiError {
        ApiError {
            status,
            code,
            message: message.into(),
            retry_after: None,
        }
    }
    pub fn invalid(message: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::BAD_REQUEST, "invalid_argument", message)
    }
    pub fn unauthenticated() -> ApiError {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "a valid API key is required: Authorization: Bearer rlk_...",
        )
    }
    pub fn unauthenticated_msg(message: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated", message)
    }
    pub fn permission_denied(message: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::FORBIDDEN, "permission_denied", message)
    }
    /// The workspace is at one of its plan's limits (src/quota.rs).
    pub fn quota_exceeded(message: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::FORBIDDEN, "quota_exceeded", message)
    }
    /// A link refused by the workspace's hourly limit (src/velocity.rs).
    pub fn velocity_exceeded(v: &crate::velocity::VelocityExceeded) -> ApiError {
        ApiError {
            retry_after: Some(v.retry_after),
            ..ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "velocity_exceeded",
                v.to_string(),
            )
        }
    }
    pub fn not_found() -> ApiError {
        ApiError::new(StatusCode::NOT_FOUND, "not_found", "no such resource")
    }
    pub fn not_found_msg(message: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::NOT_FOUND, "not_found", message)
    }
    pub fn method_not_allowed() -> ApiError {
        ApiError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "method not allowed for this path",
        )
    }
    pub fn conflict(message: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::CONFLICT, "already_exists", message)
    }
    /// `If-Match` names a version the resource is no longer at
    /// (src/api_v2.rs).
    pub fn precondition_failed(message: impl Into<String>) -> ApiError {
        ApiError::new(
            StatusCode::PRECONDITION_FAILED,
            "precondition_failed",
            message,
        )
    }
    /// The request cannot be applied in the resource's current state.
    pub fn failed_precondition(message: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::CONFLICT, "failed_precondition", message)
    }
    /// An analytics query over the cost limit (src/analytics.rs).
    pub fn too_expensive(message: impl Into<String>) -> ApiError {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "query_too_expensive",
            message,
        )
    }
    pub fn too_large() -> ApiError {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            format!("request body is larger than {MAX_BODY} bytes"),
        )
    }
    pub fn unsupported_media_type() -> ApiError {
        ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Content-Type must be application/json",
        )
    }
    pub fn rate_limited(retry_after_secs: u64) -> ApiError {
        ApiError {
            retry_after: Some(retry_after_secs),
            ..ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "resource_exhausted",
                "rate limit exceeded for this API key",
            )
        }
    }
    pub fn unavailable() -> ApiError {
        ApiError {
            retry_after: Some(5),
            ..ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "the database is unavailable; retry later",
            )
        }
    }
    pub fn unavailable_msg(message: impl Into<String>) -> ApiError {
        ApiError {
            message: message.into(),
            ..ApiError::unavailable()
        }
    }
    /// A live stream refused at a limit (src/live.rs).
    pub fn too_many_streams(message: impl Into<String>) -> ApiError {
        ApiError {
            retry_after: Some(10),
            ..ApiError::new(StatusCode::TOO_MANY_REQUESTS, "resource_exhausted", message)
        }
    }
    pub fn internal() -> ApiError {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "internal error; see the server log for this request ID",
        )
    }
}

impl From<DbError> for ApiError {
    fn from(e: DbError) -> ApiError {
        match e {
            DbError::NotFound => ApiError::not_found(),
            DbError::Conflict => ApiError::conflict("this alias is already taken"),
            DbError::Unavailable(detail) => {
                tracing::warn!(error = %detail, "database unavailable");
                ApiError::unavailable()
            }
            DbError::Other(detail) => {
                tracing::error!(error = %detail, "database error");
                ApiError::internal()
            }
            DbError::Quota(q) => ApiError::quota_exceeded(q.to_string()),
            DbError::Velocity(v) => ApiError::velocity_exceeded(&v),
            DbError::Invalid(m) => ApiError::invalid(m),
            DbError::Precondition(m) => ApiError::failed_precondition(m),
            DbError::Missing(m) => ApiError::not_found_msg(m),
            DbError::Stale(m) => ApiError::precondition_failed(m),
        }
    }
}

/// Carried from a handler to the request middleware, which renders it with
/// the request ID.
#[derive(Clone, Debug)]
pub(crate) struct ErrorInfo {
    pub code: Cow<'static, str>,
    pub message: String,
}

impl ErrorInfo {
    /// An error answer given again from storage (src/api_v2.rs).
    pub(crate) fn owned(code: String, message: String) -> ErrorInfo {
        ErrorInfo {
            code: Cow::Owned(code),
            message,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut resp = self.status.into_response();
        if let Some(secs) = self.retry_after {
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }
        if self.status == StatusCode::UNAUTHORIZED {
            resp.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        resp.extensions_mut().insert(ErrorInfo {
            code: Cow::Borrowed(self.code),
            message: self.message,
        });
        resp
    }
}

/// A JSON response.
pub fn json<T: Serialize>(status: StatusCode, value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(body) => (
            status,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            body,
        )
            .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "response serialisation failed");
            ApiError::internal().into_response()
        }
    }
}

/// The request's ID, available to handlers as an extension.
#[derive(Clone, Debug)]
pub struct RequestId(pub String);

/// Accepts a client-supplied request ID only if it is short and safe to log.
pub fn valid_request_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn new_request_id() -> String {
    hex_encode(&fast_random().to_be_bytes())
}

/// Assigns a request ID, renders API errors as JSON, sets `X-Request-Id` and
/// writes the access log. Redirects log at debug level so the hot path does
/// not pay for a log line per request.
pub async fn request_context(
    State(app): State<Arc<App>>,
    mut req: Request,
    next: Next,
) -> Response {
    let start = Instant::now();
    let id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .filter(|v| valid_request_id(v))
        .map_or_else(new_request_id, str::to_owned);
    req.extensions_mut().insert(RequestId(id.clone()));
    let caller = CallerSlot::default();
    req.extensions_mut().insert(caller.clone());
    let method = req.method().clone();
    // Invitation links carry their token in the path; it is never logged.
    let path = crate::invite::loggable_path(req.uri().path()).into_owned();
    let is_api =
        path.starts_with("/v1/") || path == "/v1" || path.starts_with("/v2/") || path == "/v2";
    let mut resp = if is_api {
        let span = tracing::info_span!("request", request_id = %id);
        next.run(req).instrument(span).await
    } else {
        let span = tracing::debug_span!("request", request_id = %id);
        next.run(req).instrument(span).await
    };
    // Whatever the outcome, a request that may have written holds its
    // caller's later reads to what it wrote (docs/DESIGN.md, "Read
    // replicas"). Failed requests too: a timeout can follow a commit.
    if !method.is_safe()
        && let Some(session) = caller.0.get()
    {
        match app.db.session_wrote(session).await {
            Ok(Some(lsn)) => {
                if let Ok(v) = HeaderValue::from_str(&lsn.to_string()) {
                    resp.headers_mut().insert(READ_AFTER_HEADER, v);
                }
            }
            Ok(None) => {}
            // Without the primary's position, API reads for this caller
            // would have nothing to wait for; hold them to the primary.
            Err(e) => {
                tracing::warn!(error = %e, "cannot read the primary's log position after a write");
                app.db.session_seen(session, crate::store::Lsn::PRIMARY);
            }
        }
    }
    let mut info = resp.extensions_mut().remove::<ErrorInfo>();
    // The primary region's origin rendered its own errors already.
    let forwarded = resp
        .extensions()
        .get::<crate::region::Forwarded>()
        .is_some();
    let own_body = resp.extensions().get::<OwnErrorBody>().is_some();
    if info.is_none()
        && !forwarded
        && !own_body
        && (is_api || resp.status() == StatusCode::METHOD_NOT_ALLOWED)
    {
        // Rejections produced by axum itself (wrong method, undecodable path)
        // get the same JSON shape as our own errors.
        info = framework_error(resp.status());
    }
    if let Some(info) = info {
        let body = serde_json::json!({
            "error": {"code": info.code, "message": info.message, "request_id": id}
        });
        *resp.body_mut() = Body::from(body.to_string());
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp.headers_mut().remove(header::CONTENT_LENGTH);
    }
    if let Ok(v) = HeaderValue::from_str(&id) {
        resp.headers_mut().insert("x-request-id", v);
    }
    let status = resp.status().as_u16();
    let elapsed = start.elapsed();
    if is_api {
        app.metrics.api_requests.inc();
        app.metrics.api_latency.observe(elapsed);
        if status >= 400 {
            app.metrics.api_errors.inc();
        }
        tracing::info!(request_id = %id, %method, %path, status, duration_us = elapsed.as_micros() as u64, "request");
    } else {
        tracing::debug!(request_id = %id, %method, %path, status, duration_us = elapsed.as_micros() as u64, "request");
    }
    resp
}

/// Marks an error response whose body is in another documented format
/// (the device sign-in endpoints' OAuth errors), so it is not replaced
/// with the API's own error body.
#[derive(Clone, Copy, Debug)]
pub struct OwnErrorBody;

fn framework_error(status: StatusCode) -> Option<ErrorInfo> {
    let e = match status {
        StatusCode::METHOD_NOT_ALLOWED => ApiError::method_not_allowed(),
        StatusCode::NOT_FOUND => ApiError::not_found(),
        StatusCode::PAYLOAD_TOO_LARGE => ApiError::too_large(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => ApiError::unsupported_media_type(),
        s if s.is_client_error() => ApiError::invalid("the request could not be parsed"),
        s if s.is_server_error() => ApiError::internal(),
        _ => return None,
    };
    Some(ErrorInfo {
        code: Cow::Borrowed(e.code),
        message: e.message,
    })
}

/// Fallback for unknown paths.
pub async fn not_found() -> ApiError {
    ApiError::not_found()
}

/// JSON body with a required `application/json` content type, the body
/// limit applied before parsing, unknown fields and trailing data rejected.
pub struct StrictJson<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for StrictJson<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let is_json = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
        if !is_json {
            return Err(ApiError::unsupported_media_type());
        }
        let bytes = Bytes::from_request(req, state).await.map_err(|e| {
            if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::too_large()
            } else {
                ApiError::invalid("could not read the request body")
            }
        })?;
        serde_json::from_slice(&bytes)
            .map(StrictJson)
            .map_err(|e| ApiError::invalid(format!("invalid JSON body: {e}")))
    }
}

/// The client's address: the socket peer, or the forwarded address when the
/// peer is a trusted proxy.
pub fn client_addr(app: &App, parts: &Parts) -> IpAddr {
    let peer = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |c| c.0.ip());
    crate::redirect::client_ip(app, &parts.headers, peer)
}

/// An authenticated, rate-limited caller: an API key in `Authorization`,
/// or else a session cookie (see [`crate::session`]).
pub struct Authed(pub Principal);

/// A caller already authenticated (and counted against its rate limit)
/// for this request by middleware in front of the handler (src/api_v2.rs),
/// which [`Authed`] takes as it is.
#[derive(Clone)]
pub(crate) struct PreAuthed(pub Principal);

/// Response header with the primary's log position after a write, and
/// request header with which a client holds its reads to it on any
/// instance (docs/DESIGN.md, "Read replicas").
pub const READ_AFTER_HEADER: &str = "relink-read-after";

/// Who made an API request, as [`crate::audit::Via`] prints it, filled
/// in by [`Authed`] for [`request_context`] to record writes against.
#[derive(Clone, Default)]
pub struct CallerSlot(Arc<std::sync::OnceLock<String>>);

/// Records the caller for [`request_context`], and holds its reads to a
/// position it names in `Relink-Read-After`.
pub(crate) fn note_caller(parts: &Parts, app: &App, principal: &Principal) {
    let session = crate::audit::Actor::from(principal).via.to_string();
    if let Some(lsn) = parts
        .headers
        .get(READ_AFTER_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(crate::store::Lsn::parse)
    {
        app.db.session_seen(&session, lsn);
    }
    if let Some(slot) = parts.extensions.get::<CallerSlot>() {
        let _ = slot.0.set(session);
    }
}

impl FromRequestParts<Arc<App>> for Authed {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, ApiError> {
        if let Some(PreAuthed(principal)) = parts.extensions.get::<PreAuthed>() {
            return Ok(Authed(principal.clone()));
        }
        let header = parts
            .headers
            .get(header::AUTHORIZATION)
            .map(HeaderValue::as_bytes);
        if header.is_none()
            && let Some(token) = session::read_cookie(&parts.headers, session::SESSION_COOKIE)
        {
            let principal = session_principal(parts, app, token).await?;
            note_caller(parts, app, &principal);
            return Ok(Authed(principal));
        }
        let client = client_addr(app, parts);
        let principal = app
            .auth
            .authenticate(header, client)
            .await
            .map_err(session::auth_error)?;
        if let Err(wait) = app.api_limiter.check(&principal.credential, Instant::now()) {
            app.metrics.rate_limited.inc();
            return Err(ApiError::rate_limited(
                wait.as_secs_f64().ceil().max(1.0) as u64
            ));
        }
        note_caller(parts, app, &principal);
        Ok(Authed(principal))
    }
}

/// A signed-in person acting in the workspace named by `Relink-Workspace`,
/// or their personal workspace, with their role there.
async fn session_principal(
    parts: &Parts,
    app: &Arc<App>,
    token: &str,
) -> Result<Principal, ApiError> {
    let s = session::authenticate_session(app, parts, token).await?;
    session::check_csrf(app, parts, &s)?;
    let workspace = parts
        .headers
        .get(crate::tenant::WORKSPACE_HEADER)
        .map(|v| crate::tenant::parse_workspace_header(v.as_bytes()))
        .transpose()
        .map_err(|_| crate::tenant::malformed_workspace())?;
    match app
        .auth
        .session_principal(&s, workspace)
        .await
        .map_err(session::auth_error)?
    {
        Some(p) => Ok(p),
        None => {
            app.metrics.permission_denied.inc();
            Err(ApiError::permission_denied(match workspace {
                Some(id) => format!("you are not a member of workspace {id}"),
                None => "you have no personal workspace; name one in Relink-Workspace".into(),
            }))
        }
    }
}

/// Query string with unknown parameters rejected.
pub struct StrictQuery<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequestParts<S> for StrictQuery<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(v)| StrictQuery(v))
            .map_err(|e| ApiError::invalid(format!("invalid query string: {}", e.body_text())))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoInput {
    pub mode: GeoMode,
    pub countries: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateLink {
    pub url: Option<String>,
    pub destinations: Option<Vec<Destination>>,
    pub alias: Option<String>,
    pub redirect_type: Option<u16>,
    pub expires_at: Option<DateTime<Utc>>,
    pub max_clicks: Option<i64>,
    pub geo: Option<GeoInput>,
    pub fallback_url: Option<String>,
    pub enabled: Option<bool>,
    pub health_check: Option<bool>,
    /// Targeting rules ([`rules_v2`]); absent or empty for none.
    pub rules: Option<Vec<Rule>>,
    /// Where phones go instead of the destinations ([`deeplink`]).
    pub app: Option<AppInput>,
    /// A password or consent page in front of the redirect ([`gate`]).
    pub protection: Option<ProtectionInput>,
    /// Tracks conversions: every click carries a click id, and conversions
    /// are attributed to it for this many days ([`conversion`]).
    pub conversion_window_days: Option<u16>,
    /// Moves the split towards whichever destination converts best
    /// (Thompson sampling, [`crate::bandit`]) instead of keeping its
    /// weights; needs `conversion_window_days`. Default false.
    pub optimize_conversions: Option<bool>,
    /// Tags to organise and filter links by ([`store::normalize_tags`]).
    pub tags: Option<Vec<String>>,
    /// A folder to file the link in ([`store::normalize_folder`]).
    pub folder: Option<String>,
    /// A verified custom domain of the workspace to create the link on;
    /// absent or null for the default domain.
    pub domain: Option<String>,
    /// A link template of the workspace to make the link from
    /// ([`crate::templates`]): its parameters are checked and its UTM and
    /// query parameters added to every URL before the link is validated.
    pub template: Option<String>,
    /// The template's parameters, by name.
    pub params: Option<BTreeMap<String, String>>,
}

/// Distinguishes "absent" (outer None) from "null" (Some(None)).
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchLink {
    pub url: Option<String>,
    pub destinations: Option<Vec<Destination>>,
    pub redirect_type: Option<u16>,
    #[serde(default, deserialize_with = "nullable")]
    pub expires_at: Option<Option<DateTime<Utc>>>,
    #[serde(default, deserialize_with = "nullable")]
    pub max_clicks: Option<Option<i64>>,
    #[serde(default, deserialize_with = "nullable")]
    pub geo: Option<Option<GeoInput>>,
    #[serde(default, deserialize_with = "nullable")]
    pub fallback_url: Option<Option<String>>,
    pub enabled: Option<bool>,
    pub health_check: Option<bool>,
    /// Replaces the whole rule list; `null` or `[]` removes the rules.
    #[serde(default, deserialize_with = "nullable")]
    pub rules: Option<Option<Vec<Rule>>>,
    /// Replaces the app targets; `null` or `{}` removes them.
    #[serde(default, deserialize_with = "nullable")]
    pub app: Option<Option<AppInput>>,
    /// Changes the password or consent page field by field; `null`
    /// removes both.
    #[serde(default, deserialize_with = "nullable")]
    pub protection: Option<Option<ProtectionInput>>,
    /// A new attribution window; `null` stops tracking conversions.
    #[serde(default, deserialize_with = "nullable")]
    pub conversion_window_days: Option<Option<u16>>,
    /// Turns optimising the split for conversions on or off. On needs
    /// conversion tracking, in this request or already.
    pub optimize_conversions: Option<bool>,
    /// Replaces the whole tag list; `null` or `[]` removes the tags.
    #[serde(default, deserialize_with = "nullable")]
    pub tags: Option<Option<Vec<String>>>,
    /// Moves the link to another folder; `null` takes it out of its folder.
    #[serde(default, deserialize_with = "nullable")]
    pub folder: Option<Option<String>>,
}

/// A link's password and consent page as the API takes them. On a `PATCH`
/// an absent field is left as it is and `null` removes it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectionInput {
    #[serde(default, deserialize_with = "nullable")]
    pub password: Option<Option<String>>,
    pub max_attempts: Option<u32>,
    #[serde(default, deserialize_with = "nullable")]
    pub consent: Option<Option<String>>,
}

/// A link's app targets as the API takes them ([`deeplink::AppLink`]).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppInput {
    pub ios: Option<IosInput>,
    pub android: Option<AndroidInput>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IosInput {
    pub store_url: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AndroidInput {
    pub package: String,
    pub url: String,
    pub store_url: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DestinationView {
    pub url: String,
    pub weight: u32,
    /// `null` when health checks are off for the link.
    pub healthy: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct GeoView {
    pub mode: GeoMode,
    pub countries: Vec<String>,
}

/// A link as returned by the API.
#[derive(Debug, Serialize)]
pub struct LinkView {
    pub code: String,
    /// The custom domain the link is on; `null` for the default domain.
    pub domain: Option<String>,
    pub short_url: String,
    pub destinations: Vec<DestinationView>,
    pub redirect_type: u16,
    pub expires_at: Option<DateTime<Utc>>,
    pub max_clicks: Option<i64>,
    pub geo: Option<GeoView>,
    pub fallback_url: Option<String>,
    pub enabled: bool,
    pub health_check: bool,
    pub health_checked_at: Option<DateTime<Utc>>,
    /// Targeting rules in order, `[]` for none.
    pub rules: Vec<Rule>,
    /// App targets for phones; `null` for none.
    pub app: Option<AppLink>,
    /// The password (never shown, only whether there is one) and consent
    /// page; `null` for none.
    pub protection: Option<Protection>,
    /// Days a conversion is attributed to a click; `null` when the link
    /// does not track conversions.
    pub conversion_window_days: Option<u16>,
    /// Whether the split moves towards whichever destination converts
    /// best instead of keeping its weights.
    pub optimize_conversions: bool,
    /// Tags, sorted; `[]` for none.
    pub tags: Vec<String>,
    /// The folder the link is in; `null` for none.
    pub folder: Option<String>,
    /// Why and when an operator took the link down after an abuse report;
    /// `null` while it is live. Visitors get a warning page instead of the
    /// redirect, and only the operator can lift it.
    pub takedown: Option<crate::abuse::TakedownView>,
    /// Until when visitors are shown where the link goes and asked to
    /// continue, because it was created while its workspace was new
    /// (src/velocity.rs); `null` once that has ended or when it never
    /// applied.
    pub probation_until: Option<DateTime<Utc>>,
    /// The link's current version (`GET /v1/links/{code}/versions`).
    pub version: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl LinkView {
    /// `base_url` is the default domain's; a link on a custom domain gets a
    /// short URL on that domain, with the same scheme.
    pub fn new(link: &StoredLink, base_url: &str) -> LinkView {
        let short_url = match &link.domain {
            None => format!("{base_url}/{}", link.code),
            Some(host) => {
                let scheme = base_url.split_once("://").map_or("https", |(s, _)| s);
                format!("{scheme}://{host}/{}", link.code)
            }
        };
        LinkView {
            code: link.code.clone(),
            domain: link.domain.clone(),
            short_url,
            destinations: link
                .destinations
                .iter()
                .enumerate()
                .map(|(i, d)| DestinationView {
                    url: d.url.clone(),
                    weight: d.weight,
                    healthy: link.health_check.then(|| link.is_healthy(i)),
                })
                .collect(),
            redirect_type: link.redirect_status,
            expires_at: link.expires_at,
            max_clicks: link.max_clicks,
            geo: link.geo.as_ref().map(|g| GeoView {
                mode: g.mode,
                countries: g.country_strings(),
            }),
            fallback_url: link.fallback_url.clone(),
            enabled: link.enabled,
            health_check: link.health_check,
            health_checked_at: link.health_checked_at,
            rules: link.rules.rules().to_vec(),
            app: link.app.clone(),
            protection: link.is_protected().then(|| link.protection.clone()),
            conversion_window_days: link.conversion_window_days,
            optimize_conversions: link.bandit.is_some(),
            tags: link.tags.clone(),
            folder: link.folder.clone(),
            takedown: crate::abuse::TakedownView::of(link),
            probation_until: link
                .probation_until_ms
                .filter(|_| link.on_probation(crate::util::now_ms()))
                .and_then(DateTime::from_timestamp_millis),
            version: link.version,
            created_at: link.created_at,
            updated_at: link.updated_at,
        }
    }
}

#[derive(Debug, Serialize)]
struct LinkList {
    links: Vec<LinkView>,
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListQuery {
    pub limit: Option<u32>,
    pub cursor: Option<String>,
    /// Comma-separated tags; only links that have all of them.
    pub tag: Option<String>,
    /// Only links in this folder; empty for links in no folder.
    pub folder: Option<String>,
    /// Only links whose code or a destination URL contains this text,
    /// ignoring case.
    pub q: Option<String>,
}

impl ListQuery {
    /// The filters this query asks for, checked. Errors name the parameter.
    pub fn filter(&self) -> Result<LinkFilter, ApiError> {
        let tags = match self.tag.as_deref() {
            None => Vec::new(),
            Some(list) => {
                let tags = store::normalize_tags(&list.split(',').collect::<Vec<_>>())
                    .map_err(|e| ApiError::invalid(format!("tag: {e}")))?;
                if tags.len() > store::MAX_FILTER_TAGS {
                    return Err(ApiError::invalid(format!(
                        "tag: at most {} tags",
                        store::MAX_FILTER_TAGS
                    )));
                }
                tags
            }
        };
        let folder = match self.folder.as_deref() {
            None => None,
            Some("") => Some(None),
            Some(f) => Some(Some(
                store::normalize_folder(f)
                    .map_err(|e| ApiError::invalid(format!("folder: {e}")))?,
            )),
        };
        let search = match self.q.as_deref() {
            None => None,
            Some(q) if q.trim().is_empty() => {
                return Err(ApiError::invalid("q: cannot be empty"));
            }
            Some(q) if q.chars().count() > store::MAX_SEARCH_CHARS => {
                return Err(ApiError::invalid(format!(
                    "q: at most {} characters",
                    store::MAX_SEARCH_CHARS
                )));
            }
            Some(q) => Some(store::search_pattern(q.trim())),
        };
        Ok(LinkFilter {
            tags,
            folder,
            search,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatsQuery {
    pub from: Option<NaiveDate>,
    pub to: Option<NaiveDate>,
    pub domain: Option<String>,
}

/// `?domain=` on the routes for one link: the custom domain its code is
/// on, absent for the default domain.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainQuery {
    pub domain: Option<String>,
}

/// A hostname from `?domain=` or a request body, in stored form.
pub(crate) fn domain_param(raw: Option<String>) -> Option<String> {
    raw.map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
}

#[derive(Debug, Serialize)]
struct StatsView {
    code: String,
    from: NaiveDate,
    to: NaiveDate,
    #[serde(flatten)]
    stats: Stats,
}

/// Encodes a list position (the last link ID on the page) as an opaque cursor.
pub fn encode_cursor(id: i64) -> String {
    hex_encode(&id.to_be_bytes())
}

/// Decodes a cursor; anything but 16 hex characters of a positive ID fails.
pub fn decode_cursor(s: &str) -> Option<i64> {
    if s.len() != 16 {
        return None;
    }
    let bytes: [u8; 8] = hex_decode(s)?.try_into().ok()?;
    let id = i64::from_be_bytes(bytes);
    (id > 0).then_some(id)
}

pub(crate) fn validate_destinations(
    app: &App,
    url: Option<String>,
    destinations: Option<Vec<Destination>>,
    required: bool,
) -> Result<Option<Vec<Destination>>, ApiError> {
    let list = match (url, destinations) {
        (Some(_), Some(_)) => {
            return Err(ApiError::invalid(
                "give either url or destinations, not both",
            ));
        }
        (Some(u), None) => vec![Destination { url: u, weight: 1 }],
        (None, Some(d)) => d,
        (None, None) if required => {
            return Err(ApiError::invalid("url or destinations is required"));
        }
        (None, None) => return Ok(None),
    };
    if list.is_empty() || list.len() > MAX_DESTINATIONS {
        return Err(ApiError::invalid(format!(
            "destinations must have 1 to {MAX_DESTINATIONS} entries"
        )));
    }
    let mut out = Vec::with_capacity(list.len());
    for (i, d) in list.into_iter().enumerate() {
        if d.weight == 0 || d.weight > MAX_WEIGHT {
            return Err(ApiError::invalid(format!(
                "destinations[{i}].weight must be 1 to {MAX_WEIGHT}"
            )));
        }
        let url = normalize(&d.url, app.cfg.destination_policy)
            .map_err(|e| ApiError::invalid(format!("destinations[{i}].url: {e}")))?;
        out.push(Destination {
            url,
            weight: d.weight,
        });
    }
    Ok(Some(out))
}

/// Every URL of a link a visitor can be sent to, named by its field, for
/// [`reputation::screen`].
pub(crate) fn link_urls<'a>(
    destinations: Option<&'a [Destination]>,
    fallback_url: Option<&'a str>,
    rules: Option<&'a RuleSet>,
    app_link: Option<&'a AppLink>,
) -> Vec<(String, &'a str)> {
    let mut out = Vec::new();
    for (i, d) in destinations.unwrap_or_default().iter().enumerate() {
        out.push((format!("destinations[{i}].url"), d.url.as_str()));
    }
    if let Some(u) = fallback_url {
        out.push(("fallback_url".to_owned(), u));
    }
    for (i, r) in rules
        .map(RuleSet::rules)
        .unwrap_or_default()
        .iter()
        .enumerate()
    {
        out.push((format!("rules[{i}].url"), r.url.as_str()));
    }
    if let Some(a) = app_link {
        if let Some(t) = &a.ios {
            out.push(("app.ios.store_url".to_owned(), t.store_url.as_str()));
        }
        if let Some(t) = &a.android {
            // A custom-scheme deep link is not a web URL and is not checked.
            out.push(("app.android.url".to_owned(), t.url.as_str()));
            if let Some(s) = &t.store_url {
                out.push(("app.android.store_url".to_owned(), s.as_str()));
            }
        }
    }
    out
}

fn validate_status(s: u16) -> Result<u16, ApiError> {
    match s {
        301 | 302 | 307 | 308 => Ok(s),
        _ => Err(ApiError::invalid(
            "redirect_type must be 301, 302, 307 or 308",
        )),
    }
}

fn validate_expiry(t: DateTime<Utc>) -> Result<DateTime<Utc>, ApiError> {
    let now = Utc::now();
    if t <= now {
        return Err(ApiError::invalid("expires_at must be in the future"));
    }
    if t > now + ChronoDuration::days(MAX_EXPIRY_DAYS) {
        return Err(ApiError::invalid("expires_at must be within 10 years"));
    }
    Ok(t)
}

fn validate_max_clicks(n: i64) -> Result<i64, ApiError> {
    if (1..=MAX_CLICKS_LIMIT).contains(&n) {
        Ok(n)
    } else {
        Err(ApiError::invalid(format!(
            "max_clicks must be 1 to {MAX_CLICKS_LIMIT}"
        )))
    }
}

fn validate_geo(g: GeoInput) -> Result<GeoRule, ApiError> {
    if g.countries.is_empty() || g.countries.len() > MAX_COUNTRIES {
        return Err(ApiError::invalid(format!(
            "geo.countries must have 1 to {MAX_COUNTRIES} entries"
        )));
    }
    let mut countries: Vec<[u8; 2]> = Vec::with_capacity(g.countries.len());
    for (i, c) in g.countries.iter().enumerate() {
        let code: [u8; 2] = match c.as_bytes() {
            [a, b] if a.is_ascii_alphabetic() && b.is_ascii_alphabetic() => {
                [a.to_ascii_uppercase(), b.to_ascii_uppercase()]
            }
            _ => {
                return Err(ApiError::invalid(format!(
                    "geo.countries[{i}] must be a two-letter country code"
                )));
            }
        };
        if !countries.contains(&code) {
            countries.push(code);
        }
    }
    Ok(GeoRule {
        mode: g.mode,
        countries,
    })
}

/// Validates a rule list by compiling it under the destination policy, and
/// returns it with each rule's destination normalised, compiled. The error
/// names the part at fault by its JSON path,
/// `rules[1].if.all[0].country[2]: ...`.
fn validate_rules(app: &App, mut rules: Vec<Rule>) -> Result<RuleSet, ApiError> {
    let invalid = |e: rules_v2::RuleError| ApiError::invalid(e.to_string());
    let compiled = rules_v2::compile(&rules, app.cfg.destination_policy).map_err(invalid)?;
    for (rule, url) in rules.iter_mut().zip(compiled.urls()) {
        rule.url.clone_from(url);
    }
    RuleSet::new(rules).map_err(invalid)
}

/// Validates a password and consent page and hashes the password, into
/// the change it makes. On a create (`create`), `null` and absent mean the
/// same, and an attempt limit needs a password with it.
async fn validate_protection(
    app: &App,
    input: ProtectionInput,
    create: bool,
) -> Result<ProtectionPatch, ApiError> {
    let invalid = |e: gate::ProtectionError| ApiError::invalid(e.to_string());
    if let Some(Some(p)) = &input.password {
        gate::check_password(p).map_err(invalid)?;
    }
    let consent = match input.consent {
        Some(Some(c)) => Some(Some(gate::check_consent(&c).map_err(invalid)?)),
        other => other,
    };
    let max_attempts = input
        .max_attempts
        .map(gate::check_attempts)
        .transpose()
        .map_err(invalid)?;
    let removes_password = matches!(input.password, Some(None));
    let sets_password = matches!(input.password, Some(Some(_)));
    if max_attempts.is_some() && (removes_password || (create && !sets_password)) {
        return Err(ApiError::invalid(
            "protection.max_attempts: needs a password",
        ));
    }
    let password_hash = match input.password {
        Some(Some(p)) => Some(Some(app.hasher.hash(p).await.map_err(|e| {
            tracing::error!(error = %e.0, "password hashing failed");
            ApiError::internal()
        })?)),
        other => other,
    };
    Ok(ProtectionPatch {
        password_hash,
        max_attempts,
        consent,
    })
}

/// Validates app targets: `None` when neither platform is set. Errors name
/// the part at fault, `app.android.package: ...`.
fn validate_app(app: &App, input: AppInput) -> Result<Option<AppLink>, ApiError> {
    let policy = app.cfg.destination_policy;
    let invalid = |e: deeplink::AppError| ApiError::invalid(e.to_string());
    let link = AppLink {
        ios: input
            .ios
            .map(|t| deeplink::ios_target(&t.store_url, policy))
            .transpose()
            .map_err(invalid)?,
        android: input
            .android
            .map(|t| deeplink::android_target(&t.package, &t.url, t.store_url.as_deref(), policy))
            .transpose()
            .map_err(invalid)?,
    };
    Ok((!link.is_empty()).then_some(link))
}

fn validate_fallback(app: &App, url: String) -> Result<String, ApiError> {
    normalize(&url, app.cfg.destination_policy)
        .map_err(|e| ApiError::invalid(format!("fallback_url: {e}")))
}

/// An attribution window: 1 to [`conversion::MAX_WINDOW_DAYS`] days.
fn validate_window(days: u16) -> Result<u16, ApiError> {
    if (1..=conversion::MAX_WINDOW_DAYS).contains(&days) {
        Ok(days)
    } else {
        Err(ApiError::invalid(format!(
            "conversion_window_days must be 1 to {}",
            conversion::MAX_WINDOW_DAYS
        )))
    }
}

fn validate_tags(tags: &[String]) -> Result<Vec<String>, ApiError> {
    store::normalize_tags(tags).map_err(|e| ApiError::invalid(format!("tags: {e}")))
}

fn validate_folder(folder: &str) -> Result<String, ApiError> {
    store::normalize_folder(folder).map_err(|e| ApiError::invalid(format!("folder: {e}")))
}

/// Validates a create request into the link it makes, created by `owner`,
/// and the URLs that hold it for review once it is written
/// ([`crate::abuse::hold_links`]). Shared by `POST /v1/links` and bulk
/// imports (src/jobs.rs).
pub(crate) async fn validate_create(
    app: &App,
    owner: String,
    req: CreateLink,
) -> Result<(NewLink, Flags), ApiError> {
    // Expanded by the caller (crate::templates); what is left was never
    // expanded.
    if req.template.is_some() {
        return Err(ApiError::invalid("template: not expanded here"));
    }
    if req.params.is_some() {
        return Err(ApiError::invalid("params: given without a template"));
    }
    if let Some(alias) = &req.alias {
        validate_alias(alias).map_err(|e| ApiError::invalid(format!("alias: {e}")))?;
    }
    let destinations = validate_destinations(app, req.url, req.destinations, true)?
        .expect("required destinations are present");
    // Checked before the password is hashed, so a bad request costs no hash.
    let rules = req
        .rules
        .map(|r| validate_rules(app, r))
        .transpose()?
        .unwrap_or_default();
    let app_link = req.app.map(|a| validate_app(app, a)).transpose()?.flatten();
    let redirect_status = validate_status(req.redirect_type.unwrap_or(302))?;
    let expires_at = req.expires_at.map(validate_expiry).transpose()?;
    let max_clicks = req.max_clicks.map(validate_max_clicks).transpose()?;
    let geo = req.geo.map(validate_geo).transpose()?;
    let fallback_url = req
        .fallback_url
        .map(|u| validate_fallback(app, u))
        .transpose()?;
    let conversion_window_days = req
        .conversion_window_days
        .map(validate_window)
        .transpose()?;
    let optimize_conversions = req.optimize_conversions.unwrap_or(false);
    if optimize_conversions && conversion_window_days.is_none() {
        return Err(ApiError::invalid(store::OPTIMIZE_NEEDS_TRACKING));
    }
    let tags = req
        .tags
        .as_deref()
        .map(validate_tags)
        .transpose()?
        .unwrap_or_default();
    let folder = req.folder.as_deref().map(validate_folder).transpose()?;
    let flags = reputation::screen(
        app,
        &link_urls(
            Some(&destinations),
            fallback_url.as_deref(),
            Some(&rules),
            app_link.as_ref(),
        ),
    )
    .await?;
    let protection = match req.protection {
        Some(p) => validate_protection(app, p, true)
            .await?
            .apply(&Protection::default()),
        None => Protection::default(),
    };
    let new = NewLink {
        owner,
        alias: req.alias,
        destinations,
        redirect_status,
        expires_at,
        max_clicks,
        geo,
        fallback_url,
        enabled: req.enabled.unwrap_or(true),
        health_check: req.health_check.unwrap_or(false),
        rules,
        app: app_link,
        protection,
        conversion_window_days,
        optimize_conversions,
        tags,
        folder,
        domain: domain_param(req.domain),
    };
    Ok((new, flags))
}

pub async fn create_link(
    State(app): State<Arc<App>>,
    ws: Allowed<LinksWrite>,
    StrictJson(req): StrictJson<CreateLink>,
) -> Result<Response, ApiError> {
    let link = create(&app, &ws, req).await?;
    let mut resp = link_response(StatusCode::CREATED, &link, &app.cfg.public_base_url);
    let location = match &link.domain {
        None => format!("/v1/links/{}", link.code),
        Some(d) => format!("/v1/links/{}?domain={d}", link.code),
    };
    if let Ok(v) = HeaderValue::from_str(&location) {
        resp.headers_mut().insert(header::LOCATION, v);
    }
    Ok(resp)
}

/// Creates a link in `ws` as its caller, exactly as `POST /v1/links`
/// does: the template expanded, every field checked and screened, the
/// workspace's quota and hourly limit applied, caches told and flagged
/// URLs held for review. Shared with the console (src/console.rs), whose
/// caller has already been allowed `links:write`.
pub(crate) async fn create(
    app: &App,
    ws: &Workspace,
    mut req: CreateLink,
) -> Result<StoredLink, ApiError> {
    crate::templates::expand(&ws.tenant(&app.db), &mut req).await?;
    let (new, flags) = validate_create(app, ws.principal.owner.clone(), req).await?;
    let link = ws
        .tenant(&app.db)
        .insert_link(&new, app.cfg.code_length)
        .await
        .inspect_err(|e| match e {
            DbError::Quota(q) => app.metrics.quota_exceeded(q.kind),
            DbError::Velocity(v) => app.metrics.velocity_exceeded(v),
            _ => {}
        })?;
    // The code may be cached as "not found" here; other instances hear
    // about it through the change notification sent with the insert.
    app.resolver
        .invalidate(&link_key(link.domain_id, &link.code));
    tracing::info!(code = %link.code, "link created");
    crate::abuse::hold_links(app, &[link.id], &flags).await;
    Ok(link)
}

pub async fn list_links(
    State(app): State<Arc<App>>,
    ws: Allowed<LinksRead>,
    StrictQuery(q): StrictQuery<ListQuery>,
) -> Result<Response, ApiError> {
    let limit = q.limit.unwrap_or(DEFAULT_PAGE);
    if !(1..=MAX_PAGE).contains(&limit) {
        return Err(ApiError::invalid(format!("limit must be 1 to {MAX_PAGE}")));
    }
    let before = match q.cursor.as_deref() {
        None => None,
        Some(c) => Some(decode_cursor(c).ok_or_else(|| ApiError::invalid("cursor is not valid"))?),
    };
    let filter = q.filter()?;
    // One extra row tells whether another page exists.
    let mut links = ws
        .tenant(&app.db)
        .list_links(&filter, before, i64::from(limit) + 1)
        .await?;
    let next_cursor = if links.len() > limit as usize {
        links.truncate(limit as usize);
        links.last().map(|l| encode_cursor(l.id))
    } else {
        None
    };
    let body = LinkList {
        links: links
            .iter()
            .map(|l| LinkView::new(l, &app.cfg.public_base_url))
            .collect(),
        next_cursor,
    };
    Ok(json(StatusCode::OK, &body))
}

#[derive(Debug, Serialize)]
struct TagList {
    tags: Vec<LabelCount>,
}

#[derive(Debug, Serialize)]
struct FolderList {
    folders: Vec<LabelCount>,
}

/// `GET /v1/tags`: the workspace's tags with their link counts.
pub async fn list_tags(
    State(app): State<Arc<App>>,
    ws: Allowed<LinksRead>,
) -> Result<Response, ApiError> {
    let tags = ws.tenant(&app.db).list_tags().await?;
    Ok(json(StatusCode::OK, &TagList { tags }))
}

/// `GET /v1/folders`: the workspace's folders with their link counts.
pub async fn list_folders(
    State(app): State<Arc<App>>,
    ws: Allowed<LinksRead>,
) -> Result<Response, ApiError> {
    let folders = ws.tenant(&app.db).list_folders().await?;
    Ok(json(StatusCode::OK, &FolderList { folders }))
}

pub async fn get_link(
    State(app): State<Arc<App>>,
    ws: Allowed<LinksRead>,
    Path(code): Path<String>,
    StrictQuery(q): StrictQuery<DomainQuery>,
) -> Result<Response, ApiError> {
    let domain = domain_param(q.domain);
    let link = ws.tenant(&app.db).link(&code, domain.as_deref()).await?;
    Ok(link_response(
        StatusCode::OK,
        &link,
        &app.cfg.public_base_url,
    ))
}

/// A link as JSON, with its ETag (src/api_v2.rs).
pub(crate) fn link_response(status: StatusCode, link: &StoredLink, base_url: &str) -> Response {
    crate::api_v2::with_etag(
        json(status, &LinkView::new(link, base_url)),
        &crate::api_v2::link_etag(link.created_at, link.version),
    )
}

/// Validates a change request into the patch it makes, and the URLs that
/// hold the links it changes for review ([`crate::abuse::hold_links`]); a
/// request that changes nothing is refused. Shared by
/// `PATCH /v1/links/{code}` and bulk patches (src/jobs.rs).
pub(crate) async fn validate_patch(
    app: &App,
    req: PatchLink,
) -> Result<(LinkPatch, Flags), ApiError> {
    let mut patch = LinkPatch {
        destinations: validate_destinations(app, req.url, req.destinations, false)?,
        redirect_status: req.redirect_type.map(validate_status).transpose()?,
        expires_at: req
            .expires_at
            .map(|e| e.map(validate_expiry).transpose())
            .transpose()?,
        max_clicks: req
            .max_clicks
            .map(|m| m.map(validate_max_clicks).transpose())
            .transpose()?,
        geo: req
            .geo
            .map(|g| g.map(validate_geo).transpose())
            .transpose()?,
        fallback_url: req
            .fallback_url
            .map(|f| f.map(|u| validate_fallback(app, u)).transpose())
            .transpose()?,
        enabled: req.enabled,
        health_check: req.health_check,
        rules: req
            .rules
            .map(|r| validate_rules(app, r.unwrap_or_default()))
            .transpose()?,
        app: req
            .app
            .map(|a| {
                a.map(|a| validate_app(app, a))
                    .transpose()
                    .map(Option::flatten)
            })
            .transpose()?,
        protection: None,
        conversion_window_days: req
            .conversion_window_days
            .map(|w| w.map(validate_window).transpose())
            .transpose()?,
        optimize_conversions: req.optimize_conversions,
        tags: req
            .tags
            .map(|t| validate_tags(&t.unwrap_or_default()))
            .transpose()?,
        folder: req
            .folder
            .map(|f| f.as_deref().map(validate_folder).transpose())
            .transpose()?,
    };
    let flags = reputation::screen(
        app,
        &link_urls(
            patch.destinations.as_deref(),
            patch.fallback_url.as_ref().and_then(Option::as_deref),
            patch.rules.as_ref(),
            patch.app.as_ref().and_then(Option::as_ref),
        ),
    )
    .await?;
    // Last, so a bad request costs no hash.
    patch.protection = match req.protection {
        None => None,
        Some(None) => Some(ProtectionPatch::CLEAR),
        Some(Some(p)) => Some(validate_protection(app, p, false).await?),
    };
    let empty = patch.destinations.is_none()
        && patch.redirect_status.is_none()
        && patch.expires_at.is_none()
        && patch.max_clicks.is_none()
        && patch.geo.is_none()
        && patch.fallback_url.is_none()
        && patch.enabled.is_none()
        && patch.health_check.is_none()
        && patch.rules.is_none()
        && patch.app.is_none()
        && patch.conversion_window_days.is_none()
        && patch.optimize_conversions.is_none()
        && patch.tags.is_none()
        && patch.folder.is_none()
        && patch
            .protection
            .as_ref()
            .is_none_or(|p| *p == ProtectionPatch::default());
    if empty {
        return Err(ApiError::invalid("the request changes nothing"));
    }
    Ok((patch, flags))
}

pub async fn update_link(
    State(app): State<Arc<App>>,
    ws: Allowed<LinksWrite>,
    Path(code): Path<String>,
    StrictQuery(q): StrictQuery<DomainQuery>,
    StrictJson(req): StrictJson<PatchLink>,
) -> Result<Response, ApiError> {
    let domain = domain_param(q.domain);
    let link = update(&app, &ws, &code, domain.as_deref(), req, None).await?;
    Ok(link_response(
        StatusCode::OK,
        &link,
        &app.cfg.public_base_url,
    ))
}

/// Changes the link with `code` on `domain` in `ws` as its caller, exactly
/// as `PATCH /v1/links/{code}` does. With `expected_version`, the change
/// is refused (`failed_precondition`) unless the link is still at that
/// version when it is locked, so a form filled in from an older version
/// cannot undo a change made since. Shared with the console.
pub(crate) async fn update(
    app: &App,
    ws: &Workspace,
    code: &str,
    domain: Option<&str>,
    req: PatchLink,
    expected_version: Option<i32>,
) -> Result<StoredLink, ApiError> {
    let (patch, flags) = validate_patch(app, req).await?;
    let link = ws
        .tenant(&app.db)
        .update_link_at(code, domain, &patch, expected_version)
        .await?;
    app.resolver
        .invalidate(&link_key(link.domain_id, &link.code));
    app.limiter.invalidate(link.id).await;
    tracing::info!(code = %link.code, "link updated");
    crate::abuse::hold_links(app, &[link.id], &flags).await;
    Ok(link)
}

pub async fn delete_link(
    State(app): State<Arc<App>>,
    ws: Allowed<LinksWrite>,
    Path(code): Path<String>,
    StrictQuery(q): StrictQuery<DomainQuery>,
) -> Result<Response, ApiError> {
    let domain = domain_param(q.domain);
    let link = ws
        .tenant(&app.db)
        .delete_link(&code, domain.as_deref())
        .await?;
    app.resolver
        .invalidate(&link_key(link.domain_id, &link.code));
    app.limiter.invalidate(link.id).await;
    tracing::info!(code = %code, "link deleted");
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub async fn link_stats(
    State(app): State<Arc<App>>,
    ws: Allowed<StatsRead>,
    Path(code): Path<String>,
    StrictQuery(q): StrictQuery<StatsQuery>,
) -> Result<Response, ApiError> {
    let to = q.to.unwrap_or_else(|| Utc::now().date_naive());
    let from = q.from.unwrap_or(to - ChronoDuration::days(29));
    if from > to {
        return Err(ApiError::invalid("from must not be after to"));
    }
    if (to - from).num_days() >= MAX_STATS_DAYS {
        return Err(ApiError::invalid(format!(
            "the range must be at most {MAX_STATS_DAYS} days"
        )));
    }
    let domain = domain_param(q.domain);
    let stats = app
        .db
        .tenant(ws.id)
        .stats(&code, domain.as_deref(), from, to)
        .await?;
    Ok(json(
        StatusCode::OK,
        &StatsView {
            code,
            from,
            to,
            stats,
        },
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveQuery {
    pub domain: Option<String>,
    pub include_bots: Option<String>,
}

/// `GET /v1/links/{code}/live`: a server-sent events stream of the link's
/// clicks as they happen, bots left out unless `include_bots=true`
/// (src/live.rs).
pub async fn link_live(
    State(app): State<Arc<App>>,
    ws: Allowed<StatsRead>,
    Path(code): Path<String>,
    StrictQuery(q): StrictQuery<LiveQuery>,
) -> Result<Response, ApiError> {
    let include_bots = match q.include_bots.as_deref().map(str::trim) {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return Err(ApiError::invalid("include_bots must be true or false")),
    };
    let domain = domain_param(q.domain);
    let link = ws.tenant(&app.db).link(&code, domain.as_deref()).await?;
    let stream = app.live.subscribe(ws.id, link.link.id).map_err(|r| {
        app.metrics.live_refused.inc();
        match r {
            Refused::Workspace => ApiError::too_many_streams(format!(
                "this workspace has {} live streams open on this server; close one first",
                app.live.config().max_per_workspace
            )),
            Refused::Instance => {
                ApiError::too_many_streams("this server has as many live streams as it allows")
            }
            Refused::Closed => ApiError::unavailable_msg("the server is shutting down"),
        }
    })?;
    let body = stream.into_body(live::View { code, include_bots });
    Ok((
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            // Proxies that buffer responses (nginx) would hold events back.
            (
                header::HeaderName::from_static("x-accel-buffering"),
                HeaderValue::from_static("no"),
            ),
        ],
        body,
    )
        .into_response())
}

/// `GET /v1/analytics`: clicks and unique visitors over any period, grouped
/// and filtered by link, country, device and referrer (src/analytics.rs).
pub async fn analytics(
    State(app): State<Arc<App>>,
    ws: Allowed<StatsRead>,
    StrictQuery(p): StrictQuery<analytics::Params>,
) -> Result<Response, ApiError> {
    let q = analytics::parse(&p, Utc::now(), app.cfg.click_hourly_retention_days)
        .map_err(ApiError::invalid)?;
    let report = run_analytics(&app, ws.id, &q).await?;
    Ok(json(
        StatusCode::OK,
        &AnalyticsView {
            from: q.from,
            to: q.to,
            granularity: q.granularity,
            group_by: &q.group_by,
            compare: q.previous.map(|(from, to)| Period { from, to }),
            report,
        },
    ))
}

/// Answers a checked analytics query for workspace `workspace_id` within
/// the cost limit, counting it in the metrics: the API's
/// `GET /v1/analytics` and the console's dashboard.
pub async fn run_analytics(
    app: &App,
    workspace_id: i64,
    q: &analytics::Query,
) -> Result<analytics::Report, ApiError> {
    let max_rows = app.cfg.analytics_max_rows;
    match analytics::run(&app.db, workspace_id, q, max_rows).await {
        Ok(report) => {
            app.metrics.analytics_queries.inc();
            app.metrics.analytics_rows.add(report.rows_scanned);
            Ok(report)
        }
        Err(analytics::QueryError::TooExpensive { max_rows }) => {
            app.metrics.analytics_refused.inc();
            Err(ApiError::too_expensive(format!(
                "this query would read more than {max_rows} rollup rows; \
                 narrow the period, filter by link or use a longer granularity"
            )))
        }
        Err(analytics::QueryError::Db(e)) => Err(e.into()),
    }
}

#[derive(Serialize)]
struct Period {
    from: DateTime<Utc>,
    to: DateTime<Utc>,
}

#[derive(Serialize)]
struct AnalyticsView<'a> {
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    granularity: analytics::Granularity,
    group_by: &'a [analytics::Dimension],
    /// The compared period, when there is one.
    compare: Option<Period>,
    #[serde(flatten)]
    report: analytics::Report,
}

/// `GET /v1/usage`: the workspace's plan, its limits and what it has used
/// this month (src/quota.rs).
pub async fn usage(
    State(app): State<Arc<App>>,
    ws: Allowed<StatsRead>,
) -> Result<Response, ApiError> {
    let usage = ws.tenant(&app.db).usage(Utc::now().date_naive()).await?;
    Ok(json(StatusCode::OK, &usage))
}

/// Largest `POST /v1/edge/clicks` body (1,000 clicks of about 200 bytes).
pub const MAX_EDGE_BODY: usize = 256 * 1024;

/// Authenticates the edge worker by its shared token. The endpoint does not
/// exist (404) unless `RELINK_EDGE_TOKEN` is set.
pub struct EdgeAuthed;

impl FromRequestParts<Arc<App>> for EdgeAuthed {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, ApiError> {
        let Some(expected) = &app.cfg.edge_token else {
            return Err(ApiError::not_found());
        };
        let given = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or_default();
        // Compare digests so the comparison is constant time whatever the lengths.
        let a = Sha256::digest(given.as_bytes());
        let b = Sha256::digest(expected.as_bytes());
        if bool::from(a.as_slice().ct_eq(b.as_slice())) {
            Ok(EdgeAuthed)
        } else {
            Err(ApiError::unauthenticated())
        }
    }
}

/// Checks one click reported by the edge and turns it into a queue event.
/// The edge is trusted to have measured honestly, not to send well-formed
/// data, so every field is checked as strictly as on the origin.
///
/// The edge reports the click's UTC day only. It sends its clicks within
/// seconds, so the click is placed at `now_ms`, the time it arrived, moved
/// into the reported day when that is yesterday or tomorrow (the last or
/// first millisecond of it), so that its day never changes.
pub fn click_from_wire(w: &WireClick, now_ms: i64) -> Result<ClickEvent, String> {
    let today = utc_day(now_ms);
    if w.link_id <= 0 {
        return Err("link_id must be positive".into());
    }
    if (w.day - today).abs() > 1 {
        return Err("day must be within a day of today (UTC)".into());
    }
    let country = match w.country.as_bytes() {
        b"XX" => UNKNOWN_COUNTRY,
        c => classify::country(Some(c))
            .filter(|parsed| parsed == c)
            .ok_or("country must be two uppercase letters or XX")?,
    };
    let device = Device::parse(&w.device).ok_or("unknown device class")?;
    let referrer = match &w.referrer {
        None => None,
        Some(r) => {
            let parsed = classify::referrer_host(Some(format!("https://{r}/").as_bytes()));
            if parsed.as_deref() != Some(r.as_str()) {
                return Err("referrer must be a lowercase host name".into());
            }
            Some(r.clone().into_boxed_str())
        }
    };
    let fingerprint: [u8; 16] = hex_decode(&w.fingerprint)
        .and_then(|b| b.try_into().ok())
        .ok_or("fingerprint must be 32 hex characters")?;
    let arm = match w.arm {
        None => None,
        Some(a) if a.version >= 1 && usize::from(a.index) < MAX_DESTINATIONS => {
            Some((a.version, a.index))
        }
        Some(_) => {
            return Err(format!(
                "arm must name a positive version and an index below {MAX_DESTINATIONS}"
            ));
        }
    };
    let start = i64::from(w.day) * 86_400_000;
    Ok(ClickEvent {
        link_id: w.link_id,
        at_ms: now_ms.clamp(start, start + 86_400_000 - 1),
        country,
        device,
        referrer,
        fingerprint,
        arm,
    })
}

/// `POST /v1/edge/clicks`: clicks served at the edge. The whole batch is
/// validated first, so a refused batch counts nothing. A batch with an id
/// is then claimed in `edge_click_batches`, and only the request that
/// claims it queues its clicks: the edge's queue delivers at least once,
/// and a batch sent again is answered 202 with `duplicate`, so the sender
/// stops, without being counted twice. A claim the database cannot make is
/// 503, which the sender retries.
pub async fn edge_clicks(
    State(app): State<Arc<App>>,
    _: EdgeAuthed,
    StrictJson(batch): StrictJson<ClickBatch>,
) -> Result<Response, ApiError> {
    if batch.clicks.len() > MAX_BATCH {
        return Err(ApiError::invalid(format!(
            "at most {MAX_BATCH} clicks per batch"
        )));
    }
    let id = match &batch.id {
        None => None,
        Some(id) => Some(
            parse_batch_id(id)
                .ok_or_else(|| ApiError::invalid("id must be 32 lowercase hex characters"))?,
        ),
    };
    let now = now_ms();
    let events = batch
        .clicks
        .iter()
        .enumerate()
        .map(|(i, c)| {
            click_from_wire(c, now).map_err(|e| ApiError::invalid(format!("clicks[{i}]: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if let Some(id) = id {
        let claimed = app.db.claim_edge_batch(&id).await.map_err(|e| {
            app.metrics.db_error(crate::metrics::DbOp::Api);
            tracing::warn!(error = %e, "could not record an edge click batch");
            ApiError::unavailable()
        })?;
        if !claimed {
            app.metrics.edge_duplicate_batches.inc();
            return Ok(json(
                StatusCode::ACCEPTED,
                &serde_json::json!({ "accepted": 0, "duplicate": true }),
            ));
        }
    }
    let accepted = events.len();
    for ev in events {
        app.click(ev);
    }
    app.metrics.edge_clicks.add(accepted as u64);
    Ok(json(
        StatusCode::ACCEPTED,
        &serde_json::json!({ "accepted": accepted }),
    ))
}

/// `POST /v1/edge/leases`: reserves a click lease for one of the edge's
/// per-link counters, from the same store and by the same rule as this
/// process's own leases (see [`crate::limiter`]), so the origin and every
/// counter together never serve more than `max_clicks`. The grant is capped
/// at `RELINK_LEASE_MAX`; 0 means the link is at its limit, has none or is
/// gone.
pub async fn edge_lease(
    State(app): State<Arc<App>>,
    _: EdgeAuthed,
    StrictJson(req): StrictJson<LeaseRequest>,
) -> Result<Response, ApiError> {
    if req.link_id <= 0 {
        return Err(ApiError::invalid("link_id must be positive"));
    }
    if req.max_lease < 1 {
        return Err(ApiError::invalid("max_lease must be at least 1"));
    }
    let max = req.max_lease.min(app.limiter.max_lease());
    let granted = app
        .limiter
        .store()
        .reserve(req.link_id, max)
        .await
        .map_err(|_| ApiError::unavailable())?;
    if granted > 0 {
        app.metrics.lease_grants.inc();
        app.metrics.edge_leased_clicks.add(granted as u64);
    }
    Ok(json(StatusCode::OK, &LeaseGrant { granted }))
}

/// `POST /v1/edge/leases/release`: an edge counter hands back the unspent
/// clicks of its lease (the link's limit changed, or it sat idle).
pub async fn edge_lease_release(
    State(app): State<Arc<App>>,
    _: EdgeAuthed,
    StrictJson(req): StrictJson<LeaseRelease>,
) -> Result<Response, ApiError> {
    if req.link_id <= 0 {
        return Err(ApiError::invalid("link_id must be positive"));
    }
    if req.clicks < 1 {
        return Err(ApiError::invalid("clicks must be at least 1"));
    }
    app.limiter
        .store()
        .release(req.link_id, req.clicks)
        .await
        .map_err(|_| ApiError::unavailable())?;
    app.metrics.edge_returned_clicks.add(req.clicks as u64);
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub async fn healthz() -> Response {
    json(StatusCode::OK, &serde_json::json!({"status": "ok"}))
}

/// Ready while not shutting down. Stays ready when the database is down,
/// because cached redirects are still served; the body says so.
pub async fn readyz(State(app): State<Arc<App>>) -> Response {
    if app.shutting_down.load(Ordering::Acquire) {
        return json(
            StatusCode::SERVICE_UNAVAILABLE,
            &serde_json::json!({"status": "shutting_down"}),
        );
    }
    let database =
        match tokio::time::timeout(std::time::Duration::from_secs(1), app.db.ping()).await {
            Ok(Ok(())) => "up",
            _ => "down",
        };
    json(
        StatusCode::OK,
        &serde_json::json!({"status": "ready", "database": database}),
    )
}

/// The OpenAPI 3.1 description of this API.
pub const OPENAPI: &str = include_str!("openapi.json");

pub async fn openapi() -> Response {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        OPENAPI,
    )
        .into_response()
}

/// Every route on the public listener, as (method, OpenAPI path). The
/// OpenAPI test checks this list against the document and the router.
/// `/` and `/{prefix}/{code}` are redirects on custom domains only and are
/// described under `/{code}`.
pub const ROUTES: &[(&str, &str)] = &[
    ("get", "/{code}"),
    ("post", "/{code}"),
    ("get", "/healthz"),
    ("get", "/readyz"),
    ("get", "/openapi.json"),
    ("get", "/.well-known/acme-challenge/{token}"),
    ("post", "/v1/links"),
    ("get", "/v1/links"),
    ("get", "/v1/tags"),
    ("get", "/v1/folders"),
    ("get", "/v1/links/{code}"),
    ("patch", "/v1/links/{code}"),
    ("delete", "/v1/links/{code}"),
    ("get", "/v1/links/{code}/stats"),
    ("get", "/v1/links/{code}/live"),
    ("get", "/v1/links/{code}/qr"),
    ("get", "/v1/links/{code}/conversions"),
    ("post", "/v1/conversions"),
    ("get", "/v1/links/{code}/versions"),
    ("post", "/v1/links/{code}/rollback"),
    ("get", "/v1/links/{code}/schedules"),
    ("post", "/v1/links/{code}/schedules"),
    ("delete", "/v1/links/{code}/schedules/{id}"),
    ("get", "/v1/analytics"),
    ("get", "/v1/usage"),
    ("post", "/v1/domains"),
    ("get", "/v1/domains"),
    ("get", "/v1/domains/{hostname}"),
    ("patch", "/v1/domains/{hostname}"),
    ("delete", "/v1/domains/{hostname}"),
    ("post", "/v1/domains/{hostname}/verify"),
    ("post", "/v1/webhooks"),
    ("get", "/v1/webhooks"),
    ("get", "/v1/webhooks/{id}"),
    ("patch", "/v1/webhooks/{id}"),
    ("delete", "/v1/webhooks/{id}"),
    ("get", "/v1/webhooks/{id}/deliveries"),
    ("get", "/v1/webhooks/{id}/deliveries/{delivery}"),
    ("post", "/v1/webhooks/{id}/deliveries/{delivery}/retry"),
    ("post", "/v1/templates"),
    ("get", "/v1/templates"),
    ("get", "/v1/templates/{name}"),
    ("patch", "/v1/templates/{name}"),
    ("delete", "/v1/templates/{name}"),
    ("post", "/v1/jobs/import"),
    ("post", "/v1/jobs/export"),
    ("post", "/v1/jobs/patch"),
    ("get", "/v1/jobs"),
    ("get", "/v1/jobs/{id}"),
    ("post", "/v1/jobs/{id}/cancel"),
    ("get", "/v1/jobs/{id}/output"),
    ("get", "/v1/auth/login"),
    ("get", "/v1/auth/callback"),
    ("get", "/v1/auth/session"),
    ("post", "/v1/auth/logout"),
    ("post", "/v1/auth/device"),
    ("post", "/v1/auth/device/token"),
    ("post", "/v1/invitations"),
    ("get", "/v1/invitations"),
    ("delete", "/v1/invitations/{id}"),
    ("get", "/v1/invites/{token}"),
    ("post", "/v1/invites/{token}/accept"),
    ("post", "/v1/edge/clicks"),
    ("post", "/v1/edge/leases"),
    ("post", "/v1/edge/leases/release"),
    ("get", "/v1/abuse/challenge"),
    ("post", "/v1/abuse/reports"),
    ("get", "/v1/moderation/cases"),
    ("get", "/v1/moderation/cases/{id}"),
    ("post", "/v1/moderation/cases/{id}/takedown"),
    ("post", "/v1/moderation/cases/{id}/dismiss"),
    ("post", "/v1/moderation/cases/{id}/restore"),
    ("post", "/v1/moderation/takedowns"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use relink_core::wire::WireArm;

    #[test]
    fn cursors_round_trip() {
        for id in [1, 42, i64::MAX] {
            assert_eq!(decode_cursor(&encode_cursor(id)), Some(id));
        }
        assert_eq!(decode_cursor(&encode_cursor(0)), None);
        assert_eq!(decode_cursor(&encode_cursor(-5)), None);
        assert_eq!(decode_cursor("zz"), None);
        assert_eq!(decode_cursor("000000000000000g"), None);
        assert_eq!(decode_cursor(""), None);
    }

    #[test]
    fn framework_errors_map_to_codes() {
        let code =
            |s: u16| framework_error(StatusCode::from_u16(s).unwrap()).map(|i| i.code.into_owned());
        assert_eq!(code(405), Some("method_not_allowed".to_owned()));
        assert_eq!(code(404), Some("not_found".to_owned()));
        assert_eq!(code(413), Some("payload_too_large".to_owned()));
        assert_eq!(code(415), Some("unsupported_media_type".to_owned()));
        assert_eq!(code(400), Some("invalid_argument".to_owned()));
        assert_eq!(code(500), Some("internal".to_owned()));
        assert_eq!(code(200), None);
        assert_eq!(code(204), None);
    }

    #[test]
    fn edge_clicks_are_validated() {
        let ok = WireClick {
            link_id: 3,
            day: 100,
            country: "DE".into(),
            device: "mobile".into(),
            referrer: Some("news.example.org".into()),
            fingerprint: "ab".repeat(16),
            arm: None,
        };
        const DAY: i64 = 86_400_000;
        let ev = click_from_wire(&ok, 100 * DAY + 3_600_000).unwrap();
        assert_eq!(
            (ev.link_id, ev.country, ev.device),
            (3, *b"DE", Device::Mobile)
        );
        assert_eq!(ev.fingerprint, [0xab; 16]);
        assert_eq!(ev.arm, None);
        let assigned = WireClick {
            arm: Some(WireArm {
                version: 4,
                index: 9,
            }),
            ..ok.clone()
        };
        assert_eq!(
            click_from_wire(&assigned, 100 * DAY).unwrap().arm,
            Some((4, 9))
        );
        // Placed when it arrived, inside the reported day.
        assert_eq!(
            (ev.at_ms, ev.day(), ev.hour()),
            (100 * DAY + 3_600_000, 100, 2401)
        );
        // Reported for yesterday or tomorrow: the nearest end of that day.
        let late = click_from_wire(
            &WireClick {
                country: "XX".into(),
                referrer: None,
                ..ok.clone()
            },
            101 * DAY + 5,
        )
        .unwrap();
        assert_eq!((late.at_ms, late.day()), (101 * DAY - 1, 100));
        let early = click_from_wire(&ok, 99 * DAY + 7).unwrap();
        assert_eq!((early.at_ms, early.day()), (100 * DAY, 100));
        let bad = [
            WireClick {
                link_id: 0,
                ..ok.clone()
            },
            WireClick {
                day: 98,
                ..ok.clone()
            },
            WireClick {
                country: "de".into(),
                ..ok.clone()
            },
            WireClick {
                country: "DEU".into(),
                ..ok.clone()
            },
            WireClick {
                device: "phone".into(),
                ..ok.clone()
            },
            WireClick {
                referrer: Some("News.Example.org".into()),
                ..ok.clone()
            },
            WireClick {
                referrer: Some("a/b".into()),
                ..ok.clone()
            },
            WireClick {
                referrer: Some(String::new()),
                ..ok.clone()
            },
            WireClick {
                fingerprint: "ab".into(),
                ..ok.clone()
            },
            WireClick {
                fingerprint: "zz".repeat(16),
                ..ok.clone()
            },
            WireClick {
                arm: Some(WireArm {
                    version: 1,
                    index: 10,
                }),
                ..ok.clone()
            },
            WireClick {
                arm: Some(WireArm {
                    version: 0,
                    index: 0,
                }),
                ..ok.clone()
            },
        ];
        for b in bad {
            assert!(click_from_wire(&b, 100 * DAY).is_err(), "{b:?}");
        }
    }

    #[test]
    fn request_ids() {
        assert!(valid_request_id("abc-123_x.y"));
        assert!(!valid_request_id(""));
        assert!(!valid_request_id("a b"));
        assert!(!valid_request_id("<script>"));
        assert!(!valid_request_id(&"a".repeat(65)));
        assert_eq!(new_request_id().len(), 16);
    }

    #[test]
    fn patch_distinguishes_null_from_absent() {
        let p: PatchLink = serde_json::from_str(r#"{"expires_at":null,"enabled":false}"#).unwrap();
        assert_eq!(p.expires_at, Some(None));
        assert!(p.max_clicks.is_none());
        let p: PatchLink = serde_json::from_str(r#"{"max_clicks":5}"#).unwrap();
        assert_eq!(p.max_clicks, Some(Some(5)));
        assert!(serde_json::from_str::<PatchLink>(r#"{"nope":1}"#).is_err());
    }

    #[test]
    fn simple_validators() {
        for s in [301, 302, 307, 308] {
            assert_eq!(validate_status(s), Ok(s));
        }
        assert!(validate_status(303).is_err());
        assert!(validate_max_clicks(0).is_err());
        assert!(validate_max_clicks(MAX_CLICKS_LIMIT + 1).is_err());
        assert!(validate_expiry(Utc::now() - ChronoDuration::seconds(1)).is_err());
        assert!(validate_expiry(Utc::now() + ChronoDuration::days(MAX_EXPIRY_DAYS + 1)).is_err());
        assert!(validate_expiry(Utc::now() + ChronoDuration::days(1)).is_ok());
        let g = validate_geo(GeoInput {
            mode: GeoMode::Allow,
            countries: vec!["us".into(), "US".into(), "de".into()],
        })
        .unwrap();
        assert_eq!(g.countries, vec![*b"US", *b"DE"]);
        for bad in [vec![], vec!["USA".to_string()], vec!["1A".to_string()]] {
            assert!(
                validate_geo(GeoInput {
                    mode: GeoMode::Deny,
                    countries: bad
                })
                .is_err()
            );
        }
    }

    #[test]
    fn db_errors_map_to_api_errors() {
        assert_eq!(ApiError::from(DbError::NotFound).code, "not_found");
        assert_eq!(ApiError::from(DbError::Conflict).code, "already_exists");
        assert_eq!(
            ApiError::from(DbError::Unavailable("x".into())).status,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(ApiError::from(DbError::Other("x".into())).code, "internal");
    }
}
