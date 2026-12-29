//! Device sign-in: the OAuth 2.0 device authorization grant (RFC 8628),
//! for programs that cannot show a sign-in page of their own, such as the
//! relink command line (docs/DESIGN.md, "Device sign-in").
//!
//! 1. The program posts its `client_id` (a name shown to the person, any
//!    1 to [`MAX_CLIENT_NAME`] printable characters) and optionally a
//!    space-separated `scope` to `POST /v1/auth/device`. It gets a device
//!    code, which only it holds (only its SHA-256 is stored), and a user
//!    code of eight consonants such as `BCDF-GHJK`, with the console page
//!    to type it in and how often to poll. Both expire after
//!    [`REQUEST_TTL`].
//! 2. The person opens `/console/device`, signed in, checks the code and
//!    the program's name, picks a workspace and approves or denies. The
//!    scopes recorded are those asked for that the person's role there
//!    grants (every scope it grants when none were asked for).
//! 3. Meanwhile the program polls `POST /v1/auth/device/token` with the
//!    device code, no more often than the interval. Early polls are
//!    answered `slow_down` and lengthen the interval by
//!    [`SLOW_DOWN_STEP_S`] seconds. Once approved, the first poll deletes
//!    the request and creates an API key for the person who approved, in
//!    their workspace, with the approved scopes, lasting [`KEY_DAYS`]
//!    days: one transaction that re-reads their role, as creating a key in
//!    the console does, and is audited as `key.create` by their session.
//!    The key is in that answer and nowhere else.
//!
//! The two endpoints speak OAuth: form-encoded requests, and errors as
//! `{"error": ..., "error_description": ...}` with status 400, not the
//! API's own error body. Both are unauthenticated and count against the
//! same per-address budget as the other sign-in endpoints.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Bytes, to_bytes};
use axum::extract::{Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::api::{ApiError, OwnErrorBody, json};
use crate::audit::Actor;
use crate::auth::{self, Role, Scope, Scopes};
use crate::keys::{self, KeyChangeError};
use crate::server::App;
use crate::session::auth_error;
use crate::store::{Db, DbError};
use crate::tenant::Tenant;
use crate::util::{hex_encode, secure_random};

/// The `grant_type` of a token request (RFC 8628, 3.4).
pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// The letters of a user code: no vowels, so no words, and no letters
/// easily read as digits.
pub const USER_CODE_ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
/// Letters in a user code: 20^8, about 2.6 × 10^10 codes, guessed only by
/// a signed-in person within the console's rate limits, and only while a
/// request is pending.
pub const USER_CODE_LEN: usize = 8;
/// How long a request may wait for an answer and for the program to
/// collect it.
pub const REQUEST_TTL: Duration = Duration::from_secs(900);
/// Seconds between polls at first.
pub const POLL_INTERVAL_S: i32 = 5;
/// Seconds added to the interval by each early poll.
pub const SLOW_DOWN_STEP_S: i32 = 5;
/// The longest the interval grows to.
pub const MAX_INTERVAL_S: i32 = 300;
/// How long a key made by device sign-in lasts.
pub const KEY_DAYS: u64 = 90;
/// Longest `client_id`.
pub const MAX_CLIENT_NAME: usize = 64;
/// Largest request body read.
const MAX_FORM: usize = 4 * 1024;
const DEVICE_CODE_PREFIX: &str = "rld_";

/// A new user code from the OS CSPRNG, unformatted.
pub fn generate_user_code() -> String {
    let mut code = String::with_capacity(USER_CODE_LEN);
    while code.len() < USER_CODE_LEN {
        let mut b = [0u8; 16];
        secure_random(&mut b);
        // 240 is the largest multiple of 20 a byte holds: rejecting the
        // rest keeps every letter equally likely.
        for x in b.into_iter().filter(|&x| x < 240) {
            if code.len() < USER_CODE_LEN {
                code.push(USER_CODE_ALPHABET[usize::from(x % 20)] as char);
            }
        }
    }
    code
}

/// A user code as typed (any case, with or without the dash and spaces)
/// in its stored form, or `None` if it cannot be one.
pub fn normalize_user_code(typed: &str) -> Option<String> {
    let code: String = typed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (code.len() == USER_CODE_LEN && code.bytes().all(|b| USER_CODE_ALPHABET.contains(&b)))
        .then_some(code)
}

/// A stored user code as shown: `BCDF-GHJK`.
pub fn format_user_code(code: &str) -> String {
    match code.split_at_checked(USER_CODE_LEN / 2) {
        Some((a, b)) => format!("{a}-{b}"),
        None => code.to_owned(),
    }
}

/// A new device code: `rld_` and 64 hex characters.
pub fn generate_device_code() -> String {
    let mut b = [0u8; 32];
    secure_random(&mut b);
    format!("{DEVICE_CODE_PREFIX}{}", hex_encode(&b))
}

fn is_well_formed_device_code(code: &str) -> bool {
    code.strip_prefix(DEVICE_CODE_PREFIX)
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn hash_device_code(code: &str) -> [u8; 32] {
    Sha256::digest(code.as_bytes()).into()
}

/// Whether `name` may be a `client_id`: 1 to [`MAX_CLIENT_NAME`]
/// characters, none of them control characters, not blank.
pub fn is_valid_client_name(name: &str) -> bool {
    let n = name.chars().count();
    (1..=MAX_CLIENT_NAME).contains(&n)
        && !name.trim().is_empty()
        && !name.chars().any(char::is_control)
}

/// The scopes a request asks for, from a space-separated `scope`
/// parameter (RFC 6749, 3.3); absent or empty asks for every scope the
/// approving person's role grants.
pub fn parse_scope(scope: Option<&str>) -> Result<Scopes, String> {
    let mut set = Scopes::NONE;
    for name in scope.unwrap_or("").split(' ').filter(|s| !s.is_empty()) {
        set = set
            | Scope::parse(name).ok_or_else(|| {
                format!(
                    "unknown scope {name:?}; the scopes are {}",
                    Scopes::ALL.names().join(" ")
                )
            })?;
    }
    Ok(set)
}

/// The scopes an approval grants: those asked for that `role` grants, or
/// every one it grants when none were asked for. Empty when the role
/// grants none of those asked for.
pub fn approved_scopes(asked: Scopes, role: Role) -> Scopes {
    if asked.is_empty() {
        role.grants()
    } else {
        asked.intersect(role.grants())
    }
}

// ---- Store --------------------------------------------------------------

/// A pending request, as the person approving it sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingRequest {
    pub user_code: String,
    pub client_name: String,
    /// Empty: every scope the role grants.
    pub scopes: Scopes,
    pub expires_at: DateTime<Utc>,
}

/// How a request was answered in the console.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// For this person, in this workspace, with these scopes.
    Approve {
        user_id: i64,
        workspace_id: i64,
        scopes: Scopes,
    },
    Deny {
        user_id: i64,
    },
}

/// What a poll found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Poll {
    /// No request has this device code (never, or already collected).
    Unknown,
    /// The request expired before it was answered and collected.
    Expired,
    /// The person denied it.
    Denied,
    /// Not answered yet, and polled sooner than the interval allows; the
    /// interval is now this many seconds.
    SlowDown(i32),
    /// Not answered yet.
    Pending,
    /// Approved, and now taken: the key is to be made from this.
    Approved(Approved),
}

/// An approved request, taken by the poll that will make its key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approved {
    pub client_name: String,
    pub user_id: i64,
    pub member: String,
    pub workspace_id: i64,
    pub scopes: Scopes,
}

fn scopes_of(row: &sqlx::postgres::PgRow) -> Result<Scopes, sqlx::Error> {
    let names: Vec<String> = row.try_get("scopes")?;
    Scopes::from_names(&names).map_err(|e| sqlx::Error::Decode(e.into()))
}

impl Db {
    /// Stores a new request and returns its user code, drawing another
    /// code in the unlikely case one is taken by a live request.
    pub async fn insert_device_request(
        &self,
        device_code: &str,
        client_name: &str,
        scopes: Scopes,
    ) -> Result<String, DbError> {
        for _ in 0..4 {
            let user_code = generate_user_code();
            let inserted = self
                .timed(
                    sqlx::query(
                        "INSERT INTO device_authorizations \
                                (device_code_hash, user_code, client_name, scopes, interval_s, expires_at) \
                         VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6)) \
                         ON CONFLICT (user_code) DO NOTHING",
                    )
                    .bind(&hash_device_code(device_code)[..])
                    .bind(&user_code)
                    .bind(client_name)
                    .bind(scopes.names())
                    .bind(POLL_INTERVAL_S)
                    .bind(REQUEST_TTL.as_secs_f64())
                    .execute(self.pool()),
                )
                .await?
                .rows_affected();
            if inserted == 1 {
                return Ok(user_code);
            }
        }
        Err(DbError::Other("no free user code after four draws".into()))
    }

    /// The pending, unexpired request with this (normalized) user code.
    pub async fn pending_device_request(
        &self,
        user_code: &str,
    ) -> Result<Option<PendingRequest>, DbError> {
        let row = self
            .timed(
                sqlx::query(
                    "SELECT user_code, client_name, scopes, expires_at FROM device_authorizations \
                      WHERE user_code = $1 AND status = 'pending' AND expires_at > now()",
                )
                .bind(user_code)
                .fetch_optional(self.pool()),
            )
            .await?;
        row.map(|r| {
            Ok(PendingRequest {
                user_code: r.try_get("user_code")?,
                client_name: r.try_get("client_name")?,
                scopes: scopes_of(&r)?,
                expires_at: r.try_get("expires_at")?,
            })
        })
        .transpose()
        .map_err(|e: sqlx::Error| DbError::from(e))
    }

    /// Records the answer to the pending, unexpired request with this user
    /// code. False if there is none: it expired, or was answered first.
    pub async fn answer_device_request(
        &self,
        user_code: &str,
        answer: Answer,
    ) -> Result<bool, DbError> {
        let (status, user_id, workspace_id, scopes) = match answer {
            Answer::Approve {
                user_id,
                workspace_id,
                scopes,
            } => (
                "approved",
                user_id,
                Some(workspace_id),
                Some(scopes.names()),
            ),
            Answer::Deny { user_id } => ("denied", user_id, None, None),
        };
        let n = self
            .timed(
                sqlx::query(
                    "UPDATE device_authorizations \
                        SET status = $2, user_id = $3, workspace_id = $4, \
                            scopes = COALESCE($5, scopes) \
                      WHERE user_code = $1 AND status = 'pending' AND expires_at > now()",
                )
                .bind(user_code)
                .bind(status)
                .bind(user_id)
                .bind(workspace_id)
                .bind(scopes)
                .execute(self.pool()),
            )
            .await?
            .rows_affected();
        Ok(n == 1)
    }

    /// One poll with `device_code` from `client_name` (if the program sent
    /// its `client_id` again): notes the time, slows an early poller down,
    /// and takes an approved request. A request that expired or was denied
    /// is deleted once reported, as is one taken.
    pub async fn poll_device_request(
        &self,
        device_code: &str,
        client_name: Option<&str>,
    ) -> Result<Poll, DbError> {
        let hash = hash_device_code(device_code);
        self.timed(async {
            let mut tx = self.pool().begin().await?;
            let Some(row) = sqlx::query(
                "WITH old AS ( \
                     SELECT device_code_hash, \
                            polled_at IS NOT NULL \
                              AND now() < polled_at + make_interval(secs => interval_s) AS early \
                       FROM device_authorizations WHERE device_code_hash = $1 FOR UPDATE) \
                 UPDATE device_authorizations d \
                    SET polled_at = now(), \
                        interval_s = CASE WHEN old.early AND d.status = 'pending' \
                                          THEN least(d.interval_s + $2, $3) ELSE d.interval_s END \
                   FROM old WHERE d.device_code_hash = old.device_code_hash \
                 RETURNING d.status, d.expires_at <= now() AS expired, old.early, d.interval_s, \
                           d.client_name, d.user_id, d.workspace_id, d.scopes, \
                           (SELECT member FROM users WHERE id = d.user_id) AS member",
            )
            .bind(&hash[..])
            .bind(SLOW_DOWN_STEP_S)
            .bind(MAX_INTERVAL_S)
            .fetch_optional(&mut *tx)
            .await?
            else {
                return Ok(Poll::Unknown);
            };
            let stored_name: String = row.try_get("client_name")?;
            if client_name.is_some_and(|n| n != stored_name) {
                // Another program's code: as if there were none.
                tx.rollback().await?;
                return Ok(Poll::Unknown);
            }
            let status: String = row.try_get("status")?;
            let expired: bool = row.try_get("expired")?;
            let poll = if expired {
                Poll::Expired
            } else if status == "denied" {
                Poll::Denied
            } else if status == "approved" {
                Poll::Approved(Approved {
                    client_name: stored_name,
                    user_id: row.try_get("user_id")?,
                    member: row.try_get("member")?,
                    workspace_id: row.try_get("workspace_id")?,
                    scopes: scopes_of(&row)?,
                })
            } else if row.try_get("early")? {
                Poll::SlowDown(row.try_get("interval_s")?)
            } else {
                Poll::Pending
            };
            if matches!(poll, Poll::Expired | Poll::Denied | Poll::Approved(_)) {
                sqlx::query("DELETE FROM device_authorizations WHERE device_code_hash = $1")
                    .bind(&hash[..])
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            Ok(poll)
        })
        .await
    }

    /// Deletes expired requests. Returns how many.
    pub async fn purge_device_requests(&self) -> Result<u64, DbError> {
        self.timed(
            sqlx::query("DELETE FROM device_authorizations WHERE expires_at <= now()")
                .execute(self.pool()),
        )
        .await
        .map(|r| r.rows_affected())
    }
}

// ---- Endpoints ----------------------------------------------------------

/// An OAuth error answer (RFC 6749, 5.2).
fn oauth_error(
    error: &str,
    description: impl Into<String>,
    extra: Option<(&str, Value)>,
) -> Response {
    let mut body = json!({ "error": error, "error_description": description.into() });
    if let Some((k, v)) = extra {
        body[k] = v;
    }
    let mut resp = no_store(json(StatusCode::BAD_REQUEST, &body));
    resp.extensions_mut().insert(OwnErrorBody);
    resp
}

fn no_store(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

/// The request admitted against the anonymous budget, and its form
/// parameters; or the answer to send instead.
async fn admit_form(app: &App, req: Request) -> Result<HashMap<String, String>, Box<Response>> {
    let (parts, body): (Parts, _) = req.into_parts();
    let client = crate::api::client_addr(app, &parts);
    app.auth
        .admit_anonymous(client)
        .map_err(|e| Box::new(auth_error(e).into_response()))?;
    let form_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| {
            v.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !form_type {
        return Err(Box::new(oauth_error(
            "invalid_request",
            "send the parameters as application/x-www-form-urlencoded",
            None,
        )));
    }
    let body: Bytes = to_bytes(body, MAX_FORM).await.map_err(|_| {
        Box::new(oauth_error(
            "invalid_request",
            format!("the request body is over {MAX_FORM} bytes"),
            None,
        ))
    })?;
    let mut form = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(&body) {
        if form.insert(k.to_string(), v.into_owned()).is_some() {
            return Err(Box::new(oauth_error(
                "invalid_request",
                format!("{k} is sent more than once"),
                None,
            )));
        }
    }
    Ok(form)
}

/// `POST /v1/auth/device`: starts a device sign-in (RFC 8628, 3.1 and 3.2).
pub async fn authorize(State(app): State<Arc<App>>, req: Request) -> Response {
    let form = match admit_form(&app, req).await {
        Ok(f) => f,
        Err(resp) => return *resp,
    };
    let Some(client_name) = form.get("client_id").filter(|n| is_valid_client_name(n)) else {
        return oauth_error(
            "invalid_request",
            format!(
                "client_id: the program's name, 1 to {MAX_CLIENT_NAME} characters with no \
                 control characters, shown to the person approving"
            ),
            None,
        );
    };
    let scopes = match parse_scope(form.get("scope").map(String::as_str)) {
        Ok(s) => s,
        Err(e) => return oauth_error("invalid_scope", e, None),
    };
    let device_code = generate_device_code();
    let user_code = match app
        .db
        .insert_device_request(&device_code, client_name, scopes)
        .await
    {
        Ok(c) => c,
        Err(e) => return ApiError::from(e).into_response(),
    };
    let page = format!(
        "{}{}/device",
        app.cfg.public_base_url.trim_end_matches('/'),
        relink_console::BASE
    );
    let shown = format_user_code(&user_code);
    tracing::info!(client = %client_name, "device sign-in started");
    no_store(json(
        StatusCode::OK,
        &json!({
            "device_code": device_code,
            "user_code": shown,
            "verification_uri": page,
            "verification_uri_complete": format!("{page}?code={shown}"),
            "expires_in": REQUEST_TTL.as_secs(),
            "interval": POLL_INTERVAL_S,
        }),
    ))
}

/// `POST /v1/auth/device/token`: one poll (RFC 8628, 3.4 and 3.5).
pub async fn token(State(app): State<Arc<App>>, req: Request) -> Response {
    let form = match admit_form(&app, req).await {
        Ok(f) => f,
        Err(resp) => return *resp,
    };
    match form.get("grant_type").map(String::as_str) {
        Some(GRANT_TYPE) => {}
        Some(other) => {
            return oauth_error(
                "unsupported_grant_type",
                format!("grant_type {other:?} is not served here; use {GRANT_TYPE}"),
                None,
            );
        }
        None => return oauth_error("invalid_request", format!("grant_type: {GRANT_TYPE}"), None),
    }
    let Some(device_code) = form.get("device_code") else {
        return oauth_error(
            "invalid_request",
            "device_code: the code POST /v1/auth/device gave",
            None,
        );
    };
    let unknown = || {
        oauth_error(
            "invalid_grant",
            "no sign-in request has this device_code: it was never issued, or its key was \
             collected already",
            None,
        )
    };
    if !is_well_formed_device_code(device_code) {
        return unknown();
    }
    let poll = match app
        .db
        .poll_device_request(device_code, form.get("client_id").map(String::as_str))
        .await
    {
        Ok(p) => p,
        Err(e) => return ApiError::from(e).into_response(),
    };
    match poll {
        Poll::Unknown => unknown(),
        Poll::Expired => oauth_error(
            "expired_token",
            format!(
                "the request expired after {} minutes without being approved; start again",
                REQUEST_TTL.as_secs() / 60
            ),
            None,
        ),
        Poll::Denied => oauth_error("access_denied", "the request was denied", None),
        Poll::SlowDown(interval) => oauth_error(
            "slow_down",
            format!("poll at most once every {interval} seconds"),
            Some(("interval", json!(interval))),
        ),
        Poll::Pending => oauth_error(
            "authorization_pending",
            "not approved yet: keep polling at the interval",
            None,
        ),
        Poll::Approved(a) => issue_key(&app, a).await,
    }
}

/// Makes the key for an approved request taken by a poll.
async fn issue_key(app: &App, a: Approved) -> Response {
    let secret = auth::generate_key();
    let name = format!("{} (device sign-in)", a.client_name);
    let new = keys::NewKey {
        name: &name,
        scopes: a.scopes,
        lifetime: Some(Duration::from_secs(KEY_DAYS * 86_400)),
        hash: auth::hash_key(&secret),
    };
    let tenant =
        Tenant::new(&app.db, a.workspace_id).acting_as(Actor::session(&a.member, a.user_id));
    let created = match tenant.create_own_api_key(&new).await {
        Ok(k) => k,
        Err(KeyChangeError::Db(e)) => return ApiError::from(e).into_response(),
        // Removed from the workspace, or demoted below the approved
        // scopes, since approving.
        Err(e) => {
            app.metrics.permission_denied.inc();
            return oauth_error(
                "access_denied",
                format!("the approval no longer holds: {e}"),
                None,
            );
        }
    };
    tracing::info!(key = created.id, workspace = a.workspace_id, scopes = %created.scopes, "API key created by device sign-in");
    let expires_in = created
        .expires_at
        .map(|t| (t - Utc::now()).num_seconds().max(0));
    no_store(json(
        StatusCode::OK,
        &json!({
            "access_token": secret,
            "token_type": "Bearer",
            "expires_in": expires_in,
            "scope": created.scopes.names().join(" "),
            "key_id": created.id,
            "workspace_id": a.workspace_id,
            "member": a.member,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_codes_use_only_the_alphabet_evenly() {
        let mut counts = [0u32; 20];
        for _ in 0..2_000 {
            let c = generate_user_code();
            assert_eq!(c.len(), USER_CODE_LEN);
            for b in c.bytes() {
                let i = USER_CODE_ALPHABET.iter().position(|&a| a == b).unwrap();
                counts[i] += 1;
            }
            assert_eq!(normalize_user_code(&c).as_deref(), Some(c.as_str()));
        }
        // 16,000 letters, 800 expected each; a biased draw would be far off.
        assert!(
            counts.iter().all(|&n| (600..1_000).contains(&n)),
            "{counts:?}"
        );
    }

    #[test]
    fn typed_user_codes() {
        assert_eq!(
            normalize_user_code("bcdf-ghjk").as_deref(),
            Some("BCDFGHJK")
        );
        assert_eq!(
            normalize_user_code(" BCDF GHJK ").as_deref(),
            Some("BCDFGHJK")
        );
        assert_eq!(normalize_user_code("BCDFGHJK").as_deref(), Some("BCDFGHJK"));
        for bad in [
            "",
            "BCDF-GHJ",
            "BCDF-GHJKL",
            "ABCD-FGHJ",
            "BCDF-GHJ1",
            "BCDF_GHJK",
            "ВCDF-GHJK",
        ] {
            assert_eq!(normalize_user_code(bad), None, "{bad}");
        }
        assert_eq!(format_user_code("BCDFGHJK"), "BCDF-GHJK");
    }

    #[test]
    fn device_codes() {
        let c = generate_device_code();
        assert!(is_well_formed_device_code(&c), "{c}");
        assert_ne!(c, generate_device_code());
        assert!(!is_well_formed_device_code("rld_00"));
        assert!(!is_well_formed_device_code(&c.replace("rld_", "rlk_")));
        assert!(!is_well_formed_device_code(&format!(
            "{}g",
            &c[..c.len() - 1]
        )));
    }

    #[test]
    fn client_names() {
        assert!(is_valid_client_name("relink-cli"));
        assert!(is_valid_client_name("relink CLI on build-7"));
        assert!(is_valid_client_name(&"é".repeat(MAX_CLIENT_NAME)));
        assert!(!is_valid_client_name(""));
        assert!(!is_valid_client_name("   "));
        assert!(!is_valid_client_name("a\nb"));
        assert!(!is_valid_client_name(&"a".repeat(MAX_CLIENT_NAME + 1)));
    }

    #[test]
    fn scopes_asked_for_and_approved() {
        assert_eq!(parse_scope(None), Ok(Scopes::NONE));
        assert_eq!(parse_scope(Some("")), Ok(Scopes::NONE));
        let asked = parse_scope(Some("links:read  stats:read")).unwrap();
        assert_eq!(asked.names(), ["links:read", "stats:read"]);
        assert!(parse_scope(Some("links:read,stats:read")).is_err());
        assert!(
            parse_scope(Some("admin"))
                .unwrap_err()
                .contains("unknown scope")
        );

        assert_eq!(
            approved_scopes(Scopes::NONE, Role::Viewer),
            Role::Viewer.grants()
        );
        assert_eq!(approved_scopes(asked, Role::Owner), asked);
        let write = parse_scope(Some("links:write")).unwrap();
        assert!(approved_scopes(write, Role::Viewer).is_empty());
        let both = parse_scope(Some("links:read links:write")).unwrap();
        assert_eq!(approved_scopes(both, Role::Viewer).names(), ["links:read"]);
    }
}
