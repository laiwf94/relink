//! relink's web console: server-rendered HTML pages, mounted by the origin
//! under [`BASE`].
//!
//! The console owns its pages, forms and cookies; the origin owns the data.
//! Everything the console needs from the origin goes through the [`Backend`]
//! trait, which `relink-server` implements over its Postgres store and
//! session cache, the way `relink-edge` is written against `Kv` and
//! `Origin`. That keeps this crate free of database code, and lets its
//! tests run against an in-memory backend.
//!
//! Sign-in is the origin's OpenID Connect flow: the sign-in page links to
//! `GET /v1/auth/login?return_to=/console/...`, and the callback sets the
//! session cookie for [`BASE`] as well as for `/v1`. A page is shown to
//! the person behind a live session, in the workspace they chose (the
//! [`WORKSPACE_COOKIE`]) or else their personal one, and only there.
//!
//! Pages are plain HTML forms with no script. A form that changes anything
//! is a POST carrying the session's CSRF token in a hidden `csrf` field,
//! compared in constant time; the session cookie is `SameSite=Lax`, which
//! alone would not stop a cross-site form post on every browser.

use std::future::Future;
use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use subtle::ConstantTimeEq;

mod audit;
pub mod chart;
mod dashboard;
mod device;
mod domains;
mod jobs;
mod keys;
mod links;
mod members;
pub mod multipart;
mod rules;
mod webhooks;

pub use audit::{AUDIT_PAGE, AuditEntry, AuditPage, AuditQuery, older_href};
pub use dashboard::{
    Compare, Granularity, Point, Share, Stats, StatsQuery, link_param, parse_link,
};
pub use device::{DeviceAnswer, DeviceRequest};
pub use domains::{Certificate, CustomDomain, MAX_DOMAIN_INPUT, parse_new_domain};
pub use jobs::{
    Download, ExportInput, IMPORT_COLUMNS, JOB_FORMATS, Job, JobPage, JobRowError, import_format,
    parse_export,
};
pub use keys::{
    ApiKey, CreatedKey, MAX_KEY_DAYS, NewKey, SCOPES, may_revoke, parse_new_key, role_scopes,
};
pub use links::{
    Destination, Expiry, Link, LinkInput, LinkKey, LinkPage, LinkQuery, NewLinkInput,
    parse_destinations, parse_expiry,
};
pub use members::{
    CreatedInvitation, Invitation, InvitePreview, Invitee, Joined, Member, NewInvitation,
    grantable, manages, parse_invitation,
};
pub use relink_core::rules_v2::{Condition, Rule};
pub use rules::{AddRule, describe};
pub use webhooks::{
    Attempt, DELIVERY_STATES, Delivery, DeliveryDetail, DeliveryPage, EVENTS,
    MAX_WEBHOOK_DESCRIPTION, MAX_WEBHOOK_URL, Webhook, WebhookInput, WebhookSecret, parse_webhook,
};

/// Where the origin mounts the console.
pub const BASE: &str = "/console";
/// The origin's session cookie, which the callback also sets for [`BASE`].
pub const SESSION_COOKIE: &str = "relink_session";
/// The API path the session cookie is also set for, cleared on sign-out.
pub const API_COOKIE_PATH: &str = "/v1";
/// The workspace the console shows, by ID. Only a preference: every page
/// checks it against the person's memberships.
pub const WORKSPACE_COOKIE: &str = "relink_console_ws";
/// The hidden form field that carries the CSRF token.
pub const CSRF_FIELD: &str = "csrf";

/// Sent with every page: nothing loads from anywhere but this origin, no
/// script runs, no form posts elsewhere and no other site frames a page.
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; style-src 'self'; \
     img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

const STYLESHEET: &str = include_str!("../assets/console.css");
/// Appended to the stylesheet's URL, so a new release is fetched afresh
/// although browsers keep the old one for a day.
pub const ASSET_VERSION: &str = env!("CARGO_PKG_VERSION");

/// A workspace the signed-in person belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Workspace {
    pub id: i64,
    pub name: String,
    /// `owner`, `admin`, `editor` or `viewer`.
    pub role: String,
    /// Their personal workspace, created at their first sign-in.
    pub personal: bool,
}

/// The person behind a live session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    pub user_id: i64,
    pub member: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    /// The session's CSRF token, which every form that changes anything
    /// must send back.
    pub csrf_token: String,
    /// Oldest first.
    pub workspaces: Vec<Workspace>,
}

/// Why the backend could not answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendError {
    /// No live session for this cookie.
    Unauthenticated,
    /// The store could not be reached.
    Unavailable,
    /// The caller is over a rate limit; try again after this many seconds.
    Busy { retry_after_s: u64 },
    /// The workspace has no such link.
    NotFound,
    /// The origin refused the request, with the HTTP status and message
    /// its API would have answered (a field that is not valid, a role that
    /// does not allow it, a quota, a version that is no longer current).
    /// Forms show the message next to what was entered.
    Rejected { status: u16, message: String },
}

/// What the console needs from the origin. `req` is the request being
/// served, for the client address and anything else the origin derives
/// from it (rate limits, read-after-write positions).
///
/// Every call about a workspace names it by ID; the console has already
/// checked that the person belongs to it, and the origin checks again,
/// with their role there, exactly as it checks an API call: a viewer who
/// posts an edit form is refused by the origin, not only by the page that
/// hid the form.
pub trait Backend: Send + Sync + 'static {
    /// What the origin keeps about a signed-in person between
    /// [`Backend::person`] and the calls a page then makes for them, so
    /// that a page checks the session once.
    type Caller: Send + Sync + 'static;

    /// The person signed in with session cookie `token`, and their
    /// workspaces.
    fn person(
        &self,
        req: &Parts,
        token: &str,
    ) -> impl Future<Output = Result<(Person, Self::Caller), BackendError>> + Send;

    /// Ends the session with cookie `token`. Ending one that has already
    /// ended is not an error.
    fn sign_out(
        &self,
        req: &Parts,
        token: &str,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    /// A page of the workspace's links, newest first, filtered as `q` asks.
    fn links(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        q: &LinkQuery,
    ) -> impl Future<Output = Result<LinkPage, BackendError>> + Send;

    /// One of the workspace's links; `NotFound` if it has no such link.
    fn link(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        key: &LinkKey,
    ) -> impl Future<Output = Result<Link, BackendError>> + Send;

    /// The workspace's verified custom domains, which a new link may be
    /// created on, by hostname.
    fn domains(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
    ) -> impl Future<Output = Result<Vec<String>, BackendError>> + Send;

    /// Creates a link, checked exactly as the API's `POST /v1/links`.
    fn create_link(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        new: &NewLinkInput,
    ) -> impl Future<Output = Result<Link, BackendError>> + Send;

    /// Changes a link's settings, checked exactly as the API's
    /// `PATCH /v1/links/{code}`, if it is still at `version`.
    fn update_link(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        key: &LinkKey,
        input: &LinkInput,
        version: i32,
    ) -> impl Future<Output = Result<Link, BackendError>> + Send;

    /// Replaces a link's targeting rules, if it is still at `version`.
    fn set_rules(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        key: &LinkKey,
        rules: &[Rule],
        version: i32,
    ) -> impl Future<Output = Result<Link, BackendError>> + Send;

    /// Clicks over the period `q` names, as a series and by country,
    /// device and referrer, answered as the API's `GET /v1/analytics`
    /// answers (`stats:read`, its limits on period and cost). A link the
    /// workspace does not have is a refusal.
    fn stats(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        q: &StatsQuery,
    ) -> impl Future<Output = Result<Stats, BackendError>> + Send;

    /// The workspace's members by name. Every member may see them.
    fn members(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
    ) -> impl Future<Output = Result<Vec<Member>, BackendError>> + Send;

    /// Gives `member` the role `role`, if the caller's role manages both
    /// their present role and that one, and the workspace keeps an owner.
    fn set_member_role(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        member: &str,
        role: &str,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    /// Removes `member`, under the same rules; anyone may remove themselves
    /// (leave), except a workspace's last owner and a personal workspace's
    /// owner.
    fn remove_member(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        member: &str,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    /// The workspace's invitations, pending first, as `GET /v1/invitations`
    /// answers (admins and owners).
    fn invitations(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
    ) -> impl Future<Output = Result<Vec<Invitation>, BackendError>> + Send;

    /// Invites someone, checked as `POST /v1/invitations` checks it.
    fn invite(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        new: &NewInvitation,
    ) -> impl Future<Output = Result<CreatedInvitation, BackendError>> + Send;

    /// Revokes a pending invitation, as `DELETE /v1/invitations/{id}`.
    fn revoke_invitation(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        id: i64,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    /// The workspace's active keys, newest first: every key for admins
    /// and owners, only the caller's own for other roles.
    fn api_keys(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
    ) -> impl Future<Output = Result<Vec<ApiKey>, BackendError>> + Send;

    /// Creates a key for the caller in the workspace, with scopes their
    /// role grants, and returns its secret, which is not kept.
    fn create_api_key(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        new: &NewKey,
    ) -> impl Future<Output = Result<CreatedKey, BackendError>> + Send;

    /// Revokes a key: the caller's own, or one whose owner the caller's
    /// role manages or who has left.
    fn revoke_api_key(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        id: i64,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    /// The workspace's custom domains by hostname, verified or not, as
    /// `GET /v1/domains` gives them (`links:read`, so every role).
    fn custom_domains(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
    ) -> impl Future<Output = Result<Vec<CustomDomain>, BackendError>> + Send;

    /// Adds a domain, unverified, checked as `POST /v1/domains` checks it
    /// (admins and owners, the plan's limit on domains).
    fn add_domain(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        hostname: &str,
    ) -> impl Future<Output = Result<CustomDomain, BackendError>> + Send;

    /// Looks a domain's TXT record up now, as
    /// `POST /v1/domains/{hostname}/verify`; the domain comes back
    /// verified or with what the lookup found instead.
    fn verify_domain(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        hostname: &str,
    ) -> impl Future<Output = Result<CustomDomain, BackendError>> + Send;

    /// Deletes a domain that has no links, as
    /// `DELETE /v1/domains/{hostname}`.
    fn delete_domain(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        hostname: &str,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    /// The workspace's webhook endpoints, oldest first, as
    /// `GET /v1/webhooks` lists them (admins and owners).
    fn webhooks(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
    ) -> impl Future<Output = Result<Vec<Webhook>, BackendError>> + Send;

    /// Registers an endpoint, checked as `POST /v1/webhooks` checks it,
    /// and returns it with its signing secret.
    fn create_webhook(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        input: &WebhookInput,
    ) -> impl Future<Output = Result<WebhookSecret, BackendError>> + Send;

    /// One endpoint, as `GET /v1/webhooks/{id}`.
    fn webhook(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        id: i64,
    ) -> impl Future<Output = Result<Webhook, BackendError>> + Send;

    /// Replaces an endpoint's settings, checked as `PATCH /v1/webhooks/{id}`.
    fn update_webhook(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        id: i64,
        input: &WebhookInput,
    ) -> impl Future<Output = Result<Webhook, BackendError>> + Send;

    /// Gives an endpoint a new signing secret and returns it, as
    /// `PATCH /v1/webhooks/{id}` with `rotate_secret`.
    fn rotate_webhook_secret(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        id: i64,
    ) -> impl Future<Output = Result<WebhookSecret, BackendError>> + Send;

    /// Deletes an endpoint and its delivery log, as
    /// `DELETE /v1/webhooks/{id}`.
    fn delete_webhook(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        id: i64,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    /// A page of an endpoint's delivery log, newest first, in one state if
    /// given, as `GET /v1/webhooks/{id}/deliveries`.
    fn webhook_deliveries(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        id: i64,
        state: Option<&str>,
        cursor: Option<&str>,
    ) -> impl Future<Output = Result<DeliveryPage, BackendError>> + Send;

    /// One delivery with its payload and every try, as
    /// `GET /v1/webhooks/{id}/deliveries/{delivery}`.
    fn webhook_delivery(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        id: i64,
        delivery: i64,
    ) -> impl Future<Output = Result<DeliveryDetail, BackendError>> + Send;

    /// Makes a failed or pending delivery due now, as
    /// `POST /v1/webhooks/{id}/deliveries/{delivery}/retry`.
    fn retry_delivery(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        id: i64,
        delivery: i64,
    ) -> impl Future<Output = Result<Delivery, BackendError>> + Send;

    /// A page of the workspace's audit log, newest first, narrowed as `q`
    /// asks (admins and owners).
    fn audit_log(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        q: &AuditQuery,
    ) -> impl Future<Output = Result<AuditPage, BackendError>> + Send;

    /// A page of the workspace's jobs, newest first, after `cursor`, as
    /// `GET /v1/jobs` lists them (`links:read`, so every role).
    fn jobs(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        cursor: Option<&str>,
    ) -> impl Future<Output = Result<JobPage, BackendError>> + Send;

    /// One job with the first rows that failed, as `GET /v1/jobs/{id}`.
    fn job(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        id: i64,
    ) -> impl Future<Output = Result<Job, BackendError>> + Send;

    /// Queues an export, as `POST /v1/jobs/export`.
    fn create_export(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        input: &ExportInput,
    ) -> impl Future<Output = Result<Job, BackendError>> + Send;

    /// Queues an import of `file` in `format` (`csv` or `ndjson`), read as
    /// it arrives and checked as `POST /v1/jobs/import` checks its body:
    /// the upload limit, the header, the active-job limit. A `file` that
    /// ends with an error queues nothing.
    fn create_import(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        format: &str,
        file: axum::body::Body,
    ) -> impl Future<Output = Result<Job, BackendError>> + Send;

    /// Cancels a queued or running job, as `POST /v1/jobs/{id}/cancel`.
    fn cancel_job(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        id: i64,
    ) -> impl Future<Output = Result<Job, BackendError>> + Send;

    /// A finished export's file, as `GET /v1/jobs/{id}/output` streams it.
    fn job_output(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        workspace: i64,
        id: i64,
    ) -> impl Future<Output = Result<Download, BackendError>> + Send;

    /// The invitation behind the link with `token`, for the signed-in
    /// person it was sent to.
    fn invitation(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        token: &str,
    ) -> impl Future<Output = Result<InvitePreview, BackendError>> + Send;

    /// Accepts the invitation with `token` for the signed-in person.
    fn accept_invitation(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        token: &str,
    ) -> impl Future<Output = Result<Joined, BackendError>> + Send;

    /// The pending device sign-in request with `user_code`, as typed
    /// (any case, with or without its dash).
    fn device_request(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        user_code: &str,
    ) -> impl Future<Output = Result<DeviceRequest, BackendError>> + Send;

    /// Approves the pending device sign-in request with `user_code` for
    /// the caller in a workspace of theirs, or denies it.
    fn answer_device(
        &self,
        req: &Parts,
        caller: &Self::Caller,
        user_code: &str,
        answer: DeviceAnswer,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;
}

/// How the origin is set up, as far as the console's pages are concerned.
#[derive(Clone, Debug)]
pub struct ConsoleConfig {
    /// Whether cookies are marked `Secure` (the origin's
    /// `RELINK_COOKIE_SECURE`).
    pub secure_cookies: bool,
    /// Whether an OpenID Connect provider is configured; without one the
    /// sign-in page says how to set one up instead of offering a link.
    pub sign_in_enabled: bool,
}

struct Console<B: Backend> {
    backend: Arc<B>,
    cfg: ConsoleConfig,
}

/// The console's routes, relative to [`BASE`]; the origin nests them there
/// with `Router::nest_service`.
pub fn router<B: Backend>(backend: Arc<B>, cfg: ConsoleConfig) -> Router {
    Router::new()
        .route("/", get(overview::<B>))
        .route("/signin", get(signin::<B>))
        .route("/signout", post(signout::<B>))
        .route("/workspace", post(switch_workspace::<B>))
        .route("/links", get(links::list::<B>).post(links::create::<B>))
        .route("/links/new", get(links::new_form::<B>))
        .route(
            "/links/{code}",
            get(links::show::<B>).post(links::save::<B>),
        )
        .route(
            "/links/{code}/rules",
            get(rules::show::<B>).post(rules::save::<B>),
        )
        .route("/links/{code}/qr", get(links::qr::<B>))
        .route("/analytics", get(dashboard::show::<B>))
        .route("/domains", get(domains::show::<B>).post(domains::add::<B>))
        .route("/domains/verify", post(domains::verify::<B>))
        .route("/domains/delete", post(domains::delete::<B>))
        .route(
            "/webhooks",
            get(webhooks::list::<B>).post(webhooks::create::<B>),
        )
        .route(
            "/webhooks/{id}",
            get(webhooks::show::<B>).post(webhooks::save::<B>),
        )
        .route("/webhooks/{id}/rotate", post(webhooks::rotate::<B>))
        .route("/webhooks/{id}/delete", post(webhooks::delete::<B>))
        .route(
            "/webhooks/{id}/deliveries/{delivery}",
            get(webhooks::delivery::<B>),
        )
        .route(
            "/webhooks/{id}/deliveries/{delivery}/retry",
            post(webhooks::retry::<B>),
        )
        .route("/jobs", get(jobs::list::<B>))
        .route("/jobs/export", post(jobs::export::<B>))
        .route("/jobs/import", post(jobs::import::<B>))
        .route("/jobs/{id}", get(jobs::show::<B>))
        .route("/jobs/{id}/cancel", post(jobs::cancel::<B>))
        .route("/jobs/{id}/download", get(jobs::download::<B>))
        .route("/audit", get(audit::show::<B>))
        .route("/keys", get(keys::show::<B>).post(keys::create::<B>))
        .route("/keys/revoke", post(keys::revoke::<B>))
        .route("/device", get(device::show::<B>).post(device::answer::<B>))
        .route("/members", get(members::show::<B>))
        .route("/members/role", post(members::set_role::<B>))
        .route("/members/remove", post(members::remove::<B>))
        .route("/invitations", post(members::invite::<B>))
        .route("/invitations/revoke", post(members::revoke::<B>))
        .route(
            "/invites/{token}",
            get(members::preview::<B>).post(members::accept::<B>),
        )
        .route("/assets/console.css", get(stylesheet))
        .fallback(not_found)
        .with_state(Arc::new(Console { backend, cfg }))
}

// ---- Templates ----------------------------------------------------------

/// What the page frame shows about the person: their name, the workspace
/// the page is about, and the token for the sign-out form.
struct Chrome {
    /// The navigation entry the page is under: `overview`, `links`,
    /// `analytics`, `jobs`, `domains`, `members`, `keys`, `webhooks` or
    /// `audit`.
    section: &'static str,
    member: String,
    display_name: Option<String>,
    csrf_token: String,
    workspace: Option<Workspace>,
}

#[derive(Template)]
#[template(path = "signin.html")]
struct SigninPage<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    login_href: Option<String>,
    signed_out: bool,
}

#[derive(Template)]
#[template(path = "overview.html")]
struct OverviewPage<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    person: &'a Person,
    others: Vec<&'a Workspace>,
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorPage<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    message: &'a str,
}

// ---- Handlers -----------------------------------------------------------

#[derive(Deserialize)]
struct SigninQuery {
    return_to: Option<String>,
    signed_out: Option<String>,
}

/// `GET /console/signin`: the page that sends a person to their provider,
/// coming back to `return_to` (a console path) once they are signed in.
async fn signin<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    Query(q): Query<SigninQuery>,
) -> Response {
    let back = q
        .return_to
        .as_deref()
        .and_then(console_path)
        .unwrap_or("/console/");
    let login_href = c
        .cfg
        .sign_in_enabled
        .then(|| format!("/v1/auth/login?return_to={}", query_escape(back)));
    page(
        StatusCode::OK,
        &SigninPage {
            chrome: None,
            title: "Sign in",
            login_href,
            signed_out: q.signed_out.is_some(),
        },
    )
}

/// `GET /console/`: who is signed in and the workspaces they can switch to.
async fn overview<B: Backend>(State(c): State<Arc<Console<B>>>, parts: Parts) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let current = s.workspace.as_ref().map(|w| w.id);
    let others = s
        .person
        .workspaces
        .iter()
        .filter(|w| Some(w.id) != current)
        .collect();
    page(
        StatusCode::OK,
        &OverviewPage {
            chrome: Some(s.chrome("overview")),
            title: "Overview",
            person: &s.person,
            others,
        },
    )
}

#[derive(Deserialize)]
pub(crate) struct CsrfForm {
    #[serde(default)]
    pub(crate) csrf: String,
}

#[derive(Deserialize)]
struct WorkspaceForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    workspace: String,
}

/// `POST /console/workspace`: makes one of the person's workspaces the one
/// the console shows.
async fn switch_workspace<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Form(f): Form<WorkspaceForm>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Some(resp) = s.refuse_csrf(&f.csrf) {
        return resp;
    }
    let Some(ws) = f
        .workspace
        .parse::<i64>()
        .ok()
        .and_then(|id| s.person.workspaces.iter().find(|w| w.id == id))
    else {
        return s.error(
            StatusCode::FORBIDDEN,
            "Not your workspace",
            "You are not a member of that workspace.",
        );
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        header::SET_COOKIE,
        cookie(
            WORKSPACE_COOKIE,
            &ws.id.to_string(),
            BASE,
            None,
            c.cfg.secure_cookies,
        ),
    );
    see_other("/console/", headers)
}

/// `POST /console/signout`: ends the session and deletes the console's
/// cookies and the API's copy of the session cookie.
async fn signout<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Form(f): Form<CsrfForm>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Some(resp) = s.refuse_csrf(&f.csrf) {
        return resp;
    }
    if let Err(e) = c.backend.sign_out(&parts, &s.token).await {
        return backend_error(e);
    }
    let secure = c.cfg.secure_cookies;
    let mut headers = HeaderMap::new();
    for (name, path) in [
        (SESSION_COOKIE, BASE),
        (SESSION_COOKIE, API_COOKIE_PATH),
        (WORKSPACE_COOKIE, BASE),
    ] {
        headers.append(header::SET_COOKIE, clear_cookie(name, path, secure));
    }
    see_other("/console/signin?signed_out=1", headers)
}

async fn stylesheet() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        STYLESHEET,
    )
        .into_response()
}

async fn not_found() -> Response {
    page(
        StatusCode::NOT_FOUND,
        &ErrorPage {
            chrome: None,
            title: "Not found",
            message: "There is no console page here.",
        },
    )
}

// ---- Sessions -----------------------------------------------------------

/// A request from a signed-in person, in the workspace its page is about.
struct Session<C> {
    token: String,
    person: Person,
    caller: C,
    workspace: Option<Workspace>,
}

impl<C> Session<C> {
    fn chrome(&self, section: &'static str) -> Chrome {
        Chrome {
            section,
            member: self.person.member.clone(),
            display_name: self.person.display_name.clone(),
            csrf_token: self.person.csrf_token.clone(),
            workspace: self.workspace.clone(),
        }
    }

    /// The refusal of a form whose CSRF token is not the session's.
    fn refuse_csrf(&self, sent: &str) -> Option<Response> {
        if csrf_matches(sent, &self.person.csrf_token) {
            None
        } else {
            Some(self.error(
                StatusCode::FORBIDDEN,
                "Form expired",
                "This form did not come from your current session. Go back, reload the page \
                 and try again.",
            ))
        }
    }

    fn error(&self, status: StatusCode, title: &str, message: &str) -> Response {
        page(
            status,
            &ErrorPage {
                chrome: Some(self.chrome("overview")),
                title,
                message,
            },
        )
    }

    /// The workspace the page is about, or the page saying there is none.
    fn in_workspace(&self) -> Result<&Workspace, Box<Response>> {
        self.workspace.as_ref().ok_or_else(|| {
            Box::new(self.error(
                StatusCode::NOT_FOUND,
                "No workspace",
                "You do not belong to any workspace, so there are no links to show.",
            ))
        })
    }

    /// The page for a backend error on a page that is not a form: what a
    /// refusal said, or the general pages for the rest.
    fn failed(&self, e: BackendError) -> Response {
        match e {
            BackendError::NotFound => self.error(
                StatusCode::NOT_FOUND,
                "Not found",
                "This workspace has no such link.",
            ),
            BackendError::Rejected { status, message } => self.error(
                StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
                "Not done",
                &message,
            ),
            e => backend_error(e),
        }
    }
}

/// Whether `role` may change links: every role but `viewer`. Only decides
/// which forms a page shows; the origin checks every change itself.
pub fn can_edit(role: &str) -> bool {
    role != "viewer"
}

/// The person behind the request's session cookie, or the response to send
/// instead: to the sign-in page (coming back here) without a live session.
async fn signed_in<B: Backend>(
    c: &Console<B>,
    parts: &Parts,
) -> Result<Session<B::Caller>, Box<Response>> {
    let to_signin = || {
        // The router sees paths with [`BASE`] already taken off.
        let here = format!(
            "{BASE}{}",
            parts.uri.path_and_query().map_or("/", |pq| pq.as_str())
        );
        let back = console_path(&here).unwrap_or("/console/");
        see_other(
            &format!("/console/signin?return_to={}", query_escape(back)),
            HeaderMap::new(),
        )
    };
    let Some(token) = read_cookie(&parts.headers, SESSION_COOKIE) else {
        return Err(Box::new(to_signin()));
    };
    let (person, caller) = match c.backend.person(parts, token).await {
        Ok(p) => p,
        Err(BackendError::Unauthenticated) => return Err(Box::new(to_signin())),
        Err(e) => return Err(Box::new(backend_error(e))),
    };
    let chosen = read_cookie(&parts.headers, WORKSPACE_COOKIE).and_then(|v| v.parse().ok());
    let workspace = current_workspace(&person.workspaces, chosen).cloned();
    Ok(Session {
        token: token.to_owned(),
        person,
        caller,
        workspace,
    })
}

/// The workspace a page is about: the chosen one if the person still
/// belongs to it, else their personal workspace, else their oldest.
pub fn current_workspace(workspaces: &[Workspace], chosen: Option<i64>) -> Option<&Workspace> {
    chosen
        .and_then(|id| workspaces.iter().find(|w| w.id == id))
        .or_else(|| workspaces.iter().find(|w| w.personal))
        .or_else(|| workspaces.first())
}

/// Whether a form's CSRF token is the session's, in constant time. An
/// empty token never matches.
pub fn csrf_matches(sent: &str, expected: &str) -> bool {
    !expected.is_empty() && bool::from(sent.as_bytes().ct_eq(expected.as_bytes()))
}

fn backend_error(e: BackendError) -> Response {
    match e {
        BackendError::Busy { retry_after_s } => {
            let mut resp = page(
                StatusCode::TOO_MANY_REQUESTS,
                &ErrorPage {
                    chrome: None,
                    title: "Too many requests",
                    message: "You are sending requests faster than the console allows. \
                              Wait a moment and try again.",
                },
            );
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(retry_after_s.max(1)));
            resp
        }
        BackendError::NotFound => page(
            StatusCode::NOT_FOUND,
            &ErrorPage {
                chrome: None,
                title: "Not found",
                message: "There is no such thing here.",
            },
        ),
        BackendError::Rejected { status, message } => page(
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
            &ErrorPage {
                chrome: None,
                title: "Not done",
                message: &message,
            },
        ),
        BackendError::Unavailable | BackendError::Unauthenticated => page(
            StatusCode::SERVICE_UNAVAILABLE,
            &ErrorPage {
                chrome: None,
                title: "Unavailable",
                message: "The console cannot reach its database right now. Links keep \
                          redirecting; try the console again in a moment.",
            },
        ),
    }
}

// ---- Responses ----------------------------------------------------------

/// A rendered page with the console's security headers. Pages are about
/// one person, so none is stored by a cache.
pub(crate) fn page<T: Template>(status: StatusCode, t: &T) -> Response {
    let body = match t.render() {
        Ok(b) => b,
        // Rendering fails only if a value's `Display` does; ours do not.
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let mut resp = (status, body).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    secure_headers(h);
    resp
}

pub(crate) fn secure_headers(h: &mut HeaderMap) {
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
}

/// 303 See Other: after a form post, the browser fetches `to` with GET.
pub(crate) fn see_other(to: &str, mut headers: HeaderMap) -> Response {
    headers.insert(
        header::LOCATION,
        HeaderValue::from_str(to).expect("console paths are escaped"),
    );
    secure_headers(&mut headers);
    (StatusCode::SEE_OTHER, headers).into_response()
}

/// `p` if it is a path inside the console that is safe to send a browser
/// back to: under [`BASE`], no `//` or backslash that a browser could read
/// as another host, and only visible ASCII.
pub fn console_path(p: &str) -> Option<&str> {
    let rest = p.strip_prefix(BASE)?;
    let ok = (rest.is_empty() || rest.starts_with(['/', '?', '#']))
        && !p.contains("//")
        && !p.contains('\\')
        && p.bytes().all(|b| b.is_ascii_graphic())
        && p.len() <= 2048;
    ok.then_some(p)
}

/// Percent-encodes everything but RFC 3986 unreserved characters and `/`,
/// for a path inside a query string.
pub fn query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

// ---- Cookies ------------------------------------------------------------

/// A `Set-Cookie` value, `HttpOnly` and `SameSite=Lax`. `value` must be
/// cookie-safe; `max_age` of `None` makes a cookie that ends with the
/// browser.
pub fn cookie(
    name: &str,
    value: &str,
    path: &str,
    max_age: Option<u64>,
    secure: bool,
) -> HeaderValue {
    let mut c = format!("{name}={value}; Path={path}; HttpOnly; SameSite=Lax");
    if let Some(age) = max_age {
        c.push_str(&format!("; Max-Age={age}"));
    }
    if secure {
        c.push_str("; Secure");
    }
    HeaderValue::from_str(&c).expect("cookie names, values and paths are header-safe")
}

/// A `Set-Cookie` value that deletes the cookie.
pub fn clear_cookie(name: &str, path: &str, secure: bool) -> HeaderValue {
    cookie(name, "", path, Some(0), secure)
}

/// The value of the first cookie called `name` across all `Cookie` headers.
pub fn read_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.trim_matches('"'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ws(id: i64, personal: bool) -> Workspace {
        Workspace {
            id,
            name: format!("w{id}"),
            role: "owner".into(),
            personal,
        }
    }

    #[test]
    fn picks_the_chosen_then_personal_then_oldest_workspace() {
        let list = [ws(1, false), ws(2, true), ws(3, false)];
        assert_eq!(current_workspace(&list, Some(3)).unwrap().id, 3);
        assert_eq!(current_workspace(&list, Some(9)).unwrap().id, 2);
        assert_eq!(current_workspace(&list, None).unwrap().id, 2);
        let shared = [ws(4, false), ws(5, false)];
        assert_eq!(current_workspace(&shared, None).unwrap().id, 4);
        assert_eq!(current_workspace(&[], Some(1)), None);
    }

    #[test]
    fn csrf_tokens() {
        assert!(csrf_matches("abc", "abc"));
        assert!(!csrf_matches("abd", "abc"));
        assert!(!csrf_matches("ab", "abc"));
        assert!(!csrf_matches("", ""));
    }

    #[test]
    fn console_paths() {
        for ok in [
            "/console",
            "/console/",
            "/console/links?q=a%20b",
            "/console#top",
        ] {
            assert_eq!(console_path(ok), Some(ok));
        }
        for bad in [
            "/",
            "/consoles",
            "/v1/links",
            "https://evil.example/console",
            "/console//evil.example",
            "/console/\\evil",
            "/console/a b",
            "/console/\u{e9}",
            &format!("/console/{}", "a".repeat(2048)),
        ] {
            assert_eq!(console_path(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn escapes_query_values() {
        assert_eq!(query_escape("/console/a?b=c&d"), "/console/a%3Fb%3Dc%26d");
        assert_eq!(query_escape("az09-._~"), "az09-._~");
    }

    #[test]
    fn cookies() {
        assert_eq!(
            cookie("a", "1", "/console", Some(60), true),
            "a=1; Path=/console; HttpOnly; SameSite=Lax; Max-Age=60; Secure"
        );
        assert_eq!(
            clear_cookie("a", "/v1", false),
            "a=; Path=/v1; HttpOnly; SameSite=Lax; Max-Age=0"
        );
        let mut h = HeaderMap::new();
        h.append(header::COOKIE, HeaderValue::from_static("x=1; a=\"2\""));
        h.append(header::COOKIE, HeaderValue::from_static("a=3"));
        assert_eq!(read_cookie(&h, "a"), Some("2"));
        assert_eq!(read_cookie(&h, "x"), Some("1"));
        assert_eq!(read_cookie(&h, "y"), None);
    }
}
