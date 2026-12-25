//! The webhooks pages: the workspace's endpoints, registering one (its
//! signing secret shown once), changing, disabling, rotating the secret of
//! and deleting one, and each endpoint's delivery log with every try and a
//! retry.
//!
//! Webhooks are for admins and owners, as the API's `/v1/webhooks` routes
//! allow: an endpoint receives every link of the workspace. Other members
//! are told so and shown nothing. The origin decides every change with the
//! API's own checks, and the pages show its refusals above the form.

use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::Deserialize;

use crate::members::manages;
use crate::{
    Backend, BackendError, Chrome, Console, CsrfForm, Session, Workspace, page, query_escape,
    see_other, signed_in,
};

/// What an endpoint can subscribe to, in the origin's order, with what
/// each is sent for.
pub const EVENTS: [(&str, &str); 4] = [
    ("link.created", "a link is created"),
    ("link.updated", "a link's settings change"),
    ("link.expired", "a link reaches its expiry time"),
    (
        "health.changed",
        "a destination's health check result changes",
    ),
];

/// The states a delivery can be in, for the log's filter.
pub const DELIVERY_STATES: [&str; 3] = ["pending", "delivered", "failed"];

/// The longest endpoint URL the form takes.
pub const MAX_WEBHOOK_URL: usize = 2048;
/// The longest description the origin stores, in characters.
pub const MAX_WEBHOOK_DESCRIPTION: usize = 200;

/// The date and time of an RFC 3339 time, to the minute, for tables.
fn minute(t: &str) -> String {
    match (t.get(..10), t.get(11..16)) {
        (Some(d), Some(hm)) => format!("{d} {hm}"),
        _ => t.to_owned(),
    }
}

/// An endpoint as `GET /v1/webhooks` gives it; never its secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Webhook {
    pub id: i64,
    pub url: String,
    /// Event names, in [`EVENTS`] order.
    pub events: Vec<String>,
    pub description: String,
    pub enabled: bool,
    pub created_by: String,
    /// RFC 3339 in UTC.
    pub created_at: String,
    pub updated_at: String,
}

impl Webhook {
    pub fn event_list(&self) -> String {
        self.events.join(", ")
    }

    pub fn created_day(&self) -> &str {
        self.created_at.get(..10).unwrap_or(&self.created_at)
    }

    pub fn href(&self) -> String {
        format!("/console/webhooks/{}", self.id)
    }

    /// The endpoint's name in a sentence: its description, or its URL.
    pub fn label(&self) -> &str {
        if self.description.is_empty() {
            &self.url
        } else {
            &self.description
        }
    }
}

/// An endpoint with its signing secret, just made or rotated: shown once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookSecret {
    pub webhook: Webhook,
    pub secret: String,
}

/// An endpoint's settings, as the form sends them; the origin checks the
/// URL (https, a public destination) and the events again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookInput {
    pub url: String,
    pub events: Vec<String>,
    pub description: String,
    pub enabled: bool,
}

/// Reads the endpoint form, or says what is wrong with it.
pub fn parse_webhook(
    url: &str,
    events: &[String],
    description: &str,
    enabled: bool,
) -> Result<WebhookInput, String> {
    let url = url.trim();
    if url.is_empty() {
        return Err("URL: enter the https URL that should receive the events".into());
    }
    if url.len() > MAX_WEBHOOK_URL || url.chars().any(char::is_control) {
        return Err(format!(
            "URL: at most {MAX_WEBHOOK_URL} characters, on one line"
        ));
    }
    let mut chosen = Vec::new();
    for e in events {
        match EVENTS.iter().find(|(name, _)| name == e) {
            Some((name, _)) => chosen.push(*name),
            None => return Err(format!("Events: unknown event {e:?}")),
        }
    }
    if chosen.is_empty() {
        return Err("Events: choose at least one event".into());
    }
    let order = |n: &&str| EVENTS.iter().position(|(e, _)| e == n);
    chosen.sort_by_key(order);
    chosen.dedup();
    let description = description.trim();
    if description.chars().count() > MAX_WEBHOOK_DESCRIPTION
        || description.chars().any(char::is_control)
    {
        return Err(format!(
            "Description: at most {MAX_WEBHOOK_DESCRIPTION} characters, on one line"
        ));
    }
    Ok(WebhookInput {
        url: url.to_owned(),
        events: chosen.into_iter().map(str::to_owned).collect(),
        description: description.to_owned(),
        enabled,
    })
}

/// A delivery as the log lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub id: i64,
    pub event_id: String,
    pub event: String,
    /// `pending`, `delivered` or `failed`.
    pub state: String,
    pub attempts: i32,
    /// RFC 3339 in UTC.
    pub created_at: String,
    /// When a pending delivery is tried next.
    pub next_attempt_at: Option<String>,
    pub delivered_at: Option<String>,
    /// The HTTP status of the last try, if it got one.
    pub last_status: Option<i16>,
    pub last_error: Option<String>,
}

impl Delivery {
    pub fn created(&self) -> String {
        minute(&self.created_at)
    }

    pub fn next_attempt(&self) -> Option<String> {
        self.next_attempt_at.as_deref().map(minute)
    }

    pub fn delivered(&self) -> Option<String> {
        self.delivered_at.as_deref().map(minute)
    }

    /// What the last try got, in words.
    pub fn outcome(&self) -> String {
        match (self.last_status, &self.last_error) {
            (Some(s), Some(e)) => format!("HTTP {s}: {e}"),
            (Some(s), None) => format!("HTTP {s}"),
            (None, Some(e)) => e.clone(),
            (None, None) if self.attempts == 0 => "not tried yet".into(),
            (None, None) => String::new(),
        }
    }

    /// Whether it can be tried again now: not once it was delivered.
    pub fn retryable(&self) -> bool {
        self.state != "delivered"
    }
}

/// A page of an endpoint's delivery log, newest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryPage {
    pub deliveries: Vec<Delivery>,
    pub next_cursor: Option<String>,
}

/// One try of a delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub attempt: i32,
    /// RFC 3339 in UTC.
    pub at: String,
    pub status: Option<i16>,
    pub duration_ms: i32,
    pub error: Option<String>,
    /// The start of the endpoint's answer, as the origin kept it.
    pub response: Option<String>,
}

impl Attempt {
    pub fn when(&self) -> String {
        minute(&self.at)
    }
}

/// A delivery with the payload sent, indented, and every try.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryDetail {
    pub delivery: Delivery,
    pub payload: String,
    pub attempts: Vec<Attempt>,
}

/// A positive ID from a path segment or a form.
fn id(raw: &str) -> Option<i64> {
    raw.trim().parse::<i64>().ok().filter(|&n| n > 0)
}

fn no_such_webhook() -> BackendError {
    BackendError::Rejected {
        status: 404,
        message: "This workspace has no such webhook.".into(),
    }
}

fn no_such_delivery() -> BackendError {
    BackendError::Rejected {
        status: 404,
        message: "This webhook has no such delivery.".into(),
    }
}

/// The endpoint form as sent, or as shown: for a new endpoint, or the
/// settings of one being changed.
#[derive(Clone, Debug, Default)]
pub(crate) struct WebhookForm {
    csrf: String,
    url: String,
    events: Vec<String>,
    description: String,
    enabled: bool,
}

impl WebhookForm {
    /// A new endpoint: enabled, for every link event.
    fn blank() -> WebhookForm {
        WebhookForm {
            events: EVENTS[..3].iter().map(|(e, _)| (*e).to_owned()).collect(),
            enabled: true,
            ..WebhookForm::default()
        }
    }

    fn of(w: &Webhook) -> WebhookForm {
        WebhookForm {
            csrf: String::new(),
            url: w.url.clone(),
            events: w.events.clone(),
            description: w.description.clone(),
            enabled: w.enabled,
        }
    }

    fn from_pairs(pairs: Vec<(String, String)>) -> WebhookForm {
        let mut f = WebhookForm::default();
        for (k, v) in pairs {
            match k.as_str() {
                "csrf" => f.csrf = v,
                "url" => f.url = v,
                "event" => f.events.push(v),
                "description" => f.description = v,
                "enabled" => f.enabled = true,
                _ => {}
            }
        }
        f
    }

    fn parse(&self) -> Result<WebhookInput, BackendError> {
        parse_webhook(&self.url, &self.events, &self.description, self.enabled).map_err(|message| {
            BackendError::Rejected {
                status: 400,
                message,
            }
        })
    }

    fn has(&self, event: &str) -> bool {
        self.events.iter().any(|e| e == event)
    }
}

/// An event as the form offers it.
struct EventChoice {
    name: &'static str,
    hint: &'static str,
    id: String,
}

fn choices() -> Vec<EventChoice> {
    EVENTS
        .iter()
        .map(|(name, hint)| EventChoice {
            name,
            hint,
            id: format!("event-{}", name.replace('.', "-")),
        })
        .collect()
}

/// The signed-in person and their workspace, for a form with a valid CSRF
/// token, or the response to send instead.
async fn form_session<B: Backend>(
    c: &Console<B>,
    parts: &Parts,
    csrf: &str,
) -> Result<(Session<B::Caller>, Workspace), Box<Response>> {
    let s = signed_in(c, parts).await?;
    if let Some(resp) = s.refuse_csrf(csrf) {
        return Err(Box::new(resp));
    }
    let ws = s.in_workspace()?.clone();
    Ok((s, ws))
}

/// The signed-in person and their workspace, for a page.
async fn page_session<B: Backend>(
    c: &Console<B>,
    parts: &Parts,
) -> Result<(Session<B::Caller>, Workspace), Box<Response>> {
    let s = signed_in(c, parts).await?;
    let ws = s.in_workspace()?.clone();
    Ok((s, ws))
}

// ---- The list -----------------------------------------------------------

#[derive(Template)]
#[template(path = "webhooks.html")]
struct WebhooksPage<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    csrf: String,
    /// Admins and owners manage webhooks; nobody else sees them.
    manage: bool,
    webhooks: Vec<Webhook>,
    choices: Vec<EventChoice>,
    f: WebhookForm,
    max_url: usize,
    max_description: usize,
    created: Option<WebhookSecret>,
    notice: Option<&'static str>,
    error: Option<String>,
}

#[derive(Default)]
struct ListOutcome {
    form: Option<WebhookForm>,
    created: Option<WebhookSecret>,
    notice: Option<&'static str>,
    error: Option<String>,
}

fn list_notice(done: Option<&str>) -> Option<&'static str> {
    match done? {
        "deleted" => Some("Webhook deleted, with its delivery log. Nothing more is sent to it."),
        _ => None,
    }
}

async fn list_page<B: Backend>(
    c: &Console<B>,
    parts: &Parts,
    s: &Session<B::Caller>,
    ws: &Workspace,
    status: StatusCode,
    outcome: ListOutcome,
) -> Response {
    let manage = manages(&ws.role, "editor");
    let webhooks = if manage {
        match c.backend.webhooks(parts, &s.caller, ws.id).await {
            Ok(w) => w,
            Err(e) => return s.failed(e),
        }
    } else {
        Vec::new()
    };
    page(
        status,
        &WebhooksPage {
            chrome: Some(s.chrome("webhooks")),
            title: "Webhooks",
            csrf: s.person.csrf_token.clone(),
            manage,
            webhooks,
            choices: choices(),
            f: outcome.form.unwrap_or_else(WebhookForm::blank),
            max_url: MAX_WEBHOOK_URL,
            max_description: MAX_WEBHOOK_DESCRIPTION,
            created: outcome.created,
            notice: outcome.notice,
            error: outcome.error,
        },
    )
}

#[derive(Deserialize)]
pub(crate) struct ListParams {
    done: Option<String>,
}

/// `GET /console/webhooks`.
pub(crate) async fn list<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Query(p): Query<ListParams>,
) -> Response {
    let (s, ws) = match page_session(&c, &parts).await {
        Ok(x) => x,
        Err(resp) => return *resp,
    };
    let outcome = ListOutcome {
        notice: list_notice(p.done.as_deref()),
        ..ListOutcome::default()
    };
    list_page(&c, &parts, &s, &ws, StatusCode::OK, outcome).await
}

/// `POST /console/webhooks`: registers an endpoint and shows its secret,
/// once.
pub(crate) async fn create<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Response {
    let f = WebhookForm::from_pairs(pairs);
    let (s, ws) = match form_session(&c, &parts, &f.csrf).await {
        Ok(x) => x,
        Err(resp) => return *resp,
    };
    let result = match f.parse() {
        Ok(input) => {
            c.backend
                .create_webhook(&parts, &s.caller, ws.id, &input)
                .await
        }
        Err(e) => Err(e),
    };
    let (status, outcome) = match result {
        Ok(created) => (
            StatusCode::CREATED,
            ListOutcome {
                created: Some(created),
                ..ListOutcome::default()
            },
        ),
        Err(BackendError::Rejected { status, message }) => (
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
            ListOutcome {
                form: Some(f),
                error: Some(message),
                ..ListOutcome::default()
            },
        ),
        Err(e) => return s.failed(e),
    };
    list_page(&c, &parts, &s, &ws, status, outcome).await
}

// ---- One endpoint -------------------------------------------------------

#[derive(Template)]
#[template(path = "webhook.html")]
struct WebhookPage<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    csrf: String,
    webhook: Webhook,
    choices: Vec<EventChoice>,
    f: WebhookForm,
    max_url: usize,
    max_description: usize,
    log: DeliveryPage,
    /// The state the log is filtered to, if any.
    state: Option<String>,
    states: [&'static str; 3],
    /// The secret, just rotated.
    secret: Option<String>,
    notice: Option<&'static str>,
    error: Option<String>,
}

impl WebhookPage<'_> {
    /// The link to the log's next page, keeping its filter.
    fn older_href(&self, cursor: &str) -> String {
        let mut href = format!("{}?cursor={}", self.webhook.href(), query_escape(cursor));
        if let Some(s) = &self.state {
            href.push_str(&format!("&state={}", query_escape(s)));
        }
        href
    }
}

#[derive(Default)]
struct DetailOutcome {
    form: Option<WebhookForm>,
    secret: Option<String>,
    notice: Option<&'static str>,
    error: Option<String>,
}

fn detail_notice(done: Option<&str>) -> Option<&'static str> {
    match done? {
        "saved" => Some("Webhook saved."),
        _ => None,
    }
}

#[derive(Deserialize, Default)]
pub(crate) struct LogParams {
    done: Option<String>,
    state: Option<String>,
    cursor: Option<String>,
}

#[allow(clippy::too_many_arguments)]
async fn detail_page<B: Backend>(
    c: &Console<B>,
    parts: &Parts,
    s: &Session<B::Caller>,
    ws: &Workspace,
    id: i64,
    q: &LogParams,
    status: StatusCode,
    outcome: DetailOutcome,
) -> Response {
    let webhook = match c.backend.webhook(parts, &s.caller, ws.id, id).await {
        Ok(w) => w,
        Err(e) => return s.failed(e),
    };
    let state = q.state.clone().filter(|s| !s.is_empty());
    let cursor = q.cursor.as_deref().filter(|c| !c.is_empty());
    let log = match c
        .backend
        .webhook_deliveries(parts, &s.caller, ws.id, id, state.as_deref(), cursor)
        .await
    {
        Ok(l) => l,
        Err(e) => return s.failed(e),
    };
    let f = outcome.form.unwrap_or_else(|| WebhookForm::of(&webhook));
    page(
        status,
        &WebhookPage {
            chrome: Some(s.chrome("webhooks")),
            title: "Webhook",
            csrf: s.person.csrf_token.clone(),
            webhook,
            choices: choices(),
            f,
            max_url: MAX_WEBHOOK_URL,
            max_description: MAX_WEBHOOK_DESCRIPTION,
            log,
            state,
            states: DELIVERY_STATES,
            secret: outcome.secret,
            notice: outcome.notice,
            error: outcome.error,
        },
    )
}

/// `GET /console/webhooks/{id}`: the endpoint's settings and its delivery
/// log, filtered by state, a page at a time.
pub(crate) async fn show<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Path(raw): Path<String>,
    Query(q): Query<LogParams>,
) -> Response {
    let (s, ws) = match page_session(&c, &parts).await {
        Ok(x) => x,
        Err(resp) => return *resp,
    };
    let Some(id) = id(&raw) else {
        return s.failed(no_such_webhook());
    };
    let outcome = DetailOutcome {
        notice: detail_notice(q.done.as_deref()),
        ..DetailOutcome::default()
    };
    detail_page(&c, &parts, &s, &ws, id, &q, StatusCode::OK, outcome).await
}

/// `POST /console/webhooks/{id}`: saves the endpoint's settings.
pub(crate) async fn save<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Path(raw): Path<String>,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Response {
    let f = WebhookForm::from_pairs(pairs);
    let (s, ws) = match form_session(&c, &parts, &f.csrf).await {
        Ok(x) => x,
        Err(resp) => return *resp,
    };
    let Some(id) = id(&raw) else {
        return s.failed(no_such_webhook());
    };
    let result = match f.parse() {
        Ok(input) => {
            c.backend
                .update_webhook(&parts, &s.caller, ws.id, id, &input)
                .await
        }
        Err(e) => Err(e),
    };
    match result {
        Ok(w) => see_other(&format!("{}?done=saved", w.href()), HeaderMap::new()),
        Err(BackendError::Rejected { status, message }) if status != 404 => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
            let outcome = DetailOutcome {
                form: Some(f),
                error: Some(message),
                ..DetailOutcome::default()
            };
            detail_page(
                &c,
                &parts,
                &s,
                &ws,
                id,
                &LogParams::default(),
                status,
                outcome,
            )
            .await
        }
        Err(e) => s.failed(e),
    }
}

/// `POST /console/webhooks/{id}/rotate`: replaces the signing secret and
/// shows the new one, once.
pub(crate) async fn rotate<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Path(raw): Path<String>,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, ws) = match form_session(&c, &parts, &f.csrf).await {
        Ok(x) => x,
        Err(resp) => return *resp,
    };
    let Some(id) = id(&raw) else {
        return s.failed(no_such_webhook());
    };
    match c
        .backend
        .rotate_webhook_secret(&parts, &s.caller, ws.id, id)
        .await
    {
        Ok(rotated) => {
            let outcome = DetailOutcome {
                secret: Some(rotated.secret),
                ..DetailOutcome::default()
            };
            let q = LogParams::default();
            detail_page(&c, &parts, &s, &ws, id, &q, StatusCode::OK, outcome).await
        }
        Err(e) => s.failed(e),
    }
}

/// `POST /console/webhooks/{id}/delete`: deletes the endpoint and its log.
pub(crate) async fn delete<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Path(raw): Path<String>,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, ws) = match form_session(&c, &parts, &f.csrf).await {
        Ok(x) => x,
        Err(resp) => return *resp,
    };
    let Some(id) = id(&raw) else {
        return s.failed(no_such_webhook());
    };
    match c.backend.delete_webhook(&parts, &s.caller, ws.id, id).await {
        Ok(()) => see_other("/console/webhooks?done=deleted", HeaderMap::new()),
        Err(e) => s.failed(e),
    }
}

// ---- One delivery -------------------------------------------------------

#[derive(Template)]
#[template(path = "delivery.html")]
struct DeliveryView<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    csrf: String,
    webhook: Webhook,
    detail: DeliveryDetail,
    notice: Option<&'static str>,
}

#[derive(Deserialize)]
pub(crate) struct DeliveryParams {
    done: Option<String>,
}

/// The endpoint and delivery a path names, as IDs.
fn ids(raw: &(String, String)) -> Result<(i64, i64), BackendError> {
    let hook = id(&raw.0).ok_or_else(no_such_webhook)?;
    let delivery = id(&raw.1).ok_or_else(no_such_delivery)?;
    Ok((hook, delivery))
}

/// `GET /console/webhooks/{id}/deliveries/{delivery}`: the payload sent
/// and every try.
pub(crate) async fn delivery<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Path(raw): Path<(String, String)>,
    Query(p): Query<DeliveryParams>,
) -> Response {
    let (s, ws) = match page_session(&c, &parts).await {
        Ok(x) => x,
        Err(resp) => return *resp,
    };
    let (hook, delivery) = match ids(&raw) {
        Ok(x) => x,
        Err(e) => return s.failed(e),
    };
    let webhook = match c.backend.webhook(&parts, &s.caller, ws.id, hook).await {
        Ok(w) => w,
        Err(e) => return s.failed(e),
    };
    let detail = match c
        .backend
        .webhook_delivery(&parts, &s.caller, ws.id, hook, delivery)
        .await
    {
        Ok(d) => d,
        Err(e) => return s.failed(e),
    };
    let notice = match p.done.as_deref() {
        Some("retried") => Some("The delivery is due now and is sent within a few seconds."),
        _ => None,
    };
    page(
        StatusCode::OK,
        &DeliveryView {
            chrome: Some(s.chrome("webhooks")),
            title: "Delivery",
            csrf: s.person.csrf_token.clone(),
            webhook,
            detail,
            notice,
        },
    )
}

/// `POST /console/webhooks/{id}/deliveries/{delivery}/retry`: makes a
/// failed or pending delivery due now.
pub(crate) async fn retry<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Path(raw): Path<(String, String)>,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, ws) = match form_session(&c, &parts, &f.csrf).await {
        Ok(x) => x,
        Err(resp) => return *resp,
    };
    let (hook, delivery) = match ids(&raw) {
        Ok(x) => x,
        Err(e) => return s.failed(e),
    };
    match c
        .backend
        .retry_delivery(&parts, &s.caller, ws.id, hook, delivery)
        .await
    {
        Ok(_) => see_other(
            &format!("/console/webhooks/{hook}/deliveries/{delivery}?done=retried"),
            HeaderMap::new(),
        ),
        Err(e) => s.failed(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn endpoint_forms() {
        let w = parse_webhook(
            " https://hooks.example/in ",
            &strings(&["health.changed", "link.created", "link.created"]),
            "  CRM sync ",
            true,
        )
        .unwrap();
        assert_eq!(w.url, "https://hooks.example/in");
        assert_eq!(w.events, strings(&["link.created", "health.changed"]));
        assert_eq!(w.description, "CRM sync");
        assert!(w.enabled);
        let err = |url: &str, events: &[&str], d: &str| {
            parse_webhook(url, &strings(events), d, false).unwrap_err()
        };
        assert!(err(" ", &["link.created"], "").contains("enter the https URL"));
        assert!(err("https://a\nb", &["link.created"], "").contains("one line"));
        assert!(
            err(&"a".repeat(MAX_WEBHOOK_URL + 1), &["link.created"], "").contains("at most 2048")
        );
        assert!(err("https://a.example", &[], "").contains("at least one event"));
        assert!(err("https://a.example", &["link.deleted"], "").contains("unknown event"));
        assert!(
            err("https://a.example", &["link.created"], &"é".repeat(201)).contains("Description")
        );
        assert!(
            parse_webhook(
                "https://a.example",
                &strings(&["link.created"]),
                &"é".repeat(200),
                false
            )
            .is_ok()
        );
    }

    #[test]
    fn forms_from_pairs() {
        let f = WebhookForm::from_pairs(vec![
            ("csrf".into(), "t".into()),
            ("url".into(), "https://h.example".into()),
            ("event".into(), "link.updated".into()),
            ("event".into(), "link.expired".into()),
            ("description".into(), "d".into()),
            ("other".into(), "x".into()),
        ]);
        assert_eq!(f.csrf, "t");
        assert!(!f.enabled, "an unchecked box is not sent");
        assert!(f.has("link.updated") && f.has("link.expired") && !f.has("link.created"));
        let input = f.parse().unwrap();
        assert_eq!(input.events, strings(&["link.updated", "link.expired"]));
        let blank = WebhookForm::blank();
        assert!(blank.enabled);
        assert!(blank.has("link.created") && !blank.has("health.changed"));
        assert_eq!(
            WebhookForm::default().parse(),
            Err(BackendError::Rejected {
                status: 400,
                message: "URL: enter the https URL that should receive the events".into()
            })
        );
        assert_eq!(choices()[3].id, "event-health-changed");
    }

    #[test]
    fn endpoints_and_deliveries_in_words() {
        let mut w = Webhook {
            id: 4,
            url: "https://h.example/in".into(),
            events: strings(&["link.created", "link.updated"]),
            description: String::new(),
            enabled: true,
            created_by: "bo".into(),
            created_at: "2026-12-25T01:02:03Z".into(),
            updated_at: "2026-12-25T01:02:03Z".into(),
        };
        assert_eq!(w.event_list(), "link.created, link.updated");
        assert_eq!(w.created_day(), "2026-12-25");
        assert_eq!(w.href(), "/console/webhooks/4");
        assert_eq!(w.label(), "https://h.example/in");
        w.description = "CRM".into();
        assert_eq!(w.label(), "CRM");
        assert_eq!(WebhookForm::of(&w).url, w.url);

        let mut d = Delivery {
            id: 9,
            event_id: "evt_1".into(),
            event: "link.created".into(),
            state: "pending".into(),
            attempts: 0,
            created_at: "2026-12-25T01:02:03Z".into(),
            next_attempt_at: Some("2026-12-25T01:03:00Z".into()),
            delivered_at: None,
            last_status: None,
            last_error: None,
        };
        assert_eq!(d.created(), "2026-12-25 01:02");
        assert_eq!(d.next_attempt().as_deref(), Some("2026-12-25 01:03"));
        assert_eq!(d.outcome(), "not tried yet");
        assert!(d.retryable());
        d.attempts = 1;
        assert_eq!(d.outcome(), "");
        d.last_error = Some("timed out".into());
        assert_eq!(d.outcome(), "timed out");
        d.last_status = Some(500);
        assert_eq!(d.outcome(), "HTTP 500: timed out");
        d.last_error = None;
        assert_eq!(d.outcome(), "HTTP 500");
        d.state = "delivered".into();
        d.delivered_at = Some("2026-12-25T01:04:00Z".into());
        assert_eq!(d.delivered().as_deref(), Some("2026-12-25 01:04"));
        assert!(!d.retryable());
        assert_eq!(minute("bad"), "bad");
        let a = Attempt {
            attempt: 1,
            at: "2026-12-25T01:02:03Z".into(),
            status: Some(200),
            duration_ms: 12,
            error: None,
            response: None,
        };
        assert_eq!(a.when(), "2026-12-25 01:02");
    }

    #[test]
    fn ids_and_notices() {
        assert_eq!(id(" 12 "), Some(12));
        for bad in ["0", "-1", "x", "", "99999999999999999999"] {
            assert_eq!(id(bad), None, "{bad}");
        }
        assert_eq!(ids(&("3".into(), "4".into())), Ok((3, 4)));
        assert_eq!(ids(&("x".into(), "4".into())), Err(no_such_webhook()));
        assert_eq!(ids(&("3".into(), "x".into())), Err(no_such_delivery()));
        assert!(list_notice(Some("deleted")).is_some());
        assert!(list_notice(Some("x")).is_none());
        assert!(detail_notice(Some("saved")).is_some());
        assert!(detail_notice(None).is_none());
    }
}
