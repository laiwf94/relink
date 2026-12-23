//! The link pages: the list with search and filters, the form that creates
//! a link, a link's page with its settings form, and its QR code. The rules
//! editor is in [`crate::rules`].
//!
//! A link is named by its code and, on a custom domain, by `?domain=` with
//! the hostname, as in the API. Every form that changes a link carries the
//! version it was filled in from, and the origin refuses the change if the
//! link has moved on since, so two people editing one link cannot silently
//! undo each other.

use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use relink_core::qr::{EcLevel, QrCode, Render};
use relink_core::rules_v2::Rule;
use serde::Deserialize;

use crate::{
    Backend, BackendError, Chrome, Console, Session, backend_error, can_edit, page, query_escape,
    secure_headers, see_other, signed_in,
};

/// Most destinations on one link, as the API allows.
pub const MAX_DESTINATION_LINES: usize = 10;

/// One destination of a link and its share of the traffic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    pub url: String,
    pub weight: u32,
}

/// How the list is filtered. Each field is trimmed and absent when empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkQuery {
    /// Text the code or a destination URL contains, ignoring case.
    pub q: Option<String>,
    /// Comma-separated tags a link must all have.
    pub tag: Option<String>,
    /// The folder links are in.
    pub folder: Option<String>,
    /// Where the previous page ended, as the backend gave it.
    pub cursor: Option<String>,
}

/// A page of links, and where the next one starts if there is one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkPage {
    pub links: Vec<Link>,
    pub next_cursor: Option<String>,
}

/// How a link is named: its code, and its custom domain if it has one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkKey {
    pub code: String,
    pub domain: Option<String>,
}

/// A link as the console shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub code: String,
    /// The custom domain it is on; `None` for the default domain.
    pub domain: Option<String>,
    pub short_url: String,
    pub destinations: Vec<Destination>,
    pub redirect_type: u16,
    pub enabled: bool,
    pub health_check: bool,
    /// RFC 3339 in UTC, to the second (`2027-01-31T12:00:00Z`).
    pub expires_at: Option<String>,
    pub max_clicks: Option<i64>,
    pub fallback_url: Option<String>,
    pub conversion_window_days: Option<u16>,
    pub tags: Vec<String>,
    pub folder: Option<String>,
    /// Targeting rules in order.
    pub rules: Vec<Rule>,
    /// Whether a password or consent page is in front of it (set with the
    /// API).
    pub protected: bool,
    /// Whether phones are sent to an app (set with the API).
    pub has_app: bool,
    /// Whether an operator took it down after an abuse report.
    pub taken_down: bool,
    pub version: i32,
    /// RFC 3339 in UTC, to the second.
    pub created_at: String,
}

impl Link {
    pub fn key(&self) -> LinkKey {
        LinkKey {
            code: self.code.clone(),
            domain: self.domain.clone(),
        }
    }

    /// The link's console page.
    pub fn href(&self) -> String {
        self.key().href("")
    }

    /// Its rules editor.
    pub fn rules_href(&self) -> String {
        self.key().href("/rules")
    }

    /// Its QR code in `format` (`svg` or `png`), shown in the page or, with
    /// `download`, saved as a file.
    pub fn qr_href(&self, format: &str, download: bool) -> String {
        let mut h = self.key().href("/qr");
        h.push(if h.contains('?') { '&' } else { '?' });
        h.push_str("format=");
        h.push_str(format);
        if download {
            h.push_str("&download=1");
        }
        h
    }

    /// The analytics dashboard for this link alone.
    pub fn analytics_href(&self) -> String {
        format!(
            "/console/analytics?link={}",
            query_escape(&crate::link_param(&self.key()))
        )
    }

    /// The first destination, which the list shows.
    pub fn first_url(&self) -> &str {
        self.destinations.first().map_or("", |d| d.url.as_str())
    }

    /// `Taken down`, `Off` or `On`.
    pub fn status(&self) -> &'static str {
        if self.taken_down {
            "Taken down"
        } else if self.enabled {
            "On"
        } else {
            "Off"
        }
    }

    /// The date part of [`Link::created_at`].
    pub fn created_day(&self) -> &str {
        self.created_at.get(..10).unwrap_or(&self.created_at)
    }
}

impl LinkKey {
    /// `/console/links/{code}{rest}`, with `?domain=` for a custom domain.
    pub fn href(&self, rest: &str) -> String {
        let mut h = format!("/console/links/{}{rest}", segment_escape(&self.code));
        if let Some(d) = &self.domain {
            h.push_str("?domain=");
            h.push_str(&query_escape(d));
        }
        h
    }
}

/// When a link stops redirecting, as a settings form gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expiry {
    /// Leave it as it is (the form shows the current value unchanged, which
    /// may already be in the past).
    Keep,
    /// No expiry.
    Never,
    /// RFC 3339 in UTC (`2027-01-31T12:00:00Z`).
    At(String),
}

/// A link's settings as the forms give them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkInput {
    pub destinations: Vec<Destination>,
    pub redirect_type: u16,
    pub expires_at: Expiry,
    pub max_clicks: Option<i64>,
    pub fallback_url: Option<String>,
    pub enabled: bool,
    pub health_check: bool,
    pub conversion_window_days: Option<u16>,
    pub tags: Vec<String>,
    pub folder: Option<String>,
}

/// A new link: its settings, and the code and domain it is created with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewLinkInput {
    /// A chosen code; `None` for a random one.
    pub alias: Option<String>,
    /// A verified custom domain; `None` for the default domain.
    pub domain: Option<String>,
    pub link: LinkInput,
}

/// Percent-encodes everything but RFC 3986 unreserved characters, for one
/// path segment.
fn segment_escape(s: &str) -> String {
    query_escape(s).replace('/', "%2F")
}

/// Destinations as the form takes them: one per line, a URL optionally
/// followed by a space and its weight (1 when left out). Blank lines are
/// skipped. The origin checks the URLs and weights themselves.
pub fn parse_destinations(text: &str) -> Result<Vec<Destination>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let mut words = line.split_whitespace();
        let Some(url) = words.next() else { continue };
        let weight = match words.next() {
            None => 1,
            Some(w) => w.parse::<u32>().map_err(|_| {
                format!(
                    "Destinations, line {}: after the URL, give only its weight, a whole number",
                    i + 1
                )
            })?,
        };
        if words.next().is_some() {
            return Err(format!(
                "Destinations, line {}: give a URL and at most a weight",
                i + 1
            ));
        }
        out.push(Destination {
            url: url.to_owned(),
            weight,
        });
    }
    if out.is_empty() {
        return Err("Give at least one destination URL".into());
    }
    if out.len() > MAX_DESTINATION_LINES {
        return Err(format!("Give at most {MAX_DESTINATION_LINES} destinations"));
    }
    Ok(out)
}

/// A `datetime-local` value (`2027-01-31T12:00`, seconds optional), read
/// as UTC, in RFC 3339; `None` for an empty field.
pub fn parse_expiry(raw: &str) -> Result<Option<String>, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let b = s.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    let shape = (s.len() == 16 || (s.len() == 19 && b[16] == b':' && digits(17..19)))
        && digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && b[10] == b'T'
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16);
    if !shape {
        return Err("Expires at: give a date and time, such as 2027-01-31T12:00".into());
    }
    let seconds = if s.len() == 19 { &s[16..] } else { ":00" };
    Ok(Some(format!("{}{seconds}Z", &s[..16])))
}

fn trimmed(s: &str) -> Option<String> {
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

/// The fields of the create and settings forms, as entered, so a refused
/// form is shown again with what was typed.
#[derive(Clone, Debug, Default, Deserialize)]
pub(crate) struct LinkForm {
    #[serde(default)]
    pub csrf: String,
    #[serde(default)]
    pub alias: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub destinations: String,
    #[serde(default)]
    pub redirect_type: String,
    #[serde(default)]
    pub expires_at: String,
    /// The expiry the settings form was filled in with, so an unchanged
    /// (possibly past) expiry is left alone.
    #[serde(default)]
    pub expires_was: String,
    #[serde(default)]
    pub max_clicks: String,
    #[serde(default)]
    pub fallback_url: String,
    pub enabled: Option<String>,
    pub health_check: Option<String>,
    #[serde(default)]
    pub conversion_window_days: String,
    #[serde(default)]
    pub tags: String,
    #[serde(default)]
    pub folder: String,
    #[serde(default)]
    pub version: String,
}

impl LinkForm {
    /// The create form as it first appears.
    fn blank() -> LinkForm {
        LinkForm {
            redirect_type: "302".into(),
            enabled: Some("on".into()),
            ..LinkForm::default()
        }
    }

    /// The settings form filled in from `l`.
    fn of(l: &Link) -> LinkForm {
        let all_one = l.destinations.iter().all(|d| d.weight == 1);
        let destinations = l
            .destinations
            .iter()
            .map(|d| {
                if all_one {
                    d.url.clone()
                } else {
                    format!("{} {}", d.url, d.weight)
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let expires = l
            .expires_at
            .as_deref()
            .map(|e| e.get(..16).unwrap_or(e).to_owned())
            .unwrap_or_default();
        LinkForm {
            csrf: String::new(),
            alias: String::new(),
            domain: String::new(),
            destinations,
            redirect_type: l.redirect_type.to_string(),
            expires_at: expires.clone(),
            expires_was: expires,
            max_clicks: l.max_clicks.map(|m| m.to_string()).unwrap_or_default(),
            fallback_url: l.fallback_url.clone().unwrap_or_default(),
            enabled: l.enabled.then(|| "on".into()),
            health_check: l.health_check.then(|| "on".into()),
            conversion_window_days: l
                .conversion_window_days
                .map(|d| d.to_string())
                .unwrap_or_default(),
            tags: l.tags.join(", "),
            folder: l.folder.clone().unwrap_or_default(),
            version: l.version.to_string(),
        }
    }

    /// The settings entered, checked as far as the form's own shape goes;
    /// the origin checks the values. `editing` keeps an unchanged expiry.
    pub fn input(&self, editing: bool) -> Result<LinkInput, String> {
        let destinations = parse_destinations(&self.destinations)?;
        let redirect_type = match self.redirect_type.trim() {
            "" => 302,
            s => s
                .parse()
                .map_err(|_| "Redirect type: choose 301, 302, 307 or 308".to_owned())?,
        };
        let expires_at = if editing && self.expires_at.trim() == self.expires_was.trim() {
            Expiry::Keep
        } else {
            match parse_expiry(&self.expires_at)? {
                None => Expiry::Never,
                Some(at) => Expiry::At(at),
            }
        };
        let max_clicks = match self.max_clicks.trim() {
            "" => None,
            s => Some(
                s.parse()
                    .map_err(|_| "Click limit: give a whole number".to_owned())?,
            ),
        };
        let conversion_window_days = match self.conversion_window_days.trim() {
            "" => None,
            s => Some(s.parse().map_err(|_| {
                "Conversion window: give a number of days, or leave it empty".to_owned()
            })?),
        };
        Ok(LinkInput {
            destinations,
            redirect_type,
            expires_at,
            max_clicks,
            fallback_url: trimmed(&self.fallback_url),
            enabled: self.enabled.is_some(),
            health_check: self.health_check.is_some(),
            conversion_window_days,
            tags: self.tags.split(',').filter_map(trimmed).collect(),
            folder: trimmed(&self.folder),
        })
    }

    pub fn redirect_is(&self, s: &str) -> bool {
        self.redirect_type.trim() == s || (self.redirect_type.trim().is_empty() && s == "302")
    }
}

// ---- Templates ----------------------------------------------------------

#[derive(Template)]
#[template(path = "links.html")]
struct ListPage<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    editable: bool,
    q: String,
    tag: String,
    folder: String,
    filtered: bool,
    links: Vec<Link>,
    next_href: Option<String>,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "link_new.html")]
struct NewPage<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    csrf: String,
    f: LinkForm,
    domains: Vec<String>,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "link.html")]
struct LinkPageView<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    csrf: String,
    editable: bool,
    link: &'a Link,
    /// Each rule's condition in words, and its URL.
    rules: Vec<(String, String)>,
    f: LinkForm,
    notice: Option<&'a str>,
    error: Option<String>,
}

// ---- Handlers -----------------------------------------------------------

#[derive(Deserialize)]
pub(crate) struct ListParams {
    q: Option<String>,
    tag: Option<String>,
    folder: Option<String>,
    cursor: Option<String>,
}

/// `GET /console/links`: the workspace's links, newest first, searched by
/// code or destination and filtered by tag and folder.
pub(crate) async fn list<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Query(p): Query<ListParams>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let ws = match s.in_workspace() {
        Ok(w) => w.clone(),
        Err(resp) => return *resp,
    };
    let q = LinkQuery {
        q: p.q.as_deref().and_then(trimmed),
        tag: p.tag.as_deref().and_then(trimmed),
        folder: p.folder.as_deref().and_then(trimmed),
        cursor: p.cursor.as_deref().and_then(trimmed),
    };
    let (status, links, next, error) = match c.backend.links(&parts, &s.caller, ws.id, &q).await {
        Ok(page) => (StatusCode::OK, page.links, page.next_cursor, None),
        Err(BackendError::Rejected { status, message }) => (
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
            Vec::new(),
            None,
            Some(message),
        ),
        Err(e) => return s.failed(e),
    };
    let filter_query = |cursor: &str| {
        let mut parts = Vec::new();
        for (name, v) in [("q", &q.q), ("tag", &q.tag), ("folder", &q.folder)] {
            if let Some(v) = v {
                parts.push(format!("{name}={}", query_escape(v)));
            }
        }
        parts.push(format!("cursor={}", query_escape(cursor)));
        format!("/console/links?{}", parts.join("&"))
    };
    page(
        status,
        &ListPage {
            chrome: Some(s.chrome("links")),
            title: "Links",
            editable: can_edit(&ws.role),
            filtered: q.q.is_some() || q.tag.is_some() || q.folder.is_some(),
            q: q.q.clone().unwrap_or_default(),
            tag: q.tag.clone().unwrap_or_default(),
            folder: q.folder.clone().unwrap_or_default(),
            links,
            next_href: next.as_deref().map(filter_query),
            error,
        },
    )
}

/// `GET /console/links/new`: the form that creates a link.
pub(crate) async fn new_form<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let ws = match s.in_workspace() {
        Ok(w) => w.clone(),
        Err(resp) => return *resp,
    };
    if !can_edit(&ws.role) {
        return read_only(&s);
    }
    let domains = match c.backend.domains(&parts, &s.caller, ws.id).await {
        Ok(d) => d,
        Err(e) => return s.failed(e),
    };
    new_page(&s, StatusCode::OK, LinkForm::blank(), domains, None)
}

fn new_page<C>(
    s: &Session<C>,
    status: StatusCode,
    f: LinkForm,
    domains: Vec<String>,
    error: Option<String>,
) -> Response {
    page(
        status,
        &NewPage {
            chrome: Some(s.chrome("links")),
            title: "New link",
            csrf: s.person.csrf_token.clone(),
            f,
            domains,
            error,
        },
    )
}

fn read_only<C>(s: &Session<C>) -> Response {
    s.error(
        StatusCode::FORBIDDEN,
        "Read only",
        "Your role in this workspace is viewer, which can see links but not change them. \
         Ask a workspace admin for the editor role.",
    )
}

/// `POST /console/links`: creates the link and goes to its page, or shows
/// the form again with what was entered and why it was refused.
pub(crate) async fn create<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Form(f): Form<LinkForm>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Some(resp) = s.refuse_csrf(&f.csrf) {
        return resp;
    }
    let ws = match s.in_workspace() {
        Ok(w) => w.clone(),
        Err(resp) => return *resp,
    };
    let outcome = match f.input(false) {
        Ok(input) => {
            let new = NewLinkInput {
                alias: trimmed(&f.alias),
                domain: trimmed(&f.domain),
                link: input,
            };
            c.backend.create_link(&parts, &s.caller, ws.id, &new).await
        }
        Err(message) => Err(BackendError::Rejected {
            status: 400,
            message,
        }),
    };
    match outcome {
        Ok(link) => see_other(&with_notice(&link.href(), "created"), HeaderMap::new()),
        Err(BackendError::Rejected { status, message }) => {
            let domains = c
                .backend
                .domains(&parts, &s.caller, ws.id)
                .await
                .unwrap_or_default();
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
            new_page(&s, status, f, domains, Some(message))
        }
        Err(e) => s.failed(e),
    }
}

fn with_notice(href: &str, notice: &str) -> String {
    let sep = if href.contains('?') { '&' } else { '?' };
    format!("{href}{sep}done={notice}")
}

#[derive(Deserialize)]
pub(crate) struct KeyParams {
    domain: Option<String>,
    done: Option<String>,
}

impl KeyParams {
    fn key(&self, code: String) -> LinkKey {
        LinkKey {
            code,
            domain: self.domain.as_deref().and_then(trimmed),
        }
    }
}

/// `GET /console/links/{code}`: the link, its QR code, a summary of its
/// rules and the form that changes its settings.
pub(crate) async fn show<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Path(code): Path<String>,
    Query(p): Query<KeyParams>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let ws = match s.in_workspace() {
        Ok(w) => w.clone(),
        Err(resp) => return *resp,
    };
    let link = match c.backend.link(&parts, &s.caller, ws.id, &p.key(code)).await {
        Ok(l) => l,
        Err(e) => return s.failed(e),
    };
    let notice = match p.done.as_deref() {
        Some("created") => Some("Link created."),
        Some("saved") => Some("Settings saved."),
        _ => None,
    };
    link_page(
        &s,
        &ws,
        StatusCode::OK,
        &link,
        LinkForm::of(&link),
        notice,
        None,
    )
}

fn link_page<C>(
    s: &Session<C>,
    ws: &crate::Workspace,
    status: StatusCode,
    link: &Link,
    f: LinkForm,
    notice: Option<&str>,
    error: Option<String>,
) -> Response {
    page(
        status,
        &LinkPageView {
            chrome: Some(s.chrome("links")),
            title: &format!("Link {}", link.code),
            csrf: s.person.csrf_token.clone(),
            editable: can_edit(&ws.role),
            rules: link
                .rules
                .iter()
                .map(|r| (crate::describe(&r.condition), r.url.clone()))
                .collect(),
            link,
            f,
            notice,
            error,
        },
    )
}

/// `POST /console/links/{code}`: saves the settings form.
pub(crate) async fn save<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Path(code): Path<String>,
    Query(p): Query<KeyParams>,
    Form(f): Form<LinkForm>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Some(resp) = s.refuse_csrf(&f.csrf) {
        return resp;
    }
    let ws = match s.in_workspace() {
        Ok(w) => w.clone(),
        Err(resp) => return *resp,
    };
    let key = p.key(code);
    let result = match (f.input(true), f.version.trim().parse::<i32>()) {
        (Ok(input), Ok(version)) => {
            c.backend
                .update_link(&parts, &s.caller, ws.id, &key, &input, version)
                .await
        }
        (Err(m), _) => Err(BackendError::Rejected {
            status: 400,
            message: m,
        }),
        (_, Err(_)) => Err(BackendError::Rejected {
            status: 400,
            message: "The form has no version; reload the page and try again.".into(),
        }),
    };
    match result {
        Ok(link) => see_other(&with_notice(&link.href(), "saved"), HeaderMap::new()),
        Err(BackendError::Rejected { status, message }) => {
            // The page again, from the link as it is now, with the form as
            // it was sent.
            let link = match c.backend.link(&parts, &s.caller, ws.id, &key).await {
                Ok(l) => l,
                Err(e) => return s.failed(e),
            };
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
            link_page(&s, &ws, status, &link, f, None, Some(message))
        }
        Err(e) => s.failed(e),
    }
}

#[derive(Deserialize)]
pub(crate) struct QrParams {
    domain: Option<String>,
    format: Option<String>,
    ec: Option<String>,
    download: Option<String>,
}

/// `GET /console/links/{code}/qr`: the link's short URL as a QR code, SVG
/// or PNG, at error-correction level `ec` (M unless asked), shown in the
/// page or, with `download`, saved as `{code}.svg` or `{code}.png`.
pub(crate) async fn qr<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Path(code): Path<String>,
    Query(p): Query<QrParams>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let ws = match s.in_workspace() {
        Ok(w) => w.clone(),
        Err(resp) => return *resp,
    };
    let png = match p.format.as_deref() {
        None | Some("svg") => false,
        Some("png") => true,
        Some(_) => {
            return s.error(
                StatusCode::BAD_REQUEST,
                "Not done",
                "A QR code is drawn as svg or png.",
            );
        }
    };
    let ec = match p.ec.as_deref().map(str::parse::<EcLevel>) {
        None => EcLevel::Medium,
        Some(Ok(ec)) => ec,
        Some(Err(_)) => {
            return s.error(
                StatusCode::BAD_REQUEST,
                "Not done",
                "The error correction level is L, M, Q or H.",
            );
        }
    };
    let key = LinkKey {
        code,
        domain: p.domain.as_deref().and_then(trimmed),
    };
    let link = match c.backend.link(&parts, &s.caller, ws.id, &key).await {
        Ok(l) => l,
        Err(e) => return s.failed(e),
    };
    let drawn = QrCode::encode(link.short_url.as_bytes(), ec).and_then(|code| {
        let render = Render::default();
        if png {
            code.to_png(&render).map(|b| ("image/png", b))
        } else {
            code.to_svg(&render)
                .map(|s| ("image/svg+xml", s.into_bytes()))
        }
    });
    let Ok((content_type, body)) = drawn else {
        // A short URL is far shorter than a QR code can hold.
        return backend_error(BackendError::Unavailable);
    };
    let disposition = format!(
        "{}; filename=\"{}.{}\"",
        if p.download.is_some() {
            "attachment"
        } else {
            "inline"
        },
        // Codes are letters, digits, `-` and `_`; anything else is dropped
        // so the name needs no quoting beyond the quotes.
        link.code
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
            .collect::<String>(),
        if png { "png" } else { "svg" },
    );
    let mut resp = (StatusCode::OK, body).into_response();
    let h = resp.headers_mut();
    secure_headers(h);
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(v) = HeaderValue::from_str(&disposition) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    // An SVG opened on its own is a document: let it run nothing.
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destinations_one_per_line_with_optional_weights() {
        assert_eq!(
            parse_destinations("https://a.example/\n\n  https://b.example/x 3  \r\n").unwrap(),
            vec![
                Destination {
                    url: "https://a.example/".into(),
                    weight: 1
                },
                Destination {
                    url: "https://b.example/x".into(),
                    weight: 3
                },
            ]
        );
        assert!(
            parse_destinations(" \n")
                .unwrap_err()
                .contains("at least one")
        );
        assert!(
            parse_destinations("https://a.example/ heavy")
                .unwrap_err()
                .contains("line 1")
        );
        assert!(
            parse_destinations("https://a.example/\nhttps://b.example/ 1 2")
                .unwrap_err()
                .contains("line 2")
        );
        let many = "https://a.example/\n".repeat(MAX_DESTINATION_LINES + 1);
        assert!(parse_destinations(&many).unwrap_err().contains("at most"));
    }

    #[test]
    fn expiry_from_a_datetime_local_field() {
        assert_eq!(parse_expiry("  "), Ok(None));
        assert_eq!(
            parse_expiry("2027-01-31T12:00"),
            Ok(Some("2027-01-31T12:00:00Z".into()))
        );
        assert_eq!(
            parse_expiry("2027-01-31T12:00:30"),
            Ok(Some("2027-01-31T12:00:30Z".into()))
        );
        for bad in [
            "2027-01-31",
            "2027-01-31 12:00",
            "2027-1-31T12:00",
            "2027-01-31T12:00Z",
            "2027-01-31T12:00:3x",
            "tomorrow",
        ] {
            assert!(parse_expiry(bad).is_err(), "{bad}");
        }
    }

    fn link() -> Link {
        Link {
            code: "abc".into(),
            domain: Some("go.example.com".into()),
            short_url: "https://go.example.com/abc".into(),
            destinations: vec![
                Destination {
                    url: "https://a.example/".into(),
                    weight: 1,
                },
                Destination {
                    url: "https://b.example/".into(),
                    weight: 3,
                },
            ],
            redirect_type: 301,
            enabled: false,
            health_check: true,
            expires_at: Some("2027-01-31T12:00:00Z".into()),
            max_clicks: Some(10),
            fallback_url: None,
            conversion_window_days: Some(30),
            tags: vec!["a".into(), "b".into()],
            folder: Some("f".into()),
            rules: Vec::new(),
            protected: false,
            has_app: false,
            taken_down: false,
            version: 4,
            created_at: "2026-12-22T05:00:00Z".into(),
        }
    }

    #[test]
    fn settings_form_round_trips_a_link() {
        let l = link();
        let f = LinkForm::of(&l);
        assert_eq!(f.destinations, "https://a.example/ 1\nhttps://b.example/ 3");
        assert_eq!(f.expires_at, "2027-01-31T12:00");
        assert!(f.redirect_is("301") && !f.redirect_is("302"));
        let input = f.input(true).unwrap();
        assert_eq!(input.destinations, l.destinations);
        assert_eq!(input.redirect_type, 301);
        // Unchanged, so left alone even if it has passed.
        assert_eq!(input.expires_at, Expiry::Keep);
        assert_eq!(input.max_clicks, Some(10));
        assert!(!input.enabled && input.health_check);
        assert_eq!(input.conversion_window_days, Some(30));
        assert_eq!(input.tags, ["a", "b"]);
        assert_eq!(input.folder.as_deref(), Some("f"));

        let cleared = LinkForm {
            expires_at: String::new(),
            max_clicks: " ".into(),
            conversion_window_days: String::new(),
            tags: " , ".into(),
            folder: String::new(),
            ..f.clone()
        }
        .input(true)
        .unwrap();
        assert_eq!(cleared.expires_at, Expiry::Never);
        assert_eq!(cleared.max_clicks, None);
        assert_eq!(cleared.conversion_window_days, None);
        assert!(cleared.tags.is_empty());
        assert_eq!(cleared.folder, None);

        let moved = LinkForm {
            expires_at: "2028-02-01T00:00".into(),
            ..f.clone()
        }
        .input(true)
        .unwrap();
        assert_eq!(moved.expires_at, Expiry::At("2028-02-01T00:00:00Z".into()));
        // A new link never keeps: there is nothing to keep.
        assert_eq!(
            f.input(false).unwrap().expires_at,
            Expiry::At("2027-01-31T12:00:00Z".into())
        );

        for (field, bad) in [
            (
                "redirect",
                LinkForm {
                    redirect_type: "3xx".into(),
                    ..f.clone()
                },
            ),
            (
                "max",
                LinkForm {
                    max_clicks: "many".into(),
                    ..f.clone()
                },
            ),
            (
                "window",
                LinkForm {
                    conversion_window_days: "-1".into(),
                    ..f.clone()
                },
            ),
        ] {
            assert!(bad.input(true).is_err(), "{field}");
        }
        let blank = LinkForm::blank();
        assert!(blank.redirect_is("302"));
        assert!(blank.enabled.is_some());
    }

    #[test]
    fn hrefs_name_the_domain_and_escape() {
        let l = link();
        assert_eq!(l.href(), "/console/links/abc?domain=go.example.com");
        assert_eq!(
            l.rules_href(),
            "/console/links/abc/rules?domain=go.example.com"
        );
        assert_eq!(
            l.qr_href("png", true),
            "/console/links/abc/qr?domain=go.example.com&format=png&download=1"
        );
        let plain = Link {
            domain: None,
            ..l.clone()
        };
        assert_eq!(
            plain.qr_href("svg", false),
            "/console/links/abc/qr?format=svg"
        );
        let odd = LinkKey {
            code: "a/b c".into(),
            domain: None,
        };
        assert_eq!(odd.href(""), "/console/links/a%2Fb%20c");
        assert_eq!(with_notice("/x", "saved"), "/x?done=saved");
        assert_eq!(
            with_notice("/x?domain=d", "saved"),
            "/x?domain=d&done=saved"
        );
        assert_eq!(l.status(), "Off");
        assert_eq!(l.created_day(), "2026-12-22");
        assert_eq!(l.first_url(), "https://a.example/");
        let down = Link {
            taken_down: true,
            ..l
        };
        assert_eq!(down.status(), "Taken down");
    }
}
