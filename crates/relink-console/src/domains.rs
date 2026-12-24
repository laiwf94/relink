//! The domains page: the workspace's custom domains with where each stands
//! (the TXT record to publish, the last check and what it found, the
//! certificate once verified), adding a domain, checking its record now,
//! and deleting one.
//!
//! Every member sees the domains; admins and owners manage them, as the
//! API's `/v1/domains` routes allow. The page shows the forms only to
//! them, but the origin decides, with the same checks as the API, and
//! the page shows its refusals above the list.

use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::Deserialize;

use crate::members::{DoneParams, manages};
use crate::{
    Backend, BackendError, Chrome, Console, Session, Workspace, page, see_other, signed_in,
};

/// The longest hostname the form takes as typed, before IDNA: the origin
/// allows four bytes for each of the 253 a stored name may have.
pub const MAX_DOMAIN_INPUT: usize = 4 * 253;

/// A verified domain's certificate, as the ACME worker last left it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// `issued`, `pending` (not yet ordered, or an order in flight) or
    /// `failed`.
    pub status: String,
    /// RFC 3339 in UTC, once issued.
    pub not_after: Option<String>,
    /// When it is renewed, once issued.
    pub renew_at: Option<String>,
    /// Why the last order or renewal failed.
    pub error: Option<String>,
    /// When a failed order is tried again.
    pub next_attempt_at: Option<String>,
}

/// One of the workspace's custom domains, as `GET /v1/domains` gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomDomain {
    /// Lowercase, IDNA applied.
    pub hostname: String,
    /// RFC 3339 in UTC; `None` until its record has been found.
    pub verified_at: Option<String>,
    /// Where the TXT record goes, as `_relink-challenge.<hostname>`.
    pub record_name: String,
    /// The TXT record's text.
    pub record_value: String,
    /// When its record was last looked up.
    pub checked_at: Option<String>,
    /// What that lookup found instead of the record.
    pub check_error: Option<String>,
    /// For a verified domain.
    pub certificate: Option<Certificate>,
    /// Where a visit to the domain's root, with no code, goes, if set.
    pub root_url: Option<String>,
    pub created_by: String,
    /// RFC 3339 in UTC.
    pub created_at: String,
}

/// The date part of an RFC 3339 time.
fn day(t: &str) -> &str {
    t.get(..10).unwrap_or(t)
}

impl CustomDomain {
    pub fn verified(&self) -> bool {
        self.verified_at.is_some()
    }

    /// Where the domain stands, in words: verified, waiting for its
    /// first check, or not found at the last one.
    pub fn state(&self) -> &'static str {
        match (&self.verified_at, &self.checked_at) {
            (Some(_), _) => "Verified",
            (None, None) => "Waiting for its record",
            (None, Some(_)) => "Not verified",
        }
    }

    pub fn created_day(&self) -> &str {
        day(&self.created_at)
    }

    pub fn verified_day(&self) -> Option<&str> {
        self.verified_at.as_deref().map(day)
    }

    pub fn checked_day(&self) -> Option<&str> {
        self.checked_at.as_deref().map(day)
    }

    /// An `id` for the domain's row, which a hostname's characters
    /// (letters, digits, hyphens, dots) all suit.
    pub fn anchor(&self) -> String {
        format!("d-{}", self.hostname)
    }
}

impl Certificate {
    /// The certificate's state, in words.
    pub fn summary(&self) -> String {
        match (self.status.as_str(), &self.not_after) {
            ("issued", Some(until)) => format!("Issued, valid until {}", day(until)),
            ("issued", None) => "Issued".into(),
            ("failed", _) => match &self.next_attempt_at {
                Some(at) => format!("Not issued; tried again from {}", day(at)),
                None => "Not issued".into(),
            },
            _ => "Being ordered".into(),
        }
    }
}

/// Reads the hostname from the add form, or says what is wrong with it.
/// The origin then checks it as `POST /v1/domains` does (a public name,
/// not this server's own, IDNA applied).
pub fn parse_new_domain(raw: &str) -> Result<String, String> {
    let host = raw.trim();
    if host.is_empty() {
        return Err("Hostname: enter a domain such as go.example.com".into());
    }
    if host.len() > MAX_DOMAIN_INPUT || host.chars().any(char::is_control) {
        return Err("Hostname: at most 253 characters, on one line".into());
    }
    Ok(host.to_owned())
}

/// A hostname as a check or delete form sends it back: the stored form of
/// one, or nothing.
fn stored_hostname(raw: &str) -> Option<&str> {
    let ok = !raw.is_empty()
        && raw.len() <= 253
        && raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
    ok.then_some(raw)
}

fn no_such_domain() -> BackendError {
    BackendError::Rejected {
        status: 404,
        message: "This workspace has no such domain.".into(),
    }
}

// ---- Pages --------------------------------------------------------------

#[derive(Template)]
#[template(path = "domains.html")]
struct DomainsPage<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    csrf: String,
    /// Admins and owners manage domains.
    manage: bool,
    domains: Vec<CustomDomain>,
    hostname: String,
    max_input: usize,
    notice: Option<&'static str>,
    error: Option<String>,
}

#[derive(Default)]
struct Outcome {
    hostname: String,
    notice: Option<&'static str>,
    error: Option<String>,
}

fn notice(done: Option<&str>) -> Option<&'static str> {
    match done? {
        "added" => Some(
            "Domain added. Publish the TXT record shown for it at your DNS provider, then \
             choose Check now.",
        ),
        "verified" => Some(
            "Domain verified. Links can be created on it now, and its certificate is being \
             ordered.",
        ),
        "checked" => Some("The record was not found yet. What the lookup found is shown below."),
        "deleted" => Some("Domain deleted."),
        _ => None,
    }
}

async fn domains_page<B: Backend>(
    c: &Console<B>,
    parts: &Parts,
    s: &Session<B::Caller>,
    ws: &Workspace,
    status: StatusCode,
    outcome: Outcome,
) -> Response {
    let domains = match c.backend.custom_domains(parts, &s.caller, ws.id).await {
        Ok(d) => d,
        Err(e) => return s.failed(e),
    };
    page(
        status,
        &DomainsPage {
            chrome: Some(s.chrome("domains")),
            title: "Domains",
            csrf: s.person.csrf_token.clone(),
            manage: manages(&ws.role, "editor"),
            domains,
            hostname: outcome.hostname,
            max_input: MAX_DOMAIN_INPUT,
            notice: outcome.notice,
            error: outcome.error,
        },
    )
}

/// A refusal shown above the page, or the error page for the rest.
async fn refused<B: Backend>(
    c: &Console<B>,
    parts: &Parts,
    s: &Session<B::Caller>,
    ws: &Workspace,
    e: BackendError,
    hostname: String,
) -> Response {
    match e {
        BackendError::Rejected { status, message } => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
            let outcome = Outcome {
                hostname,
                error: Some(message),
                ..Outcome::default()
            };
            domains_page(c, parts, s, ws, status, outcome).await
        }
        e => s.failed(e),
    }
}

/// `GET /console/domains`.
pub(crate) async fn show<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Query(p): Query<DoneParams>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let ws = match s.in_workspace() {
        Ok(w) => w.clone(),
        Err(resp) => return *resp,
    };
    let outcome = Outcome {
        notice: notice(p.done.as_deref()),
        ..Outcome::default()
    };
    domains_page(&c, &parts, &s, &ws, StatusCode::OK, outcome).await
}

#[derive(Deserialize)]
pub(crate) struct DomainForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    hostname: String,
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

/// `POST /console/domains`: adds a domain, unverified.
pub(crate) async fn add<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Form(f): Form<DomainForm>,
) -> Response {
    let (s, ws) = match form_session(&c, &parts, &f.csrf).await {
        Ok(x) => x,
        Err(resp) => return *resp,
    };
    let result = match parse_new_domain(&f.hostname) {
        Ok(host) => c.backend.add_domain(&parts, &s.caller, ws.id, &host).await,
        Err(message) => Err(BackendError::Rejected {
            status: 400,
            message,
        }),
    };
    match result {
        Ok(_) => see_other("/console/domains?done=added", HeaderMap::new()),
        Err(e) => refused(&c, &parts, &s, &ws, e, f.hostname).await,
    }
}

/// `POST /console/domains/verify`: looks a domain's TXT record up now.
pub(crate) async fn verify<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Form(f): Form<DomainForm>,
) -> Response {
    let (s, ws) = match form_session(&c, &parts, &f.csrf).await {
        Ok(x) => x,
        Err(resp) => return *resp,
    };
    let result = match stored_hostname(&f.hostname) {
        Some(host) => {
            c.backend
                .verify_domain(&parts, &s.caller, ws.id, host)
                .await
        }
        None => Err(no_such_domain()),
    };
    match result {
        Ok(d) if d.verified() => see_other("/console/domains?done=verified", HeaderMap::new()),
        Ok(_) => see_other("/console/domains?done=checked", HeaderMap::new()),
        Err(e) => refused(&c, &parts, &s, &ws, e, String::new()).await,
    }
}

/// `POST /console/domains/delete`: deletes a domain that has no links.
pub(crate) async fn delete<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Form(f): Form<DomainForm>,
) -> Response {
    let (s, ws) = match form_session(&c, &parts, &f.csrf).await {
        Ok(x) => x,
        Err(resp) => return *resp,
    };
    let result = match stored_hostname(&f.hostname) {
        Some(host) => {
            c.backend
                .delete_domain(&parts, &s.caller, ws.id, host)
                .await
        }
        None => Err(no_such_domain()),
    };
    match result {
        Ok(()) => see_other("/console/domains?done=deleted", HeaderMap::new()),
        Err(e) => refused(&c, &parts, &s, &ws, e, String::new()).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain() -> CustomDomain {
        CustomDomain {
            hostname: "go.example.com".into(),
            verified_at: None,
            record_name: "_relink-challenge.go.example.com".into(),
            record_value: "relink-domain-verification=abc".into(),
            checked_at: None,
            check_error: None,
            certificate: None,
            root_url: None,
            created_by: "ada".into(),
            created_at: "2026-12-20T10:00:00Z".into(),
        }
    }

    #[test]
    fn states() {
        let mut d = domain();
        assert!(!d.verified());
        assert_eq!(d.state(), "Waiting for its record");
        assert_eq!(d.created_day(), "2026-12-20");
        assert_eq!(d.checked_day(), None);
        assert_eq!(d.anchor(), "d-go.example.com");
        d.checked_at = Some("2026-12-21T00:00:00Z".into());
        assert_eq!(d.state(), "Not verified");
        assert_eq!(d.checked_day(), Some("2026-12-21"));
        d.verified_at = Some("2026-12-22T00:00:00Z".into());
        assert!(d.verified());
        assert_eq!(d.state(), "Verified");
        assert_eq!(d.verified_day(), Some("2026-12-22"));
    }

    #[test]
    fn certificates() {
        let mut c = Certificate {
            status: "pending".into(),
            not_after: None,
            renew_at: None,
            error: None,
            next_attempt_at: None,
        };
        assert_eq!(c.summary(), "Being ordered");
        c.status = "failed".into();
        assert_eq!(c.summary(), "Not issued");
        c.next_attempt_at = Some("2026-12-25T00:00:00Z".into());
        assert_eq!(c.summary(), "Not issued; tried again from 2026-12-25");
        c.status = "issued".into();
        assert_eq!(c.summary(), "Issued");
        c.not_after = Some("2027-03-01T00:00:00Z".into());
        assert_eq!(c.summary(), "Issued, valid until 2027-03-01");
    }

    #[test]
    fn hostnames() {
        assert_eq!(
            parse_new_domain("  Go.Example.com "),
            Ok("Go.Example.com".into())
        );
        assert_eq!(
            parse_new_domain("bücher.example"),
            Ok("bücher.example".into())
        );
        assert!(
            parse_new_domain(" ")
                .unwrap_err()
                .contains("enter a domain")
        );
        for bad in ["a\nb".to_owned(), "a".repeat(MAX_DOMAIN_INPUT + 1)] {
            assert!(parse_new_domain(&bad).unwrap_err().contains("one line"));
        }
        assert_eq!(stored_hostname("go.example.com"), Some("go.example.com"));
        assert_eq!(
            stored_hostname("xn--bcher-kva.ex"),
            Some("xn--bcher-kva.ex")
        );
        for bad in ["", "Go.example.com", "a b", "a/b", &"a".repeat(254)] {
            assert_eq!(stored_hostname(bad), None, "{bad}");
        }
        for done in ["added", "verified", "checked", "deleted"] {
            assert!(notice(Some(done)).is_some());
        }
        assert_eq!(notice(Some("x")), None);
        assert_eq!(notice(None), None);
    }
}
