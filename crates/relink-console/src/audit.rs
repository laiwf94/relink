//! The audit log viewer: the workspace's hash-chained log of changes,
//! newest first, narrowed by action, member and target, a page at a time,
//! with each entry's before and after and the chain's head to keep as an
//! anchor for `relink audit-verify`.
//!
//! The log holds every member's changes and sign-ins, so it is for admins
//! and owners; others are told so and shown nothing. The origin reads it
//! in a tenant transaction, which row-level security keeps to the
//! workspace, and checks the role and the filter itself.

use std::sync::Arc;

use askama::Template;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::Response;
use serde::Deserialize;

use crate::members::manages;
use crate::{Backend, BackendError, Chrome, Console, page, query_escape, signed_in};

/// Entries per page.
pub const AUDIT_PAGE: u32 = 50;

/// What the viewer asks the origin for: each filter is as typed, empty
/// meaning "any"; `before` is the sequence number a page starts below.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditQuery {
    /// An action (`link.create`) or a family of them (`link`).
    pub action: String,
    /// The member who acted.
    pub actor: String,
    /// What was acted on, such as `link:42`.
    pub target: String,
    pub before: Option<i64>,
    pub limit: u32,
}

/// One entry of the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: i64,
    /// RFC 3339 in UTC.
    pub at: String,
    /// The member who acted; `None` for an operator or relink itself.
    pub actor: Option<String>,
    /// How: `key:<id>`, `session:<user id>`, `cli` or `system`.
    pub via: String,
    pub action: String,
    pub target: String,
    /// The state before and after, indented JSON.
    pub before: Option<String>,
    pub after: Option<String>,
    /// The entry's hash, in hex.
    pub hash: String,
}

impl AuditEntry {
    /// The time to the second, without the zone (always UTC).
    pub fn when(&self) -> String {
        match (self.at.get(..10), self.at.get(11..19)) {
            (Some(d), Some(t)) => format!("{d} {t}"),
            _ => self.at.clone(),
        }
    }

    /// Who acted, in words.
    pub fn who(&self) -> &str {
        match (&self.actor, self.via.as_str()) {
            (Some(m), _) => m,
            (None, "cli") => "an operator",
            (None, _) => "relink",
        }
    }

    /// How they acted, in words.
    pub fn how(&self) -> String {
        match self.via.split_once(':') {
            Some(("key", id)) => format!("with API key #{id}"),
            Some(("session", _)) => "signed in".into(),
            _ if self.via == "cli" => "at the command line".into(),
            _ => "on its own".into(),
        }
    }

    /// The start of the hash, enough to tell entries apart by eye.
    pub fn short_hash(&self) -> &str {
        self.hash.get(..12).unwrap_or(&self.hash)
    }

    pub fn changed(&self) -> bool {
        self.before.is_some() || self.after.is_some()
    }
}

/// A page of the log, newest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditPage {
    pub entries: Vec<AuditEntry>,
    /// Where the next page starts, when there is one.
    pub next_before: Option<i64>,
    /// The chain's last entry as `WORKSPACE:SEQ:HASH`, whatever the filter.
    pub head: Option<String>,
}

#[derive(Deserialize, Default)]
pub(crate) struct AuditParams {
    #[serde(default)]
    action: String,
    #[serde(default)]
    actor: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    before: String,
}

impl AuditParams {
    /// The query for the origin, or what is wrong with `before`.
    fn query(&self) -> Result<AuditQuery, String> {
        let before = match self.before.trim() {
            "" => None,
            b => Some(
                b.parse::<i64>()
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or("Older than: not an entry number")?,
            ),
        };
        Ok(AuditQuery {
            action: self.action.trim().to_owned(),
            actor: self.actor.trim().to_owned(),
            target: self.target.trim().to_owned(),
            before,
            limit: AUDIT_PAGE,
        })
    }

    fn filtered(&self) -> bool {
        [&self.action, &self.actor, &self.target]
            .iter()
            .any(|s| !s.trim().is_empty())
    }
}

/// The link to the page of entries before `before`, keeping the filter.
pub fn older_href(q: &AuditQuery, before: i64) -> String {
    let mut href = format!("/console/audit?before={before}");
    for (name, v) in [
        ("action", &q.action),
        ("actor", &q.actor),
        ("target", &q.target),
    ] {
        if !v.is_empty() {
            href.push_str(&format!("&{name}={}", query_escape(v)));
        }
    }
    href
}

#[derive(Template)]
#[template(path = "audit.html")]
struct AuditView<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    /// Admins and owners read the log; nobody else.
    manage: bool,
    f: AuditParams,
    filtered: bool,
    log: Option<AuditPage>,
    older: Option<String>,
    error: Option<String>,
}

/// `GET /console/audit`.
pub(crate) async fn show<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Query(p): Query<AuditParams>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let ws = match s.in_workspace() {
        Ok(w) => w.clone(),
        Err(resp) => return *resp,
    };
    let manage = manages(&ws.role, "editor");
    let mut status = StatusCode::OK;
    let (mut log, mut older, mut error) = (None, None, None);
    if manage {
        let result = match p.query() {
            Ok(q) => c
                .backend
                .audit_log(&parts, &s.caller, ws.id, &q)
                .await
                .map(|l| (q, l)),
            Err(message) => Err(BackendError::Rejected {
                status: 400,
                message,
            }),
        };
        match result {
            Ok((q, l)) => {
                older = l.next_before.map(|b| older_href(&q, b));
                log = Some(l);
            }
            Err(BackendError::Rejected {
                status: st,
                message,
            }) => {
                status = StatusCode::from_u16(st).unwrap_or(StatusCode::BAD_REQUEST);
                error = Some(message);
            }
            Err(e) => return s.failed(e),
        }
    }
    page(
        status,
        &AuditView {
            chrome: Some(s.chrome("audit")),
            title: "Audit log",
            manage,
            filtered: p.filtered(),
            f: p,
            log,
            older,
            error,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(actor: Option<&str>, via: &str) -> AuditEntry {
        AuditEntry {
            seq: 3,
            at: "2026-12-25T01:02:03.456Z".into(),
            actor: actor.map(str::to_owned),
            via: via.into(),
            action: "link.create".into(),
            target: "link:1".into(),
            before: None,
            after: None,
            hash: "00112233445566778899aabbccddeeff".into(),
        }
    }

    #[test]
    fn entries_in_words() {
        let e = entry(Some("ada"), "session:7");
        assert_eq!(e.when(), "2026-12-25 01:02:03");
        assert_eq!((e.who(), e.how().as_str()), ("ada", "signed in"));
        assert_eq!(e.short_hash(), "001122334455");
        assert!(!e.changed());
        let e = entry(Some("ada"), "key:12");
        assert_eq!(e.how(), "with API key #12");
        let e = entry(None, "cli");
        assert_eq!(
            (e.who(), e.how().as_str()),
            ("an operator", "at the command line")
        );
        let mut e = entry(None, "system");
        assert_eq!((e.who(), e.how().as_str()), ("relink", "on its own"));
        e.after = Some("{}".into());
        assert!(e.changed());
        e.at = "bad".into();
        e.hash = "ab".into();
        assert_eq!(e.when(), "bad");
        assert_eq!(e.short_hash(), "ab");
    }

    #[test]
    fn queries_and_paging() {
        let p = AuditParams {
            action: " link ".into(),
            actor: "ada".into(),
            target: String::new(),
            before: " 40 ".into(),
        };
        assert!(p.filtered());
        let q = p.query().unwrap();
        assert_eq!(q.action, "link");
        assert_eq!(q.before, Some(40));
        assert_eq!(q.limit, AUDIT_PAGE);
        assert_eq!(
            older_href(&q, 20),
            "/console/audit?before=20&action=link&actor=ada"
        );
        let q = AuditQuery {
            target: "link:4 x&y".into(),
            ..AuditQuery::default()
        };
        assert_eq!(
            older_href(&q, 2),
            "/console/audit?before=2&target=link%3A4%20x%26y"
        );
        for bad in ["0", "-3", "x"] {
            let p = AuditParams {
                before: bad.into(),
                ..AuditParams::default()
            };
            assert_eq!(p.query(), Err("Older than: not an entry number".into()));
        }
        assert!(!AuditParams::default().filtered());
        assert_eq!(AuditParams::default().query().unwrap().before, None);
    }
}
