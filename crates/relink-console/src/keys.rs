//! The API keys page: the workspace's active keys, creating a key for
//! oneself with chosen scopes and lifetime (its secret shown once), and
//! revoking keys.
//!
//! Everyone sees and revokes their own keys; admins and owners see every
//! key in the workspace and revoke those of the people their role manages
//! ([`manages`]) and of people who have left. The page shows each person
//! only the controls their role could use, but the origin decides: it
//! re-reads the acting person's role when the change is made and refuses
//! the rest with the message shown above the page.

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

/// Every scope a key can carry, in the origin's order.
pub const SCOPES: [&str; 4] = [
    "links:read",
    "links:write",
    "stats:read",
    "conversions:write",
];

/// Keys last this many days unless their creator says otherwise.
pub const DEFAULT_KEY_DAYS: u32 = 90;
/// The longest lifetime the origin allows, in days.
pub const MAX_KEY_DAYS: u32 = 3650;
/// The longest name the origin stores.
pub const MAX_KEY_NAME: usize = 100;

/// What each scope lets a key do, for the form.
fn scope_hint(scope: &str) -> &'static str {
    match scope {
        "links:read" => "list and read links",
        "links:write" => "create, change and delete links",
        "stats:read" => "read clicks and analytics",
        "conversions:write" => "post conversions, for a destination's server",
        _ => "",
    }
}

/// The scopes `role` grants, and so the ones a key of theirs may carry:
/// viewers read links and statistics, every other role everything.
pub fn role_scopes(role: &str) -> Vec<&'static str> {
    match role {
        "viewer" => vec!["links:read", "stats:read"],
        "editor" | "admin" | "owner" => SCOPES.to_vec(),
        _ => Vec::new(),
    }
}

/// An active key as the page lists it; never its secret or hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiKey {
    pub id: i64,
    pub owner: String,
    pub name: String,
    pub scopes: Vec<String>,
    /// RFC 3339 in UTC.
    pub created_at: String,
    /// RFC 3339 in UTC; `None` never expires.
    pub expires_at: Option<String>,
    /// The key this one was rotated to, which replaces it at `expires_at`.
    pub rotated_to: Option<i64>,
    /// The owner's role in the workspace; `None` once they have left,
    /// which leaves the key unable to sign in.
    pub owner_role: Option<String>,
}

impl ApiKey {
    pub fn created_day(&self) -> &str {
        self.created_at.get(..10).unwrap_or(&self.created_at)
    }

    pub fn expires_day(&self) -> Option<&str> {
        self.expires_at.as_deref().map(|e| e.get(..10).unwrap_or(e))
    }

    pub fn scope_list(&self) -> String {
        self.scopes.join(", ")
    }
}

/// Whether someone whose role is `acting` and member name `me` may revoke
/// `key`: their own, or one whose owner their role manages or who has
/// left (admins and owners). The origin's rule; here it only decides
/// which buttons a page shows.
pub fn may_revoke(acting: &str, me: &str, key: &ApiKey) -> bool {
    key.owner == me
        || match &key.owner_role {
            Some(r) => manages(acting, r),
            None => manages(acting, "viewer"),
        }
}

/// A new key, as the form gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewKey {
    pub name: String,
    /// Some of [`SCOPES`], in that order, at least one.
    pub scopes: Vec<String>,
    /// 1 to [`MAX_KEY_DAYS`]; `None` never expires.
    pub expires_in_days: Option<u32>,
}

/// What creating a key gave: the key and its secret, shown only this once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedKey {
    pub key: ApiKey,
    pub secret: String,
}

/// Reads the new-key form, or says what is wrong with it. An empty
/// lifetime is a key that never expires.
pub fn parse_new_key(name: &str, scopes: &[String], days: &str) -> Result<NewKey, String> {
    let name = name.trim();
    if name.chars().count() > MAX_KEY_NAME || name.chars().any(char::is_control) {
        return Err(format!(
            "Name: at most {MAX_KEY_NAME} characters, on one line"
        ));
    }
    if let Some(bad) = scopes.iter().find(|s| !SCOPES.contains(&s.as_str())) {
        return Err(format!("Scopes: {bad:?} is not a scope"));
    }
    let scopes: Vec<String> = SCOPES
        .iter()
        .filter(|s| scopes.iter().any(|x| x == *s))
        .map(|s| s.to_string())
        .collect();
    if scopes.is_empty() {
        return Err("Scopes: choose at least one".into());
    }
    let days = days.trim();
    let expires_in_days = if days.is_empty() {
        None
    } else {
        Some(
            days.parse::<u32>()
                .ok()
                .filter(|d| (1..=MAX_KEY_DAYS).contains(d))
                .ok_or_else(|| {
                    format!(
                        "Expires after: a whole number of days from 1 to {MAX_KEY_DAYS}, or empty \
                         for never"
                    )
                })?,
        )
    };
    Ok(NewKey {
        name: name.to_owned(),
        scopes,
        expires_in_days,
    })
}

// ---- Pages --------------------------------------------------------------

/// What the new-key form holds, as sent or blank.
#[derive(Clone, Debug, Default)]
pub(crate) struct KeyForm {
    csrf: String,
    name: String,
    scopes: Vec<String>,
    days: String,
}

impl KeyForm {
    fn blank(role: &str) -> KeyForm {
        KeyForm {
            // Reading and writing links and reading statistics, which is
            // what most keys are for; conversions are asked for on purpose.
            scopes: role_scopes(role)
                .into_iter()
                .filter(|s| *s != "conversions:write")
                .map(str::to_owned)
                .collect(),
            days: DEFAULT_KEY_DAYS.to_string(),
            ..KeyForm::default()
        }
    }

    fn from_pairs(pairs: Vec<(String, String)>) -> KeyForm {
        let mut f = KeyForm::default();
        for (k, v) in pairs {
            match k.as_str() {
                "csrf" => f.csrf = v,
                "name" => f.name = v,
                "scope" => f.scopes.push(v),
                "days" => f.days = v,
                _ => {}
            }
        }
        f
    }

    fn has(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

/// A scope as the form offers it.
struct ScopeChoice {
    name: &'static str,
    hint: &'static str,
    id: String,
}

#[derive(Template)]
#[template(path = "keys.html")]
struct KeysPage<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    csrf: String,
    me: String,
    role: String,
    /// Admins and owners see everyone's keys.
    all: bool,
    keys: Vec<ApiKey>,
    choices: Vec<ScopeChoice>,
    f: KeyForm,
    max_days: u32,
    max_name: usize,
    created: Option<CreatedKey>,
    notice: Option<&'static str>,
    error: Option<String>,
}

impl KeysPage<'_> {
    fn may_revoke(&self, key: &ApiKey) -> bool {
        may_revoke(&self.role, &self.me, key)
    }
}

#[derive(Default)]
struct Outcome {
    form: Option<KeyForm>,
    created: Option<CreatedKey>,
    notice: Option<&'static str>,
    error: Option<String>,
}

fn notice(done: Option<&str>) -> Option<&'static str> {
    match done? {
        "revoked" => Some("Key revoked. It stops working within 30 seconds everywhere."),
        _ => None,
    }
}

async fn keys_page<B: Backend>(
    c: &Console<B>,
    parts: &Parts,
    s: &Session<B::Caller>,
    ws: &Workspace,
    status: StatusCode,
    outcome: Outcome,
) -> Response {
    let keys = match c.backend.api_keys(parts, &s.caller, ws.id).await {
        Ok(k) => k,
        Err(e) => return s.failed(e),
    };
    let choices = role_scopes(&ws.role)
        .into_iter()
        .map(|name| ScopeChoice {
            name,
            hint: scope_hint(name),
            id: format!("scope-{}", name.replace(':', "-")),
        })
        .collect();
    page(
        status,
        &KeysPage {
            chrome: Some(s.chrome("keys")),
            title: "API keys",
            csrf: s.person.csrf_token.clone(),
            me: s.person.member.clone(),
            role: ws.role.clone(),
            all: manages(&ws.role, "viewer"),
            keys,
            choices,
            f: outcome.form.unwrap_or_else(|| KeyForm::blank(&ws.role)),
            max_days: MAX_KEY_DAYS,
            max_name: MAX_KEY_NAME,
            created: outcome.created,
            notice: outcome.notice,
            error: outcome.error,
        },
    )
}

/// `GET /console/keys`.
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
    keys_page(&c, &parts, &s, &ws, StatusCode::OK, outcome).await
}

/// `POST /console/keys`: creates a key for the person and shows its
/// secret, once.
pub(crate) async fn create<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Response {
    let f = KeyForm::from_pairs(pairs);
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
    let result = match parse_new_key(&f.name, &f.scopes, &f.days) {
        Ok(new) => {
            c.backend
                .create_api_key(&parts, &s.caller, ws.id, &new)
                .await
        }
        Err(message) => Err(BackendError::Rejected {
            status: 400,
            message,
        }),
    };
    let (status, outcome) = match result {
        Ok(created) => (
            StatusCode::CREATED,
            Outcome {
                created: Some(created),
                ..Outcome::default()
            },
        ),
        Err(BackendError::Rejected { status, message }) => (
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
            Outcome {
                form: Some(f),
                error: Some(message),
                ..Outcome::default()
            },
        ),
        Err(e) => return s.failed(e),
    };
    keys_page(&c, &parts, &s, &ws, status, outcome).await
}

#[derive(Deserialize)]
pub(crate) struct RevokeForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    id: String,
}

/// `POST /console/keys/revoke`: revokes a key.
pub(crate) async fn revoke<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Form(f): Form<RevokeForm>,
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
    let result = match f.id.trim().parse::<i64>() {
        Ok(id) if id > 0 => c.backend.revoke_api_key(&parts, &s.caller, ws.id, id).await,
        _ => Err(BackendError::Rejected {
            status: 404,
            message: "this workspace has no such active key".into(),
        }),
    };
    match result {
        Ok(()) => see_other("/console/keys?done=revoked", HeaderMap::new()),
        Err(BackendError::Rejected { status, message }) => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
            let outcome = Outcome {
                error: Some(message),
                ..Outcome::default()
            };
            keys_page(&c, &parts, &s, &ws, status, outcome).await
        }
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
    fn scopes_by_role() {
        assert_eq!(role_scopes("viewer"), vec!["links:read", "stats:read"]);
        for r in ["editor", "admin", "owner"] {
            assert_eq!(role_scopes(r), SCOPES.to_vec());
        }
        assert!(role_scopes("root").is_empty());
        for s in SCOPES {
            assert!(!scope_hint(s).is_empty());
        }
        assert_eq!(scope_hint("x"), "");
        assert_eq!(
            KeyForm::blank("editor").scopes,
            strings(&["links:read", "links:write", "stats:read"])
        );
        assert_eq!(
            KeyForm::blank("viewer").scopes,
            strings(&["links:read", "stats:read"])
        );
    }

    #[test]
    fn new_key_forms() {
        assert_eq!(
            parse_new_key(
                " deploy bot ",
                &strings(&["stats:read", "links:read", "stats:read"]),
                ""
            ),
            Ok(NewKey {
                name: "deploy bot".into(),
                scopes: strings(&["links:read", "stats:read"]),
                expires_in_days: None,
            })
        );
        assert_eq!(
            parse_new_key("", &strings(&["conversions:write"]), " 3650 ")
                .unwrap()
                .expires_in_days,
            Some(3650)
        );
        assert!(
            parse_new_key("x", &[], "1")
                .unwrap_err()
                .contains("at least one")
        );
        assert!(
            parse_new_key("x", &strings(&["admin"]), "1")
                .unwrap_err()
                .contains("\"admin\" is not a scope")
        );
        for name in ["a\nb".to_owned(), "n".repeat(MAX_KEY_NAME + 1)] {
            assert!(
                parse_new_key(&name, &strings(&["links:read"]), "")
                    .unwrap_err()
                    .starts_with("Name")
            );
        }
        for days in ["0", "3651", "1.5", "-1", "x"] {
            assert!(
                parse_new_key("x", &strings(&["links:read"]), days)
                    .unwrap_err()
                    .starts_with("Expires after"),
                "{days}"
            );
        }
    }

    #[test]
    fn who_revokes_which_keys() {
        let key = |owner: &str, role: Option<&str>| ApiKey {
            id: 1,
            owner: owner.into(),
            name: String::new(),
            scopes: strings(&["links:read"]),
            created_at: "2026-12-24T01:02:03Z".into(),
            expires_at: None,
            rotated_to: None,
            owner_role: role.map(str::to_owned),
        };
        for acting in ["viewer", "editor", "admin", "owner"] {
            assert!(may_revoke(acting, "me", &key("me", Some(acting))));
        }
        assert!(may_revoke("admin", "a", &key("x", Some("editor"))));
        assert!(may_revoke("admin", "a", &key("x", None)));
        assert!(!may_revoke("admin", "a", &key("x", Some("owner"))));
        assert!(may_revoke("owner", "o", &key("x", Some("owner"))));
        assert!(!may_revoke("editor", "e", &key("x", Some("viewer"))));
        assert!(!may_revoke("editor", "e", &key("x", None)));
        let k = key("me", None);
        assert_eq!(k.created_day(), "2026-12-24");
        assert_eq!(k.expires_day(), None);
        let k = ApiKey {
            expires_at: Some("2027-03-24T00:00:00Z".into()),
            scopes: strings(&["links:read", "stats:read"]),
            ..k
        };
        assert_eq!(k.expires_day(), Some("2027-03-24"));
        assert_eq!(k.scope_list(), "links:read, stats:read");
        assert_eq!(
            notice(Some("revoked")).map(|n| n.contains("30 seconds")),
            Some(true)
        );
        assert_eq!(notice(Some("x")), None);
    }

    #[test]
    fn forms_from_pairs() {
        let f = KeyForm::from_pairs(vec![
            ("csrf".into(), "t".into()),
            ("name".into(), "n".into()),
            ("scope".into(), "links:read".into()),
            ("scope".into(), "stats:read".into()),
            ("days".into(), "7".into()),
            ("other".into(), "ignored".into()),
        ]);
        assert_eq!(f.csrf, "t");
        assert_eq!(f.name, "n");
        assert!(f.has("links:read") && f.has("stats:read") && !f.has("links:write"));
        assert_eq!(f.days, "7");
    }
}
