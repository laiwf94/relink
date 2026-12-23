//! An in-memory [`Backend`] for the console's page tests: people by
//! session token, and links by workspace, checked the way the origin
//! checks them as far as the pages can tell (membership, the viewer role,
//! taken codes, versions, URLs).

#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::request::Parts;
use axum::http::{Method, Request, StatusCode, header};
pub use relink_console::{
    Backend, BackendError, CONTENT_SECURITY_POLICY, ConsoleConfig, Destination, Expiry, Link,
    LinkInput, LinkKey, LinkPage, LinkQuery, NewLinkInput, Person, Point, Rule, Share, Stats,
    StatsQuery, Workspace, router,
};
use tower::ServiceExt;

pub const TOKEN: &str = "rls_good";
pub const CSRF: &str = "c5rf-token";

#[derive(Default)]
pub struct Fake {
    pub people: Mutex<HashMap<String, Person>>,
    /// Answered instead of a person, when set.
    pub fail: Mutex<Option<BackendError>>,
    /// Answered by every link call, when set.
    pub fail_links: Mutex<Option<BackendError>>,
    pub signed_out: Mutex<Vec<String>>,
    /// The client address each call saw, from the request's headers.
    pub seen: Mutex<Vec<String>>,
    /// Links by workspace, oldest first.
    pub links: Mutex<HashMap<i64, Vec<Link>>>,
    /// Verified custom domains by workspace.
    pub domains: Mutex<HashMap<i64, Vec<String>>>,
    /// Every list query the pages made.
    pub queries: Mutex<Vec<LinkQuery>>,
    /// Every settings change the pages sent.
    pub updates: Mutex<Vec<LinkInput>>,
    /// Every dashboard query the pages made.
    pub stats_queries: Mutex<Vec<StatsQuery>>,
    /// Answered by the stats call instead of [`sample`], when set.
    pub stats: Mutex<Option<Stats>>,
    /// Answered by the stats call, when set.
    pub fail_stats: Mutex<Option<BackendError>>,
}

/// The page size of the fake's list.
pub const PAGE: usize = 3;

fn rejected(status: u16, message: &str) -> BackendError {
    BackendError::Rejected {
        status,
        message: message.into(),
    }
}

impl Fake {
    /// The role of the person behind `token` in `workspace`, or the
    /// refusal the origin gives a stranger.
    fn role(&self, token: &str, workspace: i64) -> Result<String, BackendError> {
        if let Some(e) = self.fail_links.lock().unwrap().clone() {
            return Err(e);
        }
        let people = self.people.lock().unwrap();
        let person = people.get(token).ok_or(BackendError::Unauthenticated)?;
        person
            .workspaces
            .iter()
            .find(|w| w.id == workspace)
            .map(|w| w.role.clone())
            .ok_or_else(|| rejected(403, "You are not a member of that workspace."))
    }

    fn writer(&self, token: &str, workspace: i64) -> Result<(), BackendError> {
        if self.role(token, workspace)? == "viewer" {
            return Err(rejected(403, "the viewer role does not grant links:write"));
        }
        Ok(())
    }

    fn check(input: &LinkInput) -> Result<(), BackendError> {
        for (i, d) in input.destinations.iter().enumerate() {
            if !d.url.starts_with("https://") {
                return Err(rejected(
                    400,
                    &format!("destinations[{i}].url: must be an https URL"),
                ));
            }
        }
        Ok(())
    }

    fn apply(link: &mut Link, input: &LinkInput) {
        link.destinations = input.destinations.clone();
        link.redirect_type = input.redirect_type;
        match &input.expires_at {
            Expiry::Keep => {}
            Expiry::Never => link.expires_at = None,
            Expiry::At(at) => link.expires_at = Some(at.clone()),
        }
        link.max_clicks = input.max_clicks;
        link.fallback_url = input.fallback_url.clone();
        link.enabled = input.enabled;
        link.health_check = input.health_check;
        link.conversion_window_days = input.conversion_window_days;
        link.tags = input.tags.clone();
        link.folder = input.folder.clone();
        link.version += 1;
    }

    /// Runs `f` on the link `key` names in `workspace` at `version`.
    fn edit(
        &self,
        workspace: i64,
        key: &LinkKey,
        version: i32,
        f: impl FnOnce(&mut Link),
    ) -> Result<Link, BackendError> {
        let mut all = self.links.lock().unwrap();
        let link = all
            .get_mut(&workspace)
            .and_then(|v| {
                v.iter_mut()
                    .find(|l| l.code == key.code && l.domain == key.domain)
            })
            .ok_or(BackendError::NotFound)?;
        if link.version != version {
            return Err(rejected(
                409,
                &format!(
                    "the link changed since you opened it (version {version}, now {})",
                    link.version
                ),
            ));
        }
        f(link);
        Ok(link.clone())
    }
}

/// A link as the fake stores it.
pub fn stored(code: &str, url: &str) -> Link {
    Link {
        code: code.into(),
        domain: None,
        short_url: format!("https://rl.example/{code}"),
        destinations: vec![Destination {
            url: url.into(),
            weight: 1,
        }],
        redirect_type: 302,
        enabled: true,
        health_check: false,
        expires_at: None,
        max_clicks: None,
        fallback_url: None,
        conversion_window_days: None,
        tags: Vec::new(),
        folder: None,
        rules: Vec::new(),
        protected: false,
        has_app: false,
        taken_down: false,
        version: 1,
        created_at: "2026-12-22T05:00:00Z".into(),
    }
}

impl Backend for Fake {
    /// The session token.
    type Caller = String;

    async fn person(&self, req: &Parts, token: &str) -> Result<(Person, String), BackendError> {
        if let Some(v) = req.headers.get("x-client") {
            self.seen
                .lock()
                .unwrap()
                .push(v.to_str().unwrap().to_owned());
        }
        if let Some(e) = self.fail.lock().unwrap().clone() {
            return Err(e);
        }
        self.people
            .lock()
            .unwrap()
            .get(token)
            .cloned()
            .map(|p| (p, token.to_owned()))
            .ok_or(BackendError::Unauthenticated)
    }

    async fn sign_out(&self, _req: &Parts, token: &str) -> Result<(), BackendError> {
        self.people.lock().unwrap().remove(token);
        self.signed_out.lock().unwrap().push(token.to_owned());
        Ok(())
    }

    async fn links(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        q: &LinkQuery,
    ) -> Result<LinkPage, BackendError> {
        self.role(caller, workspace)?;
        self.queries.lock().unwrap().push(q.clone());
        if q.q.as_deref().is_some_and(|s| s.len() > 200) {
            return Err(rejected(400, "q: at most 200 characters"));
        }
        let all = self.links.lock().unwrap();
        let mut matching: Vec<(usize, &Link)> = all
            .get(&workspace)
            .map(|v| v.iter().enumerate().rev().collect())
            .unwrap_or_default();
        if let Some(s) = &q.q {
            let s = s.to_lowercase();
            matching.retain(|(_, l)| {
                l.code.to_lowercase().contains(&s)
                    || l.destinations
                        .iter()
                        .any(|d| d.url.to_lowercase().contains(&s))
            });
        }
        if let Some(tags) = &q.tag {
            matching.retain(|(_, l)| {
                tags.split(',')
                    .all(|t| l.tags.iter().any(|x| x == t.trim()))
            });
        }
        if let Some(f) = &q.folder {
            matching.retain(|(_, l)| l.folder.as_deref() == Some(f.as_str()));
        }
        if let Some(c) = &q.cursor {
            let before: usize = c
                .parse()
                .map_err(|_| rejected(400, "cursor is not valid"))?;
            matching.retain(|(i, _)| *i < before);
        }
        let next_cursor = (matching.len() > PAGE).then(|| matching[PAGE - 1].0.to_string());
        Ok(LinkPage {
            links: matching
                .iter()
                .take(PAGE)
                .map(|(_, l)| (*l).clone())
                .collect(),
            next_cursor,
        })
    }

    async fn link(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        key: &LinkKey,
    ) -> Result<Link, BackendError> {
        self.role(caller, workspace)?;
        self.links
            .lock()
            .unwrap()
            .get(&workspace)
            .and_then(|v| {
                v.iter()
                    .find(|l| l.code == key.code && l.domain == key.domain)
            })
            .cloned()
            .ok_or(BackendError::NotFound)
    }

    async fn domains(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
    ) -> Result<Vec<String>, BackendError> {
        self.role(caller, workspace)?;
        Ok(self
            .domains
            .lock()
            .unwrap()
            .get(&workspace)
            .cloned()
            .unwrap_or_default())
    }

    async fn create_link(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        new: &NewLinkInput,
    ) -> Result<Link, BackendError> {
        self.writer(caller, workspace)?;
        Self::check(&new.link)?;
        let mut all = self.links.lock().unwrap();
        let list = all.entry(workspace).or_default();
        let code = new
            .alias
            .clone()
            .unwrap_or_else(|| format!("r{}", list.len() + 1));
        if list
            .iter()
            .any(|l| l.code == code && l.domain == new.domain)
        {
            return Err(rejected(409, "this alias is already taken"));
        }
        let mut link = stored(&code, "");
        if let Some(d) = &new.domain {
            link.domain = Some(d.clone());
            link.short_url = format!("https://{d}/{code}");
        }
        Self::apply(&mut link, &new.link);
        link.version = 1;
        list.push(link.clone());
        Ok(link)
    }

    async fn update_link(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        key: &LinkKey,
        input: &LinkInput,
        version: i32,
    ) -> Result<Link, BackendError> {
        self.writer(caller, workspace)?;
        Self::check(input)?;
        self.updates.lock().unwrap().push(input.clone());
        self.edit(workspace, key, version, |l| Self::apply(l, input))
    }

    async fn set_rules(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        key: &LinkKey,
        rules: &[Rule],
        version: i32,
    ) -> Result<Link, BackendError> {
        self.writer(caller, workspace)?;
        if let Some(i) = rules.iter().position(|r| !r.url.starts_with("https://")) {
            return Err(rejected(
                400,
                &format!("rules[{i}].url: must be an https URL"),
            ));
        }
        self.edit(workspace, key, version, |l| {
            l.rules = rules.to_vec();
            l.version += 1;
        })
    }

    async fn stats(
        &self,
        _req: &Parts,
        caller: &String,
        workspace: i64,
        q: &StatsQuery,
    ) -> Result<Stats, BackendError> {
        self.role(caller, workspace)?;
        self.stats_queries.lock().unwrap().push(q.clone());
        if let Some(k) = &q.link {
            let known = self
                .links
                .lock()
                .unwrap()
                .get(&workspace)
                .is_some_and(|v| v.iter().any(|l| l.code == k.code && l.domain == k.domain));
            if !known {
                return Err(rejected(400, &format!("link: no link {}", k.code)));
            }
        }
        if let Some(e) = self.fail_stats.lock().unwrap().clone() {
            return Err(e);
        }
        Ok(self
            .stats
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| sample(q)))
    }
}

/// What the fake answers without canned stats: a day per point, one more
/// click each day, and fixed breakdowns.
pub fn sample(q: &StatsQuery) -> Stats {
    let days = (q.to - q.from).num_days() + 1;
    let series: Vec<Point> = (0..days)
        .map(|i| Point {
            t: format!("{}T00:00:00Z", q.from + chrono::Duration::days(i)),
            clicks: i + 1,
        })
        .collect();
    let clicks = series.iter().map(|p| p.clicks).sum();
    let cmp = q.compare.is_some();
    let share = |key: &str, clicks: i64| Share {
        key: key.into(),
        clicks,
        previous: cmp.then_some(clicks / 2),
    };
    Stats {
        from: format!("{}T00:00:00Z", q.from),
        to: format!("{}T00:00:00Z", q.to + chrono::Duration::days(1)),
        compared: cmp.then(|| {
            (
                format!("{}T00:00:00Z", q.from - chrono::Duration::days(days)),
                format!("{}T00:00:00Z", q.from),
            )
        }),
        clicks,
        visitors: q.link.is_some().then_some(3),
        previous_clicks: cmp.then_some(clicks / 2),
        previous_visitors: (cmp && q.link.is_some()).then_some(2),
        previous_series: cmp.then(|| series.iter().map(|p| p.clicks / 2).collect()),
        series,
        countries: vec![share("US", clicks - 1), share("XX", 1)],
        devices: vec![share("desktop", clicks)],
        referrers: vec![share("(direct)", clicks - 1), share("<evil>.example", 1)],
    }
}

pub fn ada() -> Person {
    Person {
        user_id: 7,
        member: "ada".into(),
        email: Some("ada@example.com".into()),
        display_name: Some("Ada <Lovelace>".into()),
        csrf_token: CSRF.into(),
        workspaces: vec![
            Workspace {
                id: 10,
                name: "ada".into(),
                role: "owner".into(),
                personal: true,
            },
            Workspace {
                id: 11,
                name: "analytical-engines".into(),
                role: "editor".into(),
                personal: false,
            },
        ],
    }
}

pub fn console(secure: bool, sign_in: bool) -> (Arc<Fake>, Router) {
    let fake = Arc::new(Fake::default());
    fake.people.lock().unwrap().insert(TOKEN.into(), ada());
    let r = router(
        fake.clone(),
        ConsoleConfig {
            secure_cookies: secure,
            sign_in_enabled: sign_in,
        },
    );
    // Mounted the way the origin mounts it.
    (fake, Router::new().nest_service("/console", r))
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: axum::http::HeaderMap,
    pub body: String,
    pub bytes: Vec<u8>,
}

impl Reply {
    pub fn location(&self) -> &str {
        self.headers[header::LOCATION].to_str().unwrap()
    }

    pub fn set_cookies(&self) -> Vec<&str> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect()
    }
}

pub async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    form: Option<&str>,
) -> Reply {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-client", "192.0.2.1");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    let req = match form {
        Some(f) => b
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(f.to_owned())),
        None => b.body(Body::empty()),
    }
    .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    Reply {
        status,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
        bytes: body.to_vec(),
    }
}

pub async fn get(app: &Router, uri: &str, cookie: Option<&str>) -> Reply {
    send(app, Method::GET, uri, cookie, None).await
}

pub async fn post(app: &Router, uri: &str, cookie: Option<&str>, form: &str) -> Reply {
    send(app, Method::POST, uri, cookie, Some(form)).await
}

pub fn session() -> String {
    format!("relink_session={TOKEN}")
}

pub fn assert_secure_page(r: &Reply) {
    assert_eq!(r.headers[header::CONTENT_TYPE], "text/html; charset=utf-8");
    assert_eq!(
        r.headers[header::CONTENT_SECURITY_POLICY],
        CONTENT_SECURITY_POLICY
    );
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(r.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(r.headers[header::REFERRER_POLICY], "same-origin");
    assert!(r.body.starts_with("<!doctype html>\n<html lang=\"en\">"));
    assert!(!r.body.contains("<script"), "pages run no script");
}
