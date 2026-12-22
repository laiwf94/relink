//! The console's pages and forms against an in-memory backend: sign-in
//! redirects, the overview, switching workspaces, CSRF checks, sign-out
//! and the backend's failures.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::request::Parts;
use axum::http::{Method, Request, StatusCode, header};
use relink_console::{
    Backend, BackendError, CONTENT_SECURITY_POLICY, ConsoleConfig, Person, Workspace, router,
};
use tower::ServiceExt;

const TOKEN: &str = "rls_good";
const CSRF: &str = "c5rf-token";

#[derive(Default)]
struct Fake {
    people: Mutex<HashMap<String, Person>>,
    /// Answered instead of a person, when set.
    fail: Mutex<Option<BackendError>>,
    signed_out: Mutex<Vec<String>>,
    /// The client address each call saw, from the request's headers.
    seen: Mutex<Vec<String>>,
}

impl Backend for Fake {
    async fn person(&self, req: &Parts, token: &str) -> Result<Person, BackendError> {
        if let Some(v) = req.headers.get("x-client") {
            self.seen
                .lock()
                .unwrap()
                .push(v.to_str().unwrap().to_owned());
        }
        if let Some(e) = *self.fail.lock().unwrap() {
            return Err(e);
        }
        self.people
            .lock()
            .unwrap()
            .get(token)
            .cloned()
            .ok_or(BackendError::Unauthenticated)
    }

    async fn sign_out(&self, _req: &Parts, token: &str) -> Result<(), BackendError> {
        self.people.lock().unwrap().remove(token);
        self.signed_out.lock().unwrap().push(token.to_owned());
        Ok(())
    }
}

fn ada() -> Person {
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

fn console(secure: bool, sign_in: bool) -> (Arc<Fake>, Router) {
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

struct Reply {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: String,
}

impl Reply {
    fn location(&self) -> &str {
        self.headers[header::LOCATION].to_str().unwrap()
    }

    fn set_cookies(&self) -> Vec<&str> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect()
    }
}

async fn send(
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
        body: String::from_utf8(body.to_vec()).unwrap(),
    }
}

async fn get(app: &Router, uri: &str, cookie: Option<&str>) -> Reply {
    send(app, Method::GET, uri, cookie, None).await
}

async fn post(app: &Router, uri: &str, cookie: Option<&str>, form: &str) -> Reply {
    send(app, Method::POST, uri, cookie, Some(form)).await
}

fn session() -> String {
    format!("relink_session={TOKEN}")
}

fn assert_secure_page(r: &Reply) {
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

#[tokio::test]
async fn without_a_session_pages_send_people_to_sign_in_and_back() {
    let (fake, app) = console(true, true);
    for (path, back) in [
        ("/console/", "/console/"),
        ("/console", "/console/"),
        ("/console/?tab=links&x=1", "/console/%3Ftab%3Dlinks%26x%3D1"),
    ] {
        let r = get(&app, path, None).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{path}");
        assert_eq!(r.location(), format!("/console/signin?return_to={back}"));
        assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
    }
    // An unknown or ended session is the same as none.
    let r = get(&app, "/console/", Some("relink_session=rls_gone")).await;
    assert_eq!(r.location(), "/console/signin?return_to=/console/");

    let r = get(
        &app,
        "/console/signin?return_to=/console/%3Ftab%3Dlinks",
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_secure_page(&r);
    assert!(r.body.contains("<title>Sign in · relink</title>"));
    assert!(
        r.body
            .contains("href=\"/v1/auth/login?return_to=/console/%3Ftab%3Dlinks\""),
        "{}",
        r.body
    );
    assert!(!r.body.contains("Sign out"), "no chrome without a person");
    assert!(!r.body.contains("You are signed out"));

    // Only console paths are sent back to; anything else goes home.
    for bad in [
        "https://evil.example/",
        "//evil.example",
        "/console//evil.example",
        "/v1/links",
    ] {
        let r = get(
            &app,
            &format!(
                "/console/signin?return_to={}",
                relink_console::query_escape(bad)
            ),
            None,
        )
        .await;
        assert!(
            r.body
                .contains("href=\"/v1/auth/login?return_to=/console/\""),
            "{bad}"
        );
    }
    assert!(fake.signed_out.lock().unwrap().is_empty());
}

#[tokio::test]
async fn sign_in_page_explains_when_no_provider_is_configured() {
    let (_, app) = console(false, false);
    let r = get(&app, "/console/signin", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Sign-in is not set up on this server"));
    assert!(!r.body.contains("/v1/auth/login"));
}

#[tokio::test]
async fn overview_shows_the_person_and_their_workspaces_escaped() {
    let (fake, app) = console(true, true);
    let r = get(&app, "/console/", Some(&session())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_secure_page(&r);
    let b = &r.body;
    assert!(b.contains("<title>Overview · relink</title>"));
    assert!(b.contains("href=\"/console/\" aria-current=\"page\""));
    // Names from the provider are text, never markup.
    assert!(b.contains("Ada &#60;Lovelace&#62; (ada)"), "{b}");
    assert!(!b.contains("<Lovelace>"));
    assert!(b.contains("ada@example.com"));
    // The personal workspace is current; the other can be switched to.
    assert!(b.contains("Workspace <strong>ada</strong> <span class=\"role\">owner</span>"));
    assert!(b.contains("<td>Current</td>"));
    assert!(b.contains("name=\"workspace\" value=\"11\""));
    assert!(!b.contains("name=\"workspace\" value=\"10\""));
    assert!(b.contains("Switch<span class=\"visually-hidden\"> to analytical-engines</span>"));
    // Every form carries the session's CSRF token.
    assert_eq!(
        b.matches(&format!("name=\"csrf\" value=\"{CSRF}\""))
            .count(),
        2
    );
    assert!(b.contains("/console/assets/console.css?v="));
    // The backend saw the request, for its rate limits.
    assert_eq!(fake.seen.lock().unwrap().as_slice(), ["192.0.2.1"]);
}

#[tokio::test]
async fn switching_workspaces_needs_the_token_and_a_membership() {
    let (_, app) = console(true, true);
    let ok = post(
        &app,
        "/console/workspace",
        Some(&session()),
        &format!("csrf={CSRF}&workspace=11"),
    )
    .await;
    assert_eq!(ok.status, StatusCode::SEE_OTHER, "{}", ok.body);
    assert_eq!(ok.location(), "/console/");
    assert_eq!(
        ok.set_cookies(),
        ["relink_console_ws=11; Path=/console; HttpOnly; SameSite=Lax; Secure"]
    );

    let cookies = format!("{}; relink_console_ws=11", session());
    let r = get(&app, "/console/", Some(&cookies)).await;
    assert!(r.body.contains(
        "Workspace <strong>analytical-engines</strong> <span class=\"role\">editor</span>"
    ));
    assert!(r.body.contains("name=\"workspace\" value=\"10\""));
    // A workspace the person has left falls back to their personal one.
    let r = get(
        &app,
        "/console/",
        Some(&format!("{}; relink_console_ws=99", session())),
    )
    .await;
    assert!(r.body.contains("Workspace <strong>ada</strong>"));
    let r = get(
        &app,
        "/console/",
        Some(&format!("{}; relink_console_ws=x", session())),
    )
    .await;
    assert!(r.body.contains("Workspace <strong>ada</strong>"));

    for form in [
        "workspace=11".to_owned(),
        "csrf=wrong&workspace=11".to_owned(),
        format!("csrf={CSRF}x&workspace=11"),
    ] {
        let r = post(&app, "/console/workspace", Some(&session()), &form).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{form}");
        assert!(r.body.contains("Form expired"));
        assert!(r.set_cookies().is_empty());
        assert_secure_page(&r);
    }
    for ws in ["99", "x", ""] {
        let r = post(
            &app,
            "/console/workspace",
            Some(&session()),
            &format!("csrf={CSRF}&workspace={ws}"),
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{ws}");
        assert!(r.body.contains("You are not a member of that workspace."));
        assert!(r.set_cookies().is_empty());
    }
    // Without a session a form goes to sign-in and changes nothing.
    let r = post(
        &app,
        "/console/workspace",
        None,
        &format!("csrf={CSRF}&workspace=11"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.location().starts_with("/console/signin?"));
    assert!(r.set_cookies().is_empty());
}

#[tokio::test]
async fn sign_out_ends_the_session_and_clears_every_cookie() {
    let (fake, app) = console(false, true);
    let r = post(&app, "/console/signout", Some(&session()), "csrf=nope").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(fake.signed_out.lock().unwrap().is_empty());

    let r = post(
        &app,
        "/console/signout",
        Some(&session()),
        &format!("csrf={CSRF}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/console/signin?signed_out=1");
    assert_eq!(
        r.set_cookies(),
        [
            "relink_session=; Path=/console; HttpOnly; SameSite=Lax; Max-Age=0",
            "relink_session=; Path=/v1; HttpOnly; SameSite=Lax; Max-Age=0",
            "relink_console_ws=; Path=/console; HttpOnly; SameSite=Lax; Max-Age=0",
        ]
    );
    assert_eq!(fake.signed_out.lock().unwrap().as_slice(), [TOKEN]);
    let r = get(&app, "/console/", Some(&session())).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);

    let r = get(&app, "/console/signin?signed_out=1", None).await;
    assert!(
        r.body
            .contains("<p class=\"notice\" role=\"status\">You are signed out.</p>")
    );
}

#[tokio::test]
async fn backend_failures_are_pages_not_sign_in_loops() {
    let (fake, app) = console(true, true);
    *fake.fail.lock().unwrap() = Some(BackendError::Unavailable);
    let r = get(&app, "/console/", Some(&session())).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_secure_page(&r);
    assert!(r.body.contains("Links keep redirecting"));
    assert!(r.headers.get(header::RETRY_AFTER).is_none());

    *fake.fail.lock().unwrap() = Some(BackendError::Busy { retry_after_s: 0 });
    let r = post(
        &app,
        "/console/signout",
        Some(&session()),
        &format!("csrf={CSRF}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.headers[header::RETRY_AFTER], "1");
    assert!(fake.signed_out.lock().unwrap().is_empty());
}

#[tokio::test]
async fn stylesheet_and_unknown_pages() {
    let (_, app) = console(true, true);
    let r = get(&app, "/console/assets/console.css", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers[header::CONTENT_TYPE], "text/css; charset=utf-8");
    assert_eq!(r.headers[header::CACHE_CONTROL], "public, max-age=86400");
    assert!(r.body.contains("prefers-color-scheme: dark"));

    let r = get(&app, "/console/nope", Some(&session())).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_secure_page(&r);
    assert!(r.body.contains("There is no console page here."));
    // Forms only take POST.
    let r = get(&app, "/console/signout", Some(&session())).await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
}
