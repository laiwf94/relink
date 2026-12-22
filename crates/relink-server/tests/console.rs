//! The web console on a running server: signing in through the provider
//! back to a console page, the session cookie for `/console`, the overview
//! of a person's workspaces, switching between them, signing out with the
//! form, and the console without a provider.

mod common;
#[path = "common/idp.rs"]
mod idp;

use common::{Harness, admin_url};
use idp::*;
use reqwest::header;
use serde_json::{Value, json};
use sqlx::Row;

fn grace() -> Value {
    json!({"sub": "grace-1", "email": "grace@example.com", "email_verified": true,
           "name": "Grace <Hopper>", "preferred_username": "grace"})
}

async fn page(h: &Harness, path: &str, cookie: Option<&str>) -> (u16, Option<String>, String) {
    let mut req = h.http.get(format!("{}{path}", h.base));
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let location = resp
        .headers()
        .get(header::LOCATION)
        .map(|v| v.to_str().unwrap().to_owned());
    (status, location, resp.text().await.unwrap())
}

async fn form(h: &Harness, path: &str, cookie: &str, body: &str) -> reqwest::Response {
    h.http
        .post(format!("{}{path}", h.base))
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body.to_owned())
        .send()
        .await
        .unwrap()
}

/// The value of `name="csrf" value="..."` in a page.
fn csrf_in(html: &str) -> String {
    let at = html.find("name=\"csrf\" value=\"").expect("a form") + 19;
    html[at..at + 64].to_owned()
}

#[tokio::test]
async fn signs_in_to_the_console_switches_workspace_and_signs_out() {
    let idp = Idp::start().await;
    let Some(mut h) = start(&idp, &[]).await else {
        return;
    };

    // A page without a session goes to sign-in, which goes to the
    // provider and comes back to the page.
    let (status, location, _) = page(&h, "/console/", None).await;
    assert_eq!(status, 303);
    assert_eq!(
        location.as_deref(),
        Some("/console/signin?return_to=/console/")
    );
    let (status, _, html) = page(&h, "/console/signin?return_to=/console/", None).await;
    assert_eq!(status, 200);
    assert!(
        html.contains("href=\"/v1/auth/login?return_to=/console/\""),
        "{html}"
    );

    let s = begin(&h, Some("/console/")).await;
    let code = idp.approve(&s.authorize, grace());
    let resp = callback(
        &h,
        &q(&[("code", &code), ("state", &s.authorize["state"])]),
        Some(&s.login_cookie),
    )
    .await;
    assert_eq!(resp.status(), 302);
    assert_eq!(resp.headers()["location"], "/console/");
    let cookies = set_cookies(&resp);
    let session = cookie_value(&cookies, "relink_session").unwrap();
    let paths: Vec<&String> = cookies
        .iter()
        .filter(|c| c.starts_with(&format!("relink_session={session};")))
        .collect();
    assert_eq!(paths.len(), 2, "{cookies:?}");
    assert!(paths[0].contains("Path=/v1; HttpOnly; SameSite=Lax; Max-Age=43200"));
    assert!(paths[1].contains("Path=/console; HttpOnly; SameSite=Lax; Max-Age=43200"));

    // A team workspace grace edits in, besides her personal one.
    let team = h.store.personal_workspace("alice").await.unwrap();
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member, role) VALUES ($1, 'grace', 'editor')",
    )
    .bind(team)
    .execute(h.store.pool())
    .await
    .unwrap();

    let jar = format!("relink_session={session}");
    let (status, _, html) = page(&h, "/console/", Some(&jar)).await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("Grace &#60;Hopper&#62; (grace)"), "{html}");
    assert!(html.contains("Workspace <strong>grace</strong> <span class=\"role\">owner</span>"));
    assert!(html.contains("grace@example.com"));
    assert!(html.contains(&format!("name=\"workspace\" value=\"{team}\"")));
    let csrf = csrf_in(&html);
    let (_, body) = me(&h, &session).await;
    assert_eq!(
        body["csrf_token"], csrf,
        "the API's token and the console's are one"
    );

    let resp = form(
        &h,
        "/console/workspace",
        &jar,
        &format!("csrf={csrf}&workspace={team}"),
    )
    .await;
    assert_eq!(resp.status(), 303);
    let ws_cookie = cookie_value(&set_cookies(&resp), "relink_console_ws").unwrap();
    assert_eq!(ws_cookie, team.to_string());
    let (_, _, html) = page(
        &h,
        "/console/",
        Some(&format!("{jar}; relink_console_ws={team}")),
    )
    .await;
    assert!(
        html.contains("Workspace <strong>alice</strong> <span class=\"role\">editor</span>"),
        "{html}"
    );

    // Someone else's workspace, or a form without the token, changes nothing.
    let bob = h.store.personal_workspace("bob").await.unwrap();
    let resp = form(
        &h,
        "/console/workspace",
        &jar,
        &format!("csrf={csrf}&workspace={bob}"),
    )
    .await;
    assert_eq!(resp.status(), 403);
    assert!(set_cookies(&resp).is_empty());
    let resp = form(&h, "/console/signout", &jar, "csrf=").await;
    assert_eq!(resp.status(), 403);
    assert_eq!(me(&h, &session).await.0, 200);

    // Signing out ends the session for the API too, and is audited.
    let resp = form(&h, "/console/signout", &jar, &format!("csrf={csrf}")).await;
    assert_eq!(resp.status(), 303);
    assert_eq!(resp.headers()["location"], "/console/signin?signed_out=1");
    let cleared = set_cookies(&resp);
    assert!(
        cleared
            .iter()
            .any(|c| c.starts_with("relink_session=; Path=/console;"))
    );
    assert!(
        cleared
            .iter()
            .any(|c| c.starts_with("relink_session=; Path=/v1;"))
    );
    assert_eq!(me(&h, &session).await.0, 401);
    let (status, location, _) = page(&h, "/console/", Some(&jar)).await;
    assert_eq!(status, 303);
    assert!(location.unwrap().starts_with("/console/signin"));
    let personal = h.store.personal_workspace("grace").await.unwrap();
    let actions: Vec<String> =
        sqlx::query("SELECT action FROM audit_log WHERE workspace_id = $1 ORDER BY seq")
            .bind(personal)
            .fetch_all(h.store.pool())
            .await
            .unwrap()
            .iter()
            .map(|r| r.get("action"))
            .collect();
    assert_eq!(actions, ["workspace.create", "user.create", "session.end"]);

    // The API's sign-out clears the console's cookie as well.
    let session = sign_in(&h, &idp, grace()).await;
    let (_, body) = me(&h, &session).await;
    let resp = h
        .http
        .post(format!("{}/v1/auth/logout", h.base))
        .header(header::COOKIE, format!("relink_session={session}"))
        .header("x-csrf-token", body["csrf_token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
    let cleared = set_cookies(&resp);
    assert_eq!(cleared.len(), 2, "{cleared:?}");
    assert!(
        cleared
            .iter()
            .any(|c| c.starts_with("relink_session=; Path=/console;"))
    );
    h.shutdown().await;
}

#[tokio::test]
async fn console_without_a_provider_and_its_reserved_alias() {
    let Some(admin) = admin_url() else { return };
    let mut h = Harness::start(&admin, &[]).await;
    let (status, _, html) = page(&h, "/console/signin", None).await;
    assert_eq!(status, 200);
    assert!(html.contains("Sign-in is not set up on this server"));
    let (status, _, _) = page(&h, "/console/assets/console.css", None).await;
    assert_eq!(status, 200);

    // No link can take the console's path.
    let (status, body) = h
        .api(
            reqwest::Method::POST,
            "/v1/links",
            &h.alice,
            Some(json!({"url": "https://example.com/", "alias": "Console"})),
        )
        .await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("reserved"),
        "{body}"
    );
    h.shutdown().await;
}
