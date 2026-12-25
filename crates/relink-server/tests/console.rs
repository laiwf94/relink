//! The web console on a running server: signing in through the provider
//! back to a console page, the session cookie for `/console`, the overview
//! of a person's workspaces, switching between them, signing out with the
//! form, and the console without a provider.

mod common;
#[path = "common/idp.rs"]
mod idp;

use common::{FakeDns, Harness, admin_url, eventually};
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

/// The value of the first `name="version" value="..."` in a page.
fn version_in(html: &str) -> String {
    let at = html
        .find("name=\"version\" value=\"")
        .expect("a settings form")
        + 22;
    html[at..].split('"').next().unwrap().to_owned()
}

#[tokio::test]
async fn console_link_pages_go_through_the_apis_checks() {
    let idp = Idp::start().await;
    let Some(mut h) = start(&idp, &[]).await else {
        return;
    };
    let session = sign_in(&h, &idp, grace()).await;
    // Grace edits in alice's workspace, and only views bob's.
    let team = h.store.personal_workspace("alice").await.unwrap();
    let bob = h.store.personal_workspace("bob").await.unwrap();
    for (ws, role) in [(team, "editor"), (bob, "viewer")] {
        sqlx::query(
            "INSERT INTO workspace_members (workspace_id, member, role) VALUES ($1, 'grace', $2)",
        )
        .bind(ws)
        .bind(role)
        .execute(h.store.pool())
        .await
        .unwrap();
    }
    let jar = format!("relink_session={session}; relink_console_ws={team}");

    let (status, _, html) = page(&h, "/console/links", Some(&jar)).await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("This workspace has no links yet."), "{html}");
    let csrf = csrf_in(&html);

    // Created through the form, seen through alice's API key.
    let create = |alias: &str, url: &str| {
        format!(
            "csrf={csrf}&alias={alias}&destinations={}&redirect_type=302&tags=launch\
             &folder=Campaigns&enabled=on",
            relink_console::query_escape(url)
        )
    };
    let resp = form(
        &h,
        "/console/links",
        &jar,
        &create("spring", "https://example.com/spring"),
    )
    .await;
    assert_eq!(resp.status(), 303, "{}", resp.text().await.unwrap());
    assert_eq!(
        resp.headers()["location"],
        "/console/links/spring?done=created"
    );
    let (status, body) = h
        .api(reqwest::Method::GET, "/v1/links/spring", &h.alice, None)
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["tags"], json!(["launch"]));
    assert_eq!(body["folder"], "Campaigns");
    assert_eq!(body["destinations"][0]["url"], "https://example.com/spring");

    // The API's refusals, shown on the form.
    let resp = form(
        &h,
        "/console/links",
        &jar,
        &create("spring", "https://example.com/again"),
    )
    .await;
    assert_eq!(resp.status(), 409);
    let html = resp.text().await.unwrap();
    assert!(html.contains("this alias is already taken"), "{html}");
    assert!(html.contains("https://example.com/again</textarea>"));
    let resp = form(
        &h,
        "/console/links",
        &jar,
        &create("bad", "javascript:alert(1)"),
    )
    .await;
    assert_eq!(resp.status(), 400);
    assert!(resp.text().await.unwrap().contains("destinations[0].url"));

    // Search and filters.
    let (_, _, html) = page(&h, "/console/links?q=SPRING", Some(&jar)).await;
    assert!(html.contains("href=\"/console/links/spring\""), "{html}");
    let (_, _, html) = page(&h, "/console/links?tag=launch&folder=Other", Some(&jar)).await;
    assert!(html.contains("No links match."), "{html}");

    // A settings form from before someone else's change is refused.
    let (status, _, html) = page(&h, "/console/links/spring", Some(&jar)).await;
    assert_eq!(status, 200);
    let old = version_in(&html);
    let (status, _) = h
        .api(
            reqwest::Method::PATCH,
            "/v1/links/spring",
            &h.alice,
            Some(json!({"max_clicks": 50})),
        )
        .await;
    assert_eq!(status, 200);
    let settings = |version: &str| {
        format!(
            "csrf={csrf}&version={version}&destinations=https%3A%2F%2Fexample.com%2Fsummer\
             &redirect_type=301&tags=launch&folder=Campaigns&max_clicks=50&enabled=on"
        )
    };
    let resp = form(&h, "/console/links/spring", &jar, &settings(&old)).await;
    assert_eq!(resp.status(), 409);
    assert!(
        resp.text()
            .await
            .unwrap()
            .contains("the link changed since you opened it")
    );
    let (_, _, html) = page(&h, "/console/links/spring", Some(&jar)).await;
    let current = version_in(&html);
    assert_ne!(current, old);
    let resp = form(&h, "/console/links/spring", &jar, &settings(&current)).await;
    assert_eq!(resp.status(), 303);
    assert_eq!(
        resp.headers()["location"],
        "/console/links/spring?done=saved"
    );
    let (_, body) = h
        .api(reqwest::Method::GET, "/v1/links/spring", &h.alice, None)
        .await;
    assert_eq!(body["redirect_type"], 301);
    assert_eq!(body["max_clicks"], 50);
    assert_eq!(body["destinations"][0]["url"], "https://example.com/summer");

    // A rule added with the editor is the API's rule.
    let (_, _, html) = page(&h, "/console/links/spring/rules", Some(&jar)).await;
    let resp = form(
        &h,
        "/console/links/spring/rules",
        &jar,
        &format!(
            "csrf={csrf}&version={}&action=add&url=https%3A%2F%2Fexample.com%2Fus&countries=us",
            version_in(&html)
        ),
    )
    .await;
    assert_eq!(resp.status(), 303, "{}", resp.text().await.unwrap());
    let (_, body) = h
        .api(reqwest::Method::GET, "/v1/links/spring", &h.alice, None)
        .await;
    assert_eq!(
        body["rules"],
        json!([{"if": {"country": ["US"]}, "url": "https://example.com/us"}])
    );
    let (_, _, html) = page(&h, "/console/links/spring/rules", Some(&jar)).await;
    assert!(html.contains("<td>country is US</td>"), "{html}");
    // A country the grammar does not know is the API's error.
    let resp = form(
        &h,
        "/console/links/spring/rules",
        &jar,
        &format!(
            "csrf={csrf}&version={}&action=add&url=https%3A%2F%2Fexample.com%2Fx&countries=USA",
            version_in(&html)
        ),
    )
    .await;
    assert_eq!(resp.status(), 400);
    assert!(resp.text().await.unwrap().contains("rules[1]"));

    // The QR code holds the short URL.
    let resp = h
        .http
        .get(format!(
            "{}/console/links/spring/qr?format=png&download=1",
            h.base
        ))
        .header(header::COOKIE, &jar)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()[header::CONTENT_TYPE], "image/png");
    assert_eq!(
        resp.headers()[header::CONTENT_DISPOSITION],
        "attachment; filename=\"spring.png\""
    );
    let png = resp.bytes().await.unwrap();
    let (_, body) = h
        .api(reqwest::Method::GET, "/v1/links/spring", &h.alice, None)
        .await;
    let expected = relink_core::qr::QrCode::encode(
        body["short_url"].as_str().unwrap().as_bytes(),
        relink_core::qr::EcLevel::Medium,
    )
    .unwrap()
    .to_png(&relink_core::qr::Render::default())
    .unwrap();
    assert_eq!(png.as_ref(), expected.as_slice());

    // Every change is in alice's workspace's audit log, made by grace's
    // session.
    let rows = sqlx::query(
        "SELECT action, actor, via FROM audit_log WHERE workspace_id = $1 AND actor = 'grace' \
         ORDER BY seq",
    )
    .bind(team)
    .fetch_all(h.store.pool())
    .await
    .unwrap();
    let actions: Vec<String> = rows.iter().map(|r| r.get("action")).collect();
    assert_eq!(actions, ["link.create", "link.update", "link.update"]);
    assert!(
        rows.iter()
            .all(|r| r.get::<String, _>("via").starts_with("session:"))
    );

    // A viewer sees no form, and the origin refuses one posted anyway.
    let viewer = format!("relink_session={session}; relink_console_ws={bob}");
    let (status, _, html) = page(&h, "/console/links/new", Some(&viewer)).await;
    assert_eq!(status, 403);
    assert!(html.contains("Your role in this workspace is viewer"));
    let resp = form(
        &h,
        "/console/links",
        &viewer,
        &create("viewed", "https://example.com/"),
    )
    .await;
    assert_eq!(resp.status(), 403);
    assert!(
        resp.text()
            .await
            .unwrap()
            .contains("the viewer role does not grant links:write")
    );
    let (status, _) = h
        .api(reqwest::Method::GET, "/v1/links/viewed", &h.bob, None)
        .await;
    assert_eq!(status, 404);
    h.shutdown().await;
}

/// One rollup row: days before today, hour, country, device, referrer,
/// clicks. Written to click_hourly and summed per day into click_daily, as
/// the rollup job writes them.
type Rollup = (i64, u32, &'static str, &'static str, &'static str, i64);

async fn insert_rollups(h: &Harness, link: i64, workspace: i64, rows: &[Rollup]) {
    let today = chrono::Utc::now().date_naive();
    for (days_ago, hour, country, device, referrer, clicks) in rows {
        let at = (today - chrono::Duration::days(*days_ago))
            .and_hms_opt(*hour, 0, 0)
            .unwrap()
            .and_utc();
        sqlx::query(
            "INSERT INTO click_hourly (link_id, workspace_id, hour, country, device, referrer_host, clicks)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(link)
        .bind(workspace)
        .bind(at)
        .bind(country)
        .bind(device)
        .bind(referrer)
        .bind(clicks)
        .execute(h.store.pool())
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO click_daily (link_id, day, country, device, referrer_host, clicks)
         SELECT link_id, (hour AT TIME ZONE 'UTC')::date, country, device, referrer_host, sum(clicks)
           FROM click_hourly WHERE link_id = $1 GROUP BY 1, 2, 3, 4, 5",
    )
    .bind(link)
    .execute(h.store.pool())
    .await
    .unwrap();
}

#[tokio::test]
async fn console_dashboard_matches_the_analytics_api() {
    let idp = Idp::start().await;
    let Some(mut h) = start(&idp, &[("RELINK_CLICK_HOURLY_RETENTION_DAYS", "30")]).await else {
        return;
    };
    let session = sign_in(&h, &idp, grace()).await;
    // Grace only views alice's workspace: stats:read is enough.
    let team = h.store.personal_workspace("alice").await.unwrap();
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member, role) VALUES ($1, 'grace', 'viewer')",
    )
    .bind(team)
    .execute(h.store.pool())
    .await
    .unwrap();
    let jar = format!("relink_session={session}; relink_console_ws={team}");
    h.create(json!({"url": "https://example.com/", "alias": "dash"}))
        .await;
    h.create(json!({"url": "https://example.com/", "alias": "other"}))
        .await;
    let ids: Vec<(i64, String)> =
        sqlx::query_as("SELECT id, code FROM links WHERE code IN ('dash', 'other') ORDER BY code")
            .fetch_all(h.store.pool())
            .await
            .unwrap();
    let (dash, other) = (ids[0].0, ids[1].0);
    insert_rollups(
        &h,
        dash,
        team,
        &[
            // This week.
            (2, 10, "US", "desktop", "news.example", 5),
            (1, 11, "DE", "mobile", "(direct)", 3),
            (1, 12, "XX", "bot", "(direct)", 50),
            // The week before.
            (9, 10, "US", "desktop", "(direct)", 4),
        ],
    )
    .await;
    insert_rollups(&h, other, team, &[(0, 9, "FR", "tablet", "(direct)", 2)]).await;

    let today = chrono::Utc::now().date_naive();
    let from = today - chrono::Duration::days(6);
    let query = format!("from={from}&to={today}&granularity=day&compare=previous");

    // One link: bots left out, compared with the week before.
    let (status, _, html) = page(
        &h,
        &format!("/console/analytics?{query}&link=dash"),
        Some(&jar),
    )
    .await;
    assert_eq!(status, 200, "{html}");
    let (status, api) = h
        .api(
            reqwest::Method::GET,
            &format!("/v1/analytics?{query}&link=dash"),
            &h.alice,
            None,
        )
        .await;
    assert_eq!(status, 200, "{api}");
    assert_eq!(api["total"]["clicks"], 8);
    assert_eq!(api["total"]["previous"]["clicks"], 4);
    assert!(
        html.contains("<dt>Clicks</dt>\n    <dd class=\"big\">8</dd>\n    <dd>+100.0% from 4</dd>"),
        "{html}"
    );
    assert!(html.contains(&format!(
        "Clicks on <a href=\"/console/links/dash\">dash</a>, {from} to {today}, compared with"
    )));
    // The series, its comparison and its table agree with the API's.
    for (i, p) in api["series"].as_array().unwrap().iter().enumerate() {
        let day = &p["t"].as_str().unwrap()[..10];
        let clicks = p["clicks"].as_i64().unwrap();
        // The week before had its clicks nine days ago, its fifth day.
        let before = if i == 4 { 4 } else { 0 };
        assert!(
            html.contains(&format!(
                "<tr><th scope=\"row\">{day}</th><td class=\"num\">{clicks}</td><td class=\"num\">{before}</td></tr>"
            )),
            "{day}: {html}"
        );
    }
    assert!(html.contains("<path class=\"prev\""));
    // The breakdowns, each with the compared week's clicks.
    assert!(html.contains(
        "<th scope=\"row\" class=\"url\">US</th><td class=\"num\">5</td><td class=\"num\">62.5%</td>\
         <td class=\"num\">4</td><td class=\"num\">+25.0%</td>"
    ));
    assert!(html.contains(
        "<th scope=\"row\" class=\"url\">DE</th><td class=\"num\">3</td><td class=\"num\">37.5%</td>\
         <td class=\"num\">0</td><td class=\"num\">new</td>"
    ));
    assert!(html.contains("<th scope=\"row\" class=\"url\">desktop</th><td class=\"num\">5</td>"));
    assert!(
        html.contains("<th scope=\"row\" class=\"url\">news.example</th><td class=\"num\">5</td>")
    );
    assert!(!html.contains(">bot<"), "bots are left out");

    // With bots, and for every link: the unknown country is named.
    let (status, _, html) = page(
        &h,
        &format!("/console/analytics?{query}&bots=on"),
        Some(&jar),
    )
    .await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("<dd class=\"big\">60</dd>"), "{html}");
    assert!(html.contains("<th scope=\"row\" class=\"url\">Unknown</th><td class=\"num\">50</td>"));
    assert!(html.contains("<th scope=\"row\" class=\"url\">bot</th>"));
    assert!(html.contains("<th scope=\"row\" class=\"url\">FR</th><td class=\"num\">2</td>"));

    // The API's refusals are shown above the form.
    let (status, _, html) = page(&h, "/console/analytics?link=nope", Some(&jar)).await;
    assert_eq!(status, 404, "{html}");
    assert!(html.contains("no link nope in this workspace"), "{html}");
    let old = today - chrono::Duration::days(40);
    let (status, _, html) = page(
        &h,
        &format!("/console/analytics?from={old}&to={old}"),
        Some(&jar),
    )
    .await;
    assert_eq!(status, 400, "{html}");
    assert!(
        html.contains("hourly analytics are kept for 30 days"),
        "{html}"
    );
    // The same day by the day reads the daily rollups.
    let (status, _, html) = page(
        &h,
        &format!("/console/analytics?from={old}&to={old}&granularity=day"),
        Some(&jar),
    )
    .await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("<dd class=\"big\">0</dd>"));

    // Someone who is not a member gets no dashboard for the workspace.
    let bob = h.store.personal_workspace("bob").await.unwrap();
    let (_, _, html) = page(
        &h,
        "/console/analytics",
        Some(&format!(
            "relink_session={session}; relink_console_ws={bob}"
        )),
    )
    .await;
    assert!(
        html.contains("Workspace <strong>grace</strong>"),
        "falls back to her own"
    );
    h.shutdown().await;
}

/// The invitation link in a members page that has just created one.
fn invite_path_in(html: &str) -> String {
    let at = html
        .find("/console/invites/rli_")
        .expect("an invitation link");
    html[at..at + "/console/invites/".len() + 68].to_owned()
}

async fn member_rows(h: &Harness, ws: i64) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT member, role FROM workspace_members WHERE workspace_id = $1 ORDER BY member",
    )
    .bind(ws)
    .fetch_all(h.store.pool())
    .await
    .unwrap()
}

#[tokio::test]
async fn console_members_roles_and_invitations() {
    let idp = Idp::start().await;
    let Some(mut h) = start(&idp, &[]).await else {
        return;
    };
    let session = sign_in(&h, &idp, grace()).await;
    // A shared workspace: grace an admin, bob an editor, alice the owner.
    let team: i64 =
        sqlx::query_scalar("INSERT INTO workspaces (name) VALUES ('team') RETURNING id")
            .fetch_one(h.store.pool())
            .await
            .unwrap();
    for (member, role) in [("alice", "owner"), ("bob", "editor"), ("grace", "admin")] {
        sqlx::query(
            "INSERT INTO workspace_members (workspace_id, member, role) VALUES ($1, $2, $3)",
        )
        .bind(team)
        .bind(member)
        .bind(role)
        .execute(h.store.pool())
        .await
        .unwrap();
    }
    let jar = format!("relink_session={session}; relink_console_ws={team}");

    let (status, _, html) = page(&h, "/console/members", Some(&jar)).await;
    assert_eq!(status, 200, "{html}");
    assert!(
        html.contains("<th scope=\"row\">alice</th>\n  <td>owner</td>"),
        "{html}"
    );
    assert!(html.contains("<th scope=\"row\">grace <span class=\"tag\">you</span></th>"));
    assert!(html.contains("No invitations yet."));
    let csrf = csrf_in(&html);

    // An admin moves an editor to viewer: in the table, and in the audit
    // chain as grace through her session.
    let resp = form(
        &h,
        "/console/members/role",
        &jar,
        &format!("csrf={csrf}&member=bob&role=viewer"),
    )
    .await;
    assert_eq!(resp.status(), 303, "{}", resp.text().await.unwrap());
    assert_eq!(resp.headers()["location"], "/console/members?done=role");
    assert!(
        member_rows(&h, team)
            .await
            .contains(&("bob".into(), "viewer".into()))
    );

    // What an admin may not do, refused by the origin.
    for (path, body, status, message) in [
        (
            "/console/members/role",
            "member=alice&role=editor",
            403,
            "the admin role cannot manage an owner",
        ),
        (
            "/console/members/role",
            "member=bob&role=admin",
            403,
            "the admin role cannot manage an admin",
        ),
        (
            "/console/members/remove",
            "member=alice",
            403,
            "the admin role cannot manage an owner",
        ),
        (
            "/console/members/role",
            "member=nobody&role=viewer",
            404,
            "this workspace has no such member",
        ),
        (
            "/console/invitations",
            "invitee=dan%40example.com&role=admin&days=7",
            403,
            "the admin role cannot invite an admin",
        ),
        (
            "/console/invitations",
            "invitee=nobody-at-all&role=viewer&days=7",
            400,
            "nobody with the member name",
        ),
    ] {
        let resp = form(&h, path, &jar, &format!("csrf={csrf}&{body}")).await;
        assert_eq!(resp.status(), status, "{path} {body}");
        let html = resp.text().await.unwrap();
        assert!(html.contains(message), "{path} {body}: {html}");
    }

    // Inviting carol by email: the console's link, shown once.
    let resp = form(
        &h,
        "/console/invitations",
        &jar,
        &format!("csrf={csrf}&invitee=Carol%40Example.com&role=editor&days=3"),
    )
    .await;
    assert_eq!(resp.status(), 201);
    let html = resp.text().await.unwrap();
    assert!(
        html.contains("Invitation for <strong>carol@example.com</strong> as editor created."),
        "{html}"
    );
    let carol_link = invite_path_in(&html);
    assert!(
        html.contains(&format!(
            "value=\"http://localhost:8080{carol_link}\" readonly"
        )),
        "{html}"
    );
    let (_, body) = with_session(
        &h,
        reqwest::Method::GET,
        "/v1/invitations",
        &session,
        None,
        Some(&team.to_string()),
        None,
    )
    .await;
    assert_eq!(body["invitations"][0]["email"], "carol@example.com");
    assert_eq!(body["invitations"][0]["status"], "pending");
    let expires: chrono::DateTime<chrono::Utc> = body["invitations"][0]["expires_at"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let days = (expires - chrono::Utc::now()).num_hours();
    assert!((71..=72).contains(&days), "{days}");

    // A second invitation, revoked.
    let resp = form(
        &h,
        "/console/invitations",
        &jar,
        &format!("csrf={csrf}&invitee=dan%40example.com&role=viewer"),
    )
    .await;
    assert_eq!(resp.status(), 201);
    let dan_link = invite_path_in(&resp.text().await.unwrap());
    let (_, body) = with_session(
        &h,
        reqwest::Method::GET,
        "/v1/invitations",
        &session,
        None,
        Some(&team.to_string()),
        None,
    )
    .await;
    let dan = body["invitations"][0]["id"].as_i64().unwrap();
    let resp = form(
        &h,
        "/console/invitations/revoke",
        &jar,
        &format!("csrf={csrf}&id={dan}"),
    )
    .await;
    assert_eq!(resp.status(), 303);
    let resp = form(
        &h,
        "/console/invitations/revoke",
        &jar,
        &format!("csrf={csrf}&id={dan}"),
    )
    .await;
    assert_eq!(resp.status(), 409);
    assert!(
        resp.text()
            .await
            .unwrap()
            .contains("cannot revoke: this invitation has been revoked")
    );

    // Carol signs in and accepts through the console.
    let carol = sign_in(
        &h,
        &idp,
        json!({"sub": "carol-1", "email": "carol@example.com", "email_verified": true,
               "preferred_username": "carol"}),
    )
    .await;
    let carol_jar = format!("relink_session={carol}");
    let (status, _, html) = page(&h, &dan_link, Some(&carol_jar)).await;
    assert_eq!(status, 404);
    assert!(html.contains("this invitation has been revoked"), "{html}");
    let (status, _, html) = page(&h, &carol_link, Some(&carol_jar)).await;
    assert_eq!(status, 200, "{html}");
    assert!(
        html.contains("grace invited you to the workspace <strong>team</strong> as editor."),
        "{html}"
    );
    let carol_csrf = csrf_in(&html);
    let resp = form(&h, &carol_link, &carol_jar, &format!("csrf={carol_csrf}")).await;
    assert_eq!(resp.status(), 303, "{}", resp.text().await.unwrap());
    assert_eq!(
        cookie_value(&set_cookies(&resp), "relink_console_ws"),
        Some(team.to_string())
    );
    let (_, _, html) = page(
        &h,
        "/console/members",
        Some(&format!("{carol_jar}; relink_console_ws={team}")),
    )
    .await;
    assert!(
        html.contains(
            "<th scope=\"row\">carol <span class=\"tag\">you</span></th>\n  <td>editor</td>"
        ),
        "{html}"
    );
    assert!(html.contains("Leave workspace"));
    assert!(
        !html.contains("action=\"/console/invitations\""),
        "editors do not invite"
    );
    let resp = form(&h, &carol_link, &carol_jar, &format!("csrf={carol_csrf}")).await;
    assert_eq!(resp.status(), 404, "used once");

    // Carol leaves; then grace removes bob.
    let resp = form(
        &h,
        "/console/members/remove",
        &format!("{carol_jar}; relink_console_ws={team}"),
        &format!("csrf={carol_csrf}&member=carol"),
    )
    .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(resp.headers()["location"], "/console/");
    let resp = form(
        &h,
        "/console/members/remove",
        &jar,
        &format!("csrf={csrf}&member=bob"),
    )
    .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(
        member_rows(&h, team).await,
        vec![
            ("alice".into(), "owner".into()),
            ("grace".into(), "admin".into())
        ]
    );

    // The acting role is read when the change is made: grace, demoted
    // behind the console's back, can no longer change anyone.
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member, role) VALUES ($1, 'bob', 'viewer')",
    )
    .bind(team)
    .execute(h.store.pool())
    .await
    .unwrap();
    sqlx::query(
        "UPDATE workspace_members SET role = 'editor' WHERE workspace_id = $1 AND member = 'grace'",
    )
    .bind(team)
    .execute(h.store.pool())
    .await
    .unwrap();
    let resp = form(
        &h,
        "/console/members/role",
        &jar,
        &format!("csrf={csrf}&member=bob&role=editor"),
    )
    .await;
    assert_eq!(resp.status(), 403);
    assert!(
        resp.text()
            .await
            .unwrap()
            .contains("the editor role cannot manage members")
    );

    // Every workspace keeps an owner, and a personal one its own.
    sqlx::query(
        "UPDATE workspace_members SET role = 'owner' WHERE workspace_id = $1 AND member = 'grace'",
    )
    .bind(team)
    .execute(h.store.pool())
    .await
    .unwrap();
    let resp = form(
        &h,
        "/console/members/role",
        &jar,
        &format!("csrf={csrf}&member=alice&role=admin"),
    )
    .await;
    assert_eq!(resp.status(), 303);
    let resp = form(
        &h,
        "/console/members/remove",
        &jar,
        &format!("csrf={csrf}&member=grace"),
    )
    .await;
    assert_eq!(resp.status(), 409);
    assert!(resp.text().await.unwrap().contains("only owner"));
    let resp = form(
        &h,
        "/console/members/role",
        &jar,
        &format!("csrf={csrf}&member=grace&role=viewer"),
    )
    .await;
    assert_eq!(resp.status(), 409);
    let own = format!("relink_session={session}");
    let resp = form(
        &h,
        "/console/members/remove",
        &own,
        &format!("csrf={csrf}&member=grace"),
    )
    .await;
    assert_eq!(resp.status(), 409);
    assert!(
        resp.text()
            .await
            .unwrap()
            .contains("always keeps them as its owner")
    );

    // The audit chain has each change, by whom and through what.
    let rows = sqlx::query(
        "SELECT actor, via, action, target, before, after FROM audit_log \
          WHERE workspace_id = $1 AND action LIKE 'member.%' ORDER BY seq",
    )
    .bind(team)
    .fetch_all(h.store.pool())
    .await
    .unwrap();
    let got: Vec<(String, String, String, Value, Option<Value>)> = rows
        .iter()
        .map(|r| {
            (
                r.get::<String, _>("actor"),
                r.get::<String, _>("action"),
                r.get::<String, _>("target"),
                r.get::<Value, _>("before"),
                r.get::<Option<Value>, _>("after"),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (
                "grace".into(),
                "member.role".into(),
                "member:bob".into(),
                json!({"member": "bob", "role": "editor"}),
                Some(json!({"member": "bob", "role": "viewer"}))
            ),
            (
                "carol".into(),
                "member.remove".into(),
                "member:carol".into(),
                json!({"member": "carol", "role": "editor"}),
                None
            ),
            (
                "grace".into(),
                "member.remove".into(),
                "member:bob".into(),
                json!({"member": "bob", "role": "viewer"}),
                None
            ),
            (
                "grace".into(),
                "member.role".into(),
                "member:alice".into(),
                json!({"member": "alice", "role": "owner"}),
                Some(json!({"member": "alice", "role": "admin"}))
            ),
        ]
    );
    assert!(
        rows.iter()
            .all(|r| r.get::<String, _>("via").starts_with("session:"))
    );
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_relink"))
        .arg("audit-verify")
        .env("RELINK_DATABASE_URL", &h.db.url)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    h.shutdown().await;
}

/// The secret in a page that has just created a key.
fn secret_in(html: &str) -> String {
    let at = html
        .find("id=\"key-secret\" type=\"text\" value=\"")
        .expect("a new key")
        + 35;
    html[at..at + 68].to_owned()
}

/// A key for `owner` in `workspace`, made as the command line makes one.
async fn cli_key(h: &Harness, owner: &str, workspace: i64, name: &str) -> (i64, String) {
    let secret = relink_server::auth::generate_key();
    let info = h
        .store
        .create_api_key(&relink_server::store::NewApiKey {
            owner,
            name,
            hash: relink_server::auth::hash_key(&secret),
            workspace_id: Some(workspace),
            scopes: relink_server::auth::Scopes::ALL,
            lifetime: None,
        })
        .await
        .unwrap();
    (info.id, secret)
}

#[tokio::test]
async fn console_api_keys_are_created_and_revoked_as_the_session() {
    let idp = Idp::start().await;
    let Some(mut h) = start(&idp, &[]).await else {
        return;
    };
    let session = sign_in(&h, &idp, grace()).await;
    let team: i64 =
        sqlx::query_scalar("INSERT INTO workspaces (name) VALUES ('team') RETURNING id")
            .fetch_one(h.store.pool())
            .await
            .unwrap();
    for (member, role) in [("alice", "owner"), ("bob", "editor"), ("grace", "admin")] {
        sqlx::query(
            "INSERT INTO workspace_members (workspace_id, member, role) VALUES ($1, $2, $3)",
        )
        .bind(team)
        .bind(member)
        .bind(role)
        .execute(h.store.pool())
        .await
        .unwrap();
    }
    let (alice_key, _) = cli_key(&h, "alice", team, "alice's").await;
    let (bob_key, bob_secret) = cli_key(&h, "bob", team, "bob's <ci>").await;
    // Alice's personal key, in another workspace, from the harness.
    let elsewhere: i64 =
        sqlx::query_scalar("SELECT id FROM api_keys WHERE owner = 'alice' AND workspace_id <> $1")
            .bind(team)
            .fetch_one(h.store.pool())
            .await
            .unwrap();
    let jar = format!("relink_session={session}; relink_console_ws={team}");

    // An admin sees every key here, and may revoke bob's but not alice's.
    let (status, _, html) = page(&h, "/console/keys", Some(&jar)).await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("bob&#39;s &#60;ci&#62;"), "{html}");
    assert!(html.contains("alice&#39;s"));
    assert!(!html.contains(&format!("#{elsewhere}<")));
    assert!(html.contains(&format!("name=\"id\" value=\"{bob_key}\"")));
    assert!(!html.contains(&format!("name=\"id\" value=\"{alice_key}\"")));
    let csrf = csrf_in(&html);

    // Bob's key works, and is cached.
    let (status, _) = h
        .api(reqwest::Method::GET, "/v1/links", &bob_secret, None)
        .await;
    assert_eq!(status, 200);

    // Grace creates a key for herself: shown once, working at once, in
    // this workspace only, with the scopes and lifetime asked for.
    let resp = form(
        &h,
        "/console/keys",
        &jar,
        &format!("csrf={csrf}&name=deploy&scope=links%3Aread&scope=stats%3Aread&days=30"),
    )
    .await;
    assert_eq!(resp.status(), 201);
    let html = resp.text().await.unwrap();
    let secret = secret_in(&html);
    assert!(secret.starts_with("rlk_"), "{secret}");
    assert!(html.contains("<strong>deploy</strong> created with links:read, stats:read, until"));
    let row = sqlx::query(
        "SELECT id, owner, workspace_id, scopes, extract(epoch FROM expires_at - created_at)::float8 AS life, key_hash \
           FROM api_keys WHERE name = 'deploy'",
    )
    .fetch_one(h.store.pool())
    .await
    .unwrap();
    let grace_key: i64 = row.get("id");
    assert_eq!(row.get::<String, _>("owner"), "grace");
    assert_eq!(row.get::<i64, _>("workspace_id"), team);
    assert_eq!(
        row.get::<Vec<String>, _>("scopes"),
        vec!["links:read", "stats:read"]
    );
    assert_eq!(row.get::<f64, _>("life"), 30.0 * 86_400.0);
    assert_eq!(
        row.get::<Vec<u8>, _>("key_hash"),
        relink_server::auth::hash_key(&secret).to_vec()
    );
    let (status, body) = h
        .api(reqwest::Method::GET, "/v1/links", &secret, None)
        .await;
    assert_eq!(status, 200, "{body}");
    let (status, _) = h
        .api(
            reqwest::Method::POST,
            "/v1/links",
            &secret,
            Some(json!({"url": "https://example.com/"})),
        )
        .await;
    assert_eq!(status, 403, "links:write was not asked for");
    let (_, _, html) = page(&h, "/console/keys", Some(&jar)).await;
    assert!(!html.contains(&secret), "shown once");

    // The role is read when the key is made: grace, made a viewer behind
    // the console's back, cannot give a key more than a viewer has.
    sqlx::query(
        "UPDATE workspace_members SET role = 'viewer' WHERE workspace_id = $1 AND member = 'grace'",
    )
    .bind(team)
    .execute(h.store.pool())
    .await
    .unwrap();
    let resp = form(
        &h,
        "/console/keys",
        &jar,
        &format!("csrf={csrf}&name=more&scope=links%3Awrite"),
    )
    .await;
    assert_eq!(resp.status(), 400);
    assert!(
        resp.text()
            .await
            .unwrap()
            .contains("the viewer role grants only links:read, stats:read, not links:write")
    );
    // As a viewer she no longer sees bob's key, and cannot tell it exists.
    let resp = form(
        &h,
        "/console/keys/revoke",
        &jar,
        &format!("csrf={csrf}&id={bob_key}"),
    )
    .await;
    assert_eq!(resp.status(), 404);
    sqlx::query(
        "UPDATE workspace_members SET role = 'admin' WHERE workspace_id = $1 AND member = 'grace'",
    )
    .bind(team)
    .execute(h.store.pool())
    .await
    .unwrap();

    // Refusals: the owner's key, a key in another workspace, a bad lifetime.
    for (body, status, message) in [
        (
            format!("id={alice_key}"),
            403,
            "the admin role cannot revoke an owner's key",
        ),
        (
            format!("id={elsewhere}"),
            404,
            "this workspace has no such active key",
        ),
    ] {
        let resp = form(
            &h,
            "/console/keys/revoke",
            &jar,
            &format!("csrf={csrf}&{body}"),
        )
        .await;
        assert_eq!(resp.status(), status, "{body}");
        let html = resp.text().await.unwrap();
        assert!(
            html.contains(&message.replace('\'', "&#39;")),
            "{body}: {html}"
        );
    }

    // Revoking bob's key ends it here at once, although it was cached.
    let resp = form(
        &h,
        "/console/keys/revoke",
        &jar,
        &format!("csrf={csrf}&id={bob_key}"),
    )
    .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(resp.headers()["location"], "/console/keys?done=revoked");
    let (status, _) = h
        .api(reqwest::Method::GET, "/v1/links", &bob_secret, None)
        .await;
    assert_eq!(status, 401);
    let resp = form(
        &h,
        "/console/keys/revoke",
        &jar,
        &format!("csrf={csrf}&id={bob_key}"),
    )
    .await;
    assert_eq!(resp.status(), 404, "already revoked");
    // And her own.
    let resp = form(
        &h,
        "/console/keys/revoke",
        &jar,
        &format!("csrf={csrf}&id={grace_key}"),
    )
    .await;
    assert_eq!(resp.status(), 303);
    let (status, _) = h
        .api(reqwest::Method::GET, "/v1/links", &secret, None)
        .await;
    assert_eq!(status, 401);
    let (_, _, html) = page(&h, "/console/keys", Some(&jar)).await;
    assert!(
        !html.contains("<th scope=\"row\">deploy") && !html.contains("bob&#39;s"),
        "{html}"
    );
    assert!(html.contains("alice&#39;s"));

    // The audit chain: grace through her session for the console's
    // changes, the command line for the keys made there.
    let rows = sqlx::query(
        "SELECT actor, via, action, target, after->'scopes' AS scopes, \
                after ? 'revoked_at' AS revoked FROM audit_log \
          WHERE workspace_id = $1 AND action LIKE 'key.%' ORDER BY seq",
    )
    .bind(team)
    .fetch_all(h.store.pool())
    .await
    .unwrap();
    let got: Vec<(Option<String>, String, String, String, bool)> = rows
        .iter()
        .map(|r| {
            let via: String = r.get("via");
            (
                r.get("actor"),
                via.split(':').next().unwrap().to_owned(),
                r.get("action"),
                r.get("target"),
                r.get("revoked"),
            )
        })
        .collect();
    let g = Some("grace".to_owned());
    assert_eq!(
        got,
        vec![
            (
                None,
                "cli".into(),
                "key.create".into(),
                format!("key:{alice_key}"),
                false
            ),
            (
                None,
                "cli".into(),
                "key.create".into(),
                format!("key:{bob_key}"),
                false
            ),
            (
                g.clone(),
                "session".into(),
                "key.create".into(),
                format!("key:{grace_key}"),
                false
            ),
            (
                g.clone(),
                "session".into(),
                "key.revoke".into(),
                format!("key:{bob_key}"),
                true
            ),
            (
                g,
                "session".into(),
                "key.revoke".into(),
                format!("key:{grace_key}"),
                true
            ),
        ]
    );
    assert_eq!(
        rows[2].get::<Value, _>("scopes"),
        json!(["links:read", "stats:read"])
    );
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_relink"))
        .arg("audit-verify")
        .env("RELINK_DATABASE_URL", &h.db.url)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    h.shutdown().await;
}

/// The hostnames in a domains page's forms for `action`.
fn domain_forms(html: &str, action: &str) -> Vec<String> {
    let needle = format!("action=\"/console/domains/{action}\"");
    html.match_indices(&needle)
        .map(|(i, _)| {
            let rest = &html[i..];
            let at = rest.find("name=\"hostname\" value=\"").unwrap() + 23;
            rest[at..at + rest[at..].find('"').unwrap()].to_owned()
        })
        .collect()
}

#[tokio::test]
async fn console_domains_are_added_verified_and_deleted_through_the_apis_checks() {
    const HOST: &str = "go.relink-docs.net";
    let idp = Idp::start().await;
    let dns = FakeDns::start().await;
    let addr = dns.addr.to_string();
    let Some(mut h) = start(&idp, &[("RELINK_DNS_SERVERS", &addr)]).await else {
        return;
    };
    let session = sign_in(&h, &idp, grace()).await;
    let mut teams = Vec::new();
    for (name, grace_role) in [("team", "admin"), ("readers", "editor")] {
        let id: i64 = sqlx::query_scalar("INSERT INTO workspaces (name) VALUES ($1) RETURNING id")
            .bind(name)
            .fetch_one(h.store.pool())
            .await
            .unwrap();
        for (member, role) in [("alice", "owner"), ("grace", grace_role)] {
            sqlx::query(
                "INSERT INTO workspace_members (workspace_id, member, role) VALUES ($1, $2, $3)",
            )
            .bind(id)
            .bind(member)
            .bind(role)
            .execute(h.store.pool())
            .await
            .unwrap();
        }
        teams.push(id);
    }
    let (team, readers) = (teams[0], teams[1]);
    let (_, alice_secret) = cli_key(&h, "alice", team, "alice's").await;
    let jar = format!("relink_session={session}; relink_console_ws={team}");

    // No domains yet; an admin is offered the form.
    let (status, _, html) = page(&h, "/console/domains", Some(&jar)).await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("This workspace has no custom domains."));
    assert!(html.contains("Add domain"));
    let csrf = csrf_in(&html);

    // Adding: the API's hostname rules, IDNA and all, then its record.
    let resp = form(
        &h,
        "/console/domains",
        &jar,
        &format!("csrf={csrf}&hostname=localhost"),
    )
    .await;
    assert_eq!(resp.status(), 400);
    let html = resp.text().await.unwrap();
    assert!(html.contains("role=\"alert\">hostname:"), "{html}");
    assert!(html.contains("value=\"localhost\""));
    let resp = form(
        &h,
        "/console/domains",
        &jar,
        &format!("csrf={csrf}&hostname=+Go.Relink-Docs.NET.+"),
    )
    .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(resp.headers()["location"], "/console/domains?done=added");
    let resp = form(
        &h,
        "/console/domains",
        &jar,
        &format!("csrf={csrf}&hostname={HOST}"),
    )
    .await;
    assert_eq!(resp.status(), 409);
    assert!(
        resp.text()
            .await
            .unwrap()
            .contains("this workspace already has the domain go.relink-docs.net")
    );
    let (_, api) = h
        .api(reqwest::Method::GET, "/v1/domains", &alice_secret, None)
        .await;
    let d = &api["domains"][0];
    assert_eq!(d["hostname"], HOST);
    assert_eq!(d["created_by"], "grace");
    assert_eq!(d["verified"], false);
    let record = d["verification"]["value"].as_str().unwrap().to_owned();
    let (_, _, html) = page(&h, "/console/domains", Some(&jar)).await;
    assert!(html.contains("<strong>Waiting for its record</strong>"));
    assert!(html.contains(&format!(
        "<code class=\"url\">_relink-challenge.{HOST}</code>"
    )));
    assert!(html.contains(&format!("<code class=\"url\">{record}</code>")));
    assert_eq!(domain_forms(&html, "verify"), vec![HOST]);

    // Checking before the record is published, then after.
    dns.set_txt(&format!("_relink-challenge.{HOST}"), &["v=spf1 -all"]);
    let resp = form(
        &h,
        "/console/domains/verify",
        &jar,
        &format!("csrf={csrf}&hostname={HOST}"),
    )
    .await;
    assert_eq!(resp.headers()["location"], "/console/domains?done=checked");
    let (_, _, html) = page(&h, "/console/domains?done=checked", Some(&jar)).await;
    assert!(html.contains("<strong>Not verified</strong>"));
    assert!(html.contains(
        "<dt>Found</dt><dd>1 TXT record(s) found, none starting with relink-domain-verification=</dd>"
    ), "{html}");
    dns.set_txt(&format!("_relink-challenge.{HOST}"), &[&record]);
    let resp = form(
        &h,
        "/console/domains/verify",
        &jar,
        &format!("csrf={csrf}&hostname={HOST}"),
    )
    .await;
    assert_eq!(resp.headers()["location"], "/console/domains?done=verified");
    let (_, _, html) = page(&h, "/console/domains?done=verified", Some(&jar)).await;
    assert!(html.contains("Domain verified."));
    assert!(html.contains("<strong>Verified</strong>"));
    assert!(html.contains("Being ordered"), "{html}");
    assert!(domain_forms(&html, "verify").is_empty());
    // Routed at once, and offered for new links.
    let (status, _, html) = page(&h, "/console/links/new", Some(&jar)).await;
    assert_eq!(status, 200);
    assert!(html.contains(&format!("<option value=\"{HOST}\">{HOST}</option>")));
    let (status, link) = h
        .api(
            reqwest::Method::POST,
            "/v1/links",
            &alice_secret,
            Some(json!({"url": "https://example.com/promo", "alias": "promo", "domain": HOST})),
        )
        .await;
    assert_eq!(status, 201, "{link}");
    let r = h
        .http
        .get(format!("{}/promo", h.base))
        .header("host", HOST)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 302);
    assert_eq!(r.headers()["location"], "https://example.com/promo");

    // An editor sees the domains of a workspace but cannot manage them,
    // even with a forged form: the API's role check.
    let readers_jar = format!("relink_session={session}; relink_console_ws={readers}");
    sqlx::query(
        "INSERT INTO domains (workspace_id, hostname, verification_token, created_by) \
         VALUES ($1, 'r.relink-docs.net', repeat('ab', 16), 'alice')",
    )
    .bind(readers)
    .execute(h.store.pool())
    .await
    .unwrap();
    let (status, _, html) = page(&h, "/console/domains", Some(&readers_jar)).await;
    assert_eq!(status, 200);
    assert!(html.contains("r.relink-docs.net"));
    assert!(!html.contains(HOST), "another workspace's domain");
    assert!(!html.contains("Add domain"));
    for (path, host) in [
        ("/console/domains", "x.relink-docs.net"),
        ("/console/domains/verify", "r.relink-docs.net"),
        ("/console/domains/delete", "r.relink-docs.net"),
    ] {
        let resp = form(
            &h,
            path,
            &readers_jar,
            &format!("csrf={csrf}&hostname={host}"),
        )
        .await;
        assert_eq!(resp.status(), 403, "{path}");
        assert!(
            resp.text()
                .await
                .unwrap()
                .contains("managing domains needs the admin or owner role; this member is editor")
        );
    }
    // Nor reach another workspace's domain from its own.
    let resp = form(
        &h,
        "/console/domains/delete",
        &jar,
        &format!("csrf={csrf}&hostname=r.relink-docs.net"),
    )
    .await;
    assert_eq!(resp.status(), 404);
    assert!(
        resp.text()
            .await
            .unwrap()
            .contains("no domain r.relink-docs.net in this workspace")
    );

    // A domain with links stays; without them it goes, and stops routing.
    let resp = form(
        &h,
        "/console/domains/delete",
        &jar,
        &format!("csrf={csrf}&hostname={HOST}"),
    )
    .await;
    assert_eq!(resp.status(), 409);
    assert!(resp.text().await.unwrap().contains("still has links"));
    let (status, _) = h
        .api(
            reqwest::Method::DELETE,
            &format!("/v1/links/promo?domain={HOST}"),
            &alice_secret,
            None,
        )
        .await;
    assert_eq!(status, 204);
    let resp = form(
        &h,
        "/console/domains/delete",
        &jar,
        &format!("csrf={csrf}&hostname={HOST}"),
    )
    .await;
    assert_eq!(resp.headers()["location"], "/console/domains?done=deleted");
    let (_, _, html) = page(&h, "/console/domains?done=deleted", Some(&jar)).await;
    assert!(html.contains("Domain deleted."));
    assert!(html.contains("This workspace has no custom domains."));
    let r = h
        .http
        .get(format!("{}/promo", h.base))
        .header("host", HOST)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);

    // The audit chain: grace through her session for each change.
    let rows = sqlx::query(
        "SELECT actor, via, action FROM audit_log \
          WHERE workspace_id = $1 AND action LIKE 'domain.%' ORDER BY seq",
    )
    .bind(team)
    .fetch_all(h.store.pool())
    .await
    .unwrap();
    let got: Vec<(Option<String>, String, String)> = rows
        .iter()
        .map(|r| {
            let via: String = r.get("via");
            (
                r.get("actor"),
                via.split(':').next().unwrap().to_owned(),
                r.get("action"),
            )
        })
        .collect();
    let g = || (Some("grace".to_owned()), "session".to_owned());
    assert_eq!(
        got,
        ["domain.create", "domain.verify", "domain.delete"]
            .iter()
            .map(|a| (g().0, g().1, a.to_string()))
            .collect::<Vec<_>>()
    );
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_relink"))
        .arg("audit-verify")
        .env("RELINK_DATABASE_URL", &h.db.url)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    h.shutdown().await;
}

/// A request the receiver got: its signature header and body.
type Signed = (String, Vec<u8>);

/// A webhook endpoint on loopback that answers with `status` and keeps
/// each request's signature header and body.
struct Receiver {
    url: String,
    status: std::sync::Arc<std::sync::atomic::AtomicU16>,
    got: std::sync::Arc<std::sync::Mutex<Vec<Signed>>>,
}

impl Receiver {
    async fn start() -> Receiver {
        use std::sync::atomic::Ordering;
        let status = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(500));
        let got = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (s, g) = (status.clone(), got.clone());
        let app = axum::Router::new().route(
            "/hook",
            axum::routing::post(
                move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                    let (s, g) = (s.clone(), g.clone());
                    async move {
                        let sig = headers
                            .get("relink-signature")
                            .map(|v| v.to_str().unwrap().to_owned())
                            .unwrap_or_default();
                        g.lock().unwrap().push((sig, body.to_vec()));
                        axum::http::StatusCode::from_u16(s.load(Ordering::SeqCst)).unwrap()
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Receiver { url, status, got }
    }
}

/// The value of the read-only secret field in a page that shows one.
fn shown_secret(html: &str) -> String {
    let at = html
        .find("id=\"webhook-secret\" type=\"text\" value=\"")
        .expect("a secret")
        + 39;
    html[at..at + html[at..].find('"').unwrap()].to_owned()
}

/// The audit chain's head as the viewer shows it.
fn shown_anchor(html: &str) -> String {
    let at = html
        .find("as an anchor: <code class=\"url\">")
        .expect("an anchor")
        + 32;
    html[at..at + html[at..].find('<').unwrap()].to_owned()
}

#[tokio::test]
async fn console_webhooks_and_audit_log_go_through_the_apis_checks() {
    let idp = Idp::start().await;
    let Some(mut h) = start(
        &idp,
        &[
            ("RELINK_ALLOW_PRIVATE_DESTINATIONS", "true"),
            ("RELINK_WEBHOOK_POLL_MS", "20"),
            ("RELINK_WEBHOOK_RETRY_BASE_MS", "20"),
            ("RELINK_WEBHOOK_RETRY_MAX_MS", "40"),
            ("RELINK_WEBHOOK_MAX_ATTEMPTS", "2"),
            ("RELINK_WEBHOOK_TIMEOUT_MS", "2000"),
        ],
    )
    .await
    else {
        return;
    };
    let rx = Receiver::start().await;
    let session = sign_in(&h, &idp, grace()).await;
    let mut teams = Vec::new();
    for (name, grace_role) in [
        ("team", "admin"),
        ("readers", "editor"),
        ("others", "admin"),
    ] {
        let id: i64 = sqlx::query_scalar("INSERT INTO workspaces (name) VALUES ($1) RETURNING id")
            .bind(name)
            .fetch_one(h.store.pool())
            .await
            .unwrap();
        for (member, role) in [("alice", "owner"), ("grace", grace_role)] {
            sqlx::query(
                "INSERT INTO workspace_members (workspace_id, member, role) VALUES ($1, $2, $3)",
            )
            .bind(id)
            .bind(member)
            .bind(role)
            .execute(h.store.pool())
            .await
            .unwrap();
        }
        teams.push(id);
    }
    let (team, readers, others) = (teams[0], teams[1], teams[2]);
    let (_, alice_secret) = cli_key(&h, "alice", team, "alice's").await;
    let jar = format!("relink_session={session}; relink_console_ws={team}");

    let (status, _, html) = page(&h, "/console/webhooks", Some(&jar)).await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("This workspace has no webhooks."));
    let csrf = csrf_in(&html);
    let url = rx.url.replace(':', "%3A").replace('/', "%2F");

    // Registering: the API's event check, then the endpoint and its secret.
    let resp = form(
        &h,
        "/console/webhooks",
        &jar,
        &format!("csrf={csrf}&url=notaurl&event=link.created"),
    )
    .await;
    assert_eq!(resp.status(), 400);
    assert!(resp.text().await.unwrap().contains("role=\"alert\">url:"));
    let resp = form(
        &h,
        "/console/webhooks",
        &jar,
        &format!("csrf={csrf}&url={url}&event=link.created&description=CRM&enabled=1"),
    )
    .await;
    assert_eq!(resp.status(), 201);
    let html = resp.text().await.unwrap();
    let secret = shown_secret(&html);
    assert!(secret.starts_with("whsec_"), "{secret}");
    let (_, api) = h
        .api(reqwest::Method::GET, "/v1/webhooks", &alice_secret, None)
        .await;
    let hook = &api["webhooks"][0];
    let id = hook["id"].as_i64().unwrap();
    assert_eq!(hook["url"], rx.url.as_str());
    assert_eq!(hook["events"], json!(["link.created"]));
    assert_eq!(hook["description"], "CRM");
    assert_eq!(hook["created_by"], "grace");
    assert!(hook.get("secret").is_none());
    let hook_path = format!("/console/webhooks/{id}");
    let (_, _, html) = page(&h, "/console/webhooks", Some(&jar)).await;
    assert!(html.contains(&format!("href=\"{hook_path}\"")));
    assert!(!html.contains(&secret), "shown once");

    // A link's event fails twice at the endpoint; the log shows both tries.
    let (status, _) = h
        .api(
            reqwest::Method::POST,
            "/v1/links",
            &alice_secret,
            Some(json!({"url": "https://example.com/a", "alias": "hooked"})),
        )
        .await;
    assert_eq!(status, 201);
    let failed = eventually(std::time::Duration::from_secs(20), || async {
        sqlx::query_scalar::<_, String>(
            "SELECT state FROM webhook_deliveries WHERE webhook_id = $1",
        )
        .bind(id)
        .fetch_optional(h.store.pool())
        .await
        .unwrap()
        .as_deref()
            == Some("failed")
    })
    .await;
    assert!(failed, "the delivery fails after two tries");
    let (sig, body) = rx.got.lock().unwrap()[0].clone();
    relink_server::webhooks::verify(
        &secret,
        &sig,
        &body,
        chrono::Utc::now().timestamp(),
        std::time::Duration::from_secs(300),
    )
    .expect("signed with the secret the console showed");
    let delivery: i64 =
        sqlx::query_scalar("SELECT id FROM webhook_deliveries WHERE webhook_id = $1")
            .bind(id)
            .fetch_one(h.store.pool())
            .await
            .unwrap();
    let (status, _, html) = page(&h, &hook_path, Some(&jar)).await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains(&format!(">#{delivery}</a>")));
    assert!(html.contains("<td class=\"num\">2</td>"), "{html}");
    assert!(html.contains("<td>HTTP 500"), "{html}");
    let (_, _, html) = page(&h, &format!("{hook_path}?state=delivered"), Some(&jar)).await;
    assert!(html.contains("No deliveries in state delivered."));
    let (status, _, html) = page(
        &h,
        &format!("{hook_path}/deliveries/{delivery}"),
        Some(&jar),
    )
    .await;
    assert_eq!(status, 200);
    assert!(html.contains("&#34;code&#34;: &#34;hooked&#34;"), "{html}");
    assert_eq!(html.matches("<th scope=\"row\" class=\"num\">").count(), 2);

    // Retried from the console once the endpoint answers: delivered.
    rx.status.store(200, std::sync::atomic::Ordering::SeqCst);
    let resp = form(
        &h,
        &format!("{hook_path}/deliveries/{delivery}/retry"),
        &jar,
        &format!("csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), 303);
    let delivered = eventually(std::time::Duration::from_secs(20), || async {
        sqlx::query_scalar::<_, String>("SELECT state FROM webhook_deliveries WHERE id = $1")
            .bind(delivery)
            .fetch_one(h.store.pool())
            .await
            .unwrap()
            == "delivered"
    })
    .await;
    assert!(delivered);
    let (_, _, html) = page(&h, &format!("{hook_path}?state=delivered"), Some(&jar)).await;
    assert!(html.contains(&format!(">#{delivery}</a>")));
    let resp = form(
        &h,
        &format!("{hook_path}/deliveries/{delivery}/retry"),
        &jar,
        &format!("csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), 409);
    assert!(resp.text().await.unwrap().contains("already delivered"));

    // Changed, rotated: the API sees both.
    let resp = form(
        &h,
        &hook_path,
        &jar,
        &format!("csrf={csrf}&url={url}&event=link.created&event=link.updated&description=CRM+v2"),
    )
    .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(
        resp.headers()["location"],
        format!("{hook_path}?done=saved").as_str()
    );
    let resp = form(
        &h,
        &format!("{hook_path}/rotate"),
        &jar,
        &format!("csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let rotated = shown_secret(&resp.text().await.unwrap());
    assert!(rotated.starts_with("whsec_") && rotated != secret);
    let (_, api) = h
        .api(
            reqwest::Method::GET,
            &format!("/v1/webhooks/{id}"),
            &alice_secret,
            None,
        )
        .await;
    assert_eq!(api["enabled"], false, "the box was left unchecked");
    assert_eq!(api["description"], "CRM v2");
    assert_eq!(api["events"], json!(["link.created", "link.updated"]));

    // An editor of another workspace sees no endpoint, and is refused
    // with a forged form; nor reaches this workspace's endpoint from there.
    let readers_jar = format!("relink_session={session}; relink_console_ws={readers}");
    let (status, _, html) = page(&h, "/console/webhooks", Some(&readers_jar)).await;
    assert_eq!(status, 200);
    assert!(html.contains("Admins and owners register and read webhooks"));
    let resp = form(
        &h,
        "/console/webhooks",
        &readers_jar,
        &format!("csrf={csrf}&url={url}&event=link.created"),
    )
    .await;
    assert_eq!(resp.status(), 403);
    assert!(
        resp.text()
            .await
            .unwrap()
            .contains("managing webhooks needs the admin or owner role; this member is editor")
    );
    let (status, _, _) = page(&h, &hook_path, Some(&readers_jar)).await;
    assert_eq!(status, 403);
    let (_, _, html) = page(&h, "/console/audit", Some(&readers_jar)).await;
    assert!(html.contains("Admins and owners read the audit log"));
    // An admin elsewhere gets "no such webhook", not this one.
    let others_jar = format!("relink_session={session}; relink_console_ws={others}");
    let (status, _, html) = page(&h, &hook_path, Some(&others_jar)).await;
    assert_eq!(status, 404);
    assert!(html.contains(&format!("no webhook {id} in this workspace")));

    // The audit log: grace's changes through her session, newest first,
    // narrowed, a page before an entry, and a head the binary verifies.
    let (status, _, html) = page(&h, "/console/audit", Some(&jar)).await;
    assert_eq!(status, 200, "{html}");
    let at = |s: &str| html.find(s).unwrap_or_else(|| panic!("{s}"));
    assert!(at("<code>webhook.update</code>") < at("<code>link.create</code>"));
    assert!(at("<code>link.create</code>") < at("<code>webhook.create</code>"));
    assert!(html.contains("<td>grace<br><span class=\"hint\">signed in</span></td>"));
    assert!(html.contains("<span class=\"hint\">with API key #"));
    assert!(html.contains("&#34;description&#34;: &#34;CRM v2&#34;"));
    assert!(!html.contains("whsec_"), "no secret in the log");
    let anchor = shown_anchor(&html);
    assert!(anchor.starts_with(&format!("{team}:")), "{anchor}");
    let (_, _, html) = page(&h, "/console/audit?action=webhook&actor=grace", Some(&jar)).await;
    assert_eq!(
        html.matches("<code>webhook.update</code>").count(),
        2,
        "{html}"
    );
    assert_eq!(html.matches("<code>webhook.create</code>").count(), 1);
    assert!(!html.contains("<code>link.create</code>"));
    assert_eq!(shown_anchor(&html), anchor, "the head, whatever the filter");
    let link_entry: i64 = sqlx::query_scalar(
        "SELECT seq FROM audit_log WHERE workspace_id = $1 AND action = 'link.create'",
    )
    .bind(team)
    .fetch_one(h.store.pool())
    .await
    .unwrap();
    let (_, _, html) = page(
        &h,
        &format!("/console/audit?before={link_entry}"),
        Some(&jar),
    )
    .await;
    assert!(html.contains("<code>webhook.create</code>"));
    assert!(!html.contains("<code>link.create</code>"));
    assert!(!html.contains("<code>webhook.update</code>"));
    let (status, _, html) = page(&h, "/console/audit?action=Link", Some(&jar)).await;
    assert_eq!(status, 400);
    assert!(html.contains("action: &#34;Link&#34; is not an action"));
    let (_, _, html) = page(&h, "/console/audit?target=link%3A0", Some(&jar)).await;
    assert!(html.contains("No entries match this filter."));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_relink"))
        .args(["audit-verify", "--anchors", &anchor])
        .env("RELINK_DATABASE_URL", &h.db.url)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Deleted, with its log; the API no longer has it.
    let resp = form(
        &h,
        &format!("{hook_path}/delete"),
        &jar,
        &format!("csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(resp.headers()["location"], "/console/webhooks?done=deleted");
    let (status, _) = h
        .api(
            reqwest::Method::GET,
            &format!("/v1/webhooks/{id}"),
            &alice_secret,
            None,
        )
        .await;
    assert_eq!(status, 404);
    let rows = sqlx::query(
        "SELECT actor, via, action FROM audit_log \
          WHERE workspace_id = $1 AND action LIKE 'webhook.%' ORDER BY seq",
    )
    .bind(team)
    .fetch_all(h.store.pool())
    .await
    .unwrap();
    let got: Vec<(Option<String>, String, String)> = rows
        .iter()
        .map(|r| {
            let via: String = r.get("via");
            (
                r.get("actor"),
                via.split(':').next().unwrap().to_owned(),
                r.get("action"),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            "webhook.create",
            "webhook.update",
            "webhook.update",
            "webhook.delete"
        ]
        .iter()
        .map(|a| (
            Some("grace".to_owned()),
            "session".to_owned(),
            a.to_string()
        ))
        .collect::<Vec<_>>()
    );
    h.shutdown().await;
}

const BOUNDARY: &str = "----relinkConsoleTest";

/// The import form as a browser sends it: the token, the format and the
/// file, as `multipart/form-data`.
fn import_form(csrf: &str, format: &str, filename: &str, file: &[u8]) -> Vec<u8> {
    let mut body = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{csrf}\r\n\
         --{BOUNDARY}\r\nContent-Disposition: form-data; name=\"format\"\r\n\r\n{format}\r\n\
         --{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n\
         Content-Type: text/csv\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(file);
    body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    body
}

async fn send_import(h: &Harness, jar: &str, body: Vec<u8>) -> reqwest::Response {
    h.http
        .post(format!("{}/console/jobs/import", h.base))
        .header(header::COOKIE, jar)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={BOUNDARY}"),
        )
        .body(body)
        .send()
        .await
        .unwrap()
}

/// The job a form's redirect names: `/console/jobs/{id}?done=...`.
fn job_in(resp: &reqwest::Response) -> i64 {
    let location = resp.headers()[header::LOCATION].to_str().unwrap();
    let rest = location.strip_prefix("/console/jobs/").expect(location);
    rest.split('?').next().unwrap().parse().unwrap()
}

/// Runs the job queue until no job is left to run.
async fn drain_jobs(h: &Harness) {
    let worker = relink_server::jobs::JobWorker::new(h.app().clone());
    for _ in 0..10_000 {
        if !worker.round().await {
            return;
        }
    }
    panic!("jobs never finished");
}

#[tokio::test]
async fn console_imports_and_exports_run_on_the_job_queue() {
    let idp = Idp::start().await;
    let Some(h) = start(
        &idp,
        &[
            ("RELINK_JOBS_ENABLED", "false"),
            ("RELINK_ALLOW_PRIVATE_DESTINATIONS", "true"),
            ("RELINK_JOB_MAX_UPLOAD_MB", "1"),
        ],
    )
    .await
    else {
        return;
    };
    let session = sign_in(&h, &idp, grace()).await;
    let mut teams = Vec::new();
    for (name, grace_role) in [("team", "editor"), ("readers", "viewer")] {
        let id: i64 = sqlx::query_scalar("INSERT INTO workspaces (name) VALUES ($1) RETURNING id")
            .bind(name)
            .fetch_one(h.store.pool())
            .await
            .unwrap();
        for (member, role) in [("alice", "owner"), ("grace", grace_role)] {
            sqlx::query(
                "INSERT INTO workspace_members (workspace_id, member, role) VALUES ($1, $2, $3)",
            )
            .bind(id)
            .bind(member)
            .bind(role)
            .execute(h.store.pool())
            .await
            .unwrap();
        }
        teams.push(id);
    }
    let (team, readers) = (teams[0], teams[1]);
    let (_, alice_secret) = cli_key(&h, "alice", team, "alice's").await;
    let jar = format!("relink_session={session}; relink_console_ws={team}");

    let (status, _, html) = page(&h, "/console/jobs", Some(&jar)).await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("This workspace has no jobs yet."));
    assert!(html.contains("enctype=\"multipart/form-data\""));
    let csrf = csrf_in(&html);

    // An import: two good rows and one the API refuses, by number.
    let file = b"code,url,tags\r\nfromcsv1,https://one.example/a,\"x,y\"\r\nfromcsv2,notaurl,\r\nfromcsv3,https://three.example/,\r\n";
    let resp = send_import(&h, &jar, import_form(&csrf, "auto", "links.csv", file)).await;
    assert_eq!(resp.status(), 303, "{:?}", resp.text().await);
    let import = job_in(&resp);
    let queued = resp.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(queued, format!("/console/jobs/{import}?done=queued"));
    let (_, _, html) = page(&h, &queued, Some(&jar)).await;
    assert!(html.contains("Job queued."), "{html}");
    assert!(html.contains(&format!("#{import} Import (CSV)")));
    assert!(html.contains("<strong>queued</strong>"));
    assert!(html.contains("0 of 3 rows (0%)"));
    assert!(html.contains("Cancel the job"));
    drain_jobs(&h).await;
    let (_, _, html) = page(&h, &format!("/console/jobs/{import}"), Some(&jar)).await;
    assert!(html.contains("<strong>succeeded</strong>"), "{html}");
    assert!(html.contains("3 of 3 rows (100%)"));
    assert!(html.contains("<dt>Succeeded</dt><dd>2</dd>"));
    assert!(html.contains("<dt>Failed</dt><dd>1</dd>"));
    assert!(html.contains("Every row that failed"));
    assert!(html.contains("<tr><th scope=\"row\">2</th><td><code>invalid_argument</code>"));
    assert!(!html.contains("Cancel the job"));
    // The API sees the same job, made by grace, and its links.
    let (_, api) = h
        .api(
            reqwest::Method::GET,
            &format!("/v1/jobs/{import}"),
            &alice_secret,
            None,
        )
        .await;
    assert_eq!(api["created_by"], "grace");
    assert_eq!(api["succeeded"], 2);
    assert_eq!(api["errors"][0]["row"], 2);
    let (status, link) = h
        .api(
            reqwest::Method::GET,
            "/v1/links/fromcsv1",
            &alice_secret,
            None,
        )
        .await;
    assert_eq!(status, 200, "{link}");
    assert_eq!(link["tags"], json!(["x", "y"]));
    let via: String = sqlx::query_scalar(
        "SELECT via FROM audit_log WHERE workspace_id = $1 AND action = 'job.create' \
          ORDER BY seq LIMIT 1",
    )
    .bind(team)
    .fetch_one(h.store.pool())
    .await
    .unwrap();
    assert!(via.starts_with("session:"), "{via}");

    // An export of every link, downloaded as the API would give it.
    let resp = form(
        &h,
        "/console/jobs/export",
        &jar,
        &format!("csrf={csrf}&format=csv&domain="),
    )
    .await;
    assert_eq!(resp.status(), 303);
    let export = job_in(&resp);
    let (status, _, html) = page(&h, &format!("/console/jobs/{export}/download"), Some(&jar)).await;
    assert_eq!(status, 409, "not finished yet");
    assert!(html.contains("the export has not succeeded; it is queued"));
    drain_jobs(&h).await;
    let (_, _, html) = page(&h, &format!("/console/jobs/{export}"), Some(&jar)).await;
    assert!(html.contains(&format!(
        "href=\"/console/jobs/{export}/download\" download"
    )));
    let resp = h
        .http
        .get(format!("{}/console/jobs/{export}/download", h.base))
        .header(header::COOKIE, &jar)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()[header::CONTENT_DISPOSITION],
        format!("attachment; filename=\"links-{export}.csv\"").as_str()
    );
    assert_eq!(
        resp.headers()[header::CONTENT_TYPE],
        "text/csv; charset=utf-8"
    );
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    let console_file = resp.bytes().await.unwrap();
    let api_file = h
        .http
        .get(format!("{}/v1/jobs/{export}/output", h.base))
        .bearer_auth(&alice_secret)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(console_file, api_file);
    let text = String::from_utf8(console_file.to_vec()).unwrap();
    assert!(text.starts_with("code,domain,short_url,url,"), "{text}");
    assert!(text.contains("fromcsv1,") && text.contains("fromcsv3,"));
    assert!(!text.contains("fromcsv2"));
    // An export limited to a domain the workspace does not have.
    let resp = form(
        &h,
        "/console/jobs/export",
        &jar,
        &format!("csrf={csrf}&format=ndjson&domain=nowhere.example"),
    )
    .await;
    assert_eq!(resp.status(), 400);
    assert!(
        resp.text()
            .await
            .unwrap()
            .contains("domain: nowhere.example is not a domain of this workspace")
    );

    // Cancelled before it ran.
    let resp = form(
        &h,
        "/console/jobs/export",
        &jar,
        &format!("csrf={csrf}&format=ndjson"),
    )
    .await;
    let cancelled = job_in(&resp);
    let resp = form(
        &h,
        &format!("/console/jobs/{cancelled}/cancel"),
        &jar,
        &format!("csrf={csrf}"),
    )
    .await;
    assert_eq!(resp.status(), 303);
    let (_, _, html) = page(&h, &format!("/console/jobs/{cancelled}"), Some(&jar)).await;
    assert!(html.contains("<strong>cancelled</strong>"), "{html}");
    let resp = form(
        &h,
        &format!("/console/jobs/{cancelled}/cancel"),
        &jar,
        &format!("csrf={csrf}"),
    )
    .await;
    assert!(resp.status().is_client_error());

    // The list, newest first.
    let (_, _, html) = page(&h, "/console/jobs", Some(&jar)).await;
    let at = |id: i64| {
        html.find(&format!("<a href=\"/console/jobs/{id}\">"))
            .unwrap()
    };
    assert!(at(cancelled) < at(export) && at(export) < at(import));

    // Refused whole: too big, cut short, no header row; nothing is queued.
    let jobs_now = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM jobs WHERE workspace_id = $1")
            .bind(team)
            .fetch_one(h.store.pool())
            .await
            .unwrap()
    };
    let before = jobs_now().await;
    let mut big = b"url\n".to_vec();
    while big.len() <= 1 << 20 {
        big.extend_from_slice(b"https://example.com/a/long/enough/path\n");
    }
    let resp = send_import(&h, &jar, import_form(&csrf, "csv", "big.csv", &big)).await;
    assert_eq!(resp.status(), 413);
    assert!(
        resp.text()
            .await
            .unwrap()
            .contains("an import is at most 1 MB")
    );
    let mut cut = import_form(&csrf, "csv", "a.csv", b"url\nhttps://a.example/\n");
    cut.truncate(cut.len() - 20);
    let resp = send_import(&h, &jar, cut).await;
    assert_eq!(resp.status(), 400);
    assert!(
        resp.text()
            .await
            .unwrap()
            .contains("could not read the request body")
    );
    let resp = send_import(&h, &jar, import_form(&csrf, "csv", "a.csv", b"")).await;
    assert_eq!(resp.status(), 400);
    assert_eq!(jobs_now().await, before);

    // A viewer exports but may not import.
    let viewer = format!("relink_session={session}; relink_console_ws={readers}");
    let (_, _, html) = page(&h, "/console/jobs", Some(&viewer)).await;
    assert!(!html.contains("/console/jobs/import"));
    let resp = send_import(
        &h,
        &viewer,
        import_form(&csrf, "csv", "a.csv", b"url\nhttps://a.example/\n"),
    )
    .await;
    assert_eq!(resp.status(), 403);
    let resp = form(
        &h,
        "/console/jobs/export",
        &viewer,
        &format!("csrf={csrf}&format=csv"),
    )
    .await;
    assert_eq!(resp.status(), 303);
    // Another workspace's job is not there.
    let (status, _, _) = page(&h, &format!("/console/jobs/{import}"), Some(&viewer)).await;
    assert_eq!(status, 404);
}
