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
