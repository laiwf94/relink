//! Device sign-in end to end (RFC 8628): a program starts a request, the
//! person approves it on the console's page, and the program's next poll
//! gets an API key that works, once; with every other answer a poll can
//! get on the way (pending, slow_down, access_denied, expired_token,
//! invalid_grant), the scopes a role allows, and malformed requests.

mod common;

use std::time::Duration;

use common::{Harness, admin_url, eventually, metric};
use relink_server::auth::Role;
use relink_server::device::GRANT_TYPE;
use relink_server::oidc::IdClaims;
use relink_server::session::NewUser;
use reqwest::Method;
use serde_json::{Value, json};

macro_rules! harness {
    () => {{
        let Some(admin) = admin_url() else { return };
        Harness::start(&admin, &[("RELINK_AUTH_LOOKUP_RATE_PER_IP", "1000")]).await
    }};
}

struct Person {
    member: String,
    user_id: i64,
    cookie: String,
    csrf: String,
    personal: i64,
}

async fn sign_in(h: &Harness, subject: &str) -> Person {
    let claims = IdClaims {
        subject: subject.into(),
        email: None,
        email_verified: false,
        name: None,
        preferred_username: Some(subject.into()),
    };
    let user = h
        .store
        .sign_in_user(&NewUser {
            issuer: "https://idp.example.com",
            claims: &claims,
        })
        .await
        .unwrap();
    let (cookie, csrf) = h
        .store
        .create_session(user.id, Duration::from_secs(3_600))
        .await
        .unwrap();
    let personal = h.store.personal_workspace(&user.member).await.unwrap();
    Person {
        member: user.member,
        user_id: user.id,
        cookie: format!("relink_session={cookie}"),
        csrf,
        personal,
    }
}

/// A form post to the API; the status, the body and its Cache-Control.
async fn form(h: &Harness, path: &str, content_type: &str, body: &str) -> (u16, Value, String) {
    let resp = h
        .http
        .post(format!("{}{path}", h.base))
        .header("content-type", content_type)
        .body(body.to_owned())
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let cache = resp
        .headers()
        .get("cache-control")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let text = resp.text().await.unwrap();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
        cache,
    )
}

const FORM: &str = "application/x-www-form-urlencoded";

async fn start(h: &Harness, params: &str) -> Value {
    let (status, body, cache) = form(h, "/v1/auth/device", FORM, params).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(cache, "no-store");
    body
}

async fn poll(h: &Harness, device_code: &str) -> (u16, Value) {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", GRANT_TYPE)
        .append_pair("device_code", device_code)
        .append_pair("client_id", "relink-cli")
        .finish();
    let (status, body, cache) = form(h, "/v1/auth/device/token", FORM, &body).await;
    assert_eq!(cache, "no-store", "{body}");
    (status, body)
}

/// Lets the next poll come in time, as if the interval had passed.
async fn wait_interval(h: &Harness) {
    sqlx::query("UPDATE device_authorizations SET polled_at = now() - interval '1 hour'")
        .execute(h.store.pool())
        .await
        .unwrap();
}

async fn page(h: &Harness, who: &Person, path: &str) -> (u16, String) {
    let resp = h
        .http
        .get(format!("{}{path}", h.base))
        .header("cookie", &who.cookie)
        .send()
        .await
        .unwrap();
    (resp.status().as_u16(), resp.text().await.unwrap())
}

async fn answer(h: &Harness, who: &Person, code: &str, ws: i64, decision: &str) -> (u16, String) {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", &who.csrf)
        .append_pair("code", code)
        .append_pair("workspace", &ws.to_string())
        .append_pair("decision", decision)
        .finish();
    let resp = h
        .http
        .post(format!("{}/console/device", h.base))
        .header("cookie", &who.cookie)
        .header("content-type", FORM)
        .body(body)
        .send()
        .await
        .unwrap();
    (resp.status().as_u16(), resp.text().await.unwrap())
}

#[tokio::test]
async fn a_program_signs_in_through_the_console_and_gets_a_key_once() {
    let mut h = harness!();
    let ada = sign_in(&h, "ada").await;

    let req = start(&h, "client_id=relink-cli&scope=links%3Aread+links%3Awrite").await;
    let device_code = req["device_code"].as_str().unwrap();
    let user_code = req["user_code"].as_str().unwrap();
    assert!(device_code.starts_with("rld_") && device_code.len() == 68);
    assert_eq!(user_code.len(), 9);
    assert_eq!(&user_code[4..5], "-");
    let page_url = format!(
        "{}/console/device",
        h.app().cfg.public_base_url.trim_end_matches('/')
    );
    assert_eq!(req["verification_uri"], page_url.as_str());
    assert_eq!(
        req["verification_uri_complete"],
        format!("{page_url}?code={user_code}").as_str()
    );
    assert_eq!(req["expires_in"], 900);
    assert_eq!(req["interval"], 5);
    // Only the device code's hash is kept.
    let stored: Vec<u8> = sqlx::query_scalar("SELECT device_code_hash FROM device_authorizations")
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    assert_ne!(stored, device_code.as_bytes());

    // Not answered yet; then too soon, which lengthens the interval.
    let (status, body) = poll(&h, device_code).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("authorization_pending"))
    );
    let (status, body) = poll(&h, device_code).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("slow_down")),
        "{body}"
    );
    assert_eq!(body["interval"], 10);
    let (_, body) = poll(&h, device_code).await;
    assert_eq!(body["interval"], 15);
    wait_interval(&h).await;
    let (_, body) = poll(&h, device_code).await;
    assert_eq!(body["error"], "authorization_pending");

    // The person sees the request, typed in lower case without the dash.
    let typed = user_code.replace('-', "").to_lowercase();
    let (status, html) = page(&h, &ada, &format!("/console/device?code={typed}")).await;
    assert_eq!(status, 200, "{html}");
    assert!(
        html.contains("<strong>relink-cli</strong> is asking"),
        "{html}"
    );
    assert!(html.contains("<dd>links:read, links:write</dd>"));
    assert!(html.contains(&format!("<dd><code>{user_code}</code></dd>")));

    let (status, html) = answer(&h, &ada, user_code, ada.personal, "approve").await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("Approved."), "{html}");
    // Answered once.
    let (status, html) = answer(&h, &ada, user_code, ada.personal, "deny").await;
    assert_eq!(status, 404, "{html}");
    assert!(html.contains("No sign-in request is waiting for the code"));

    // The next poll gets the key, even early.
    let (status, token) = poll(&h, device_code).await;
    assert_eq!(status, 200, "{token}");
    let key = token["access_token"].as_str().unwrap();
    assert!(key.starts_with("rlk_"), "{token}");
    assert_eq!(token["token_type"], "Bearer");
    assert_eq!(token["scope"], "links:read links:write");
    assert_eq!(token["workspace_id"], ada.personal);
    assert_eq!(token["member"], ada.member.as_str());
    let expires_in = token["expires_in"].as_i64().unwrap();
    assert!(
        (90 * 86_400 - 60..=90 * 86_400).contains(&expires_in),
        "{expires_in}"
    );
    // And only that poll: the request is gone.
    let (status, body) = poll(&h, device_code).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM device_authorizations")
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    assert_eq!(left, 0);

    // The key acts as ada in her workspace, within its scopes.
    let (status, link) = h
        .api(
            Method::POST,
            "/v1/links",
            key,
            Some(json!({"url": "https://example.com/device"})),
        )
        .await;
    assert_eq!(status, 201, "{link}");
    let (status, _) = h
        .api(
            Method::GET,
            &format!("/v1/links/{}/stats", link["code"].as_str().unwrap()),
            key,
            None,
        )
        .await;
    assert_eq!(status, 403);

    // Named for the program, listed with ada's keys, and audited as made
    // by her session.
    let (name, owner): (String, String) =
        sqlx::query_as("SELECT name, owner FROM api_keys WHERE id = $1")
            .bind(token["key_id"].as_i64().unwrap())
            .fetch_one(h.store.pool())
            .await
            .unwrap();
    assert_eq!(name, "relink-cli (device sign-in)");
    assert_eq!(owner, ada.member);
    let (actor, via): (Option<String>, String) = sqlx::query_as(
        "SELECT actor, via FROM audit_log WHERE workspace_id = $1 AND action = 'key.create'",
    )
    .bind(ada.personal)
    .fetch_one(h.store.pool())
    .await
    .unwrap();
    assert_eq!(actor.as_deref(), Some(ada.member.as_str()));
    assert_eq!(via, format!("session:{}", ada.user_id));
    h.shutdown().await;
}

#[tokio::test]
async fn denied_and_expired_requests_give_no_key() {
    let mut h = harness!();
    // The server's housekeeping purges expired requests too, and its first
    // pass starts with the server. Wait for it to finish, so that it cannot
    // delete the requests this test ages before the test looks at them;
    // the next pass is a minute away (#112).
    assert!(
        eventually(Duration::from_secs(30), || async {
            metric(&h.metrics().await, "relink_housekeeping_runs_total") >= 1.0
        })
        .await,
        "the first housekeeping pass did not finish"
    );
    let ada = sign_in(&h, "ada").await;

    let req = start(&h, "client_id=relink-cli").await;
    let (status, html) = answer(
        &h,
        &ada,
        req["user_code"].as_str().unwrap(),
        ada.personal,
        "deny",
    )
    .await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("Denied."));
    let code = req["device_code"].as_str().unwrap();
    let (status, body) = poll(&h, code).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("access_denied"))
    );
    let (_, body) = poll(&h, code).await;
    assert_eq!(body["error"], "invalid_grant");

    // Fifteen minutes pass unanswered.
    let req = start(&h, "client_id=relink-cli").await;
    sqlx::query(
        "UPDATE device_authorizations SET created_at = now() - interval '16 minutes', \
                expires_at = now() - interval '1 minute'",
    )
    .execute(h.store.pool())
    .await
    .unwrap();
    let user_code = req["user_code"].as_str().unwrap();
    let (status, html) = page(&h, &ada, &format!("/console/device?code={user_code}")).await;
    assert_eq!(status, 404, "{html}");
    assert!(html.contains("it has expired (after 15 minutes)"));
    let (status, _) = answer(&h, &ada, user_code, ada.personal, "approve").await;
    assert_eq!(status, 404);
    // The maintenance loop's purge deletes it, if no poll does first.
    assert_eq!(h.store.purge_expired_sessions().await.unwrap(), 1);
    let (_, body) = poll(&h, req["device_code"].as_str().unwrap()).await;
    assert_eq!(body["error"], "invalid_grant");

    // Expired after approval but before collection.
    let req = start(&h, "client_id=relink-cli").await;
    let (status, _) = answer(
        &h,
        &ada,
        req["user_code"].as_str().unwrap(),
        ada.personal,
        "approve",
    )
    .await;
    assert_eq!(status, 200);
    sqlx::query(
        "UPDATE device_authorizations SET created_at = now() - interval '16 minutes', \
                expires_at = now() - interval '1 minute'",
    )
    .execute(h.store.pool())
    .await
    .unwrap();
    let (status, body) = poll(&h, req["device_code"].as_str().unwrap()).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("expired_token")),
        "{body}"
    );
    let keys: i64 = sqlx::query_scalar("SELECT count(*) FROM api_keys WHERE owner = $1")
        .bind(&ada.member)
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    assert_eq!(keys, 0);
    h.shutdown().await;
}

#[tokio::test]
async fn the_key_gets_only_what_the_role_grants() {
    let mut h = harness!();
    let ada = sign_in(&h, "ada").await;
    let team: i64 =
        sqlx::query_scalar("INSERT INTO workspaces (name) VALUES ('team') RETURNING id")
            .fetch_one(h.store.pool())
            .await
            .unwrap();
    let set_role = |role: Role| {
        let pool = h.store.pool().clone();
        let member = ada.member.clone();
        async move {
            sqlx::query(
                "INSERT INTO workspace_members (workspace_id, member, role) VALUES ($1, $2, $3) \
                 ON CONFLICT (workspace_id, member) DO UPDATE SET role = EXCLUDED.role",
            )
            .bind(team)
            .bind(member)
            .bind(role.as_str())
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    set_role(Role::Viewer).await;

    // A viewer cannot approve writing links there...
    let req = start(&h, "client_id=relink-cli&scope=links%3Awrite").await;
    let user_code = req["user_code"].as_str().unwrap();
    let (status, html) = page(&h, &ada, &format!("/console/device?code={user_code}")).await;
    assert_eq!(status, 200);
    assert!(
        html.contains(&format!("<option value=\"{team}\">team (viewer)</option>")),
        "{html}"
    );
    let (status, html) = answer(&h, &ada, user_code, team, "approve").await;
    assert_eq!(status, 403, "{html}");
    assert!(
        html.contains(
            "The viewer role in this workspace grants none of the scopes asked for (links:write)"
        ),
        "{html}"
    );
    // ...nor in a workspace they are not in.
    let other = sign_in(&h, "bea").await;
    let (status, html) = answer(&h, &ada, user_code, other.personal, "approve").await;
    assert_eq!(status, 400, "{html}");
    let (_, body) = poll(&h, req["device_code"].as_str().unwrap()).await;
    assert_eq!(body["error"], "authorization_pending");

    // Asking for nothing in particular gets what the role grants.
    let req = start(&h, "client_id=relink-cli").await;
    let (status, html) = answer(
        &h,
        &ada,
        req["user_code"].as_str().unwrap(),
        team,
        "approve",
    )
    .await;
    assert_eq!(status, 200, "{html}");
    let (status, token) = poll(&h, req["device_code"].as_str().unwrap()).await;
    assert_eq!(status, 200, "{token}");
    assert_eq!(token["scope"], "links:read stats:read");
    assert_eq!(token["workspace_id"], team);

    // Demoted between approving and collecting: no key.
    // (Changed behind the server's back, so its role cache is told.)
    set_role(Role::Editor).await;
    h.app().auth.forget_role(&ada.member, team);
    let req = start(&h, "client_id=relink-cli&scope=links%3Awrite").await;
    let (status, _) = answer(
        &h,
        &ada,
        req["user_code"].as_str().unwrap(),
        team,
        "approve",
    )
    .await;
    assert_eq!(status, 200);
    set_role(Role::Viewer).await;
    h.app().auth.forget_role(&ada.member, team);
    let (status, body) = poll(&h, req["device_code"].as_str().unwrap()).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("access_denied")),
        "{body}"
    );
    assert!(
        body["error_description"]
            .as_str()
            .unwrap()
            .contains("no longer holds")
    );
    h.shutdown().await;
}

#[tokio::test]
async fn malformed_requests_are_refused_as_oauth_errors() {
    let mut h = harness!();
    let cases: &[(&str, &str, &str, &str)] = &[
        (
            "/v1/auth/device",
            "application/json",
            r#"{"client_id":"x"}"#,
            "invalid_request",
        ),
        ("/v1/auth/device", FORM, "", "invalid_request"),
        ("/v1/auth/device", FORM, "client_id=", "invalid_request"),
        (
            "/v1/auth/device",
            FORM,
            "client_id=a%0Ab",
            "invalid_request",
        ),
        (
            "/v1/auth/device",
            FORM,
            &format!("client_id={}", "a".repeat(65)),
            "invalid_request",
        ),
        (
            "/v1/auth/device",
            FORM,
            "client_id=x&client_id=y",
            "invalid_request",
        ),
        (
            "/v1/auth/device",
            FORM,
            "client_id=x&scope=admin",
            "invalid_scope",
        ),
        (
            "/v1/auth/device",
            FORM,
            "client_id=x&scope=links%3Aread%2Cstats%3Aread",
            "invalid_scope",
        ),
        (
            "/v1/auth/device/token",
            FORM,
            "device_code=rld_00",
            "invalid_request",
        ),
        (
            "/v1/auth/device/token",
            FORM,
            "grant_type=password&device_code=x",
            "unsupported_grant_type",
        ),
        (
            "/v1/auth/device/token",
            FORM,
            &format!("grant_type={GRANT_TYPE}"),
            "invalid_request",
        ),
        (
            "/v1/auth/device/token",
            FORM,
            &format!("grant_type={GRANT_TYPE}&device_code=rld_00"),
            "invalid_grant",
        ),
        (
            "/v1/auth/device/token",
            FORM,
            &format!("grant_type={GRANT_TYPE}&device_code=rld_{}", "0".repeat(64)),
            "invalid_grant",
        ),
    ];
    for (path, content_type, body, want) in cases {
        let (status, got, _) = form(&h, path, content_type, body).await;
        assert_eq!(status, 400, "{path} {body}: {got}");
        assert_eq!(got["error"], *want, "{path} {body}: {got}");
        assert!(
            got["error_description"]
                .as_str()
                .is_some_and(|d| !d.is_empty())
        );
    }
    // A form over 4 KiB.
    let (status, got, _) = form(
        &h,
        "/v1/auth/device",
        FORM,
        &format!("client_id=x&pad={}", "a".repeat(5_000)),
    )
    .await;
    assert_eq!(
        (status, got["error"].as_str()),
        (400, Some("invalid_request"))
    );

    // Another program's client_id does not collect the key.
    let req = start(&h, "client_id=other-tool").await;
    let (_, body) = poll(&h, req["device_code"].as_str().unwrap()).await;
    assert_eq!(body["error"], "invalid_grant");
    // The program itself still can.
    let body = format!(
        "grant_type={GRANT_TYPE}&device_code={}&client_id=other-tool",
        req["device_code"].as_str().unwrap()
    );
    let (_, got, _) = form(&h, "/v1/auth/device/token", FORM, &body).await;
    assert_eq!(got["error"], "authorization_pending");
    // And may leave client_id out.
    wait_interval(&h).await;
    let body = format!(
        "grant_type={GRANT_TYPE}&device_code={}",
        req["device_code"].as_str().unwrap()
    );
    let (_, got, _) = form(&h, "/v1/auth/device/token", FORM, &body).await;
    assert_eq!(got["error"], "authorization_pending");
    h.shutdown().await;
}

#[tokio::test]
async fn requests_count_against_the_anonymous_budget() {
    let Some(admin) = admin_url() else { return };
    let mut h = Harness::start(&admin, &[("RELINK_AUTH_LOOKUP_RATE_PER_IP", "1")]).await;
    let mut limited = 0;
    for _ in 0..6 {
        let (status, body, _) = form(&h, "/v1/auth/device", FORM, "client_id=x").await;
        if status == 429 {
            assert_eq!(body["error"]["code"], "resource_exhausted", "{body}");
            limited += 1;
        }
    }
    assert!(limited >= 3, "{limited} of 6 limited");
    h.shutdown().await;
}
