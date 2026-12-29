//! The device sign-in page on the in-memory backend: typing a code,
//! seeing the request it names, approving it for a workspace or denying
//! it, and the refusals: a stale form, a workspace that is not the
//! person's, a code nothing is waiting for, a role that grants none of the
//! scopes asked for.

mod common;

use axum::http::StatusCode;
use common::*;

fn waiting(fake: &Fake, scopes: &[&str]) {
    fake.device.lock().unwrap().insert(
        "BCDFGHJK".into(),
        DeviceRequest {
            user_code: "BCDF-GHJK".into(),
            client_name: "relink <cli>".into(),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            expires_at: "2026-12-29T09:15:00Z".into(),
        },
    );
}

#[tokio::test]
async fn without_a_code_the_page_asks_for_one() {
    let (_, app) = console(false, true);
    let r = get(&app, "/console/device", Some(&session())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_secure_page(&r);
    assert!(r.body.contains("<h1>Sign in a device</h1>"));
    assert!(
        r.body
            .contains("<form method=\"get\" action=\"/console/device\">")
    );
    assert!(r.body.contains("<label for=\"code\">Code</label>"));
    assert!(!r.body.contains("name=\"decision\""));
    // Under API keys in the navigation.
    assert!(
        r.body
            .contains("href=\"/console/keys\" aria-current=\"page\"")
    );
}

#[tokio::test]
async fn signed_out_people_sign_in_and_come_back_to_the_code() {
    let (_, app) = console(false, true);
    let r = get(&app, "/console/device?code=BCDF-GHJK", None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(
        r.location(),
        "/console/signin?return_to=/console/device%3Fcode%3DBCDF-GHJK"
    );
}

#[tokio::test]
async fn a_code_shows_the_request_and_approving_answers_it() {
    let (fake, app) = console(false, true);
    waiting(&fake, &["links:read", "stats:read"]);
    // Typed in any case, without the dash.
    let r = get(&app, "/console/device?code=bcdfghjk", Some(&session())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        r.body
            .contains("<strong>relink &#60;cli&#62;</strong> is asking"),
        "{}",
        r.body
    );
    assert!(r.body.contains("<dd><code>BCDF-GHJK</code></dd>"));
    assert!(r.body.contains("<dd>links:read, stats:read</dd>"));
    assert!(
        r.body
            .contains("<time datetime=\"2026-12-29T09:15:00Z\">09:15 UTC</time>")
    );
    assert!(
        r.body
            .contains("<input type=\"hidden\" name=\"code\" value=\"BCDF-GHJK\">")
    );
    // Every workspace of the person, the current one chosen.
    assert!(
        r.body
            .contains("<option value=\"10\" selected>ada (owner)</option>"),
        "{}",
        r.body
    );
    assert!(
        r.body
            .contains("<option value=\"11\">analytical-engines (editor)</option>")
    );
    assert!(r.body.contains("name=\"decision\" value=\"approve\""));
    assert!(r.body.contains("name=\"decision\" value=\"deny\""));

    let r = post(
        &app,
        "/console/device",
        Some(&session()),
        &format!("csrf={CSRF}&code=BCDF-GHJK&workspace=11&decision=approve"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("role=\"status\">Approved."), "{}", r.body);
    assert!(r.body.contains("for the workspace analytical-engines"));
    assert_eq!(
        *fake.device_answers.lock().unwrap(),
        vec![(
            "BCDFGHJK".to_owned(),
            "ada".to_owned(),
            DeviceAnswer::Approve { workspace: 11 }
        )]
    );
    // Answered once: the code is no longer waiting.
    let r = get(&app, "/console/device?code=BCDF-GHJK", Some(&session())).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(
        r.body
            .contains("role=\"alert\">no sign-in request is waiting"),
        "{}",
        r.body
    );
    // The code form again, with what was typed.
    assert!(
        r.body
            .contains("name=\"code\" type=\"text\" value=\"BCDF-GHJK\"")
    );
}

#[tokio::test]
async fn denying_gives_no_key() {
    let (fake, app) = console(false, true);
    waiting(&fake, &[]);
    let r = get(&app, "/console/device?code=BCDF-GHJK", Some(&session())).await;
    assert!(r.body.contains("<dd>every scope your role grants</dd>"));
    let r = post(
        &app,
        "/console/device",
        Some(&session()),
        &format!("csrf={CSRF}&code=BCDF-GHJK&decision=deny"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("role=\"status\">Denied."));
    assert_eq!(fake.device_answers.lock().unwrap()[0].2, DeviceAnswer::Deny);
}

#[tokio::test]
async fn refusals_are_shown_and_answer_nothing() {
    let (fake, app) = console(false, true);
    waiting(&fake, &["links:write"]);
    // A form from another session.
    let r = post(
        &app,
        "/console/device",
        Some(&session()),
        "csrf=stale&code=BCDF-GHJK&workspace=10&decision=approve",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("Form expired"));
    // A workspace the person does not belong to, or none.
    for ws in ["99", "x", ""] {
        let r = post(
            &app,
            "/console/device",
            Some(&session()),
            &format!("csrf={CSRF}&code=BCDF-GHJK&workspace={ws}&decision=approve"),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{ws}");
        assert!(r.body.contains("Workspace: choose one of yours"));
    }
    // Neither button.
    let r = post(
        &app,
        "/console/device",
        Some(&session()),
        &format!("csrf={CSRF}&code=BCDF-GHJK&workspace=10&decision=maybe"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("Choose Approve or Deny."));
    assert!(fake.device_answers.lock().unwrap().is_empty());
    assert!(fake.device.lock().unwrap().contains_key("BCDFGHJK"));

    // The origin's refusal: a viewer cannot grant links:write.
    fake.people
        .lock()
        .unwrap()
        .get_mut(TOKEN)
        .unwrap()
        .workspaces[1]
        .role = "viewer".into();
    let r = post(
        &app,
        "/console/device",
        Some(&session()),
        &format!("csrf={CSRF}&code=BCDF-GHJK&workspace=11&decision=approve"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(
        r.body.contains("grants none of the scopes asked for"),
        "{}",
        r.body
    );
    assert!(fake.device_answers.lock().unwrap().is_empty());

    // A store that cannot be reached is the general page.
    *fake.fail.lock().unwrap() = Some(BackendError::Unavailable);
    let r = get(&app, "/console/device?code=BCDF-GHJK", Some(&session())).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
}
