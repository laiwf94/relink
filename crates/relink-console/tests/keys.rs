//! The API keys page on the in-memory backend: who sees which keys, the
//! scopes each role is offered, creating a key with its secret shown once,
//! revoking, and the origin's refusals shown above the page.

mod common;

use axum::http::StatusCode;
use common::*;

const IN_TEAM: &str = "; relink_console_ws=11";

fn jar() -> String {
    format!("{}{IN_TEAM}", session())
}

/// The console, with ada at `role` in workspace 11, and keys there of
/// ada (101), bo the admin (102), lin the owner (103), <vi> the viewer
/// (104) and gone, who has left (105).
fn as_role(role: &str) -> (std::sync::Arc<Fake>, axum::Router) {
    let (fake, app) = console(false, true);
    fake.people
        .lock()
        .unwrap()
        .get_mut(TOKEN)
        .unwrap()
        .workspaces[1]
        .role = role.into();
    let mut mine = key(101, "ada", Some(role));
    mine.name = "<deploy> & co".into();
    mine.expires_at = Some("2027-03-01T00:00:00Z".into());
    mine.scopes = vec!["links:read".into(), "links:write".into()];
    let mut rotated = key(102, "bo", Some("admin"));
    rotated.rotated_to = Some(106);
    fake.keys.lock().unwrap().insert(
        11,
        vec![
            mine,
            rotated,
            key(103, "lin", Some("owner")),
            key(104, "<vi>", Some("viewer")),
            key(105, "gone", None),
        ],
    );
    (fake, app)
}

fn revoke_buttons(body: &str) -> Vec<i64> {
    body.match_indices("name=\"id\" value=\"")
        .map(|(i, m)| {
            let rest = &body[i + m.len()..];
            rest[..rest.find('"').unwrap()].parse().unwrap()
        })
        .collect()
}

#[tokio::test]
async fn editors_see_and_revoke_only_their_own_keys() {
    let (_, app) = as_role("editor");
    let r = get(&app, "/console/keys", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_secure_page(&r);
    assert!(
        r.body
            .contains("href=\"/console/keys\" aria-current=\"page\"")
    );
    assert!(r.body.contains("<h2 id=\"keys\">Your keys</h2>"));
    assert!(r.body.contains("Admins and owners see everyone's."));
    // Escaped name, scopes, days.
    assert!(r.body.contains("&#60;deploy&#62; &#38; co"), "{}", r.body);
    assert!(r.body.contains("<td>links:read, links:write</td>"));
    assert!(
        r.body
            .contains("<time datetime=\"2027-03-01T00:00:00Z\">2027-03-01</time>")
    );
    assert!(!r.body.contains("key of bo"));
    assert_eq!(revoke_buttons(&r.body), vec![101]);
    // All four scopes offered; conversions only on purpose; 90 days.
    for s in ["links:read", "links:write", "stats:read"] {
        assert!(
            r.body.contains(&format!(
                "name=\"scope\" type=\"checkbox\" value=\"{s}\" checked"
            )),
            "{s}"
        );
    }
    assert!(
        r.body
            .contains("name=\"scope\" type=\"checkbox\" value=\"conversions:write\" aria")
    );
    assert!(
        r.body
            .contains("name=\"days\" type=\"number\" min=\"1\" max=\"3650\" value=\"90\"")
    );
    assert!(r.body.contains("within your role (editor)"));
}

#[tokio::test]
async fn viewers_are_offered_read_scopes_only() {
    let (_, app) = as_role("viewer");
    let r = get(&app, "/console/keys", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body.matches("name=\"scope\"").count(), 2);
    assert!(!r.body.contains("value=\"links:write\""));
    // Asking for more anyway is the origin's refusal, with the form kept.
    let r = post(
        &app,
        "/console/keys",
        Some(&jar()),
        &format!("csrf={CSRF}&name=sneaky&scope=links%3Aread&scope=links%3Awrite&days=7"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(
        r.body
            .contains("the viewer role grants only links:read, stats:read, not links:write")
    );
    assert!(r.body.contains("value=\"sneaky\""));
    assert!(
        r.body
            .contains("name=\"days\" type=\"number\" min=\"1\" max=\"3650\" value=\"7\"")
    );
}

#[tokio::test]
async fn admins_see_every_key_and_revoke_whom_they_manage() {
    let (fake, app) = as_role("admin");
    let r = get(&app, "/console/keys", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        r.body
            .contains("<h2 id=\"keys\">Keys in this workspace</h2>")
    );
    // Newest first; not lin's (owner) nor bo's (another admin).
    assert_eq!(revoke_buttons(&r.body), vec![105, 104, 101]);
    assert!(
        r.body
            .contains("gone <span class=\"tag\">left, key disabled</span>")
    );
    assert!(
        r.body
            .contains("<span class=\"tag\">rotated to #106</span>")
    );
    assert!(r.body.contains("&#60;vi&#62;"));

    let r = post(
        &app,
        "/console/keys/revoke",
        Some(&jar()),
        &format!("csrf={CSRF}&id=104"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/console/keys?done=revoked");
    let r = get(&app, r.location(), Some(&jar())).await;
    assert!(r.body.contains("Key revoked."));
    assert_eq!(revoke_buttons(&r.body), vec![105, 101]);
    assert_eq!(fake.keys.lock().unwrap()[&11].len(), 4);

    // A forged form for the owner's key: the origin refuses it.
    let r = post(
        &app,
        "/console/keys/revoke",
        Some(&jar()),
        &format!("csrf={CSRF}&id=103"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert!(
        r.body
            .contains("role=\"alert\">the admin role cannot revoke")
    );
    for id in ["0", "x", "999"] {
        let r = post(
            &app,
            "/console/keys/revoke",
            Some(&jar()),
            &format!("csrf={CSRF}&id={id}"),
        )
        .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{id}");
        assert!(r.body.contains("no such active key"));
    }
}

#[tokio::test]
async fn a_new_keys_secret_is_shown_once() {
    let (fake, app) = as_role("editor");
    let r = post(
        &app,
        "/console/keys",
        Some(&jar()),
        &format!("csrf={CSRF}&name=+ci+%3Cbot%3E+&scope=stats%3Aread&scope=links%3Aread&days=30"),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let secret = format!("rlk_{:064}", 106);
    assert!(
        r.body.contains(&format!("value=\"{secret}\" readonly")),
        "{}",
        r.body
    );
    assert!(
        r.body.contains(
            "<strong>ci &#60;bot&#62;</strong> created with links:read, stats:read, until"
        )
    );
    assert!(r.body.contains("shown only this once"));
    // The new key leads the list, and the form is blank again.
    let at = |s: &str| r.body.find(s).unwrap_or_else(|| panic!("{s}"));
    assert!(at("#106") < at("#101"));
    assert!(
        r.body
            .contains("id=\"name\" name=\"name\" type=\"text\" maxlength=\"100\" value=\"\"")
    );
    let stored = fake.keys.lock().unwrap()[&11].last().cloned().unwrap();
    assert_eq!(stored.name, "ci <bot>");
    assert_eq!(stored.scopes, vec!["links:read", "stats:read"]);
    assert_eq!(stored.expires_at.as_deref(), Some("2027-01-30T02:00:00Z"));
    // Never again.
    let r = get(&app, "/console/keys", Some(&jar())).await;
    assert!(!r.body.contains(&secret));
    assert!(r.body.contains("ci &#60;bot&#62;"));

    // No expiry, unnamed.
    let r = post(
        &app,
        "/console/keys",
        Some(&jar()),
        &format!("csrf={CSRF}&name=&scope=conversions%3Awrite&days="),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    assert!(
        r.body
            .contains("<strong>107</strong> created with conversions:write, with no expiry")
    );
    assert!(r.body.contains("<span class=\"hint\">unnamed</span>"));
}

#[tokio::test]
async fn bad_forms_are_refused_before_the_origin() {
    let (fake, app) = as_role("owner");
    for (form, status, says) in [
        (
            "name=x&days=7",
            StatusCode::BAD_REQUEST,
            "Scopes: choose at least one",
        ),
        (
            "name=x&scope=root&days=7",
            StatusCode::BAD_REQUEST,
            "is not a scope",
        ),
        (
            "name=x&scope=links%3Aread&days=0",
            StatusCode::BAD_REQUEST,
            "Expires after: a whole number of days from 1 to 3650",
        ),
        (
            "name=a%0Ab&scope=links%3Aread",
            StatusCode::BAD_REQUEST,
            "Name: at most 100",
        ),
    ] {
        let r = post(
            &app,
            "/console/keys",
            Some(&jar()),
            &format!("csrf={CSRF}&{form}"),
        )
        .await;
        assert_eq!(r.status, status, "{form}: {}", r.body);
        assert!(r.body.contains(says), "{form}: {}", r.body);
    }
    assert_eq!(fake.keys.lock().unwrap()[&11].len(), 5);
    // A form from another session changes nothing.
    for (path, form) in [
        ("/console/keys", "csrf=nope&scope=links%3Aread"),
        ("/console/keys/revoke", "csrf=nope&id=101"),
    ] {
        let r = post(&app, path, Some(&jar()), form).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
        assert!(r.body.contains("Form expired"));
    }
    assert_eq!(fake.keys.lock().unwrap()[&11].len(), 5);
}

#[tokio::test]
async fn signed_out_and_failing_backends() {
    let (fake, app) = as_role("editor");
    let r = get(&app, "/console/keys", None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/console/signin?return_to=/console/keys");
    let r = post(&app, "/console/keys", None, "scope=links%3Aread").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    *fake.fail_links.lock().unwrap() = Some(BackendError::Unavailable);
    let r = get(&app, "/console/keys", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    let r = post(
        &app,
        "/console/keys",
        Some(&jar()),
        &format!("csrf={CSRF}&scope=links%3Aread"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    let r = post(
        &app,
        "/console/keys/revoke",
        Some(&jar()),
        &format!("csrf={CSRF}&id=101"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    // Nobody with no workspace.
    fake.people
        .lock()
        .unwrap()
        .get_mut(TOKEN)
        .unwrap()
        .workspaces
        .clear();
    *fake.fail_links.lock().unwrap() = None;
    let r = get(&app, "/console/keys", Some(&session())).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}
