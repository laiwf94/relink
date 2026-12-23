//! The members page on the in-memory backend: the list, the controls each
//! role sees, changing a role, removing and leaving, inviting with the
//! link shown once, revoking, the origin's refusals shown above the page,
//! and accepting an invitation.

mod common;

use axum::http::StatusCode;
use common::*;

const IN_TEAM: &str = "; relink_console_ws=11";

fn jar() -> String {
    format!("{}{IN_TEAM}", session())
}

/// The console, with ada at `role` in workspace 11 and the rest of
/// [`team`] there.
fn as_role(role: &str) -> (std::sync::Arc<Fake>, axum::Router) {
    let (fake, app) = console(false, true);
    let mut members = team();
    members[0].1 = role.into();
    fake.members.lock().unwrap().insert(11, members);
    fake.people
        .lock()
        .unwrap()
        .get_mut(TOKEN)
        .unwrap()
        .workspaces[1]
        .role = role.into();
    (fake, app)
}

#[tokio::test]
async fn editors_see_the_members_and_can_only_leave() {
    let (_, app) = as_role("editor");
    let r = get(&app, "/console/members", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_secure_page(&r);
    assert!(
        r.body
            .contains("href=\"/console/members\" aria-current=\"page\"")
    );
    // By name, escaped, with the joining day.
    let at = |s: &str| {
        r.body
            .find(s)
            .unwrap_or_else(|| panic!("{s} in {}", r.body))
    };
    assert!(at("<th scope=\"row\">&#60;vi&#62;</th>") < at("<th scope=\"row\">ada"));
    assert!(at("<th scope=\"row\">ada") < at("<th scope=\"row\">bo</th>"));
    assert!(r.body.contains("ada <span class=\"tag\">you</span>"));
    assert!(
        r.body
            .contains("<time datetime=\"2026-12-01T09:00:00Z\">2026-12-01</time>")
    );
    // No role changes, invitations or removals; leaving is offered.
    assert!(!r.body.contains("/console/members/role"));
    assert!(!r.body.contains("/console/invitations"));
    assert!(!r.body.contains(">Remove<"));
    assert_eq!(
        r.body.matches("action=\"/console/members/remove\"").count(),
        1
    );
    assert!(r.body.contains("Leave workspace"));
    assert!(r.body.contains("Your role here is editor."));
}

#[tokio::test]
async fn admins_manage_editors_and_viewers_only() {
    let (fake, app) = as_role("admin");
    fake.members.lock().unwrap().get_mut(&11).unwrap()[1].1 = "editor".into();
    let r = get(&app, "/console/members", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // Role forms for bo (editor) and <vi> (viewer), not for lin (owner)
    // nor for ada herself.
    assert_eq!(
        r.body.matches("action=\"/console/members/role\"").count(),
        2
    );
    assert!(
        r.body
            .contains("Remove<span class=\"visually-hidden\"> bo</span>")
    );
    assert!(
        r.body
            .contains("Remove<span class=\"visually-hidden\"> &#60;vi&#62;</span>")
    );
    assert!(
        !r.body
            .contains("Remove<span class=\"visually-hidden\"> lin</span>")
    );
    // Admins give viewer and editor, and invite with those.
    assert!(
        r.body
            .contains("<option value=\"editor\" selected>editor</option>")
    );
    assert!(!r.body.contains("<option value=\"admin\""));
    assert!(r.body.contains("action=\"/console/invitations\""));
    assert!(r.body.contains("No invitations yet."));

    // A role change goes through and back to the page.
    let r = post(
        &app,
        "/console/members/role",
        Some(&jar()),
        &format!("csrf={CSRF}&member=bo&role=viewer"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/console/members?done=role");
    let r = get(&app, "/console/members?done=role", Some(&jar())).await;
    assert!(
        r.body
            .contains("<p class=\"notice\" role=\"status\">Role changed.</p>")
    );
    assert_eq!(
        fake.members.lock().unwrap()[&11][1],
        ("bo".into(), "viewer".into())
    );

    // The origin's refusal is shown above the page, with its status.
    let r = post(
        &app,
        "/console/members/role",
        Some(&jar()),
        &format!("csrf={CSRF}&member=lin&role=viewer"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(
        r.body
            .contains("<p class=\"error\" role=\"alert\">the admin role cannot manage members</p>")
    );
    assert!(r.body.contains("<h2 id=\"members\">Members</h2>"));
    let r = post(
        &app,
        "/console/members/role",
        Some(&jar()),
        &format!("csrf={CSRF}&member=bo&role=root"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("Role: choose one of"));
    let r = post(
        &app,
        "/console/members/remove",
        Some(&jar()),
        &format!("csrf={CSRF}&member=nobody"),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(r.body.contains("no such member"));

    // Removing someone.
    let r = post(
        &app,
        "/console/members/remove",
        Some(&jar()),
        &format!("csrf={CSRF}&member=%3Cvi%3E"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/console/members?done=removed");
    assert!(
        !fake.members.lock().unwrap()[&11]
            .iter()
            .any(|(m, _)| m == "<vi>")
    );

    // Without the session's token nothing changes.
    for (path, form) in [
        ("/console/members/role", "member=bo&role=editor"),
        ("/console/members/remove", "member=bo"),
        (
            "/console/invitations",
            "invitee=x%40example.com&role=viewer",
        ),
        ("/console/invitations/revoke", "id=1"),
    ] {
        let r = post(&app, path, Some(&jar()), &format!("csrf=wrong&{form}")).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
        assert!(r.body.contains("Form expired"), "{path}");
    }
    assert_eq!(fake.members.lock().unwrap()[&11].len(), 3);
    assert!(fake.invitations.lock().unwrap().is_empty());
}

#[tokio::test]
async fn invites_shows_the_link_once_and_revokes() {
    let (fake, app) = as_role("owner");
    let r = get(&app, "/console/members", Some(&jar())).await;
    assert!(r.body.contains("<option value=\"owner\">owner</option>"));
    assert!(r.body.contains("min=\"1\" max=\"30\" value=\"7\""));

    let r = post(
        &app,
        "/console/invitations",
        Some(&jar()),
        &format!("csrf={CSRF}&invitee=+Carol%40Example.com&role=admin&days=3"),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    assert!(
        r.body
            .contains("Invitation for <strong>carol@example.com</strong> as admin created.")
    );
    assert!(r.body.contains(
        "<input id=\"invite-url\" type=\"text\" value=\"https://rl.example/console/invites/rli_11_1\" readonly>"
    ));
    assert!(r.body.contains("<td>pending</td>"));
    // The form starts blank again.
    assert!(r.body.contains("name=\"invitee\" type=\"text\" value=\"\""));
    // The link is not on the page the next time.
    let r = get(&app, "/console/members", Some(&jar())).await;
    assert!(!r.body.contains("rli_11_1"));
    assert!(r.body.contains(
        "Revoke<span class=\"visually-hidden\"> the invitation for carol@example.com</span>"
    ));

    // A refusal keeps what was typed.
    let r = post(
        &app,
        "/console/invitations",
        Some(&jar()),
        &format!("csrf={CSRF}&invitee=dan%40nowhere&role=viewer&days=5"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("email: not a valid address"));
    assert!(r.body.contains("value=\"dan@nowhere\""));
    assert!(
        r.body
            .contains("<option value=\"viewer\" selected>viewer</option>")
    );
    assert!(r.body.contains("value=\"5\""));
    let r = post(
        &app,
        "/console/invitations",
        Some(&jar()),
        &format!("csrf={CSRF}&invitee=dan&role=viewer&days=60"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(
        r.body
            .contains("Expires after: a whole number of days from 1 to 30")
    );

    let r = post(
        &app,
        "/console/invitations/revoke",
        Some(&jar()),
        &format!("csrf={CSRF}&id=1"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/console/members?done=revoked");
    let r = get(&app, "/console/members?done=revoked", Some(&jar())).await;
    assert!(r.body.contains("Invitation revoked."));
    assert!(r.body.contains("<td>revoked</td>"));
    assert!(!r.body.contains("action=\"/console/invitations/revoke\""));
    for (id, status, text) in [
        ("1", StatusCode::CONFLICT, "cannot revoke"),
        ("x", StatusCode::NOT_FOUND, "no such invitation"),
        ("-3", StatusCode::NOT_FOUND, "no such invitation"),
    ] {
        let r = post(
            &app,
            "/console/invitations/revoke",
            Some(&jar()),
            &format!("csrf={CSRF}&id={id}"),
        )
        .await;
        assert_eq!(r.status, status, "{id}");
        assert!(r.body.contains(text), "{id}: {}", r.body);
    }
    assert_eq!(fake.invitations.lock().unwrap()[&11].len(), 1);
}

#[tokio::test]
async fn leaving_and_the_personal_workspace() {
    let (fake, app) = as_role("editor");
    // In her personal workspace she is the owner and cannot leave.
    fake.members
        .lock()
        .unwrap()
        .insert(10, vec![("ada".into(), "owner".into())]);
    let r = get(&app, "/console/members", Some(&session())).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.body.contains("Leave workspace"));
    assert!(!r.body.contains("/console/members/role"), "{}", r.body);
    assert!(r.body.contains("action=\"/console/invitations\""));

    let r = post(
        &app,
        "/console/members/remove",
        Some(&jar()),
        &format!("csrf={CSRF}&member=ada"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/console/");
    assert_eq!(
        r.set_cookies(),
        vec!["relink_console_ws=; Path=/console; HttpOnly; SameSite=Lax; Max-Age=0"]
    );
    // The cookie, if kept, no longer names one of her workspaces.
    let r = get(&app, "/console/", Some(&jar())).await;
    assert!(
        r.body.contains("Workspace <strong>ada</strong>"),
        "{}",
        r.body
    );
    assert!(!r.body.contains("analytical-engines"));
}

#[tokio::test]
async fn viewers_and_strangers_are_refused_by_the_origin() {
    let (fake, app) = as_role("viewer");
    let r = post(
        &app,
        "/console/invitations",
        Some(&jar()),
        &format!("csrf={CSRF}&invitee=x%40example.com&role=viewer"),
    )
    .await;
    // The page itself lists no invitations for a viewer, so the refusal
    // stands alone above the members.
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(
        r.body.contains("the viewer role cannot invite an viewer"),
        "{}",
        r.body
    );
    assert!(!r.body.contains("<h2 id=\"invitations\">"));
    // A workspace the person is not in: the origin's refusal.
    *fake.fail_links.lock().unwrap() = Some(BackendError::Rejected {
        status: 403,
        message: "You are not a member of workspace 11.".into(),
    });
    let r = get(&app, "/console/members", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("You are not a member of workspace 11."));
    *fake.fail_links.lock().unwrap() = Some(BackendError::Unavailable);
    let r = get(&app, "/console/members", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    let r = post(
        &app,
        "/console/members/role",
        Some(&jar()),
        &format!("csrf={CSRF}&member=bo&role=viewer"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    // Signed out: to sign-in, coming back.
    let r = get(&app, "/console/members", None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/console/signin?return_to=/console/members");
}

#[tokio::test]
async fn accepting_an_invitation() {
    let (fake, app) = as_role("owner");
    let r = post(
        &app,
        "/console/invitations",
        Some(&jar()),
        &format!("csrf={CSRF}&invitee=grace&role=editor"),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED);

    // Grace, signed in, opens the link.
    let mut grace = ada();
    grace.member = "grace".into();
    grace.user_id = 8;
    grace.workspaces.truncate(1);
    grace.workspaces[0].id = 20;
    fake.people
        .lock()
        .unwrap()
        .insert("rls_grace".into(), grace);
    let cookie = "relink_session=rls_grace";
    let r = get(&app, "/console/invites/rli_11_1", Some(cookie)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_secure_page(&r);
    assert!(
        r.body
            .contains("ada invited you to the workspace <strong>w11</strong> as editor.")
    );
    assert!(
        r.body
            .contains("<form method=\"post\" action=\"/console/invites/rli_11_1\">")
    );
    assert!(r.body.contains("Join w11"));

    let r = post(&app, "/console/invites/rli_11_1", Some(cookie), "csrf=no").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = post(
        &app,
        "/console/invites/rli_11_1",
        Some(cookie),
        &format!("csrf={CSRF}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/console/");
    assert_eq!(
        r.set_cookies(),
        vec!["relink_console_ws=11; Path=/console; HttpOnly; SameSite=Lax"]
    );
    assert!(fake.members.lock().unwrap()[&11].contains(&("grace".into(), "editor".into())));

    // Used once; a made-up link reads the same way.
    for token in ["rli_11_1", "rli_nothing"] {
        let r = get(&app, &format!("/console/invites/{token}"), Some(cookie)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{token}");
        assert!(
            r.body.contains("<p class=\"error\" role=\"alert\">"),
            "{token}"
        );
        assert!(!r.body.contains("Join"), "{token}");
        let r = post(
            &app,
            &format!("/console/invites/{token}"),
            Some(cookie),
            &format!("csrf={CSRF}"),
        )
        .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{token}");
    }

    // Someone else's invitation is refused at acceptance.
    let r = post(
        &app,
        "/console/invitations",
        Some(&jar()),
        &format!("csrf={CSRF}&invitee=someone&role=viewer"),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let r = post(
        &app,
        "/console/invites/rli_11_2",
        Some(cookie),
        &format!("csrf={CSRF}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("this invitation is for another member"));

    // Without a session: to sign-in, and back to the invitation.
    let r = get(&app, "/console/invites/rli_11_2", None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(
        r.location(),
        "/console/signin?return_to=/console/invites/rli_11_2"
    );
    *fake.fail_links.lock().unwrap() = None;
}
