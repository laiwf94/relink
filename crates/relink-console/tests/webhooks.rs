//! The webhooks pages on the in-memory backend: admins and owners register,
//! change, disable, rotate and delete endpoints and read each one's
//! delivery log and tries; nobody else sees an endpoint; the origin's
//! refusals are shown above the form.

mod common;

use axum::http::StatusCode;
use common::*;

const IN_TEAM: &str = "; relink_console_ws=11";

fn jar() -> String {
    format!("{}{IN_TEAM}", session())
}

/// The console, with ada at `role` in workspace 11, which has an endpoint
/// (#1) with five deliveries, and another workspace's endpoint (#2).
fn as_role(role: &str) -> (std::sync::Arc<Fake>, axum::Router) {
    let (fake, app) = console(false, true);
    fake.people
        .lock()
        .unwrap()
        .get_mut(TOKEN)
        .unwrap()
        .workspaces[1]
        .role = role.into();
    let hook = |id: i64, url: &str| Webhook {
        id,
        url: url.into(),
        events: vec!["link.created".into(), "link.updated".into()],
        description: "CRM <sync>".into(),
        enabled: true,
        created_by: "lin".into(),
        created_at: "2026-12-20T10:00:00Z".into(),
        updated_at: "2026-12-20T10:00:00Z".into(),
    };
    fake.webhooks.lock().unwrap().insert(
        11,
        vec![(
            hook(1, "https://hooks.example/in?a=1&b=2"),
            "whsec_one".into(),
        )],
    );
    fake.webhooks
        .lock()
        .unwrap()
        .insert(12, vec![(hook(2, "https://other.example/in"), "s".into())]);
    *fake.next_id.lock().unwrap() = 2;
    fake.deliveries.lock().unwrap().insert(
        1,
        vec![
            delivery(1, "delivered", 1),
            delivery(2, "failed", 3),
            delivery(3, "delivered", 2),
            delivery(4, "pending", 0),
            delivery(5, "failed", 8),
        ],
    );
    (fake, app)
}

#[tokio::test]
async fn admins_see_the_endpoints_and_others_are_told_why_not() {
    let (_, app) = as_role("admin");
    let r = get(&app, "/console/webhooks", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_secure_page(&r);
    assert!(
        r.body
            .contains("href=\"/console/webhooks\" aria-current=\"page\"")
    );
    assert!(r.body.contains(
        "<a href=\"/console/webhooks/1\" class=\"url\">https://hooks.example/in?a=1&#38;b=2</a>"
    ));
    assert!(r.body.contains("CRM &#60;sync&#62;"));
    assert!(r.body.contains("<td>link.created, link.updated</td>"));
    assert!(!r.body.contains("other.example"), "another workspace's");
    assert!(!r.body.contains("whsec_one"), "a secret is never listed");
    // The form, with the link events chosen and the endpoint enabled.
    assert!(r.body.contains("Register endpoint"));
    assert!(r.body.contains(
        "<input id=\"event-link-created\" name=\"event\" type=\"checkbox\" value=\"link.created\" checked"
    ));
    assert!(r.body.contains(
        "<input id=\"event-health-changed\" name=\"event\" type=\"checkbox\" value=\"health.changed\" aria"
    ));
    assert!(r.body.contains("<label for=\"enabled\">Enabled</label>"));

    for role in ["editor", "viewer"] {
        let (fake, app) = as_role(role);
        let r = get(&app, "/console/webhooks", Some(&jar())).await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(
            r.body
                .contains("Admins and owners register and read webhooks")
        );
        assert!(!r.body.contains("hooks.example"));
        assert!(!r.body.contains("Register endpoint"));
        // The origin refuses the endpoint's own page, too.
        let r = get(&app, "/console/webhooks/1", Some(&jar())).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert!(r.body.contains(&format!(
            "managing webhooks needs the admin or owner role; this member is {role}"
        )));
        // And a forged form.
        let r = post(
            &app,
            "/console/webhooks",
            Some(&jar()),
            &format!("csrf={CSRF}&url=https%3A%2F%2Fx.example&event=link.created"),
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert_eq!(fake.webhooks.lock().unwrap()[&11].len(), 1);
    }
}

#[tokio::test]
async fn registering_shows_the_secret_once_and_keeps_a_refused_form() {
    let (fake, app) = as_role("owner");
    // Checked by the page first: no events.
    let r = post(
        &app,
        "/console/webhooks",
        Some(&jar()),
        &format!("csrf={CSRF}&url=https%3A%2F%2Fnew.example%2Fh&description=mine"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(
        r.body
            .contains("role=\"alert\">Events: choose at least one event")
    );
    assert!(r.body.contains("value=\"https://new.example/h\""));
    assert!(r.body.contains("value=\"mine\""));
    // Then by the origin: https only. What was typed stays.
    let r = post(
        &app,
        "/console/webhooks",
        Some(&jar()),
        &format!("csrf={CSRF}&url=http%3A%2F%2Fnew.example%2Fh&event=health.changed&enabled=1"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("url: webhook endpoints must use https"));
    assert!(r.body.contains("value=\"health.changed\" checked"));
    assert!(!r.body.contains("value=\"link.created\" checked"));
    // Registered, disabled: the secret once, and the list has it.
    let r = post(
        &app,
        "/console/webhooks",
        Some(&jar()),
        &format!(
            "csrf={CSRF}&url=+https%3A%2F%2Fnew.example%2Fh+&event=health.changed&event=link.created&description=+Alerts+"
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let secret = format!("whsec_{:064}", 3);
    assert!(r.body.contains(&format!("value=\"{secret}\" readonly")));
    assert!(r.body.contains(
        "Webhook <a href=\"/console/webhooks/3\">Alerts</a> registered for link.created, health.changed."
    ));
    assert!(r.body.contains("<span class=\"tag\">disabled</span>"));
    let (w, _) = fake.webhooks.lock().unwrap()[&11][1].clone();
    assert_eq!(w.url, "https://new.example/h");
    assert_eq!(w.events, ["link.created", "health.changed"]);
    assert_eq!(w.description, "Alerts");
    assert!(!w.enabled);
    assert_eq!(w.created_by, "ada");
    let r = get(&app, "/console/webhooks", Some(&jar())).await;
    assert!(!r.body.contains(&secret), "shown only once");
    // A stale form is refused before anything is asked.
    let r = post(
        &app,
        "/console/webhooks",
        Some(&jar()),
        "csrf=old&url=https%3A%2F%2Fx.example&event=link.created",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(fake.webhooks.lock().unwrap()[&11].len(), 2);
}

#[tokio::test]
async fn an_endpoint_is_changed_rotated_and_deleted() {
    let (fake, app) = as_role("admin");
    let r = get(&app, "/console/webhooks/1", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_secure_page(&r);
    assert!(
        r.body
            .contains("value=\"https://hooks.example/in?a=1&#38;b=2\"")
    );
    assert!(r.body.contains("value=\"CRM &#60;sync&#62;\""));
    assert!(r.body.contains("value=\"link.updated\" checked"));
    assert!(
        r.body
            .contains("name=\"enabled\" type=\"checkbox\" value=\"1\" checked")
    );

    // A refusal keeps the form as sent.
    let r = post(
        &app,
        "/console/webhooks/1",
        Some(&jar()),
        &format!("csrf={CSRF}&url=ftp%3A%2F%2Fh.example&event=link.expired"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("url: webhook endpoints must use https"));
    assert!(r.body.contains("value=\"ftp://h.example\""));
    assert!(r.body.contains("value=\"link.expired\" checked"));
    // Saved: disabled, other events; an unchecked box disables it.
    let r = post(
        &app,
        "/console/webhooks/1",
        Some(&jar()),
        &format!("csrf={CSRF}&url=https%3A%2F%2Fh.example%2Fv2&event=link.expired&description="),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/console/webhooks/1?done=saved");
    let r = get(&app, "/console/webhooks/1?done=saved", Some(&jar())).await;
    assert!(r.body.contains("Webhook saved."));
    assert!(r.body.contains("<span class=\"tag\">disabled</span>"));
    // A disabled endpoint's deliveries cannot be retried.
    assert!(!r.body.contains("Retry now"));
    let (w, _) = fake.webhooks.lock().unwrap()[&11][0].clone();
    assert_eq!(
        (w.url.as_str(), w.events.clone(), w.enabled),
        (
            "https://h.example/v2",
            vec!["link.expired".to_owned()],
            false
        )
    );

    // Rotating shows the new secret on the page, once.
    let r = post(
        &app,
        "/console/webhooks/1/rotate",
        Some(&jar()),
        &format!("csrf={CSRF}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let secret = format!("whsec_{:064}", 3);
    assert!(r.body.contains(&format!("value=\"{secret}\" readonly")));
    assert_eq!(fake.webhooks.lock().unwrap()[&11][0].1, secret);
    let r = get(&app, "/console/webhooks/1", Some(&jar())).await;
    assert!(!r.body.contains(&secret));

    // Another workspace's endpoint, an ID that is not one, a stale form.
    for path in [
        "/console/webhooks/2",
        "/console/webhooks/x",
        "/console/webhooks/0",
    ] {
        let r = get(&app, path, Some(&jar())).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
    }
    let r = post(
        &app,
        "/console/webhooks/2/delete",
        Some(&jar()),
        &format!("csrf={CSRF}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(r.body.contains("no webhook 2 in this workspace"));
    for path in [
        "/console/webhooks/1/delete",
        "/console/webhooks/1/rotate",
        "/console/webhooks/1",
    ] {
        let r = post(
            &app,
            path,
            Some(&jar()),
            "csrf=old&url=https%3A%2F%2Fa.b&event=link.created",
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
    }
    assert_eq!(fake.webhooks.lock().unwrap()[&12].len(), 1);

    // Deleted, with its log.
    let r = post(
        &app,
        "/console/webhooks/1/delete",
        Some(&jar()),
        &format!("csrf={CSRF}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/console/webhooks?done=deleted");
    let r = get(&app, "/console/webhooks?done=deleted", Some(&jar())).await;
    assert!(r.body.contains("Webhook deleted, with its delivery log."));
    assert!(r.body.contains("This workspace has no webhooks."));
    assert!(fake.deliveries.lock().unwrap().get(&1).is_none());
    let r = post(
        &app,
        "/console/webhooks/x/delete",
        Some(&jar()),
        &format!("csrf={CSRF}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(r.body.contains("This workspace has no such webhook."));
}

#[tokio::test]
async fn the_delivery_log_pages_filters_and_retries() {
    let (fake, app) = as_role("owner");
    let r = get(&app, "/console/webhooks/1", Some(&jar())).await;
    // Newest first, a page of three, with a link to the rest.
    let at = |s: &str| r.body.find(s).unwrap_or_else(|| panic!("{s}"));
    assert!(at(">#5</a>") < at(">#4</a>") && at(">#4</a>") < at(">#3</a>"));
    assert!(!r.body.contains(">#2</a>"));
    assert!(
        r.body
            .contains("<a href=\"/console/webhooks/1?cursor=3\">Older deliveries</a>")
    );
    assert!(
        r.body
            .contains("<td>HTTP 500: endpoint answered &#60;500&#62;</td>")
    );
    assert!(r.body.contains("<td>not tried yet</td>"));
    assert!(r.body.contains("next try 2026-12-25 01:05"));
    // Retry for the failed and pending ones, not the delivered.
    assert!(
        r.body
            .contains("action=\"/console/webhooks/1/deliveries/5/retry\"")
    );
    assert!(
        r.body
            .contains("action=\"/console/webhooks/1/deliveries/4/retry\"")
    );
    assert!(
        !r.body
            .contains("action=\"/console/webhooks/1/deliveries/3/retry\"")
    );

    let r = get(&app, "/console/webhooks/1?cursor=3", Some(&jar())).await;
    assert!(r.body.contains(">#2</a>") && r.body.contains(">#1</a>"));
    assert!(!r.body.contains(">#3</a>") && !r.body.contains("Older deliveries"));
    let r = get(&app, "/console/webhooks/1?state=failed", Some(&jar())).await;
    assert!(r.body.contains(">#5</a>") && r.body.contains(">#2</a>"));
    assert!(!r.body.contains(">#4</a>"));
    assert!(
        r.body
            .contains("<option value=\"failed\" selected>failed</option>")
    );
    assert!(r.body.contains("Deliveries, newest first, in state failed"));
    let r = get(
        &app,
        "/console/webhooks/1?state=delivered&cursor=9",
        Some(&jar()),
    )
    .await;
    assert!(r.body.contains(">#3</a>") && r.body.contains(">#1</a>"));
    let r = get(&app, "/console/webhooks/1?state=lost", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(
        r.body
            .contains("state must be one of pending, delivered, failed")
    );
    assert_eq!(
        fake.delivery_queries.lock().unwrap()[..4],
        [
            (1, None, None),
            (1, None, Some("3".to_owned())),
            (1, Some("failed".to_owned()), None),
            (1, Some("delivered".to_owned()), Some("9".to_owned())),
        ]
    );

    // A delivery: its payload, escaped, and every try.
    let r = get(&app, "/console/webhooks/1/deliveries/2", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_secure_page(&r);
    assert!(r.body.contains("Delivery #2 of <code>link.created</code>"));
    assert!(r.body.contains("<code>evt_2</code>"));
    assert!(r.body.contains("&#34;note&#34;: &#34;&#60;b&#62;&#34;"));
    assert_eq!(
        r.body.matches("<th scope=\"row\" class=\"num\">").count(),
        3
    );
    assert!(
        r.body
            .contains("<code class=\"url\">&#60;html&#62;oops&#60;/html&#62;</code>")
    );
    let r = get(&app, "/console/webhooks/1/deliveries/4", Some(&jar())).await;
    assert!(r.body.contains("Not tried yet."));
    for path in [
        "/console/webhooks/1/deliveries/99",
        "/console/webhooks/1/deliveries/x",
        "/console/webhooks/x/deliveries/1",
        "/console/webhooks/2/deliveries/1",
    ] {
        let r = get(&app, path, Some(&jar())).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
    }

    // Retrying: due now; a delivered one is refused with the reason.
    let r = post(
        &app,
        "/console/webhooks/1/deliveries/2/retry",
        Some(&jar()),
        &format!("csrf={CSRF}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(
        r.location(),
        "/console/webhooks/1/deliveries/2?done=retried"
    );
    let r = get(&app, r.location(), Some(&jar())).await;
    assert!(r.body.contains("The delivery is due now"));
    assert!(r.body.contains("<dt>State</dt><dd>pending</dd>"));
    let r = post(
        &app,
        "/console/webhooks/1/deliveries/3/retry",
        Some(&jar()),
        &format!("csrf={CSRF}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body.contains("this delivery was already delivered"));
    for (path, csrf) in [
        ("/console/webhooks/1/deliveries/5/retry", "old"),
        ("/console/webhooks/1/deliveries/x/retry", CSRF),
    ] {
        let r = post(&app, path, Some(&jar()), &format!("csrf={csrf}")).await;
        assert_ne!(r.status, StatusCode::SEE_OTHER, "{path}");
    }
    assert_eq!(
        fake.deliveries.lock().unwrap()[&1][4].delivery.state,
        "failed"
    );
}

#[tokio::test]
async fn webhook_pages_need_a_session() {
    let (_, app) = as_role("owner");
    for path in [
        "/console/webhooks",
        "/console/webhooks/1",
        "/console/webhooks/1/deliveries/2",
    ] {
        let r = get(&app, path, None).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{path}");
        assert!(r.location().starts_with("/console/signin?return_to="));
    }
}
