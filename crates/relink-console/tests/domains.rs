//! The domains page on the in-memory backend: every member sees where each
//! domain stands, admins and owners add, check and delete domains, and the
//! origin's refusals are shown above the page.

mod common;

use axum::http::StatusCode;
use common::*;

const IN_TEAM: &str = "; relink_console_ws=11";

fn jar() -> String {
    format!("{}{IN_TEAM}", session())
}

/// The console, with ada at `role` in workspace 11, which has a verified
/// domain with an issued certificate and one whose last check failed.
fn as_role(role: &str) -> (std::sync::Arc<Fake>, axum::Router) {
    let (fake, app) = console(false, true);
    fake.people
        .lock()
        .unwrap()
        .get_mut(TOKEN)
        .unwrap()
        .workspaces[1]
        .role = role.into();
    let mut live = custom_domain("go.example.com", "lin");
    live.verified_at = Some("2026-12-21T08:00:00Z".into());
    live.checked_at = live.verified_at.clone();
    live.root_url = Some("https://example.com/?a=1&b=<2>".into());
    live.certificate = Some(Certificate {
        status: "issued".into(),
        not_after: Some("2027-03-21T08:00:00Z".into()),
        renew_at: Some("2027-02-19T08:00:00Z".into()),
        error: Some("renewal: rate limited".into()),
        next_attempt_at: None,
    });
    let mut waiting = custom_domain("new.example.org", "<bo>");
    waiting.checked_at = Some("2026-12-22T10:00:00Z".into());
    waiting.check_error = Some("1 TXT record(s) found, none starting with <relink>".into());
    fake.custom.lock().unwrap().insert(11, vec![live, waiting]);
    (fake, app)
}

fn forms_for(body: &str, action: &str) -> Vec<String> {
    let needle = format!("action=\"/console/domains/{action}\"");
    body.match_indices(&needle)
        .map(|(i, _)| {
            let rest = &body[i..];
            let at = rest.find("name=\"hostname\" value=\"").unwrap() + 23;
            rest[at..at + rest[at..].find('"').unwrap()].to_owned()
        })
        .collect()
}

#[tokio::test]
async fn every_member_sees_where_each_domain_stands() {
    let (_, app) = as_role("viewer");
    let r = get(&app, "/console/domains", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_secure_page(&r);
    assert!(
        r.body
            .contains("href=\"/console/domains\" aria-current=\"page\"")
    );
    // The verified domain: its day, root redirect (escaped), certificate.
    assert!(r.body.contains("<tr id=\"d-go.example.com\">"));
    assert!(r.body.contains(
        "<strong>Verified</strong> <span class=\"hint\">on <time datetime=\"2026-12-21T08:00:00Z\">2026-12-21</time>"
    ));
    assert!(
        r.body
            .contains("root goes to https://example.com/?a=1&#38;b=&#60;2&#62;")
    );
    assert!(r.body.contains("Issued, valid until 2027-03-21"));
    assert!(r.body.contains("renewal: rate limited"));
    // The other: the record to publish and what the last check found.
    assert!(r.body.contains("<strong>Not verified</strong>"));
    assert!(
        r.body
            .contains("<code class=\"url\">_relink-challenge.new.example.org</code>")
    );
    assert!(
        r.body
            .contains("<code class=\"url\">relink-domain-verification=tok-new.example.org</code>")
    );
    assert!(r.body.contains("2026-12-22</time>"));
    assert!(r.body.contains("none starting with &#60;relink&#62;"));
    assert!(r.body.contains("by &#60;bo&#62;"));
    assert!(
        r.body
            .contains("<span class=\"hint\">after verification</span>")
    );
    // No forms for a viewer, nor for an editor.
    assert!(forms_for(&r.body, "verify").is_empty());
    assert!(forms_for(&r.body, "delete").is_empty());
    assert!(!r.body.contains("Add domain"));
    assert!(
        r.body
            .contains("Admins and owners add, check and delete domains.")
    );
    let (_, app) = as_role("editor");
    let r = get(&app, "/console/domains", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.body.contains("Add domain"));

    // An empty workspace, and the page without a session.
    let r = get(&app, "/console/domains", Some(&session())).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("This workspace has no custom domains."));
    let r = get(&app, "/console/domains", None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/console/signin?return_to=/console/domains");
}

#[tokio::test]
async fn admins_add_check_and_delete_domains() {
    let (fake, app) = as_role("admin");
    let r = get(&app, "/console/domains", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // Only the unverified domain can be checked; both can be deleted.
    assert_eq!(forms_for(&r.body, "verify"), vec!["new.example.org"]);
    assert_eq!(
        forms_for(&r.body, "delete"),
        vec!["go.example.com", "new.example.org"]
    );
    assert!(r.body.contains("<label for=\"hostname\">Hostname</label>"));

    // Adding one: back to the list, which shows its record.
    let r = post(
        &app,
        "/console/domains",
        Some(&jar()),
        &format!("csrf={CSRF}&hostname=+Links.Example.NET+"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/console/domains?done=added");
    let r = get(&app, r.location(), Some(&jar())).await;
    assert!(r.body.contains("Domain added. Publish the TXT record"));
    assert!(r.body.contains("<strong>Waiting for its record</strong>"));
    assert!(r.body.contains("_relink-challenge.links.example.net"));
    assert_eq!(
        forms_for(&r.body, "verify"),
        vec!["links.example.net", "new.example.org"]
    );

    // The origin's refusals, with what was typed kept.
    let r = post(
        &app,
        "/console/domains",
        Some(&jar()),
        &format!("csrf={CSRF}&hostname=links.example.net"),
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert!(
        r.body
            .contains("role=\"alert\">this workspace already has the domain links.example.net")
    );
    assert!(r.body.contains("value=\"links.example.net\" autocomplete"));
    let r = post(
        &app,
        "/console/domains",
        Some(&jar()),
        &format!("csrf={CSRF}&hostname=%3Cintranet%3E"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("hostname must be labels"));
    assert!(r.body.contains("value=\"&#60;intranet&#62;\""));
    let r = post(
        &app,
        "/console/domains",
        Some(&jar()),
        &format!("csrf={CSRF}&hostname=+"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("Hostname: enter a domain"));

    // Checking before the record is published: what was found instead.
    let r = post(
        &app,
        "/console/domains/verify",
        Some(&jar()),
        &format!("csrf={CSRF}&hostname=links.example.net"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/console/domains?done=checked");
    let r = get(&app, r.location(), Some(&jar())).await;
    assert!(r.body.contains("The record was not found yet."));
    assert!(
        r.body
            .contains("<dt>Found</dt><dd>no TXT record found</dd>")
    );

    // Once it is there, the domain is verified and offered for new links.
    fake.txt.lock().unwrap().insert(
        "links.example.net".into(),
        "relink-domain-verification=tok-links.example.net".into(),
    );
    let r = post(
        &app,
        "/console/domains/verify",
        Some(&jar()),
        &format!("csrf={CSRF}&hostname=links.example.net"),
    )
    .await;
    assert_eq!(r.location(), "/console/domains?done=verified");
    let r = get(&app, r.location(), Some(&jar())).await;
    assert!(r.body.contains("Domain verified."));
    assert!(r.body.contains("Being ordered"));
    assert_eq!(forms_for(&r.body, "verify"), vec!["new.example.org"]);
    let r = get(&app, "/console/links/new", Some(&jar())).await;
    assert!(
        r.body
            .contains("<option value=\"links.example.net\">links.example.net</option>"),
        "{}",
        r.body
    );

    // A domain with links stays; one without goes.
    fake.links.lock().unwrap().insert(11, {
        let mut l = stored("x", "https://example.com/");
        l.domain = Some("go.example.com".into());
        vec![l]
    });
    let r = post(
        &app,
        "/console/domains/delete",
        Some(&jar()),
        &format!("csrf={CSRF}&hostname=go.example.com"),
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body.contains("go.example.com still has links"));
    let r = post(
        &app,
        "/console/domains/delete",
        Some(&jar()),
        &format!("csrf={CSRF}&hostname=new.example.org"),
    )
    .await;
    assert_eq!(r.location(), "/console/domains?done=deleted");
    let r = get(&app, r.location(), Some(&jar())).await;
    assert!(r.body.contains("Domain deleted."));
    assert!(!r.body.contains("new.example.org"));
    assert_eq!(fake.custom.lock().unwrap()[&11].len(), 2);
}

#[tokio::test]
async fn forged_and_stale_forms_are_refused() {
    let (fake, app) = as_role("editor");
    // An editor's forged forms: the origin refuses each.
    for (path, host) in [
        ("/console/domains", "x.example.com"),
        ("/console/domains/verify", "new.example.org"),
        ("/console/domains/delete", "go.example.com"),
    ] {
        let r = post(
            &app,
            path,
            Some(&jar()),
            &format!("csrf={CSRF}&hostname={host}"),
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
        assert!(
            r.body
                .contains("role=\"alert\">managing domains needs the admin or owner role"),
            "{path}"
        );
    }
    assert_eq!(fake.custom.lock().unwrap()[&11].len(), 2);

    // Without the session's token, nothing is done.
    let (fake, app) = as_role("owner");
    for path in [
        "/console/domains",
        "/console/domains/verify",
        "/console/domains/delete",
    ] {
        let r = post(
            &app,
            path,
            Some(&jar()),
            "csrf=wrong&hostname=go.example.com",
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
        assert!(r.body.contains("Form expired"));
    }
    assert_eq!(fake.custom.lock().unwrap()[&11].len(), 2);

    // Hostnames no domain could have, and one the workspace lacks.
    for (path, host) in [
        ("/console/domains/verify", "Go.Example.com"),
        ("/console/domains/delete", "a%20b"),
        ("/console/domains/delete", ""),
    ] {
        let r = post(
            &app,
            path,
            Some(&jar()),
            &format!("csrf={CSRF}&hostname={host}"),
        )
        .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path} {host}");
        assert!(r.body.contains("This workspace has no such domain."));
    }
    let r = post(
        &app,
        "/console/domains/verify",
        Some(&jar()),
        &format!("csrf={CSRF}&hostname=other.example.com"),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(
        r.body
            .contains("no domain other.example.com in this workspace")
    );
    // Checking a verified domain again changes nothing.
    let r = post(
        &app,
        "/console/domains/verify",
        Some(&jar()),
        &format!("csrf={CSRF}&hostname=go.example.com"),
    )
    .await;
    assert_eq!(r.location(), "/console/domains?done=verified");

    // A store that cannot be reached.
    *fake.fail_links.lock().unwrap() = Some(BackendError::Unavailable);
    let r = get(&app, "/console/domains", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    let r = post(
        &app,
        "/console/domains",
        Some(&jar()),
        &format!("csrf={CSRF}&hostname=y.example.com"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
}
