//! The link pages against an in-memory backend: the list with search,
//! filters and pages, creating a link, its page and settings form, the
//! rules editor and the QR code, for editors and for viewers.

mod common;

use axum::http::{StatusCode, header};
use common::*;
use relink_console::{Condition, query_escape};

fn seed(fake: &Fake, workspace: i64, links: Vec<Link>) {
    fake.links.lock().unwrap().insert(workspace, links);
}

/// Makes ada a viewer in her personal workspace.
fn as_viewer(fake: &Fake) {
    let mut people = fake.people.lock().unwrap();
    let p = people.get_mut(TOKEN).unwrap();
    p.workspaces[0].role = "viewer".into();
}

fn enc(s: &str) -> String {
    query_escape(s)
}

#[tokio::test]
async fn list_searches_filters_and_pages() {
    let (fake, app) = console(true, true);
    let cookie = session();

    let r = get(&app, "/console/links", Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_secure_page(&r);
    assert!(r.body.contains("This workspace has no links yet."));
    assert!(r.body.contains("href=\"/console/links/new\""));
    assert!(
        r.body
            .contains("<a href=\"/console/links\" aria-current=\"page\">Links</a>")
    );

    let mut links = Vec::new();
    for i in 1..=5 {
        let mut l = stored(&format!("c{i}"), &format!("https://example.com/{i}"));
        if i % 2 == 1 {
            l.tags = vec!["odd".into()];
            l.folder = Some("odds".into());
        }
        links.push(l);
    }
    links[4].destinations[0].url = "https://example.com/<b>".into();
    links[4].enabled = false;
    seed(&fake, 10, links);

    // Newest first, a page at a time; the cursor keeps the filters.
    let r = get(&app, "/console/links", Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::OK);
    let at = |code: &str| {
        r.body
            .find(&format!(">https://rl.example/{code}<"))
            .unwrap()
    };
    assert!(at("c5") < at("c4") && at("c4") < at("c3"));
    assert!(!r.body.contains("rl.example/c2<"));
    assert!(
        r.body.contains("https://example.com/&#60;b&#62;"),
        "escaped"
    );
    assert!(r.body.contains("<td>Off</td>"));
    assert!(
        r.body
            .contains("href=\"/console/links?cursor=2\" rel=\"next\"")
    );
    let r = get(&app, "/console/links?cursor=2", Some(&cookie)).await;
    assert!(r.body.contains("rl.example/c2<") && r.body.contains("rl.example/c1<"));
    assert!(!r.body.contains("rel=\"next\""));

    let r = get(
        &app,
        "/console/links?q=+EXAMPLE.com%2F3+&tag=&folder=",
        Some(&cookie),
    )
    .await;
    assert!(r.body.contains("rl.example/c3<") && !r.body.contains("rl.example/c1<"));
    assert!(r.body.contains("value=\"EXAMPLE.com/3\""));
    assert!(r.body.contains("href=\"/console/links\">Clear</a>"));
    let q = fake.queries.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        q,
        LinkQuery {
            q: Some("EXAMPLE.com/3".into()),
            ..LinkQuery::default()
        },
        "trimmed, and empty fields are no filter"
    );

    let r = get(&app, "/console/links?tag=odd&folder=odds", Some(&cookie)).await;
    assert!(r.body.contains("rl.example/c5<") && !r.body.contains("rl.example/c4<"));
    assert!(!r.body.contains("rel=\"next\""));
    let r = get(&app, "/console/links?q=example", Some(&cookie)).await;
    assert!(
        r.body
            .contains("href=\"/console/links?q=example&#38;cursor=2\" rel=\"next\""),
        "{}",
        r.body
    );
    let r = get(&app, "/console/links?tag=none", Some(&cookie)).await;
    assert!(r.body.contains("No links match."));

    // A refused query is shown on the page, not as a broken page.
    let long = "x".repeat(201);
    let r = get(&app, &format!("/console/links?q={long}"), Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("role=\"alert\">q: at most 200 characters"));

    // A viewer sees the list but no way to create.
    as_viewer(&fake);
    let r = get(&app, "/console/links", Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.body.contains("/console/links/new"));
}

#[tokio::test]
async fn creates_a_link_and_shows_refusals_with_what_was_typed() {
    let (fake, app) = console(true, true);
    let cookie = session();
    fake.domains
        .lock()
        .unwrap()
        .insert(10, vec!["go.example.com".into()]);

    let r = get(&app, "/console/links/new", Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_secure_page(&r);
    assert!(
        r.body
            .contains("<option value=\"go.example.com\">go.example.com</option>")
    );
    assert!(r.body.contains("<option value=\"302\" selected>"));
    assert!(
        r.body
            .contains("id=\"enabled\" name=\"enabled\" type=\"checkbox\" checked")
    );
    assert!(r.body.contains(&format!("name=\"csrf\" value=\"{CSRF}\"")));

    let form = format!(
        "csrf={CSRF}&alias=launch&domain=go.example.com&destinations={}&redirect_type=301\
         &tags={}&folder=Campaigns&expires_at=2027-06-01T09:30&max_clicks=100\
         &fallback_url=&conversion_window_days=30&enabled=on",
        enc("https://example.com/a\nhttps://example.com/b 3"),
        enc("spring, launch"),
    );
    let r = post(&app, "/console/links", Some(&cookie), &form).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(
        r.location(),
        "/console/links/launch?domain=go.example.com&done=created"
    );
    let link = fake.links.lock().unwrap()[&10][0].clone();
    assert_eq!(link.domain.as_deref(), Some("go.example.com"));
    assert_eq!(link.redirect_type, 301);
    assert_eq!(link.destinations[1].weight, 3);
    assert_eq!(link.tags, ["spring", "launch"]);
    assert_eq!(link.folder.as_deref(), Some("Campaigns"));
    assert_eq!(link.expires_at.as_deref(), Some("2027-06-01T09:30:00Z"));
    assert_eq!(link.max_clicks, Some(100));
    assert_eq!(link.conversion_window_days, Some(30));
    assert!(link.enabled && !link.health_check);

    // The same code again: the origin's refusal, the form as typed.
    let r = post(&app, "/console/links", Some(&cookie), &form).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(
        r.body
            .contains("role=\"alert\">this alias is already taken")
    );
    assert!(r.body.contains("value=\"launch\""));
    assert!(
        r.body
            .contains("<option value=\"go.example.com\" selected>")
    );
    assert!(r.body.contains("<option value=\"301\" selected>"));
    assert!(r.body.contains("https://example.com/b 3</textarea>"));

    // A form the console can tell is wrong never reaches the origin.
    let r = post(
        &app,
        "/console/links",
        Some(&cookie),
        &format!("csrf={CSRF}&destinations=&alias=%3Cx%3E"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("Give at least one destination URL"));
    assert!(r.body.contains("value=\"&#60;x&#62;\""));
    let r = post(
        &app,
        "/console/links",
        Some(&cookie),
        &format!("csrf={CSRF}&destinations=ftp%3A%2F%2Fx"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("destinations[0].url: must be an https URL"));

    // A random code, on the default domain.
    let r = post(
        &app,
        "/console/links",
        Some(&cookie),
        &format!("csrf={CSRF}&destinations={}", enc("https://example.com/c")),
    )
    .await;
    assert_eq!(r.location(), "/console/links/r2?done=created");
    assert!(
        !fake.links.lock().unwrap()[&10][1].enabled,
        "unchecked is off"
    );

    // Without the session's token, nothing is created.
    let r = post(
        &app,
        "/console/links",
        Some(&cookie),
        "csrf=forged&destinations=https%3A%2F%2Fexample.com%2F",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(fake.links.lock().unwrap()[&10].len(), 2);

    // A viewer has no form, and a post anyway is refused by the origin.
    as_viewer(&fake);
    let r = get(&app, "/console/links/new", Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("Your role in this workspace is viewer"));
    let r = post(
        &app,
        "/console/links",
        Some(&cookie),
        &format!("csrf={CSRF}&destinations=https%3A%2F%2Fexample.com%2F"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(
        r.body
            .contains("the viewer role does not grant links:write")
    );
    assert_eq!(fake.links.lock().unwrap()[&10].len(), 2);
}

#[tokio::test]
async fn a_links_page_saves_settings_from_its_version() {
    let (fake, app) = console(true, true);
    let cookie = session();
    let mut l = stored("promo", "https://example.com/promo");
    l.expires_at = Some("2020-01-01T00:00:00Z".into());
    l.rules = vec![Rule {
        condition: Condition::Country(vec!["US".into(), "CA".into()]),
        url: "https://example.com/na".into(),
    }];
    l.protected = true;
    seed(&fake, 10, vec![l]);

    let r = get(&app, "/console/links/promo?done=created", Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_secure_page(&r);
    assert!(r.body.contains("<title>Link promo · relink</title>"));
    assert!(r.body.contains("role=\"status\">Link created."));
    assert!(r.body.contains(
        "<img class=\"qr\" src=\"/console/links/promo/qr?format=svg\" width=\"200\" \
         height=\"200\" alt=\"QR code for https://rl.example/promo\">"
    ));
    assert!(r.body.contains("If country is US or CA, go to"));
    assert!(
        r.body
            .contains("href=\"/console/links/promo/rules\">Edit rules")
    );
    assert!(r.body.contains("Password or consent page"));
    assert!(r.body.contains("name=\"version\" value=\"1\""));
    assert!(
        r.body
            .contains("name=\"expires_was\" value=\"2020-01-01T00:00\"")
    );

    // Saved with the past expiry untouched.
    let form = |version: &str, dest: &str| {
        format!(
            "csrf={CSRF}&version={version}&expires_was=2020-01-01T00%3A00\
             &expires_at=2020-01-01T00%3A00&destinations={}&redirect_type=308&tags=a&folder=\
             &max_clicks=&enabled=on&health_check=on",
            enc(dest)
        )
    };
    let r = post(
        &app,
        "/console/links/promo",
        Some(&cookie),
        &form("1", "https://example.com/new"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/console/links/promo?done=saved");
    let sent = fake.updates.lock().unwrap().last().unwrap().clone();
    assert_eq!(sent.expires_at, Expiry::Keep);
    assert!(sent.health_check);
    let saved = fake.links.lock().unwrap()[&10][0].clone();
    assert_eq!(saved.version, 2);
    assert_eq!(saved.redirect_type, 308);
    assert_eq!(saved.destinations[0].url, "https://example.com/new");
    let r = get(&app, "/console/links/promo?done=saved", Some(&cookie)).await;
    assert!(r.body.contains("Settings saved."));

    // A form filled in from version 1 no longer applies: the page again,
    // with the refusal and what was typed.
    let r = post(
        &app,
        "/console/links/promo",
        Some(&cookie),
        &form("1", "https://example.com/stale"),
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body.contains("the link changed since you opened it"));
    assert!(r.body.contains("https://example.com/stale</textarea>"));
    assert!(r.body.contains("name=\"version\" value=\"2\""));
    assert_eq!(fake.links.lock().unwrap()[&10][0].version, 2);

    for (body, want) in [
        (form("", "https://example.com/x"), "The form has no version"),
        (form("2", "https://example.com/x 1 1"), "line 1"),
        (form("2", "http://example.com/x"), "must be an https URL"),
    ] {
        let r = post(&app, "/console/links/promo", Some(&cookie), &body).await;
        assert_eq!(r.status.as_u16() / 100, 4, "{want}");
        assert!(r.body.contains(want), "{want}");
    }
    let r = post(&app, "/console/links/promo", Some(&cookie), "csrf=x").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Unknown links, and links on a domain, are named by the query.
    let r = get(&app, "/console/links/nope", Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(r.body.contains("This workspace has no such link."));
    let r = post(
        &app,
        "/console/links/promo?domain=go.example.com",
        Some(&cookie),
        &form("2", "https://example.com/x"),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // A viewer sees the settings, not the form.
    as_viewer(&fake);
    let r = get(&app, "/console/links/promo", Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.body.contains("Save settings"));
    assert!(
        r.body
            .contains("href=\"/console/links/promo/rules\">See rules")
    );
    assert!(r.body.contains("<dt>Redirect type</dt><dd>308</dd>"));
}

#[tokio::test]
async fn rules_editor_adds_moves_removes_and_replaces() {
    let (fake, app) = console(true, true);
    let cookie = session();
    let mut l = stored("geo", "https://example.com/");
    l.domain = Some("go.example.com".into());
    seed(&fake, 10, vec![l]);
    let page = "/console/links/geo/rules?domain=go.example.com";
    let version = || fake.links.lock().unwrap()[&10][0].version;
    let urls = || {
        fake.links.lock().unwrap()[&10][0]
            .rules
            .iter()
            .map(|r| r.url.clone())
            .collect::<Vec<_>>()
    };

    let r = get(&app, page, Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_secure_page(&r);
    assert!(r.body.contains("No rules yet."));
    assert!(
        r.body
            .contains("id=\"device-mobile\" name=\"device\" type=\"checkbox\" value=\"mobile\"")
    );
    assert!(!r.body.contains("device-other"));
    assert!(r.body.contains("id=\"day-sun\""));

    for (url, extra) in [
        ("https://example.com/us", "&countries=us"),
        (
            "https://example.com/phones",
            "&device=mobile&device=tablet&combine=any&os=ios",
        ),
        (
            "https://example.com/night",
            "&hours_from=22%3A00&hours_to=06%3A00&negate=on",
        ),
    ] {
        let r = post(
            &app,
            page,
            Some(&cookie),
            &format!(
                "csrf={CSRF}&version={}&action=add&url={}{extra}",
                version(),
                enc(url)
            ),
        )
        .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        assert_eq!(
            r.location(),
            "/console/links/geo/rules?domain=go.example.com&done=saved"
        );
    }
    assert_eq!(
        urls(),
        [
            "https://example.com/us",
            "https://example.com/phones",
            "https://example.com/night"
        ]
    );
    let r = get(&app, page, Some(&cookie)).await;
    assert!(r.body.contains("<td>country is US</td>"));
    assert!(
        r.body
            .contains("<td>device is mobile or tablet or operating system is ios</td>")
    );
    assert!(
        r.body
            .contains("<td>not time is between 22:00 and 06:00</td>")
    );
    assert!(r.body.contains("&#34;country&#34;: ["), "the JSON view");
    // No Up on the first rule, no Down on the last.
    assert_eq!(r.body.matches("name=\"action\" value=\"up\"").count(), 2);
    assert_eq!(r.body.matches("name=\"action\" value=\"down\"").count(), 2);

    let act = |action: &str, index: usize, v: i32| {
        format!("csrf={CSRF}&version={v}&action={action}&index={index}")
    };
    let r = post(&app, page, Some(&cookie), &act("up", 2, version())).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(urls()[1], "https://example.com/night");
    let r = post(&app, page, Some(&cookie), &act("down", 0, version())).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(urls()[0], "https://example.com/night");
    let r = post(&app, page, Some(&cookie), &act("remove", 0, version())).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(
        urls(),
        ["https://example.com/us", "https://example.com/phones"]
    );

    // From an old version: refused, with the list as it is now.
    let r = post(&app, page, Some(&cookie), &act("remove", 0, 1)).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body.contains("the link changed since you opened it"));
    assert_eq!(urls().len(), 2);
    let r = post(&app, page, Some(&cookie), &act("remove", 7, version())).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("That rule is no longer there"));

    // The add form, refused, keeps what was typed.
    let r = post(
        &app,
        page,
        Some(&cookie),
        &format!(
            "csrf={CSRF}&version={}&action=add&url=http%3A%2F%2Fexample.com%2F&countries=de\
             &device=desktop&day=sat&combine=any",
            version()
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("rules[2].url: must be an https URL"));
    assert!(r.body.contains("value=\"DE\"") || r.body.contains("value=\"de\""));
    assert!(r.body.contains(
        "id=\"device-desktop\" name=\"device\" type=\"checkbox\" value=\"desktop\" checked"
    ));
    assert!(
        r.body
            .contains("id=\"day-sat\" name=\"day\" type=\"checkbox\" value=\"sat\" checked")
    );
    assert!(
        r.body
            .contains("id=\"combine-any\" name=\"combine\" type=\"radio\" value=\"any\" checked")
    );
    let r = post(
        &app,
        page,
        Some(&cookie),
        &format!(
            "csrf={CSRF}&version={}&action=add&url=https%3A%2F%2Fx.example%2F",
            version()
        ),
    )
    .await;
    assert!(r.body.contains("Give at least one condition"));

    // The whole list as JSON.
    let json = r#"[{"if": {"any": [{"language": ["de"]}, {"not": {"country": ["AT"]}}]}, "url": "https://example.com/de"}]"#;
    let r = post(
        &app,
        page,
        Some(&cookie),
        &format!(
            "csrf={CSRF}&version={}&action=replace&json={}",
            version(),
            enc(json)
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(urls(), ["https://example.com/de"]);
    let r = get(&app, page, Some(&cookie)).await;
    assert!(
        r.body
            .contains("<td>language is de or not country is AT</td>")
    );
    let bad = "[{\"if\": {\"planet\": [\"mars\"]}, \"url\": \"https://x.example/\"}]";
    let r = post(
        &app,
        page,
        Some(&cookie),
        &format!(
            "csrf={CSRF}&version={}&action=replace&json={}",
            version(),
            enc(bad)
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("Rules as JSON:"));
    assert!(
        r.body.contains("&#34;planet&#34;"),
        "what was typed is kept"
    );
    let r = post(
        &app,
        page,
        Some(&cookie),
        &format!("csrf={CSRF}&version={}&action=replace&json=", version()),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(urls().is_empty());

    for body in [
        format!("csrf={CSRF}&version={}&action=launch", version()),
        format!("csrf={CSRF}&version={}&action=up", version()),
        format!("csrf={CSRF}&action=replace&json="),
    ] {
        let r = post(&app, page, Some(&cookie), &body).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{body}");
    }
    let r = post(&app, page, Some(&cookie), "csrf=nope&action=replace&json=").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = get(&app, "/console/links/nope/rules", Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = post(
        &app,
        "/console/links/nope/rules",
        Some(&cookie),
        &format!("csrf={CSRF}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    as_viewer(&fake);
    let r = get(&app, page, Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.body.contains("Add rule") && !r.body.contains("Replace rules"));
    assert!(r.body.contains("which can see rules but not change them"));
}

#[tokio::test]
async fn qr_codes_inline_and_as_downloads() {
    let (fake, app) = console(true, true);
    let cookie = session();
    let mut l = stored("print", "https://example.com/");
    l.domain = Some("go.example.com".into());
    l.short_url = "https://go.example.com/print".into();
    seed(&fake, 10, vec![l]);

    let r = get(
        &app,
        "/console/links/print/qr?domain=go.example.com&format=svg",
        Some(&cookie),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers[header::CONTENT_TYPE], "image/svg+xml");
    assert_eq!(
        r.headers[header::CONTENT_DISPOSITION],
        "inline; filename=\"print.svg\""
    );
    assert_eq!(
        r.headers[header::CONTENT_SECURITY_POLICY],
        "default-src 'none'; sandbox"
    );
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
    assert!(r.body.starts_with("<svg") || r.body.starts_with("<?xml"));
    let expected = relink_core::qr::QrCode::encode(
        b"https://go.example.com/print",
        relink_core::qr::EcLevel::Medium,
    )
    .unwrap()
    .to_svg(&relink_core::qr::Render::default())
    .unwrap();
    assert_eq!(r.body, expected, "the short URL, on its domain");

    let r = get(
        &app,
        "/console/links/print/qr?domain=go.example.com&format=png&ec=H&download=1",
        Some(&cookie),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers[header::CONTENT_TYPE], "image/png");
    assert_eq!(
        r.headers[header::CONTENT_DISPOSITION],
        "attachment; filename=\"print.png\""
    );
    assert_eq!(&r.bytes[..8], b"\x89PNG\r\n\x1a\n");
    let high = relink_core::qr::QrCode::encode(
        b"https://go.example.com/print",
        relink_core::qr::EcLevel::High,
    )
    .unwrap()
    .to_png(&relink_core::qr::Render::default())
    .unwrap();
    assert_eq!(r.bytes, high);

    for (uri, status) in [
        (
            "/console/links/print/qr?domain=go.example.com&format=gif",
            400,
        ),
        ("/console/links/print/qr?domain=go.example.com&ec=Z", 400),
        ("/console/links/print/qr", 404),
    ] {
        let r = get(&app, uri, Some(&cookie)).await;
        assert_eq!(r.status.as_u16(), status, "{uri}");
    }
    // Signed out: to sign-in, coming back to the code.
    let r = get(&app, "/console/links/print/qr?format=png", None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(
        r.location(),
        "/console/signin?return_to=/console/links/print/qr%3Fformat%3Dpng"
    );
}

#[tokio::test]
async fn without_a_workspace_or_a_backend() {
    let (fake, app) = console(true, true);
    let cookie = session();
    fake.people
        .lock()
        .unwrap()
        .get_mut(TOKEN)
        .unwrap()
        .workspaces
        .clear();
    for uri in [
        "/console/links",
        "/console/links/new",
        "/console/links/a",
        "/console/links/a/rules",
        "/console/links/a/qr",
    ] {
        let r = get(&app, uri, Some(&cookie)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{uri}");
        assert!(
            r.body.contains("You do not belong to any workspace"),
            "{uri}"
        );
    }
    for uri in [
        "/console/links",
        "/console/links/a",
        "/console/links/a/rules",
    ] {
        let r = post(&app, uri, Some(&cookie), &format!("csrf={CSRF}")).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{uri}");
    }

    let (fake, app) = console(true, true);
    seed(&fake, 10, vec![stored("a", "https://example.com/")]);
    *fake.fail_links.lock().unwrap() = Some(BackendError::Unavailable);
    for uri in [
        "/console/links",
        "/console/links/new",
        "/console/links/a",
        "/console/links/a/rules",
        "/console/links/a/qr",
    ] {
        let r = get(&app, uri, Some(&cookie)).await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        assert_secure_page(&r);
    }
    let r = post(
        &app,
        "/console/links",
        Some(&cookie),
        &format!("csrf={CSRF}&destinations=https%3A%2F%2Fexample.com%2F"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    *fake.fail_links.lock().unwrap() = Some(BackendError::Busy { retry_after_s: 5 });
    let r = get(&app, "/console/links", Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.headers[header::RETRY_AFTER], "5");
}
