//! The console over the in-memory backend of its page tests, seeded with a
//! workspace holding every kind of record, for the browser tests in
//! `browser/` and for looking at the pages by hand. Development only:
//! there is no sign-in provider, and the session is the fixed cookie
//! `relink_session=rls_good`.
//!
//! ```console
//! $ cargo run -p relink-console --example console_demo -- 127.0.0.1:4180
//! ```

#[path = "../tests/common/mod.rs"]
mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use common::*;
use relink_console::JobRowError;

/// Ada's personal workspace, where she is the owner.
const OWN: i64 = 10;
/// The team workspace, where she is an editor.
const TEAM: i64 = 11;

fn main() {
    let addr: SocketAddr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:4180".into())
        .parse()
        .expect("the first argument is the address to listen on, such as 127.0.0.1:4180");
    let app = app();
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a Tokio runtime")
        .block_on(async move {
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .unwrap_or_else(|e| panic!("cannot listen on {addr}: {e}"));
            println!("console on http://{addr}/console/ (cookie relink_session={TOKEN})");
            axum::serve(listener, app).await.expect("the server");
        });
}

/// The console mounted as the origin mounts it, over a seeded backend.
fn app() -> Router {
    let fake = Arc::new(Fake::default());
    seed(&fake);
    let console = router(
        fake,
        ConsoleConfig {
            // Plain HTTP on the loopback interface.
            secure_cookies: false,
            sign_in_enabled: true,
        },
    );
    Router::new().nest_service("/console", console)
}

fn seed(fake: &Fake) {
    fake.people.lock().unwrap().insert(TOKEN.into(), ada());
    // A program waiting at /console/device?code=BCDF-GHJK.
    fake.device.lock().unwrap().insert(
        "BCDFGHJK".into(),
        DeviceRequest {
            user_code: "BCDF-GHJK".into(),
            client_name: "relink-cli".into(),
            scopes: vec!["links:read".into(), "links:write".into()],
            expires_at: "2026-12-29T09:15:00Z".into(),
        },
    );

    let mut links = Vec::new();
    for (code, url, tags, folder) in [
        (
            "launch",
            "https://example.com/launch",
            &["campaign", "q1"][..],
            Some("marketing"),
        ),
        ("docs", "https://docs.example.com/", &[][..], None),
        (
            "pricing",
            "https://example.com/pricing",
            &["campaign"][..],
            Some("marketing"),
        ),
        (
            "careers",
            "https://example.com/jobs",
            &[][..],
            Some("people"),
        ),
        ("status", "https://status.example.com/", &["ops"][..], None),
    ] {
        let mut l = stored(code, url);
        l.tags = tags.iter().map(|t| t.to_string()).collect();
        l.folder = folder.map(str::to_owned);
        links.push(l);
    }
    let mut split = stored("split", "https://a.example.com/");
    split.destinations.push(Destination {
        url: "https://b.example.com/".into(),
        weight: 3,
    });
    split.max_clicks = Some(1000);
    split.expires_at = Some("2027-06-30T00:00:00Z".into());
    links.push(split);
    let mut branded = stored("hello", "https://example.org/hello");
    branded.domain = Some("go.example.org".into());
    branded.short_url = "https://go.example.org/hello".into();
    links.push(branded);
    fake.links.lock().unwrap().insert(OWN, links);
    fake.links
        .lock()
        .unwrap()
        .insert(TEAM, vec![stored("engine", "https://example.com/engine")]);
    fake.domains
        .lock()
        .unwrap()
        .insert(OWN, vec!["go.example.org".into()]);

    fake.members.lock().unwrap().insert(
        OWN,
        [
            ("ada", "owner"),
            ("bo", "admin"),
            ("cy", "editor"),
            ("vi", "viewer"),
        ]
        .iter()
        .map(|(m, r)| (m.to_string(), r.to_string()))
        .collect(),
    );
    fake.members.lock().unwrap().insert(TEAM, team());

    fake.keys.lock().unwrap().insert(
        OWN,
        vec![key(1, "ada", Some("owner")), key(2, "cy", Some("editor"))],
    );

    let mut verified = custom_domain("go.example.org", "ada");
    verified.verified_at = Some("2026-12-23T09:05:00Z".into());
    verified.checked_at = Some("2026-12-23T09:05:00Z".into());
    verified.certificate = Some(Certificate {
        status: "issued".into(),
        not_after: Some("2027-03-23T09:06:00Z".into()),
        renew_at: Some("2027-02-21T09:06:00Z".into()),
        error: None,
        next_attempt_at: None,
    });
    let mut pending = custom_domain("links.example.net", "bo");
    pending.checked_at = Some("2026-12-24T10:00:00Z".into());
    pending.check_error = Some("no TXT record at _relink-challenge.links.example.net".into());
    fake.custom
        .lock()
        .unwrap()
        .insert(OWN, vec![verified, pending]);

    let mut audit = Vec::new();
    for (seq, (actor, via, action, target)) in [
        (Some("ada"), "session", "link.create", "launch"),
        (Some("ada"), "key", "link.update", "launch"),
        (Some("bo"), "session", "domain.create", "links.example.net"),
        (None, "operator", "link.takedown", "spam"),
        (Some("ada"), "session", "member.role", "cy"),
    ]
    .into_iter()
    .enumerate()
    {
        audit.push(entry(seq as i64 + 1, actor, via, action, target));
    }
    fake.audit.lock().unwrap().insert(OWN, audit);

    let mut done = job(1, "export", "succeeded", 7, 7);
    done.created_by = "ada".into();
    let mut failed = job(2, "import", "failed", 4, 4);
    failed.succeeded = 2;
    failed.failed = 2;
    failed.error = Some("2 rows failed".into());
    failed.errors = vec![
        JobRowError {
            row: 2,
            code: "invalid_url".into(),
            message: "destinations[0].url: must be an https URL".into(),
        },
        JobRowError {
            row: 4,
            code: "code_taken".into(),
            message: "the code docs is taken".into(),
        },
    ];
    let running = job(3, "import", "running", 500, 120);
    fake.jobs
        .lock()
        .unwrap()
        .insert(OWN, vec![done, failed, running]);
    fake.files
        .lock()
        .unwrap()
        .insert(1, b"code,url\nlaunch,https://example.com/launch\n".to_vec());

    let hook = |id: i64, url: &str, events: &[&str], enabled: bool| Webhook {
        id,
        url: url.into(),
        events: events.iter().map(|e| e.to_string()).collect(),
        description: format!("Endpoint {id}"),
        enabled,
        created_by: "ada".into(),
        created_at: "2026-12-24T08:00:00Z".into(),
        updated_at: "2026-12-24T08:00:00Z".into(),
    };
    fake.webhooks.lock().unwrap().insert(
        OWN,
        vec![
            (
                hook(
                    1,
                    "https://hooks.example.com/relink",
                    &["link.created", "link.updated"],
                    true,
                ),
                "whsec_demo_one".into(),
            ),
            (
                hook(2, "https://ops.example.com/in", &["link.deleted"], false),
                "whsec_demo_two".into(),
            ),
        ],
    );
    fake.deliveries.lock().unwrap().insert(
        1,
        vec![
            delivery(1, "delivered", 1),
            delivery(2, "failed", 3),
            delivery(3, "pending", 1),
        ],
    );
    *fake.next_id.lock().unwrap() = 100;
}
