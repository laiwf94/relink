//! The audit log viewer on the in-memory backend: admins and owners read
//! the workspace's entries newest first, narrowed and a page at a time,
//! with each change and the chain's head; nobody else reads it.

mod common;

use axum::http::StatusCode;
use common::*;

const IN_TEAM: &str = "; relink_console_ws=11";

fn jar() -> String {
    format!("{}{IN_TEAM}", session())
}

/// The console, with ada at `role` in workspace 11, whose chain has five
/// entries, and workspace 12 with one of its own.
fn as_role(role: &str) -> (std::sync::Arc<Fake>, axum::Router) {
    let (fake, app) = console(false, true);
    fake.people
        .lock()
        .unwrap()
        .get_mut(TOKEN)
        .unwrap()
        .workspaces[1]
        .role = role.into();
    let mut first = entry(1, None, "system", "workspace.create", "workspace:11");
    first.after = None;
    let mut edit = entry(4, Some("ada"), "key:9", "link.update", "link:7");
    edit.before = Some("{\n    \"url\": \"https://a.example/?x=<1>\"\n}".into());
    fake.audit.lock().unwrap().insert(
        11,
        vec![
            first,
            entry(2, Some("lin"), "session:3", "member.role", "member:ada"),
            entry(3, None, "cli", "link.create", "link:7"),
            edit,
            entry(5, Some("lin"), "session:3", "webhook.create", "webhook:1"),
        ],
    );
    fake.audit.lock().unwrap().insert(
        12,
        vec![entry(1, Some("zed"), "session:8", "link.delete", "link:99")],
    );
    (fake, app)
}

#[tokio::test]
async fn admins_read_the_log_newest_first_with_each_change() {
    let (fake, app) = as_role("admin");
    let r = get(&app, "/console/audit", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_secure_page(&r);
    assert!(
        r.body
            .contains("href=\"/console/audit\" aria-current=\"page\"")
    );
    // The head of the whole chain, as audit-verify takes an anchor.
    assert!(
        r.body
            .contains(&format!("<code class=\"url\">11:5:{:064x}</code>", 5))
    );
    // A page of three, newest first, then the link to the rest.
    let at = |s: &str| r.body.find(s).unwrap_or_else(|| panic!("{s}"));
    assert!(at("<code>webhook.create</code>") < at("<code>link.update</code>"));
    assert!(at("<code>link.update</code>") < at("<code>link.create</code>"));
    assert!(!r.body.contains("member.role"));
    assert!(!r.body.contains("link:99"), "another workspace's entry");
    assert!(
        r.body
            .contains("<a href=\"/console/audit?before=3\">Older entries</a>")
    );
    // Who and how, in words; the change, escaped.
    assert!(
        r.body
            .contains("<td>lin<br><span class=\"hint\">signed in</span></td>")
    );
    assert!(
        r.body
            .contains("<td>ada<br><span class=\"hint\">with API key #9</span></td>")
    );
    assert!(
        r.body
            .contains("<td>an operator<br><span class=\"hint\">at the command line</span></td>")
    );
    assert!(
        r.body
            .contains("&#34;url&#34;: &#34;https://a.example/?x=&#60;1&#62;&#34;")
    );
    assert!(
        r.body
            .contains("<time datetime=\"2026-12-25T01:05:00Z\">2026-12-25 01:05:00</time>")
    );
    assert!(r.body.contains(&format!(
        "<code class=\"hint\" title=\"hash\">{}</code>",
        "0".repeat(12)
    )));

    let r = get(&app, "/console/audit?before=3", Some(&jar())).await;
    assert!(r.body.contains("<code>member.role</code>"));
    assert!(
        r.body
            .contains("<td>relink<br><span class=\"hint\">on its own</span></td>")
    );
    assert!(!r.body.contains("Older entries"));
    // The first entry has no change to show.
    assert_eq!(r.body.matches("<summary>").count(), 1);
    let q = fake.audit_queries.lock().unwrap().clone();
    assert_eq!(
        q[0],
        AuditQuery {
            limit: 50,
            ..AuditQuery::default()
        }
    );
    assert_eq!(q[1].before, Some(3));
}

#[tokio::test]
async fn the_log_is_narrowed_by_action_member_and_target() {
    let (fake, app) = as_role("owner");
    let r = get(&app, "/console/audit?action=link", Some(&jar())).await;
    assert!(
        r.body.contains("<code>link.update</code>") && r.body.contains("<code>link.create</code>")
    );
    assert!(!r.body.contains("<code>webhook.create</code>"));
    assert!(r.body.contains("value=\"link\""));
    assert!(r.body.contains("<a href=\"/console/audit\">Clear</a>"));
    let r = get(&app, "/console/audit?actor=lin&action=", Some(&jar())).await;
    assert!(
        r.body.contains("<code>webhook.create</code>")
            && r.body.contains("<code>member.role</code>")
    );
    assert!(!r.body.contains("<code>link.update</code>"));
    let r = get(
        &app,
        "/console/audit?target=link%3A7&action=link.create",
        Some(&jar()),
    )
    .await;
    assert!(r.body.contains("<code>link.create</code>"));
    assert!(!r.body.contains("<code>link.update</code>"));
    let r = get(&app, "/console/audit?actor=nobody", Some(&jar())).await;
    assert!(r.body.contains("No entries match this filter."));
    // A filter is kept on the next page's link.
    fake.audit.lock().unwrap().get_mut(&11).unwrap().extend([
        entry(6, Some("lin"), "session:3", "link.create", "link:8"),
        entry(7, Some("lin"), "session:3", "link.create", "link:9"),
        entry(8, Some("lin"), "session:3", "link.delete", "link:9"),
        entry(9, Some("ada"), "session:7", "link.create", "link:10"),
        entry(10, Some("lin"), "session:3", "link.delete", "link:8"),
    ]);
    let r = get(&app, "/console/audit?action=link&actor=lin", Some(&jar())).await;
    assert!(
        r.body.contains(
            "<a href=\"/console/audit?before=7&#38;action=link&#38;actor=lin\">Older entries</a>"
        ),
        "{}",
        r.body
    );
    // The origin's refusal of a filter, and the page's of a page number.
    let r = get(&app, "/console/audit?actor=a+b", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(
        r.body
            .contains("role=\"alert\">actor: &#34;a b&#34; is not a member name")
    );
    assert!(r.body.contains("value=\"a b\""));
    let r = get(&app, "/console/audit?before=zero", Some(&jar())).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("Older than: not an entry number"));
}

#[tokio::test]
async fn only_admins_and_owners_read_the_log() {
    for role in ["editor", "viewer"] {
        let (fake, app) = as_role(role);
        let r = get(&app, "/console/audit", Some(&jar())).await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(r.body.contains("Admins and owners read the audit log"));
        assert!(!r.body.contains("<table"));
        assert!(
            fake.audit_queries.lock().unwrap().is_empty(),
            "nothing asked"
        );
    }
    // In ada's own workspace she is the owner, and its log is empty.
    let (_, app) = as_role("viewer");
    let r = get(&app, "/console/audit", Some(&session())).await;
    assert!(r.body.contains("No entries."));
    assert!(!r.body.contains("anchor"));
    let r = get(&app, "/console/audit", None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/console/signin?return_to=/console/audit");
}
