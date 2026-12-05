//! Velocity limits and probation end to end: a new workspace's hourly link
//! limit is exact under concurrent creation and refused with Retry-After,
//! counted across the API and imports alike, while an established
//! workspace gets the ordinary limit; links created on probation answer
//! with the page that shows where they go, at the origin and in their KV
//! record, until the operator trusts the workspace; and a workspace can
//! change neither its probation nor its count.

mod common;
#[path = "common/kv.rs"]
mod kv;

use std::time::Duration;

use common::{Harness, admin_url, eventually, metric};
use kv::{FakeKv, TOKEN, fake_kv};
use relink_server::audit::Actor;
use relink_server::jobs::JobWorker;
use relink_server::model::Link;
use relink_server::store::{Db, scope_to_workspace};
use reqwest::Method;
use serde_json::{Value, json};

async fn workspace_of(store: &Db, owner: &str) -> i64 {
    store.personal_workspace(owner).await.unwrap()
}

/// Makes `ws` as old as `days`, as if it had been created then.
async fn age(store: &Db, ws: i64, days: i32) {
    sqlx::query(
        "UPDATE workspaces SET created_at = now() - make_interval(days => $2) WHERE id = $1",
    )
    .bind(ws)
    .bind(days)
    .execute(store.pool())
    .await
    .unwrap();
}

async fn post_link(h: &Harness, key: &str, url: &str) -> reqwest::Response {
    h.http
        .post(format!("{}/v1/links", h.base))
        .bearer_auth(key)
        .header("content-type", "application/json")
        .body(json!({ "url": url }).to_string())
        .send()
        .await
        .unwrap()
}

/// The refusal's code, message and Retry-After.
async fn refusal(resp: reqwest::Response) -> (String, String, u64) {
    assert_eq!(resp.status(), 429);
    let retry: u64 = resp.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let body: Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
    (
        body["error"]["code"].as_str().unwrap().to_owned(),
        body["error"]["message"].as_str().unwrap().to_owned(),
        retry,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hourly_limit_is_exact_stricter_on_probation_and_shared_with_imports() {
    let Some(admin) = admin_url() else { return };
    let mut h = Harness::start(
        &admin,
        &[
            ("RELINK_PROBATION_DAYS", "7"),
            ("RELINK_PROBATION_LINKS_PER_HOUR", "3"),
            ("RELINK_VELOCITY_LINKS_PER_HOUR", "6"),
            ("RELINK_JOBS_ENABLED", "false"),
        ],
    )
    .await;
    let alice = workspace_of(&h.store, "alice").await;
    let bob = workspace_of(&h.store, "bob").await;
    assert_eq!(
        post_link(&h, &h.alice, "https://example.com/0")
            .await
            .status(),
        201
    );

    // Ten requests race for the two links left in alice's hour.
    let mut tasks = Vec::new();
    for i in 0..10 {
        let http = h.http.clone();
        let url = format!("{}/v1/links", h.base);
        let key = h.alice.clone();
        tasks.push(tokio::spawn(async move {
            http.post(url)
                .bearer_auth(key)
                .header("content-type", "application/json")
                .body(json!({ "url": format!("https://example.com/r{i}") }).to_string())
                .send()
                .await
                .unwrap()
        }));
    }
    let (mut created, mut refused) = (0, 0);
    for t in tasks {
        let resp = t.await.unwrap();
        if resp.status() == 201 {
            created += 1;
            continue;
        }
        let (code, message, retry) = refusal(resp).await;
        assert_eq!(code, "velocity_exceeded");
        assert!(message.contains("3 links in the last hour"), "{message}");
        assert!(message.contains("while it is new"), "{message}");
        // The oldest counted minute began a minute or two ago at most,
        // depending on where the test fell between minutes.
        assert!((3480..=3600).contains(&retry), "{retry}");
        refused += 1;
    }
    assert_eq!((created, refused), (2, 8));
    let counted: i64 =
        sqlx::query_scalar("SELECT sum(links)::bigint FROM link_velocity WHERE workspace_id = $1")
            .bind(alice)
            .fetch_one(h.store.pool())
            .await
            .unwrap();
    assert_eq!(counted, 3);
    let m = h.metrics().await;
    assert_eq!(metric(&m, "relink_velocity_exceeded_total"), 8.0);
    assert_eq!(metric(&m, "relink_velocity_exceeded_probation_total"), 8.0);

    // Another workspace has its own hour. A minute that has left the hour
    // is not counted, and goes when the workspace's next minute begins.
    sqlx::query(
        "INSERT INTO link_velocity (workspace_id, minute, links)
         VALUES ($1, date_trunc('minute', now() - interval '61 minutes'), 50)",
    )
    .bind(bob)
    .execute(h.store.pool())
    .await
    .unwrap();
    assert_eq!(
        post_link(&h, &h.bob, "https://example.com/b")
            .await
            .status(),
        201
    );
    let minutes: Vec<i32> = sqlx::query_scalar(
        "SELECT links FROM link_velocity WHERE workspace_id = $1 ORDER BY minute",
    )
    .bind(bob)
    .fetch_all(h.store.pool())
    .await
    .unwrap();
    assert_eq!(minutes, [1]);

    // Trusted, alice gets the ordinary limit: three more this hour.
    let t = h
        .store
        .trust_workspace(alice, &Actor::cli())
        .await
        .unwrap()
        .unwrap();
    assert!(t.newly);
    for i in 0..3 {
        let resp = post_link(&h, &h.alice, &format!("https://example.com/t{i}")).await;
        assert_eq!(resp.status(), 201);
    }
    let (_, message, _) = refusal(post_link(&h, &h.alice, "https://example.com/x").await).await;
    assert!(message.contains("6 links in the last hour"), "{message}");
    assert!(!message.contains("new"), "{message}");
    assert_eq!(
        metric(
            &h.metrics().await,
            "relink_velocity_exceeded_probation_total"
        ),
        8.0
    );

    // Bob, established long ago, may create six an hour; an import's rows
    // are counted with the API's and refused one by one past the limit.
    age(&h.store, bob, 30).await;
    let ndjson: String = (0..7)
        .map(|i| {
            format!(
                "{}\n",
                json!({ "url": format!("https://example.com/i{i}") })
            )
        })
        .collect();
    let resp = h
        .http
        .post(format!("{}/v1/jobs/import", h.base))
        .bearer_auth(&h.bob)
        .header("content-type", "application/x-ndjson")
        .body(ndjson)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let queued: Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
    let worker = JobWorker::new(h.app().clone());
    while worker.round().await {}
    let (_, done) = h
        .api(
            Method::GET,
            &format!("/v1/jobs/{}", queued["id"]),
            &h.bob,
            None,
        )
        .await;
    // One by the API, five by the import, two refused.
    assert_eq!(done["succeeded"], 5, "{done}");
    let codes: Vec<&str> = done["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["code"].as_str().unwrap())
        .collect();
    assert_eq!(codes, ["velocity_exceeded"; 2], "{done}");
    assert_eq!(done["errors"][0]["row"], 6);
    h.shutdown().await;
}

fn record(kv: &FakeKv, code: &str) -> Option<String> {
    kv.values
        .lock()
        .unwrap()
        .get(&format!("link:{code}"))
        .cloned()
}

#[tokio::test]
async fn probation_shows_the_destination_until_the_workspace_is_trusted() {
    let Some(admin) = admin_url() else { return };
    let (addr, kv) = fake_kv().await;
    let base = format!("http://{addr}/client/v4");
    let mut h = Harness::start(
        &admin,
        &[
            ("RELINK_PROBATION_DAYS", "7"),
            ("RELINK_KV_ACCOUNT_ID", "acct1"),
            ("RELINK_KV_NAMESPACE_ID", "ns1"),
            ("RELINK_KV_API_TOKEN", TOKEN),
            ("RELINK_KV_API_BASE", &base),
            ("RELINK_KV_POLL_MS", "50"),
        ],
    )
    .await;
    let alice = workspace_of(&h.store, "alice").await;
    let bob = workspace_of(&h.store, "bob").await;
    age(&h.store, bob, 8).await;

    let link = h
        .create(json!({"url": "https://example.com/pay?a=1&b=2", "alias": "fresh"}))
        .await;
    let until = link["probation_until"].as_str().expect("on probation");
    let until = chrono::DateTime::parse_from_rfc3339(until).unwrap();
    let days = (until.with_timezone(&chrono::Utc) - chrono::Utc::now()).num_hours();
    assert!((167..=168).contains(&days), "{days} hours");

    // The visit gets the page, not the redirect, and is counted.
    let before = h.metrics().await;
    let resp = h.visit("fresh", &[]).await;
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get("location").is_none());
    assert_eq!(resp.headers()["cache-control"], "no-store");
    assert_eq!(resp.headers()["referrer-policy"], "no-referrer");
    let page = resp.text().await.unwrap();
    assert!(
        page.contains("<strong class=\"dest\">example.com</strong>"),
        "{page}"
    );
    assert!(
        page.contains("href=\"https://example.com/pay?a=1&amp;b=2\""),
        "{page}"
    );
    let after = h.metrics().await;
    let outcome = "relink_redirects_total{outcome=\"probation\"}";
    assert_eq!(metric(&after, outcome), metric(&before, outcome) + 1.0);

    // The edge gets the same instant.
    assert!(
        eventually(Duration::from_secs(5), || async {
            record(&kv, "fresh").is_some_and(|r| r.contains("probation_until_ms"))
        })
        .await,
        "the record must carry probation"
    );
    let published: Link = serde_json::from_str(&record(&kv, "fresh").unwrap()).unwrap();
    assert_eq!(published.probation_until_ms, Some(until.timestamp_millis()));

    // The owner changes the link; probation stays.
    let (status, changed) = h
        .api(
            Method::PATCH,
            "/v1/links/fresh",
            &h.alice,
            Some(json!({"url": "https://example.com/other"})),
        )
        .await;
    assert_eq!(status, 200, "{changed}");
    assert_eq!(changed["probation_until"], link["probation_until"]);
    assert_eq!(h.visit("fresh", &[]).await.status(), 200);

    // Not even a bug in the API could lift it from a tenant transaction.
    let mut tx = h.store.pool().begin().await.unwrap();
    scope_to_workspace(&mut tx, alice).await.unwrap();
    let err = sqlx::query("UPDATE links SET probation_until = NULL WHERE code = 'fresh'")
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("cannot change its probation"),
        "{err}"
    );
    drop(tx);

    // A workspace older than the probation is not on it.
    let (status, old) = h
        .api(
            Method::POST,
            "/v1/links",
            &h.bob,
            Some(json!({"url": "https://example.com/", "alias": "settled"})),
        )
        .await;
    assert_eq!(status, 201, "{old}");
    assert_eq!(old["probation_until"], Value::Null);
    assert_eq!(h.visit("settled", &[]).await.status(), 302);

    // Trusted: the link redirects, everywhere, and so do new ones.
    let t = h
        .store
        .trust_workspace(alice, &Actor::cli())
        .await
        .unwrap()
        .unwrap();
    assert!(t.newly);
    assert_eq!(t.links, 1);
    assert!(
        eventually(Duration::from_secs(5), || async {
            h.visit("fresh", &[]).await.status() == 302
        })
        .await,
        "every instance hears about the change"
    );
    assert!(
        eventually(Duration::from_secs(5), || async {
            record(&kv, "fresh").is_some_and(|r| !r.contains("probation"))
        })
        .await,
        "the record is published again without probation"
    );
    let later = h.create(json!({"url": "https://example.com/"})).await;
    assert_eq!(later["probation_until"], Value::Null);
    let again = h
        .store
        .trust_workspace(alice, &Actor::cli())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((again.newly, again.links), (false, 0));
    assert_eq!(again.trusted_at, t.trusted_at);
    let actions: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit_log WHERE workspace_id = $1 AND target = $2")
            .bind(alice)
            .bind(format!("workspace:{alice}"))
            .fetch_all(h.store.pool())
            .await
            .unwrap();
    assert_eq!(
        actions.iter().filter(|a| *a == "workspace.trust").count(),
        1,
        "{actions:?}"
    );
    assert!(
        h.store
            .trust_workspace(999_999, &Actor::cli())
            .await
            .unwrap()
            .is_none()
    );
    h.shutdown().await;
}

#[tokio::test]
async fn without_settings_nothing_is_counted_or_held() {
    let Some(admin) = admin_url() else { return };
    let mut h = Harness::start(&admin, &[]).await;
    for i in 0..3 {
        let link = h
            .create(json!({"url": format!("https://example.com/{i}")}))
            .await;
        assert_eq!(link["probation_until"], Value::Null);
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM link_velocity")
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    assert_eq!(rows, 0);
    h.shutdown().await;
}
