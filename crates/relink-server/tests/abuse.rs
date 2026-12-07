//! Abuse reports end to end: proof-of-work challenges, reports gathered
//! into moderation cases, the moderation API, takedowns reaching visitors,
//! the link's owner and the edge's KV record as a tombstone, takedowns
//! lifted, cases dismissed, a reported link on a blocklist taken down
//! automatically, and a workspace unable to lift its own takedown.

mod common;
#[path = "common/kv.rs"]
mod kv;

use std::time::Duration;

use common::{Harness, admin_url, eventually, metric};
use kv::{FakeKv, TOKEN, fake_kv};
use relink_server::abuse::solve;
use relink_server::model::Link;
use relink_server::reputation::expression_hash;
use reqwest::Method;
use serde_json::{Value, json};

const MODERATION: &str = "moderation-token-for-tests-0123456789";
/// Enough work to be real, little enough for a test.
const BITS: &str = "8";

async fn start(extra: &[(&str, &str)]) -> Option<(Harness, std::sync::Arc<FakeKv>)> {
    let admin = admin_url()?;
    let (addr, kv) = fake_kv().await;
    let base = format!("http://{addr}/client/v4");
    let mut vars = vec![
        ("RELINK_MODERATION_TOKEN", MODERATION),
        ("RELINK_ABUSE_POW_BITS", BITS),
        ("RELINK_CLIENT_IP_HEADER", "x-forwarded-for"),
        ("RELINK_KV_ACCOUNT_ID", "acct1"),
        ("RELINK_KV_NAMESPACE_ID", "ns1"),
        ("RELINK_KV_API_TOKEN", TOKEN),
        ("RELINK_KV_API_BASE", &base),
        ("RELINK_KV_POLL_MS", "50"),
        ("RELINK_REPUTATION_FETCH", "false"),
        ("RELINK_REPUTATION_POLL_MS", "50"),
    ];
    vars.extend_from_slice(extra);
    Some((Harness::start(&admin, &vars).await, kv))
}

async fn challenge(h: &Harness) -> (String, u8) {
    let resp = h
        .http
        .get(format!("{}/v1/abuse/challenge", h.base))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let c: Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
    (
        c["challenge"].as_str().unwrap().to_owned(),
        c["bits"].as_u64().unwrap() as u8,
    )
}

/// Posts a report from `from` (the address the trusted proxy names).
async fn post_report(h: &Harness, from: &str, body: Value) -> (u16, Value) {
    let resp = h
        .http
        .post(format!("{}/v1/abuse/reports", h.base))
        .header("content-type", "application/json")
        .header("x-forwarded-for", from)
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    (
        status,
        serde_json::from_str(&resp.text().await.unwrap()).unwrap_or(Value::Null),
    )
}

/// A solved report on `url` from `from`.
async fn report(h: &Harness, from: &str, url: &str, category: &str, extra: Value) -> (u16, Value) {
    let (token, bits) = challenge(h).await;
    let nonce = solve(&token, bits);
    let mut body = json!({"url": url, "category": category, "challenge": token, "nonce": nonce});
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    post_report(h, from, body).await
}

async fn moderate(h: &Harness, method: Method, path: &str, body: Option<Value>) -> (u16, Value) {
    h.api(method, path, MODERATION, body).await
}

fn record(kv: &FakeKv, code: &str) -> Option<String> {
    kv.values
        .lock()
        .unwrap()
        .get(&format!("link:{code}"))
        .cloned()
}

async fn audit_actions(h: &Harness, link_id: i64) -> Vec<String> {
    sqlx::query_scalar("SELECT action FROM audit_log WHERE target = $1 ORDER BY seq")
        .bind(format!("link:{link_id}"))
        .fetch_all(h.store.pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn a_report_leads_to_a_takedown_that_reaches_visitors_owners_and_the_edge() {
    let Some((mut h, kv)) = start(&[]).await else {
        return;
    };
    let link = h
        .create(json!({"url": "https://example.com/landing", "alias": "reported"}))
        .await;
    let short = link["short_url"].as_str().unwrap().to_owned();
    assert_eq!(link["takedown"], Value::Null);
    assert!(
        eventually(Duration::from_secs(5), || async {
            record(&kv, "reported").is_some()
        })
        .await
    );

    // Challenges: unsolved, forged and reused ones are refused.
    let (token, bits) = challenge(&h).await;
    assert_eq!(bits, 8);
    let lazy = (0u64..)
        .map(|n| n.to_string())
        .find(|n| relink_server::abuse::work(&token, n) < 8)
        .unwrap();
    let body = |nonce: &str| json!({"url": short, "category": "phishing", "challenge": token, "nonce": nonce});
    let (status, err) = post_report(&h, "198.51.100.1", body(&lazy)).await;
    assert_eq!(status, 403, "{err}");
    assert_eq!(err["error"]["code"], "challenge_failed");
    let mut forged = token.clone();
    forged.replace_range(20..21, if &token[20..21] == "A" { "B" } else { "A" });
    let (status, _) = post_report(
        &h,
        "198.51.100.1",
        json!({"url": short, "category": "phishing", "challenge": forged, "nonce": "1"}),
    )
    .await;
    assert_eq!(status, 403);
    let solved = solve(&token, bits);
    let (status, ok) = post_report(
        &h,
        "198.51.100.1",
        json!({"url": short, "category": "phishing", "challenge": token, "nonce": solved,
               "comment": "asks for my bank password", "contact": "reader@example.org"}),
    )
    .await;
    assert_eq!((status, &ok), (202, &json!({"status": "received"})));
    let (status, err) = post_report(&h, "198.51.100.9", body(&solved)).await;
    assert_eq!(status, 403, "a challenge is spent by its first report");
    assert!(
        err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("already used")
    );
    // Malformed reports and URLs that are not links here.
    for (url, want) in [
        ("http://localhost:8080/nosuchcode", 404),
        ("https://elsewhere.example.org/reported", 404),
        ("http://localhost:8080/", 404),
        ("ftp://localhost/reported", 400),
    ] {
        let (status, err) = report(&h, "198.51.100.1", url, "spam", json!({})).await;
        assert_eq!(status, want, "{url}: {err}");
    }
    let (status, _) = report(
        &h,
        "198.51.100.1",
        &short,
        "spam",
        json!({"comment": "x".repeat(2001)}),
    )
    .await;
    assert_eq!(status, 400);
    let (status, _) = report(&h, "198.51.100.1", &short, "rude", json!({})).await;
    assert_eq!(status, 400, "categories are a fixed list");

    // More reporters, without the scheme; one of them twice.
    let bare = short.trim_start_matches("http://");
    assert_eq!(
        report(&h, "198.51.100.2", bare, "spam", json!({})).await.0,
        202
    );
    assert_eq!(
        report(&h, "198.51.100.2", &short, "phishing", json!({}))
            .await
            .0,
        202
    );

    // The moderation API needs its token.
    for key in ["", "not-the-token", h.alice.as_str()] {
        let (status, _) = h.api(Method::GET, "/v1/moderation/cases", key, None).await;
        assert_eq!(status, 401, "{key}");
    }
    let (status, list) = moderate(&h, Method::GET, "/v1/moderation/cases", None).await;
    assert_eq!(status, 200, "{list}");
    let cases = list["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 1, "reports on one link gather in one case");
    let case = &cases[0];
    let id = case["id"].as_i64().unwrap();
    assert_eq!(case["status"], "open");
    assert_eq!(case["reporters"], 2);
    assert_eq!(
        case["reports"],
        json!({"phishing": 2, "malware": 0, "spam": 1, "other": 0})
    );
    assert_eq!(case["link"]["code"], "reported");
    assert_eq!(case["link"]["short_url"], short);
    assert_eq!(case["link"]["urls"], json!(["https://example.com/landing"]));
    assert_eq!(list["next_cursor"], Value::Null);
    let (_, detail) = moderate(&h, Method::GET, &format!("/v1/moderation/cases/{id}"), None).await;
    let reports = detail["recent_reports"].as_array().unwrap();
    assert_eq!(reports.len(), 3);
    let first = reports.last().unwrap();
    assert_eq!(first["comment"], "asks for my bank password");
    assert_eq!(first["contact"], "reader@example.org");
    assert_eq!(first["url"], short);
    let stored: Vec<Vec<u8>> = sqlx::query_scalar("SELECT reporter FROM abuse_reports")
        .fetch_all(h.store.pool())
        .await
        .unwrap();
    assert!(
        stored
            .iter()
            .all(|r| r.len() == 16 && !r.windows(4).any(|w| w == [198, 51, 100, 1])),
        "addresses are kept only as keyed hashes"
    );

    // Bad decisions change nothing.
    let path = |d: &str| format!("/v1/moderation/cases/{id}/{d}");
    for (decision, body, want) in [
        ("takedown", json!({"moderator": "ana"}), 400),
        (
            "takedown",
            json!({"reason": "phishing", "moderator": ""}),
            400,
        ),
        (
            "takedown",
            json!({"reason": "phishing", "moderator": "blocklist:x"}),
            400,
        ),
        (
            "dismiss",
            json!({"reason": "spam", "moderator": "ana"}),
            400,
        ),
        ("restore", json!({"moderator": "ana"}), 409),
    ] {
        let (status, err) = moderate(&h, Method::POST, &path(decision), Some(body)).await;
        assert_eq!(status, want, "{decision}: {err}");
    }
    let (status, _) = moderate(
        &h,
        Method::POST,
        "/v1/moderation/cases/999999/takedown",
        Some(json!({"reason": "spam", "moderator": "ana"})),
    )
    .await;
    assert_eq!(status, 404);
    let before = h.metrics().await;

    // The takedown.
    let (status, decided) = moderate(
        &h,
        Method::POST,
        &path("takedown"),
        Some(json!({"reason": "phishing", "moderator": "ana", "note": "credential form"})),
    )
    .await;
    assert_eq!(status, 200, "{decided}");
    assert_eq!(decided["status"], "taken_down");
    assert_eq!(decided["decided_by"], "ana");
    assert_eq!(decided["reason"], "phishing");
    assert_eq!(decided["note"], "credential form");
    assert_eq!(decided["link"]["takedown"]["reason"], "phishing");
    let (status, _) = moderate(
        &h,
        Method::POST,
        &path("takedown"),
        Some(json!({"reason": "phishing", "moderator": "ana"})),
    )
    .await;
    assert_eq!(status, 409, "a case is decided once");

    // Visitors get the warning page, from every instance's cache.
    let warned = |resp: reqwest::Response| async move {
        let status = resp.status().as_u16();
        let csp = resp
            .headers()
            .get("content-security-policy")
            .map(|v| v.to_str().unwrap().to_owned());
        let body = resp.text().await.unwrap();
        (status, csp.is_some(), body)
    };
    assert!(
        eventually(Duration::from_secs(5), || async {
            h.visit("reported", &[]).await.status() == 410
        })
        .await,
        "the takedown must reach the redirect cache"
    );
    let (status, csp, page) = warned(h.visit("reported", &[]).await).await;
    assert_eq!(status, 410);
    assert!(csp);
    assert!(page.contains("this link has been disabled"), "{page}");
    assert!(page.contains("phishing"));
    assert!(
        !page.contains("example.com/landing"),
        "the destination is not shown"
    );
    let (status, _, preview) = warned(h.visit("reported+", &[]).await).await;
    assert_eq!(status, 410, "previews are warned too");
    assert!(!preview.contains("example.com/landing"));
    let after = h.metrics().await;
    assert!(
        metric(&after, "relink_redirects_total{outcome=\"taken_down\"}")
            >= metric(&before, "relink_redirects_total{outcome=\"taken_down\"}") + 2.0
    );
    assert_eq!(metric(&after, "relink_takedowns_total"), 1.0);
    assert_eq!(metric(&after, "relink_abuse_reports_total"), 3.0);
    assert!(metric(&after, "relink_abuse_reports_refused_total") >= 3.0);

    // The edge gets a tombstone: no destination, disabled, the reason.
    assert!(
        eventually(Duration::from_secs(5), || async {
            record(&kv, "reported").is_some_and(|r| r.contains("takedown"))
        })
        .await,
        "the tombstone must be published"
    );
    let raw = record(&kv, "reported").unwrap();
    assert!(!raw.contains("example.com"), "{raw}");
    let tomb: Link = serde_json::from_str(&raw).unwrap();
    assert!(!tomb.enabled && tomb.destinations.is_empty());
    assert_eq!(
        tomb.takedown.map(|t| t.reason),
        Some(relink_server::model::AbuseCategory::Phishing)
    );

    // The owner sees it, cannot lift it, and it is in their audit log.
    let (_, got) = h
        .api(Method::GET, "/v1/links/reported", &h.alice, None)
        .await;
    assert_eq!(got["takedown"]["reason"], "phishing");
    assert!(got["takedown"]["at"].is_string());
    let (status, _) = h
        .api(
            Method::PATCH,
            "/v1/links/reported",
            &h.alice,
            Some(json!({"enabled": true, "url": "https://example.com/other"})),
        )
        .await;
    assert_eq!(status, 200);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(h.visit("reported", &[]).await.status(), 410);
    let link_id: i64 = sqlx::query_scalar("SELECT id FROM links WHERE code = 'reported'")
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    let workspace: i64 = sqlx::query_scalar("SELECT workspace_id FROM links WHERE id = $1")
        .bind(link_id)
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    let mut tx = h.store.pool().begin().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET LOCAL ROLE relink_tenant; SET LOCAL relink.workspace_id = '{workspace}'"
    )))
    .execute(&mut *tx)
    .await
    .unwrap();
    let refused =
        sqlx::query("UPDATE links SET takedown_reason = NULL, takedown_at = NULL WHERE id = $1")
            .bind(link_id)
            .execute(&mut *tx)
            .await
            .unwrap_err();
    assert!(
        refused.to_string().contains("cannot change a takedown"),
        "{refused}"
    );
    drop(tx);
    assert!(
        audit_actions(&h, link_id)
            .await
            .contains(&"link.takedown".to_owned())
    );

    // A report on a link that is down joins its takedown's case.
    assert_eq!(
        report(&h, "198.51.100.3", &short, "malware", json!({}))
            .await
            .0,
        202
    );
    let (_, open) = moderate(&h, Method::GET, "/v1/moderation/cases", None).await;
    assert_eq!(open["cases"], json!([]));
    let (_, down) = moderate(&h, Method::GET, &format!("/v1/moderation/cases/{id}"), None).await;
    assert_eq!(down["reporters"], 3);
    assert_eq!(down["reports"]["malware"], 1);

    // Lifting it.
    let (status, restored) = moderate(
        &h,
        Method::POST,
        &path("restore"),
        Some(json!({"moderator": "ben", "note": "owner fixed it"})),
    )
    .await;
    assert_eq!(status, 200, "{restored}");
    assert_eq!(restored["status"], "restored");
    assert_eq!(
        restored["reason"], "phishing",
        "the takedown's reason stays on record"
    );
    assert_eq!(restored["link"]["takedown"], Value::Null);
    assert!(
        eventually(Duration::from_secs(5), || async {
            h.visit("reported", &[]).await.status() == 302
        })
        .await
    );
    assert_eq!(
        h.visit("reported", &[]).await.headers()["location"],
        "https://example.com/other"
    );
    assert!(
        eventually(Duration::from_secs(5), || async {
            record(&kv, "reported").is_some_and(|r| r.contains("example.com/other"))
        })
        .await,
        "the link replaces its tombstone at the edge"
    );
    assert!(
        audit_actions(&h, link_id)
            .await
            .contains(&"link.restore".to_owned())
    );
    assert_eq!(
        metric(&h.metrics().await, "relink_takedowns_lifted_total"),
        1.0
    );
    h.shutdown().await;
}

#[tokio::test]
async fn cases_are_dismissed_paged_and_links_taken_down_without_a_report() {
    let Some((mut h, _kv)) = start(&[]).await else {
        return;
    };
    let mut shorts = Vec::new();
    for i in 0..3 {
        let l = h
            .create(
                json!({"url": format!("https://example.com/{i}"), "alias": format!("page-{i}")}),
            )
            .await;
        let short = l["short_url"].as_str().unwrap().to_owned();
        assert_eq!(
            report(&h, "203.0.113.1", &short, "spam", json!({})).await.0,
            202
        );
        shorts.push(short);
    }
    // Pages of the queue.
    let (_, page) = moderate(&h, Method::GET, "/v1/moderation/cases?limit=2", None).await;
    assert_eq!(page["cases"].as_array().unwrap().len(), 2);
    let cursor = page["next_cursor"].as_str().unwrap().to_owned();
    let (_, rest) = moderate(
        &h,
        Method::GET,
        &format!("/v1/moderation/cases?limit=2&cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!(rest["cases"].as_array().unwrap().len(), 1);
    assert_eq!(rest["cases"][0]["link"]["code"], "page-2");
    assert_eq!(rest["next_cursor"], Value::Null);
    for bad in [
        "?status=closed",
        "?limit=0",
        "?limit=101",
        "?cursor=zz",
        "?order=new",
    ] {
        let (status, _) =
            moderate(&h, Method::GET, &format!("/v1/moderation/cases{bad}"), None).await;
        assert_eq!(status, 400, "{bad}");
    }
    let (status, _) = moderate(&h, Method::GET, "/v1/moderation/cases/424242", None).await;
    assert_eq!(status, 404);

    // A dismissed case keeps the link up; a new report opens a new case.
    let first = page["cases"][0]["id"].as_i64().unwrap();
    let (status, dismissed) = moderate(
        &h,
        Method::POST,
        &format!("/v1/moderation/cases/{first}/dismiss"),
        Some(json!({"moderator": "ana"})),
    )
    .await;
    assert_eq!(status, 200, "{dismissed}");
    assert_eq!(dismissed["status"], "dismissed");
    assert_eq!(dismissed["reason"], Value::Null);
    assert_eq!(h.visit("page-0", &[]).await.status(), 302);
    assert_eq!(
        report(&h, "203.0.113.2", &shorts[0], "other", json!({}))
            .await
            .0,
        202
    );
    let (_, open) = moderate(&h, Method::GET, "/v1/moderation/cases", None).await;
    let open = open["cases"].as_array().unwrap();
    assert_eq!(open.len(), 3);
    let reopened = open.iter().find(|c| c["link"]["code"] == "page-0").unwrap();
    assert_ne!(reopened["id"].as_i64().unwrap(), first);
    assert_eq!(reopened["reporters"], 1);
    let (_, dismissed_list) = moderate(
        &h,
        Method::GET,
        "/v1/moderation/cases?status=dismissed",
        None,
    )
    .await;
    assert_eq!(dismissed_list["cases"][0]["id"].as_i64().unwrap(), first);

    // A moderator takes down a link nobody reported, and its open case is
    // used when it has one.
    let found = h
        .create(json!({"url": "https://example.com/found", "alias": "found"}))
        .await;
    let (status, case) = moderate(
        &h,
        Method::POST,
        "/v1/moderation/takedowns",
        Some(json!({"url": found["short_url"], "reason": "malware", "moderator": "ana"})),
    )
    .await;
    assert_eq!(status, 200, "{case}");
    assert_eq!(case["status"], "taken_down");
    assert_eq!(case["reporters"], 0);
    assert!(
        eventually(Duration::from_secs(5), || async {
            h.visit("found", &[]).await.status() == 410
        })
        .await
    );
    let (status, _) = moderate(
        &h,
        Method::POST,
        "/v1/moderation/takedowns",
        Some(json!({"url": found["short_url"], "reason": "malware", "moderator": "ana"})),
    )
    .await;
    assert_eq!(status, 409, "already down");
    let (status, case) = moderate(
        &h,
        Method::POST,
        "/v1/moderation/takedowns",
        Some(json!({"url": shorts[1], "reason": "spam", "moderator": "ana"})),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(case["reporters"], 1, "the link's open case was used");
    let (status, _) = moderate(
        &h,
        Method::POST,
        "/v1/moderation/takedowns",
        Some(
            json!({"url": "https://elsewhere.example.org/x", "reason": "spam", "moderator": "ana"}),
        ),
    )
    .await;
    assert_eq!(status, 404);
    h.shutdown().await;
}

#[tokio::test]
async fn a_reported_link_on_a_blocklist_is_taken_down_at_once() {
    let Some((mut h, kv)) = start(&[]).await else {
        return;
    };
    // Written while no feed listed it.
    let l = h
        .create(json!({"url": "https://login-update.net/account", "alias": "later"}))
        .await;
    assert!(
        eventually(Duration::from_secs(5), || async {
            record(&kv, "later").is_some()
        })
        .await
    );
    // The feed and its entry in one transaction, as a fetcher writes
    // them: an instance polling between the two would load the generation
    // without the entry and not load it again (#94).
    let mut tx = h.store.pool().begin().await.unwrap();
    sqlx::query(
        "INSERT INTO reputation_feeds (name, url, refresh_s, generation, entries) \
                 VALUES ('testfeed', 'https://feeds.example.org/t', 3600, 1, 1)",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("INSERT INTO reputation_hashes (hash, feed) VALUES ($1, 'testfeed')")
        .bind(&expression_hash("login-update.net/")[..])
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let app = h.app().clone();
    assert!(
        eventually(Duration::from_secs(5), || {
            let app = app.clone();
            async move { app.reputation.prefixes().len() == 1 }
        })
        .await,
        "the instance must load the feed"
    );
    assert_eq!(h.visit("later", &[]).await.status(), 302);
    let short = l["short_url"].as_str().unwrap().to_owned();
    assert_eq!(
        report(&h, "192.0.2.10", &short, "malware", json!({}))
            .await
            .0,
        202
    );
    let (_, down) = moderate(
        &h,
        Method::GET,
        "/v1/moderation/cases?status=taken_down",
        None,
    )
    .await;
    let case = &down["cases"][0];
    assert_eq!(case["decided_by"], "blocklist:testfeed");
    assert_eq!(case["reason"], "malware");
    assert!(case["note"].as_str().unwrap().contains("login-update.net/"));
    assert!(
        eventually(Duration::from_secs(5), || async {
            h.visit("later", &[]).await.status() == 410
        })
        .await
    );
    assert!(
        eventually(Duration::from_secs(5), || async {
            record(&kv, "later").is_some_and(|r| r.contains("takedown"))
        })
        .await
    );
    let m = h.metrics().await;
    assert_eq!(metric(&m, "relink_takedowns_automatic_total"), 1.0);
    // A reported link no feed lists waits for a moderator.
    let clean = h.create(json!({"url": "https://example.com/clean"})).await;
    assert_eq!(
        report(
            &h,
            "192.0.2.10",
            clean["short_url"].as_str().unwrap(),
            "malware",
            json!({})
        )
        .await
        .0,
        202
    );
    let (_, open) = moderate(&h, Method::GET, "/v1/moderation/cases", None).await;
    assert_eq!(open["cases"].as_array().unwrap().len(), 1);
    h.shutdown().await;
}

/// Lists `expression` on a feed named `feed`, the feed and its entry in
/// one transaction as a fetcher writes them (#94), and waits until the
/// instance holds `prefixes` prefixes.
async fn list(h: &Harness, feed: &str, expression: &str, prefixes: usize) {
    let mut tx = h.store.pool().begin().await.unwrap();
    sqlx::query(
        "INSERT INTO reputation_feeds (name, url, refresh_s, generation, entries) \
                 VALUES ($1, 'https://feeds.example.org/t', 3600, 1, 1)",
    )
    .bind(feed)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("INSERT INTO reputation_hashes (hash, feed) VALUES ($1, $2)")
        .bind(&expression_hash(expression)[..])
        .bind(feed)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let app = h.app().clone();
    assert!(
        eventually(Duration::from_secs(5), || {
            let app = app.clone();
            async move { app.reputation.prefixes().len() == prefixes }
        })
        .await,
        "the instance must load the feed"
    );
}

#[tokio::test]
async fn a_long_listed_url_is_taken_down_with_its_note_clipped() {
    let Some((mut h, _kv)) = start(&[]).await else {
        return;
    };
    // Close to the 2 KB a destination may have: with the feed and the
    // expression, the note would be over the 2,000 characters a case keeps.
    let url = format!("https://long-lure.net/{}", "p".repeat(1_990));
    let l = h.create(json!({"url": url, "alias": "longone"})).await;
    list(&h, "testfeed", "long-lure.net/", 1).await;
    let short = l["short_url"].as_str().unwrap().to_owned();
    assert_eq!(
        report(&h, "192.0.2.10", &short, "phishing", json!({}))
            .await
            .0,
        202
    );
    let (_, down) = moderate(
        &h,
        Method::GET,
        "/v1/moderation/cases?status=taken_down",
        None,
    )
    .await;
    let case = &down["cases"][0];
    assert_eq!(case["decided_by"], "blocklist:testfeed", "{down}");
    let note = case["note"].as_str().unwrap();
    assert_eq!(note.chars().count(), 2_000);
    assert!(note.starts_with(&url[..100]));
    assert_eq!(h.visit("longone", &[]).await.status(), 410);
    h.shutdown().await;
}

#[tokio::test]
async fn reports_are_limited_per_address_and_moderation_is_off_without_a_token() {
    let Some(admin) = admin_url() else { return };
    let mut h = Harness::start(
        &admin,
        &[
            ("RELINK_ABUSE_POW_BITS", "0"),
            ("RELINK_ABUSE_REPORTS_PER_HOUR", "2"),
            ("RELINK_CLIENT_IP_HEADER", "x-forwarded-for"),
        ],
    )
    .await;
    let l = h.create(json!({"url": "https://example.com/"})).await;
    let short = l["short_url"].as_str().unwrap().to_owned();
    for _ in 0..2 {
        assert_eq!(
            report(&h, "198.51.100.50", &short, "spam", json!({}))
                .await
                .0,
            202
        );
    }
    let (token, _) = challenge(&h).await;
    let (status, err) = post_report(
        &h,
        "198.51.100.50",
        json!({"url": short, "category": "spam", "challenge": token, "nonce": "0"}),
    )
    .await;
    assert_eq!(status, 429, "{err}");
    assert!(
        err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("too many reports")
    );
    // Another address has its own allowance, and the refused challenge was
    // not spent.
    let (status, _) = post_report(
        &h,
        "198.51.100.51",
        json!({"url": short, "category": "spam", "challenge": token, "nonce": "0"}),
    )
    .await;
    assert_eq!(status, 202);
    let reporters: i32 = sqlx::query_scalar("SELECT reporters FROM moderation_cases")
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    assert_eq!(reporters, 2);
    // No token configured: the moderation routes do not exist.
    let (status, _) = h
        .api(Method::GET, "/v1/moderation/cases", "anything", None)
        .await;
    assert_eq!(status, 404);
    h.shutdown().await;
}

async fn held(h: &Harness) -> f64 {
    metric(&h.metrics().await, "relink_lookalike_held_total")
}

/// The open cases, by their links' codes.
async fn open_cases(h: &Harness) -> Vec<Value> {
    let (status, list) = moderate(h, Method::GET, "/v1/moderation/cases", None).await;
    assert_eq!(status, 200, "{list}");
    list["cases"].as_array().unwrap().clone()
}

fn case_of<'a>(cases: &'a [Value], code: &str) -> Option<&'a Value> {
    cases.iter().find(|c| c["link"]["code"] == code)
}

/// Each signal's field, URL, hop, signal, brand and score, in the case's
/// order: highest score first.
fn signals(case: &Value) -> Vec<(String, String, u64, String, String, u64)> {
    case["signals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            assert_eq!(s["kind"], "lookalike");
            (
                s["field"].as_str().unwrap().to_owned(),
                s["url"].as_str().unwrap().to_owned(),
                s["hop"].as_u64().unwrap(),
                s["signal"].as_str().unwrap().to_owned(),
                s["brand"].as_str().unwrap_or_default().to_owned(),
                s["score"].as_u64().unwrap(),
            )
        })
        .collect()
}

fn sig(
    field: &str,
    url: &str,
    hop: u64,
    signal: &str,
    brand: &str,
    score: u64,
) -> (String, String, u64, String, String, u64) {
    (
        field.into(),
        url.into(),
        hop,
        signal.into(),
        brand.into(),
        score,
    )
}

#[tokio::test]
async fn lookalikes_and_chains_to_them_are_held_for_review_and_left_written() {
    let Some((h, _kv)) = start(&[
        ("RELINK_LOOKALIKE_BRANDS", "paypal.com"),
        ("RELINK_PUBLIC_BASE_URL", "https://s.example.com"),
        // Only links here are followed: nothing in this test leaves the
        // machine.
        ("RELINK_CHAIN_FOLLOW", "links"),
    ])
    .await
    else {
        return;
    };
    let visit = |code: &'static str| h.visit(code, &[("host", "s.example.com")]);

    // A clean link opens nothing.
    h.create(json!({"alias": "clean", "url": "https://shop.example.net/"}))
        .await;
    assert!(open_cases(&h).await.is_empty());
    assert_eq!(held(&h).await, 0.0);

    // A homograph in ASCII is written, redirects, and is held: one open
    // case with no reports, showing the URL's signal and score.
    let link = h
        .create(json!({"alias": "spoof", "url": "https://paypa1.com/login"}))
        .await;
    assert_eq!(link["takedown"], Value::Null);
    let resp = visit("spoof").await;
    assert_eq!(resp.status(), 302);
    assert_eq!(resp.headers()["location"], "https://paypa1.com/login");
    let cases = open_cases(&h).await;
    assert_eq!(cases.len(), 1, "{cases:?}");
    let case = &cases[0];
    assert_eq!(case["link"]["code"], "spoof");
    assert_eq!(case["status"], "open");
    assert_eq!(case["reporters"], 0);
    assert_eq!(case["signal_count"], 1);
    assert_eq!(case["score"], 90);
    assert!(case["flagged_at"].is_string(), "{case}");
    assert_eq!(case["signals"][0]["label"], "paypa1");
    assert_eq!(
        signals(case),
        [sig(
            "destinations[0].url",
            "https://paypa1.com/login",
            0,
            "homograph",
            "paypal",
            90
        )]
    );
    assert_eq!(held(&h).await, 1.0);
    let spoof_case = case["id"].as_i64().unwrap();

    // Writing the same URL again adds nothing; a new suspicious URL joins
    // the open case, which keeps its highest score.
    let (s, b) = h
        .api(
            Method::PATCH,
            "/v1/links/spoof",
            &h.alice,
            Some(json!({"url": "https://paypa1.com/login", "redirect_type": 301})),
        )
        .await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(held(&h).await, 1.0);
    let (s, b) = h
        .api(
            Method::PATCH,
            "/v1/links/spoof",
            &h.alice,
            Some(json!({"fallback_url": "https://paypal-login.example.net/"})),
        )
        .await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(visit("spoof").await.status(), 301);
    let cases = open_cases(&h).await;
    assert_eq!(cases.len(), 1);
    assert_eq!(cases[0]["id"], spoof_case);
    assert_eq!(cases[0]["signal_count"], 2);
    assert_eq!(cases[0]["score"], 90);
    assert_eq!(
        signals(&cases[0]),
        [
            sig(
                "destinations[0].url",
                "https://paypa1.com/login",
                0,
                "homograph",
                "paypal",
                90
            ),
            sig(
                "fallback_url",
                "https://paypal-login.example.net/",
                0,
                "embedded",
                "paypal",
                65
            ),
        ]
    );
    assert_eq!(held(&h).await, 2.0);

    // A report joins the held case.
    let short = link["short_url"].as_str().unwrap().to_owned();
    let (s, b) = report(&h, "198.51.100.7", &short, "phishing", json!({})).await;
    assert_eq!(s, 202, "{b}");
    let (_, detail) = moderate(
        &h,
        Method::GET,
        &format!("/v1/moderation/cases/{spoof_case}"),
        None,
    )
    .await;
    assert_eq!(detail["reporters"], 1);
    assert_eq!(detail["signal_count"], 2);
    assert_eq!(detail["recent_reports"].as_array().unwrap().len(), 1);

    // A clean URL that leads, through a link here, to the lookalike holds
    // its own link, naming the hop.
    h.create(json!({"alias": "door", "url": "https://s.example.com/spoof"}))
        .await;
    assert_eq!(visit("door").await.status(), 302);
    let cases = open_cases(&h).await;
    let door = case_of(&cases, "door").expect("door is held");
    assert_eq!(door["reporters"], 0);
    assert_eq!(door["score"], 90);
    assert_eq!(
        signals(door),
        [
            sig(
                "destinations[0].url",
                "https://paypa1.com/login",
                1,
                "homograph",
                "paypal",
                90
            ),
            sig(
                "destinations[0].url",
                "https://paypal-login.example.net/",
                1,
                "embedded",
                "paypal",
                65
            ),
        ]
    );
    assert_eq!(held(&h).await, 3.0);

    // Once a moderator dismissed the case, the same URLs never hold the
    // link again; a new one opens a new case.
    let (s, b) = moderate(
        &h,
        Method::POST,
        &format!("/v1/moderation/cases/{spoof_case}/dismiss"),
        Some(json!({"moderator": "mod", "note": "the brand's own campaign"})),
    )
    .await;
    assert_eq!(s, 200, "{b}");
    let (s, b) = h
        .api(
            Method::PATCH,
            "/v1/links/spoof",
            &h.alice,
            Some(json!({"url": "https://paypa1.com/login", "fallback_url": "https://paypal-login.example.net/"})),
        )
        .await;
    assert_eq!(s, 200, "{b}");
    assert!(case_of(&open_cases(&h).await, "spoof").is_none());
    let (s, b) = h
        .api(
            Method::PATCH,
            "/v1/links/spoof",
            &h.alice,
            Some(json!({"url": "https://p\u{430}ypal.com/"})),
        )
        .await;
    assert_eq!(s, 200, "{b}");
    let cases = open_cases(&h).await;
    let again = case_of(&cases, "spoof").expect("spoof is held again");
    assert_ne!(again["id"], spoof_case);
    assert_eq!(again["signal_count"], 1);
    assert_eq!(
        signals(again),
        [sig(
            "destinations[0].url",
            "https://xn--pypal-4ve.com/",
            0,
            "homograph",
            "paypal",
            95
        )]
    );

    // Bulk imports, bulk patches and schedules hold what they write.
    let resp = h
        .http
        .post(format!("{}/v1/jobs/import", h.base))
        .bearer_auth(&h.alice)
        .header("content-type", "text/csv")
        .body("code,url\nimported,https://paypall.com/\nfine,https://shop.example.net/i\n")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    h.create(json!({"alias": "bulk", "url": "https://shop.example.net/b"}))
        .await;
    let (s, b) = h
        .api(
            Method::POST,
            "/v1/jobs/patch",
            &h.alice,
            Some(json!({"filter": {"codes": ["bulk"]},
                        "patch": {"url": "https://paypal.co/"}})),
        )
        .await;
    assert_eq!(s, 202, "{b}");
    h.create(json!({"alias": "later", "url": "https://shop.example.net/l"}))
        .await;
    let (s, b) = h
        .api(
            Method::POST,
            "/v1/links/later/schedules",
            &h.alice,
            Some(
                json!({"run_at": (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339(),
                        "url": "https://mypaypalaccount.example.net/"}),
            ),
        )
        .await;
    assert_eq!(s, 201, "{b}");
    assert!(
        eventually(Duration::from_secs(10), || async {
            let cases = open_cases(&h).await;
            ["imported", "bulk"]
                .iter()
                .all(|c| case_of(&cases, c).is_some())
        })
        .await,
        "the import and the patch were never held"
    );
    let cases = open_cases(&h).await;
    for (code, url, signal, score) in [
        ("imported", "https://paypall.com/", "typo", 75),
        ("bulk", "https://paypal.co/", "name", 80),
        (
            "later",
            "https://mypaypalaccount.example.net/",
            "embedded",
            60,
        ),
    ] {
        let case = case_of(&cases, code).unwrap_or_else(|| panic!("{code} is not held"));
        assert_eq!(
            signals(case),
            [sig("destinations[0].url", url, 0, signal, "paypal", score)],
            "{code}"
        );
    }
    assert!(case_of(&cases, "fine").is_none());
    assert!(case_of(&cases, "clean").is_none());
    assert_eq!(held(&h).await, 7.0);
    assert_eq!(
        metric(&h.metrics().await, "relink_lookalike_hold_failed_total"),
        0.0
    );

    // A link that is down is not held: its case is decided.
    let later = case_of(&cases, "later").unwrap()["id"].as_i64().unwrap();
    let (s, b) = moderate(
        &h,
        Method::POST,
        &format!("/v1/moderation/cases/{later}/takedown"),
        Some(json!({"moderator": "mod", "reason": "phishing"})),
    )
    .await;
    assert_eq!(s, 200, "{b}");
    let (s, b) = h
        .api(
            Method::PATCH,
            "/v1/links/later",
            &h.alice,
            Some(json!({"fallback_url": "https://paypal-help.example.net/"})),
        )
        .await;
    assert_eq!(s, 200, "{b}");
    assert!(case_of(&open_cases(&h).await, "later").is_none());
    assert_eq!(held(&h).await, 7.0);

    // Signals, like cases, are the operator's: no workspace reads them.
    let mut tx = h.store.pool().begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE relink_tenant")
        .execute(&mut *tx)
        .await
        .unwrap();
    let denied = sqlx::query("SELECT 1 FROM moderation_signals")
        .fetch_all(&mut *tx)
        .await
        .unwrap_err();
    assert!(denied.to_string().contains("permission denied"), "{denied}");
}
