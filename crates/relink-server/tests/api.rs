//! Management API end to end, over real HTTP against a real Postgres.

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::{Harness, admin_url, eventually, metric};
use reqwest::Method;
use serde_json::{Value, json};

macro_rules! harness {
    ($($extra:expr),*) => {{
        let Some(admin) = admin_url() else { return };
        Harness::start(&admin, &[$($extra),*]).await
    }};
}

#[tokio::test]
async fn create_get_list_update_delete() {
    let mut h = harness!();
    let link = h
        .create(json!({"url": "https://Example.com/Landing?x=1"}))
        .await;
    let code = link["code"].as_str().unwrap().to_owned();
    assert_eq!(code.len(), 7);
    assert_eq!(link["short_url"], format!("http://localhost:8080/{code}"));
    assert_eq!(
        link["destinations"][0]["url"],
        "https://example.com/Landing?x=1"
    );
    assert_eq!(link["destinations"][0]["healthy"], Value::Null);
    assert_eq!(link["redirect_type"], 302);
    assert_eq!(link["enabled"], true);

    let (status, got) = h
        .api(Method::GET, &format!("/v1/links/{code}"), &h.alice, None)
        .await;
    assert_eq!(status, 200);
    assert_eq!(got["code"], code.as_str());

    let (status, patched) = h
        .api(
            Method::PATCH,
            &format!("/v1/links/{code}"),
            &h.alice,
            Some(
                json!({"url": "https://example.org/new", "redirect_type": 301,
                        "max_clicks": 10, "health_check": true}),
            ),
        )
        .await;
    assert_eq!(status, 200, "{patched}");
    assert_eq!(patched["destinations"][0]["url"], "https://example.org/new");
    assert_eq!(patched["destinations"][0]["healthy"], true);
    assert_eq!(patched["redirect_type"], 301);
    assert_eq!(patched["max_clicks"], 10);

    // null clears an optional field; absent leaves it.
    let (status, cleared) = h
        .api(
            Method::PATCH,
            &format!("/v1/links/{code}"),
            &h.alice,
            Some(json!({"max_clicks": null})),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(cleared["max_clicks"], Value::Null);
    assert_eq!(cleared["redirect_type"], 301);

    let (status, body) = h
        .api(
            Method::PATCH,
            &format!("/v1/links/{code}"),
            &h.alice,
            Some(json!({})),
        )
        .await;
    assert_eq!(
        (status, body["error"]["code"].as_str()),
        (400, Some("invalid_argument"))
    );

    let (status, _) = h
        .api(Method::DELETE, &format!("/v1/links/{code}"), &h.alice, None)
        .await;
    assert_eq!(status, 204);
    let (status, body) = h
        .api(Method::GET, &format!("/v1/links/{code}"), &h.alice, None)
        .await;
    assert_eq!(
        (status, body["error"]["code"].as_str()),
        (404, Some("not_found"))
    );
    assert_eq!(h.visit(&code, &[]).await.status(), 404);
    let (status, _) = h
        .api(Method::DELETE, &format!("/v1/links/{code}"), &h.alice, None)
        .await;
    assert_eq!(status, 404);
    h.shutdown().await;
}

#[tokio::test]
async fn aliases_are_validated_and_unique() {
    let mut h = harness!();
    let link = h
        .create(json!({"url": "https://example.com/", "alias": "Summer-Sale"}))
        .await;
    assert_eq!(link["code"], "Summer-Sale");
    let (status, body) = h
        .api(
            Method::POST,
            "/v1/links",
            &h.bob,
            Some(json!({"url": "https://example.com/", "alias": "Summer-Sale"})),
        )
        .await;
    assert_eq!(
        (status, body["error"]["code"].as_str()),
        (409, Some("already_exists"))
    );
    // Case matters: a different alias.
    h.create(json!({"url": "https://example.com/", "alias": "summer-sale"}))
        .await;
    h.shutdown().await;
}

#[tokio::test]
async fn invalid_inputs_are_rejected_with_stable_codes() {
    let mut h = harness!();
    let cases: Vec<(Value, &str)> = vec![
        (json!({}), "url or destinations is required"),
        (
            json!({"url": "https://a.example.com/", "destinations": [{"url": "https://b.example.com/"}]}),
            "not both",
        ),
        (json!({"url": "ftp://example.com/"}), "http or https"),
        (json!({"url": "javascript:alert(1)"}), "http or https"),
        (
            json!({"url": "https://u:p@example.com/"}),
            "user name or password",
        ),
        (json!({"url": "http://localhost/"}), "not a public"),
        (
            json!({"url": "http://169.254.169.254/latest"}),
            "IP address",
        ),
        (
            json!({"url": "https://example.com/", "alias": "metrics"}),
            "reserved",
        ),
        (
            json!({"url": "https://example.com/", "alias": "a b"}),
            "alias",
        ),
        (
            json!({"url": "https://example.com/", "alias": "ab"}),
            "3 to 64",
        ),
        (
            json!({"url": "https://example.com/", "redirect_type": 303}),
            "redirect_type",
        ),
        (
            json!({"url": "https://example.com/", "max_clicks": 0}),
            "max_clicks",
        ),
        (
            json!({"url": "https://example.com/", "max_clicks": -1}),
            "max_clicks",
        ),
        (
            json!({"url": "https://example.com/", "expires_at": "2000-01-01T00:00:00Z"}),
            "future",
        ),
        (
            json!({"url": "https://example.com/", "expires_at": "tomorrow"}),
            "invalid JSON",
        ),
        (
            json!({"url": "https://example.com/", "geo": {"mode": "allow", "countries": []}}),
            "geo.countries",
        ),
        (
            json!({"url": "https://example.com/", "geo": {"mode": "allow", "countries": ["USA"]}}),
            "two-letter",
        ),
        (
            json!({"url": "https://example.com/", "geo": {"mode": "maybe", "countries": ["US"]}}),
            "invalid JSON",
        ),
        (json!({"destinations": []}), "1 to 10"),
        (
            json!({"destinations": [{"url": "https://example.com/", "weight": 0}]}),
            "weight",
        ),
        (
            json!({"destinations": [{"url": "https://example.com/", "weight": 1001}]}),
            "weight",
        ),
        (
            json!({"destinations": (0..11).map(|i| json!({"url": format!("https://e{i}.example.com/")})).collect::<Vec<_>>()}),
            "1 to 10",
        ),
        (
            json!({"url": "https://example.com/", "fallback_url": "file:///etc/passwd"}),
            "fallback_url",
        ),
        (
            json!({"url": "https://example.com/", "surprise": true}),
            "unknown field",
        ),
        (json!({"url": 5}), "invalid JSON"),
        (json!({"url": "https://example.com/".repeat(200)}), "2048"),
    ];
    for (body, needle) in cases {
        let (status, resp) = h
            .api(Method::POST, "/v1/links", &h.alice, Some(body.clone()))
            .await;
        assert_eq!(status, 400, "{body} -> {resp}");
        assert_eq!(resp["error"]["code"], "invalid_argument");
        let msg = resp["error"]["message"].as_str().unwrap();
        assert!(msg.contains(needle), "{body}: {msg:?} lacks {needle:?}");
        assert!(!resp["error"]["request_id"].as_str().unwrap().is_empty());
    }

    // Malformed bodies, content types and sizes.
    let raw = |body: &'static str, ct: &'static str| {
        h.http
            .post(format!("{}/v1/links", h.base))
            .bearer_auth(&h.alice)
            .header("content-type", ct)
            .body(body)
    };
    let r = raw(
        r#"{"url":"https://example.com/"} trailing"#,
        "application/json",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(r.status(), 400);
    let r = raw(
        r#"{"url":"https://example.com/","url":"https://x.example.com/"}"#,
        "application/json",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(r.status(), 400, "duplicate keys are refused");
    let r = raw(r#"{"url":"https://example.com/"}"#, "text/plain")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 415);
    let r: Value = r.json_value().await;
    assert_eq!(r["error"]["code"], "unsupported_media_type");
    let big = format!(r#"{{"url":"https://example.com/{}"}}"#, "a".repeat(70_000));
    let r = h
        .http
        .post(format!("{}/v1/links", h.base))
        .bearer_auth(&h.alice)
        .header("content-type", "application/json")
        .body(big)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 413);
    assert_eq!(r.json_value().await["error"]["code"], "payload_too_large");
    h.shutdown().await;
}

#[tokio::test]
async fn authentication_and_owner_scoping() {
    let mut h = harness!();
    let link = h.create(json!({"url": "https://example.com/"})).await;
    let code = link["code"].as_str().unwrap();

    let r = h
        .http
        .get(format!("{}/v1/links", h.base))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    assert_eq!(r.headers()["www-authenticate"], "Bearer");
    assert_eq!(r.json_value().await["error"]["code"], "unauthenticated");
    for bad in ["rlk_short", &format!("rlk_{}", "0".repeat(64)), "Basic abc"] {
        let (status, _) = h.api(Method::GET, "/v1/links", bad, None).await;
        assert_eq!(status, 401, "{bad}");
    }

    // A revoked key is refused.
    let key = relink_server::auth::generate_key();
    let id = h
        .store
        .insert_api_key("carol", "", &relink_server::auth::hash_key(&key))
        .await
        .unwrap();
    assert!(h.store.revoke_api_key(id).await.unwrap());
    assert!(!h.store.revoke_api_key(id).await.unwrap());
    let (status, _) = h.api(Method::GET, "/v1/links", &key, None).await;
    assert_eq!(status, 401);

    // Bob cannot see or touch alice's link, and cannot tell it exists.
    for (method, path, body) in [
        (Method::GET, format!("/v1/links/{code}"), None),
        (
            Method::PATCH,
            format!("/v1/links/{code}"),
            Some(json!({"enabled": false})),
        ),
        (Method::DELETE, format!("/v1/links/{code}"), None),
        (Method::GET, format!("/v1/links/{code}/stats"), None),
        (Method::GET, format!("/v1/links/{code}/live"), None),
    ] {
        let (status, body) = h.api(method.clone(), &path, &h.bob, body).await;
        assert_eq!(status, 404, "{method} {path}: {body}");
    }
    let (_, list) = h.api(Method::GET, "/v1/links", &h.bob, None).await;
    assert_eq!(list["links"].as_array().unwrap().len(), 0);
    assert_eq!(h.visit(code, &[]).await.status(), 302, "untouched");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn made_up_keys_cannot_flood_the_database() {
    let mut h = harness!(
        ("RELINK_AUTH_LOOKUP_RATE", "5"),
        ("RELINK_AUTH_LOOKUP_RATE_PER_IP", "1000")
    );
    // Authenticate alice once so her key is cached.
    let (status, _) = h.api(Method::GET, "/v1/links", &h.alice, None).await;
    assert_eq!(status, 200);
    // 40 connections x 10 requests (more simultaneous connects would only
    // test the OS accept backlog).
    let mut tasks = Vec::new();
    for _ in 0..40 {
        let http = h.http.clone();
        let url = format!("{}/v1/links", h.base);
        tasks.push(tokio::spawn(async move {
            let mut statuses = Vec::new();
            for _ in 0..10 {
                let key = relink_server::auth::generate_key();
                let r = http.get(&url).bearer_auth(key).send().await.unwrap();
                statuses.push(r.status().as_u16());
            }
            statuses
        }));
    }
    let mut refused = 0;
    let mut throttled = 0;
    for t in tasks {
        for status in t.await.unwrap() {
            match status {
                401 => refused += 1,
                429 => throttled += 1,
                // Lookups that queued past the query timeout (slow builds).
                503 => {}
                s => panic!("unexpected {s}"),
            }
        }
    }
    assert!(throttled > 0, "uncached lookups must be throttled");
    assert!(refused > 0, "some lookups still run and are refused");
    // A cached key is unaffected.
    let (status, _) = h.api(Method::GET, "/v1/links", &h.alice, None).await;
    assert_eq!(status, 200);
    h.shutdown().await;
}

#[tokio::test]
async fn key_guessing_is_limited_per_client_address() {
    let mut h = harness!(
        ("RELINK_CLIENT_IP_HEADER", "x-forwarded-for"),
        // Effectively no refill during the test, however slow the build.
        ("RELINK_AUTH_LOOKUP_RATE_PER_IP", "0.01")
    );
    let attempt = |ip: &'static str, key: String| {
        let http = h.http.clone();
        let url = format!("{}/v1/links", h.base);
        async move {
            http.get(url)
                .bearer_auth(key)
                .header("x-forwarded-for", ip)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    // One lookup, then throttled: this address is guessing.
    let mut statuses = Vec::new();
    for _ in 0..5 {
        statuses.push(attempt("198.51.100.1", relink_server::auth::generate_key()).await);
    }
    assert_eq!(statuses, [401, 429, 429, 429, 429]);
    // A repeated unknown key is answered from the negative cache, without
    // touching the budget.
    let key = relink_server::auth::generate_key();
    assert_eq!(attempt("198.51.100.2", key.clone()).await, 401);
    for _ in 0..5 {
        assert_eq!(attempt("198.51.100.2", key.clone()).await, 401);
    }
    // Another address and a valid, cached key are unaffected.
    assert_eq!(
        attempt("198.51.100.3", relink_server::auth::generate_key()).await,
        401
    );
    let (status, _) = h.api(Method::GET, "/v1/links", &h.alice, None).await;
    assert_eq!(status, 200);
    h.shutdown().await;
}

const EDGE_TOKEN: &str = "edge-token-for-tests-0123456789abcdef";
const MODERATION_TOKEN: &str = "moderation-token-for-tests-0123456789";

/// A report on `short_url`, with a fresh challenge solved (the harness
/// asks for no work).
async fn report_body(h: &Harness, short_url: &str) -> String {
    let (status, c) = h.api(Method::GET, "/v1/abuse/challenge", "", None).await;
    assert_eq!(status, 200, "{c}");
    let token = c["challenge"].as_str().unwrap();
    let nonce = relink_server::abuse::solve(token, c["bits"].as_u64().unwrap() as u8);
    json!({"url": short_url, "category": "spam", "challenge": token, "nonce": nonce}).to_string()
}

/// Reports `short_url` and returns its case's ID.
async fn report_link(h: &Harness, short_url: &str) -> i64 {
    let resp = h
        .http
        .post(format!("{}/v1/abuse/reports", h.base))
        .header("content-type", "application/json")
        .body(report_body(h, short_url).await)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let code = short_url.rsplit('/').next().unwrap();
    sqlx::query_scalar(
        "SELECT c.id FROM moderation_cases c JOIN links l ON l.id = c.link_id \
          WHERE l.code = $1 AND c.status = 'open'",
    )
    .bind(code)
    .fetch_one(h.store.pool())
    .await
    .unwrap()
}

#[tokio::test]
async fn edge_clicks_endpoint() {
    let mut h = harness!(("RELINK_EDGE_TOKEN", EDGE_TOKEN));
    let link = h.create(json!({"url": "https://example.com/"})).await;
    let code = link["code"].as_str().unwrap().to_owned();
    let id: i64 = sqlx::query_scalar("SELECT id FROM links WHERE code = $1")
        .bind(&code)
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    let today = relink_server::util::utc_day(relink_server::util::now_ms());
    let click = |fp: &str| {
        json!({"link_id": id, "day": today, "country": "DE", "device": "mobile",
               "referrer": "news.example.org", "fingerprint": fp})
    };
    let post = |token: &str, body: Value| {
        let req = h
            .http
            .post(format!("{}/v1/edge/clicks", h.base))
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body(body.to_string());
        async move {
            let r = req.send().await.unwrap();
            (r.status().as_u16(), r.json_value().await)
        }
    };
    let good = json!({"clicks": [click(&"aa".repeat(16)), click(&"bb".repeat(16))]});
    assert_eq!(post("wrong-token", good.clone()).await.0, 401);
    assert_eq!(
        post(&h.alice, good.clone()).await.0,
        401,
        "API keys do not work here"
    );
    let (status, body) = post(EDGE_TOKEN, json!({"clicks": [click("zz")]})).await;
    assert_eq!(
        (status, body["error"]["code"].as_str()),
        (400, Some("invalid_argument"))
    );
    let too_many: Vec<Value> = (0..1001).map(|_| click(&"aa".repeat(16))).collect();
    assert_eq!(post(EDGE_TOKEN, json!({"clicks": too_many})).await.0, 400);
    let (status, body) = post(EDGE_TOKEN, good).await;
    assert_eq!((status, body["accepted"].as_i64()), (202, Some(2)));
    let path = format!("/v1/links/{code}/stats");
    assert!(
        eventually(Duration::from_secs(5), || async {
            let (_, s) = h.api(Method::GET, &path, &h.alice, None).await;
            s["total_clicks"] == 2 && s["days"][0]["unique_visitors"] == 2
        })
        .await
    );

    // A batch with an id is counted once, however often it is sent.
    let id = relink_core::wire::batch_id(&["m1", "m2", "m3"]);
    let named = json!({"id": id, "clicks": [click(&"cc".repeat(16)), click(&"dd".repeat(16)),
                                           click(&"ee".repeat(16))]});
    for bad in ["", "AB", &"A".repeat(32), &"0".repeat(31), &"g".repeat(32)] {
        let mut b = named.clone();
        b["id"] = json!(bad);
        let (status, body) = post(EDGE_TOKEN, b).await;
        assert_eq!(
            (status, body["error"]["code"].as_str()),
            (400, Some("invalid_argument")),
            "{bad:?}"
        );
    }
    // A batch refused for one bad click claims nothing: fixed, it counts.
    let mut refused = named.clone();
    refused["clicks"][2]["fingerprint"] = json!("zz");
    assert_eq!(post(EDGE_TOKEN, refused).await.0, 400);
    let (status, body) = post(EDGE_TOKEN, named.clone()).await;
    assert_eq!((status, body["accepted"].as_i64()), (202, Some(3)));
    assert_eq!(body.get("duplicate"), None);
    for _ in 0..2 {
        let (status, body) = post(EDGE_TOKEN, named.clone()).await;
        assert_eq!(
            (
                status,
                body["accepted"].as_i64(),
                body["duplicate"].as_bool()
            ),
            (202, Some(0), Some(true))
        );
    }
    // A different batch id counts again, even for the same clicks.
    let mut other = named.clone();
    other["id"] = json!(relink_core::wire::batch_id(&["m4"]));
    assert_eq!(post(EDGE_TOKEN, other).await.0, 202);
    assert!(
        eventually(Duration::from_secs(5), || async {
            let (_, s) = h.api(Method::GET, &path, &h.alice, None).await;
            s["total_clicks"] == 8
        })
        .await
    );
    let m = h.metrics().await;
    assert_eq!(metric(&m, "relink_edge_clicks_total"), 8.0);
    assert_eq!(metric(&m, "relink_edge_duplicate_batches_total"), 2.0);
    let ids: i64 = sqlx::query_scalar("SELECT count(*) FROM edge_click_batches")
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    assert_eq!(ids, 2);

    // Ids older than the retention are forgotten; newer ones are kept.
    sqlx::query(
        "UPDATE edge_click_batches SET received_at = now() - interval '5 days' \
         WHERE id = decode($1, 'hex')",
    )
    .bind(&id)
    .execute(h.store.pool())
    .await
    .unwrap();
    assert_eq!(h.store.purge_edge_batches().await.unwrap(), 1);
    assert_eq!(h.store.purge_edge_batches().await.unwrap(), 0);
    let left: Vec<Vec<u8>> = sqlx::query_scalar("SELECT id FROM edge_click_batches")
        .fetch_all(h.store.pool())
        .await
        .unwrap();
    assert_eq!(
        left,
        [relink_core::wire::parse_batch_id(&relink_core::wire::batch_id(&["m4"])).unwrap()]
    );

    // Without the database the batch cannot be claimed: 503, so the edge
    // sends it again, and nothing was counted meanwhile.
    h.proxy.cut();
    let mut later = named.clone();
    later["id"] = json!(relink_core::wire::batch_id(&["m5"]));
    let (status, body) = post(EDGE_TOKEN, later.clone()).await;
    assert_eq!(
        (status, body["error"]["code"].as_str()),
        (503, Some("unavailable"))
    );
    h.proxy.restore();
    // The pool may need a moment to reconnect; the edge would send the
    // batch again, as here.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let answer = loop {
        let (status, body) = post(EDGE_TOKEN, later.clone()).await;
        if status != 503 || std::time::Instant::now() > deadline {
            break (status, body["accepted"].as_i64());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(answer, (202, Some(3)));
    assert!(
        eventually(Duration::from_secs(10), || async {
            let (_, s) = h.api(Method::GET, &path, &h.alice, None).await;
            s["total_clicks"] == 11
        })
        .await
    );
    h.shutdown().await;

    // Without a token configured the endpoint does not exist.
    let mut h = harness!();
    let r = h
        .http
        .post(format!("{}/v1/edge/clicks", h.base))
        .bearer_auth(EDGE_TOKEN)
        .header("content-type", "application/json")
        .body(r#"{"clicks":[]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    h.shutdown().await;
}

/// The edge's click counters lease from the same store as the origin: what
/// they reserve, the origin can no longer serve, and what they return it can.
#[tokio::test]
async fn edge_lease_endpoints() {
    let mut h = harness!(("RELINK_EDGE_TOKEN", EDGE_TOKEN));
    let link = h
        .create(json!({"url": "https://example.com/", "max_clicks": 20}))
        .await;
    let code = link["code"].as_str().unwrap().to_owned();
    let id: i64 = sqlx::query_scalar("SELECT id FROM links WHERE code = $1")
        .bind(&code)
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    let post = |path: &str, token: &str, body: Value| {
        let req = h
            .http
            .post(format!("{}{path}", h.base))
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body(body.to_string());
        async move {
            let r = req.send().await.unwrap();
            let status = r.status().as_u16();
            let text = r.text().await.unwrap();
            (status, serde_json::from_str(&text).unwrap_or(Value::Null))
        }
    };
    let lease = |max: i64| json!({"link_id": id, "max_lease": max});
    assert_eq!(post("/v1/edge/leases", "wrong", lease(5)).await.0, 401);
    assert_eq!(post("/v1/edge/leases", &h.alice, lease(5)).await.0, 401);
    for bad in [
        json!({"link_id": id, "max_lease": 0}),
        json!({"link_id": 0, "max_lease": 5}),
        json!({"link_id": id}),
        json!({"link_id": id, "max_lease": 5, "extra": 1}),
    ] {
        let (status, body) = post("/v1/edge/leases", EDGE_TOKEN, bad.clone()).await;
        assert_eq!(
            (status, body["error"]["code"].as_str()),
            (400, Some("invalid_argument")),
            "{bad}"
        );
    }
    // A link that does not exist, like one without a limit, grants nothing.
    let (status, body) = post(
        "/v1/edge/leases",
        EDGE_TOKEN,
        json!({"link_id": id + 1_000_000, "max_lease": 5}),
    )
    .await;
    assert_eq!((status, body["granted"].as_i64()), (200, Some(0)));

    // Grants follow the origin's rule and sum to exactly the limit.
    let mut grants = Vec::new();
    loop {
        let (status, body) = post("/v1/edge/leases", EDGE_TOKEN, lease(100)).await;
        assert_eq!(status, 200, "{body}");
        let g = body["granted"].as_i64().unwrap();
        if g == 0 {
            break;
        }
        grants.push(g);
    }
    assert_eq!(grants.iter().sum::<i64>(), 20);
    assert_eq!(grants[0], relink_server::limiter::grant_size(20, 0, 100));
    assert_eq!(h.store.clicks_reserved(id).await.unwrap(), 20);
    // Everything is held by the edge, so the origin refuses the click.
    assert_eq!(h.visit(&code, &[]).await.status(), 410);

    let release = |n: i64| json!({"link_id": id, "clicks": n});
    assert_eq!(
        post("/v1/edge/leases/release", EDGE_TOKEN, release(0))
            .await
            .0,
        400
    );
    assert_eq!(
        post("/v1/edge/leases/release", "wrong", release(3)).await.0,
        401
    );
    assert_eq!(
        post("/v1/edge/leases/release", EDGE_TOKEN, release(3))
            .await
            .0,
        204
    );
    assert_eq!(h.store.clicks_reserved(id).await.unwrap(), 17);
    let (status, body) = post("/v1/edge/leases", EDGE_TOKEN, lease(100)).await;
    assert_eq!((status, body["granted"].as_i64()), (200, Some(1)));
    let m = h.metrics().await;
    assert_eq!(metric(&m, "relink_edge_leased_clicks_total"), 21.0);
    assert_eq!(metric(&m, "relink_edge_returned_clicks_total"), 3.0);
    h.shutdown().await;

    // Without a token configured the endpoints do not exist.
    let mut h = harness!();
    for path in ["/v1/edge/leases", "/v1/edge/leases/release"] {
        let r = h
            .http
            .post(format!("{}{path}", h.base))
            .bearer_auth(EDGE_TOKEN)
            .header("content-type", "application/json")
            .body(r#"{"link_id":1,"max_lease":1}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404, "{path}");
    }
    h.shutdown().await;
}

#[tokio::test]
async fn cursor_pagination_is_complete_and_stable() {
    let mut h = harness!();
    let mut created = BTreeSet::new();
    for i in 0..7 {
        let l = h
            .create(json!({"url": format!("https://example.com/{i}")}))
            .await;
        created.insert(l["code"].as_str().unwrap().to_owned());
    }
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let path = match &cursor {
            Some(c) => format!("/v1/links?limit=3&cursor={c}"),
            None => "/v1/links?limit=3".to_owned(),
        };
        let (status, page) = h.api(Method::GET, &path, &h.alice, None).await;
        assert_eq!(status, 200);
        pages += 1;
        for l in page["links"].as_array().unwrap() {
            seen.push(l["code"].as_str().unwrap().to_owned());
        }
        match page["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_owned()),
            None => break,
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(seen.len(), 7, "no duplicates or gaps");
    assert_eq!(seen.iter().cloned().collect::<BTreeSet<_>>(), created);
    // Newest first.
    let (_, first) = h
        .api(Method::GET, "/v1/links?limit=1", &h.alice, None)
        .await;
    assert_eq!(
        first["links"][0]["destinations"][0]["url"],
        "https://example.com/6"
    );

    for bad in [
        "/v1/links?limit=0",
        "/v1/links?limit=101",
        "/v1/links?limit=x",
        "/v1/links?cursor=zzzz",
        "/v1/links?page=2",
    ] {
        let (status, body) = h.api(Method::GET, bad, &h.alice, None).await;
        assert_eq!(status, 400, "{bad}: {body}");
    }
    h.shutdown().await;
}

#[tokio::test]
async fn request_ids_errors_and_unknown_routes() {
    let mut h = harness!();
    let r = h
        .http
        .get(format!("{}/v1/links/nope", h.base))
        .bearer_auth(&h.alice)
        .header("x-request-id", "trace-123")
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers()["x-request-id"], "trace-123");
    assert_eq!(r.json_value().await["error"]["request_id"], "trace-123");

    let r = h
        .http
        .get(format!("{}/healthz", h.base))
        .header("x-request-id", "bad id with spaces")
        .send()
        .await
        .unwrap();
    let id = r.headers()["x-request-id"].to_str().unwrap().to_owned();
    assert_eq!(id.len(), 16);

    let r = h
        .http
        .put(format!("{}/v1/links", h.base))
        .bearer_auth(&h.alice)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 405);
    assert_eq!(r.json_value().await["error"]["code"], "method_not_allowed");

    let r = h
        .http
        .get(format!("{}/v1/unknown", h.base))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    assert_eq!(r.json_value().await["error"]["code"], "not_found");
    let r = h
        .http
        .get(format!("{}/a/b/c", h.base))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    h.shutdown().await;
}

#[tokio::test]
async fn per_key_rate_limit() {
    // Slow refill, so test timing cannot add a token.
    let mut h = harness!(("RELINK_API_RATE", "0.01"), ("RELINK_API_BURST", "2"));
    for _ in 0..2 {
        let (status, _) = h.api(Method::GET, "/v1/links", &h.alice, None).await;
        assert_eq!(status, 200);
    }
    let r = h
        .http
        .get(format!("{}/v1/links", h.base))
        .bearer_auth(&h.alice)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 429);
    let retry: u64 = r.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=100).contains(&retry), "retry-after {retry}");
    assert_eq!(r.json_value().await["error"]["code"], "resource_exhausted");
    // Another key has its own bucket.
    let (status, _) = h.api(Method::GET, "/v1/links", &h.bob, None).await;
    assert_eq!(status, 200);
    assert!(metric(&h.metrics().await, "relink_api_rate_limited_total") >= 1.0);
    h.shutdown().await;
}

#[tokio::test]
async fn openapi_matches_the_router_and_responses() {
    let mut h = harness!(
        ("RELINK_EDGE_TOKEN", EDGE_TOKEN),
        ("RELINK_MODERATION_TOKEN", MODERATION_TOKEN),
        ("RELINK_ABUSE_POW_BITS", "0")
    );
    let doc: Value = h
        .http
        .get(format!("{}/openapi.json", h.base))
        .send()
        .await
        .unwrap()
        .json_value()
        .await;
    assert_eq!(doc["openapi"], "3.1.0");
    let mut documented = BTreeSet::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for method in ["get", "post", "patch", "delete", "put"] {
            if item.get(method).is_some() {
                documented.insert((method.to_owned(), path.clone()));
            }
        }
    }
    let routes: BTreeSet<(String, String)> = relink_server::api::ROUTES
        .iter()
        .map(|(m, p)| (m.to_string(), p.to_string()))
        .collect();
    assert_eq!(
        documented, routes,
        "OpenAPI paths and the route table differ"
    );

    // Every documented route is served (wrong methods would be 405, unknown
    // paths 404 with a JSON body).
    let link = h
        .create(json!({"url": "https://example.com/", "conversion_window_days": 30}))
        .await;
    let code = link["code"].as_str().unwrap();
    // A click id for the conversion route, from a click on the link.
    let to = h.visit(code, &[]).await.headers()["location"]
        .to_str()
        .unwrap()
        .to_owned();
    let click_id = relink_core::conversion::find(&to).unwrap().to_owned();
    let conversion_body = format!(r#"{{"click_id":"{click_id}","event":"docs"}}"#);
    let (status, domain) = h
        .api(
            Method::POST,
            "/v1/domains",
            &h.alice,
            Some(json!({"hostname": "go.relink-docs.net"})),
        )
        .await;
    assert_eq!(status, 201, "{domain}");
    let run_at = (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339();
    let (status, schedule) = h
        .api(
            Method::POST,
            &format!("/v1/links/{code}/schedules"),
            &h.alice,
            Some(json!({"run_at": run_at, "enabled": false})),
        )
        .await;
    assert_eq!(status, 201, "{schedule}");
    let schedule_id = schedule["id"].to_string();
    // An endpoint that nothing in this test sends to, and one failed
    // delivery in its log for the routes that name one.
    let (status, webhook) = h
        .api(
            Method::POST,
            "/v1/webhooks",
            &h.alice,
            Some(json!({"url": "https://hooks.relink-docs.net/in", "events": ["health.changed"]})),
        )
        .await;
    assert_eq!(status, 201, "{webhook}");
    let webhook_id = webhook["id"].to_string();
    let delivery_id: i64 = sqlx::query_scalar(
        "INSERT INTO webhook_deliveries (webhook_id, workspace_id, event_id, event, payload, \
                                         state, attempts) \
         SELECT id, workspace_id, 'evt_' || repeat('0', 32), 'health.changed', '{}', 'failed', 1 \
           FROM webhooks WHERE id = $1 RETURNING id",
    )
    .bind(webhook["id"].as_i64().unwrap())
    .fetch_one(h.store.pool())
    .await
    .unwrap();
    let (status, template) = h
        .api(
            Method::POST,
            "/v1/templates",
            &h.alice,
            Some(json!({"name": "docs", "utm": {"source": "docs"}})),
        )
        .await;
    assert_eq!(status, 201, "{template}");
    let schedule_body = format!(r#"{{"run_at":"{run_at}","url":"https://example.com/"}}"#);
    // A finished export for the routes that name a job, and a queued job no
    // worker takes (its lease is far off) to cancel.
    let (status, export) = h
        .api(
            Method::POST,
            "/v1/jobs/export",
            &h.alice,
            Some(json!({"format": "csv"})),
        )
        .await;
    assert_eq!(status, 202, "{export}");
    let export_id = export["id"].to_string();
    assert!(
        common::eventually(Duration::from_secs(20), || async {
            let (_, job) = h
                .api(
                    Method::GET,
                    &format!("/v1/jobs/{export_id}"),
                    &h.alice,
                    None,
                )
                .await;
            job["state"] == "succeeded"
        })
        .await,
        "the export did not finish"
    );
    let cancel_id: i64 = sqlx::query_scalar(
        "INSERT INTO jobs (workspace_id, kind, format, created_by, via, lease_until) \
         SELECT workspace_id, 'export', 'csv', 'alice', 'cli', now() + interval '1 day' \
           FROM jobs WHERE id = $1 RETURNING id",
    )
    .bind(export["id"].as_i64().unwrap())
    .fetch_one(h.store.pool())
    .await
    .unwrap();
    // A case in the state each moderation route needs: open for takedown
    // and dismissal, taken down for restoring; and a link without a case
    // for a takedown by URL.
    let mut cases = Vec::new();
    for _ in 0..3 {
        let link = h
            .create(json!({"url": "https://example.com/reported"}))
            .await;
        cases.push(report_link(&h, link["short_url"].as_str().unwrap()).await);
    }
    let (status, case) = h
        .api(
            Method::POST,
            &format!("/v1/moderation/cases/{}/takedown", cases[2]),
            MODERATION_TOKEN,
            Some(json!({"reason": "spam", "moderator": "docs"})),
        )
        .await;
    assert_eq!(status, 200, "{case}");
    let unreported = h.create(json!({"url": "https://example.com/found"})).await;
    let takedown_body =
        json!({"url": unreported["short_url"], "reason": "spam", "moderator": "docs"}).to_string();
    let reported = h
        .create(json!({"url": "https://example.com/reported"}))
        .await;
    // Deletion last, and the link's own last of all, so the other routes
    // still find the link.
    let mut ordered: Vec<&(String, String)> = routes.iter().collect();
    ordered.sort_by_key(|(m, p)| (m == "delete", p == "/v1/links/{code}"));
    for (method, path) in ordered {
        let url = format!(
            "{}{}",
            h.base,
            path.replace("{code}", code)
                .replace("{hostname}", "go.relink-docs.net")
                .replace("/schedules/{id}", &format!("/schedules/{schedule_id}"))
                .replace("/webhooks/{id}", &format!("/webhooks/{webhook_id}"))
                .replace("{delivery}", &delivery_id.to_string())
                .replace("{name}", "docs")
                .replace("/jobs/{id}/cancel", &format!("/jobs/{cancel_id}/cancel"))
                .replace("/jobs/{id}", &format!("/jobs/{export_id}"))
                .replace(
                    "/cases/{id}/takedown",
                    &format!("/cases/{}/takedown", cases[0])
                )
                .replace(
                    "/cases/{id}/dismiss",
                    &format!("/cases/{}/dismiss", cases[1])
                )
                .replace(
                    "/cases/{id}/restore",
                    &format!("/cases/{}/restore", cases[2])
                )
                .replace("/cases/{id}", &format!("/cases/{}", cases[0]))
        );
        let m = Method::from_bytes(method.to_uppercase().as_bytes()).unwrap();
        let edge = path.starts_with("/v1/edge/");
        let key = if edge {
            EDGE_TOKEN
        } else if path.starts_with("/v1/moderation/") {
            MODERATION_TOKEN
        } else {
            h.alice.as_str()
        };
        // Each report spends a challenge of its own.
        let report_body = if path == "/v1/abuse/reports" {
            report_body(&h, reported["short_url"].as_str().unwrap()).await
        } else {
            String::new()
        };
        let mut req = h.http.request(m, url).bearer_auth(key);
        if (method == "post" || method == "patch")
            && !path.ends_with("/verify")
            && !path.ends_with("/retry")
            && !path.ends_with("/cancel")
        {
            let body = if path == "/v1/edge/clicks" {
                r#"{"clicks":[]}"#
            } else if path == "/v1/edge/leases" {
                r#"{"link_id":1,"max_lease":1}"#
            } else if path == "/v1/edge/leases/release" {
                r#"{"link_id":1,"clicks":1}"#
            } else if path == "/v1/domains" {
                r#"{"hostname":"other.relink-docs.net"}"#
            } else if path == "/v1/domains/{hostname}" {
                r#"{"prefixes":["campaign"]}"#
            } else if path == "/v1/webhooks" {
                r#"{"url":"https://hooks.relink-docs.net/two","events":["link.expired"]}"#
            } else if path == "/v1/templates" {
                r#"{"name":"docs-two"}"#
            } else if path == "/v1/templates/{name}" || path == "/v1/webhooks/{id}" {
                r#"{"description":"docs"}"#
            } else if path.ends_with("/rollback") {
                r#"{"version":1}"#
            } else if path.ends_with("/schedules") {
                schedule_body.as_str()
            } else if path == "/v1/conversions" {
                conversion_body.as_str()
            } else if path == "/v1/jobs/import" {
                "url\nhttps://example.com/imported\n"
            } else if path == "/v1/jobs/export" {
                r#"{"format":"ndjson"}"#
            } else if path == "/v1/jobs/patch" {
                r#"{"filter":{"all":true},"patch":{"enabled":true}}"#
            } else if path == "/v1/abuse/reports" {
                report_body.as_str()
            } else if path.ends_with("/takedown") {
                r#"{"reason":"phishing","moderator":"docs"}"#
            } else if path.starts_with("/v1/moderation/cases/") {
                r#"{"moderator":"docs","note":"docs"}"#
            } else if path == "/v1/moderation/takedowns" {
                takedown_body.as_str()
            } else {
                r#"{"enabled":true,"url":"https://example.com/"}"#
            };
            let content_type = if path == "/v1/jobs/import" {
                "text/csv"
            } else {
                "application/json"
            };
            req = req
                .header("content-type", content_type)
                .body(body.to_owned());
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        if path.starts_with("/.well-known/acme-challenge/") {
            // Served by its own handler (plain text, not the router's JSON
            // 404): no challenge is pending; tests/acme.rs drives it.
            assert_eq!(status, 404, "{method} {path}");
            assert_eq!(resp.text().await.unwrap(), "not found\n");
            continue;
        }
        let session_only =
            doc["paths"][path.as_str()][method.as_str()]["security"] == json!([{ "session": [] }]);
        if path.starts_with("/v1/auth/") || session_only {
            // Sign-in is not configured here and an API key is not a
            // session, so these answer with their own errors rather than
            // the router's; tests/oidc.rs and tests/invitations.rs drive
            // them end to end.
            let body = resp.json_value().await;
            // Invitations refuse API keys outright (403); everything else
            // here wants a session cookie (401) or is not configured (404).
            let expected: &[u16] = if path.starts_with("/v1/invitations") {
                &[403]
            } else if path.starts_with("/v1/auth/device") {
                // Device sign-in takes OAuth forms, not JSON, and answers
                // with OAuth's error body; tests/device.rs drives it.
                assert_eq!(body["error"], "invalid_request", "{method} {path}");
                &[400]
            } else {
                &[401, 404]
            };
            assert!(
                expected.contains(&status),
                "{method} {path} returned {status}"
            );
            assert_ne!(
                body["error"]["message"], "no such resource",
                "{method} {path}"
            );
            continue;
        }
        // A form posted to a link without protection is sent straight
        // back to it (tests/protect.rs drives protected ones).
        let ok: &[u16] = if path == "/{code}" && method == "post" {
            &[303]
        } else {
            &[200, 201, 202, 204, 302]
        };
        assert!(ok.contains(&status), "{method} {path} returned {status}");
    }

    // Response bodies carry exactly the documented required fields.
    let schema_keys = |name: &str| -> BTreeSet<String> {
        doc["components"]["schemas"][name]["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect()
    };
    let link = h.create(json!({"url": "https://example.com/"})).await;
    let keys: BTreeSet<String> = link.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("Link"));
    let (_, stats) = h
        .api(
            Method::GET,
            &format!("/v1/links/{}/stats", link["code"].as_str().unwrap()),
            &h.alice,
            None,
        )
        .await;
    let keys: BTreeSet<String> = stats.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("Stats"));
    let (_, list) = h.api(Method::GET, "/v1/links", &h.alice, None).await;
    let keys: BTreeSet<String> = list.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("LinkList"));
    let (_, list) = h.api(Method::GET, "/v1/jobs", &h.alice, None).await;
    let keys: BTreeSet<String> = list.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("JobList"));
    let keys: BTreeSet<String> = list["jobs"][0]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(keys, schema_keys("Job"));
    let (_, list) = h.api(Method::GET, "/v1/webhooks", &h.alice, None).await;
    let keys: BTreeSet<String> = list.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("WebhookList"));
    let hook = &list["webhooks"][0];
    let keys: BTreeSet<String> = hook.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("Webhook"));
    let (_, log) = h
        .api(
            Method::GET,
            &format!("/v1/webhooks/{}/deliveries", hook["id"]),
            &h.alice,
            None,
        )
        .await;
    let keys: BTreeSet<String> = log.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("DeliveryList"));
    let (_, list) = h
        .api(
            Method::GET,
            "/v1/moderation/cases?status=taken_down",
            MODERATION_TOKEN,
            None,
        )
        .await;
    let keys: BTreeSet<String> = list.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("CaseList"));
    let keys: BTreeSet<String> = list["cases"][0]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(keys, schema_keys("Case"));
    let (_, case) = h
        .api(
            Method::GET,
            &format!("/v1/moderation/cases/{}", cases[0]),
            MODERATION_TOKEN,
            None,
        )
        .await;
    let keys: BTreeSet<String> = case.as_object().unwrap().keys().cloned().collect();
    let mut want = schema_keys("Case");
    want.insert("recent_reports".into());
    assert_eq!(keys, want);
    let (_, challenge) = h.api(Method::GET, "/v1/abuse/challenge", "", None).await;
    let keys: BTreeSet<String> = challenge.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("AbuseChallenge"));
    h.create(json!({"url": "https://example.com/", "tags": ["docs"], "folder": "Docs"}))
        .await;
    for (path, list, item) in [
        ("/v1/tags", "TagList", "tags"),
        ("/v1/folders", "FolderList", "folders"),
    ] {
        let (_, body) = h.api(Method::GET, path, &h.alice, None).await;
        let keys: BTreeSet<String> = body.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, schema_keys(list), "{path}");
        let keys: BTreeSet<String> = body[item][0].as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, schema_keys("LabelCount"), "{path}");
    }
    // The link the routes used is deleted by now: another one.
    let tracked = h
        .create(json!({"url": "https://example.com/", "conversion_window_days": 1}))
        .await;
    let code = tracked["code"].as_str().unwrap();
    let to = h.visit(code, &[]).await.headers()["location"]
        .to_str()
        .unwrap()
        .to_owned();
    let click_id = relink_core::conversion::find(&to).unwrap();
    let (_, conversion) = h
        .api(
            Method::POST,
            "/v1/conversions",
            &h.alice,
            Some(json!({"click_id": click_id, "event": "docs"})),
        )
        .await;
    let keys: BTreeSet<String> = conversion.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("Conversion"));
    let (_, stats) = h
        .api(
            Method::GET,
            &format!("/v1/links/{code}/conversions"),
            &h.alice,
            None,
        )
        .await;
    let keys: BTreeSet<String> = stats.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("ConversionStats"));
    let destination = &stats["destinations"][0];
    let keys: BTreeSet<String> = destination.as_object().unwrap().keys().cloned().collect();
    let item: BTreeSet<String> = doc["components"]["schemas"]["ConversionStats"]["properties"]
        ["destinations"]["items"]["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(keys, item);
    let (_, usage) = h.api(Method::GET, "/v1/usage", &h.alice, None).await;
    let keys: BTreeSet<String> = usage.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("Usage"));
    for meter in ["links", "clicks", "domains"] {
        let keys: BTreeSet<String> = usage[meter].as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, schema_keys("Meter"));
    }
    let keys: BTreeSet<String> = domain.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("Domain"));
    let code = link["code"].as_str().unwrap();
    let (_, versions) = h
        .api(
            Method::GET,
            &format!("/v1/links/{code}/versions"),
            &h.alice,
            None,
        )
        .await;
    let keys: BTreeSet<String> = versions.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("VersionList"));
    let version = &versions["versions"][0];
    let keys: BTreeSet<String> = version.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("Version"));
    let keys: BTreeSet<String> = version["settings"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(keys, schema_keys("LinkSettings"));
    let (_, schedule) = h
        .api(
            Method::POST,
            &format!("/v1/links/{code}/schedules"),
            &h.alice,
            Some(json!({"run_at": run_at, "enabled": false})),
        )
        .await;
    let keys: BTreeSet<String> = schedule.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("Schedule"));
    let (_, schedules) = h
        .api(
            Method::GET,
            &format!("/v1/links/{code}/schedules"),
            &h.alice,
            None,
        )
        .await;
    let keys: BTreeSet<String> = schedules.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("ScheduleList"));
    let (_, list) = h.api(Method::GET, "/v1/domains", &h.alice, None).await;
    let keys: BTreeSet<String> = list.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("DomainList"));
    let (_, list) = h.api(Method::GET, "/v1/templates", &h.alice, None).await;
    let keys: BTreeSet<String> = list.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, schema_keys("TemplateList"));
    let keys: BTreeSet<String> = list["templates"][0]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(keys, schema_keys("Template"));
    let (_, err) = h.api(Method::GET, "/v1/links/nope", &h.alice, None).await;
    let keys: BTreeSet<String> = err["error"].as_object().unwrap().keys().cloned().collect();
    assert_eq!(
        keys,
        doc["components"]["schemas"]["Error"]["properties"]["error"]["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect()
    );
    h.shutdown().await;
}

#[tokio::test]
async fn stats_aggregate_clicks_by_dimension() {
    let mut h = harness!(("RELINK_CLIENT_IP_HEADER", "x-client-ip"));
    let link = h.create(json!({"url": "https://example.com/"})).await;
    let code = link["code"].as_str().unwrap();
    let chrome_mac =
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Safari/605.1.15";
    let iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148";
    let visits: &[(&str, &str, &str, &str)] = &[
        (
            "de",
            chrome_mac,
            "https://news.example.org/a",
            "203.0.113.1",
        ),
        (
            "DE",
            chrome_mac,
            "https://news.example.org/b",
            "203.0.113.1",
        ),
        ("US", iphone, "", "203.0.113.2"),
        ("??", iphone, "https://Social.Example.net/", "203.0.113.3"),
    ];
    for (country, ua, referer, ip) in visits {
        let mut headers = vec![
            ("cf-ipcountry", *country),
            ("user-agent", *ua),
            ("x-client-ip", *ip),
        ];
        if !referer.is_empty() {
            headers.push(("referer", referer));
        }
        assert_eq!(h.visit(code, &headers).await.status(), 302);
    }
    let path = format!("/v1/links/{code}/stats");
    let ok = eventually(Duration::from_secs(5), || async {
        let (_, s) = h.api(Method::GET, &path, &h.alice, None).await;
        s["total_clicks"] == 4
    })
    .await;
    assert!(ok, "clicks were not flushed");
    let (_, s) = h.api(Method::GET, &path, &h.alice, None).await;
    assert_eq!(s["days"].as_array().unwrap().len(), 1);
    assert_eq!(s["days"][0]["clicks"], 4);
    assert_eq!(s["days"][0]["unique_visitors"], 3, "{s}");
    assert_eq!(s["countries"][0], json!({"value": "DE", "clicks": 2}));
    let values = |k: &str| -> BTreeSet<String> {
        s[k].as_array()
            .unwrap()
            .iter()
            .map(|b| b["value"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        values("countries"),
        ["DE", "US", "XX"].map(String::from).into()
    );
    assert_eq!(
        values("devices"),
        ["desktop", "mobile"].map(String::from).into()
    );
    assert_eq!(
        values("referrers"),
        ["news.example.org", "(direct)", "social.example.net"]
            .map(String::from)
            .into()
    );
    // Bad ranges.
    for q in [
        "?from=2030-01-02&to=2030-01-01",
        "?from=2020-01-01&to=2022-01-01",
        "?from=nope",
        "?x=1",
    ] {
        let (status, _) = h
            .api(Method::GET, &format!("{path}{q}"), &h.alice, None)
            .await;
        assert_eq!(status, 400, "{q}");
    }
    let m = h.metrics().await;
    assert_eq!(metric(&m, "relink_clicks_flushed_total"), 4.0);
    assert_eq!(
        metric(&m, "relink_redirects_total{outcome=\"redirect\"}"),
        4.0
    );
    h.shutdown().await;
}

#[tokio::test]
async fn probes_and_metrics() {
    let mut h = harness!();
    let r = h
        .http
        .get(format!("{}/healthz", h.base))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let ready = eventually(Duration::from_secs(5), || async {
        let r: Value = h
            .http
            .get(format!("{}/readyz", h.admin))
            .send()
            .await
            .unwrap()
            .json_value()
            .await;
        r == json!({"status": "ready", "database": "up"})
    })
    .await;
    assert!(ready);
    let r = h
        .http
        .get(format!("{}/metrics", h.base))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404, "metrics are only on the admin listener");
    let m = h.metrics().await;
    assert!(m.contains("# TYPE relink_redirect_duration_seconds histogram"));
    let r = h
        .http
        .get(format!("{}/nope", h.admin))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    h.shutdown().await;
}

/// `resp.json()` needs reqwest's json feature; parse by hand instead.
trait JsonValue {
    async fn json_value(self) -> Value;
}

impl JsonValue for reqwest::Response {
    async fn json_value(self) -> Value {
        serde_json::from_str(&self.text().await.unwrap()).unwrap()
    }
}

#[tokio::test]
async fn requests_act_in_their_keys_workspace() {
    let mut h = harness!();
    let link = h.create(json!({"url": "https://example.com/"})).await;
    let code = link["code"].as_str().unwrap().to_owned();
    let alice_ws = h.store.personal_workspace("alice").await.unwrap();
    let bob_ws = h.store.personal_workspace("bob").await.unwrap();

    // A second person's key in alice's workspace: links belong to the
    // workspace, not to whoever created them, so carol sees and edits them.
    let carol = relink_server::auth::generate_key();
    sqlx::query(
        "WITH m AS (INSERT INTO workspace_members (workspace_id, member, role)
                    VALUES ($1, 'carol', 'editor'))
         INSERT INTO api_keys (owner, name, key_hash, workspace_id) VALUES ('carol', '', $2, $1)",
    )
    .bind(alice_ws)
    .bind(&relink_server::auth::hash_key(&carol)[..])
    .execute(h.store.pool())
    .await
    .unwrap();
    let (status, list) = h.api(Method::GET, "/v1/links", &carol, None).await;
    assert_eq!(status, 200);
    assert_eq!(list["links"][0]["code"], code.as_str());
    let (status, patched) = h
        .api(
            Method::PATCH,
            &format!("/v1/links/{code}"),
            &carol,
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!((status, &patched["enabled"]), (200, &json!(false)));
    let (status, made) = h
        .api(
            Method::POST,
            "/v1/links",
            &carol,
            Some(json!({"url": "https://example.org/"})),
        )
        .await;
    assert_eq!(status, 201, "{made}");
    let made_code = made["code"].as_str().unwrap();
    let stored = h.store.link_by_code(made_code).await.unwrap().unwrap();
    assert_eq!(
        (stored.workspace_id, stored.owner.as_str()),
        (alice_ws, "carol"),
        "filed in the key's workspace, created by the key's owner"
    );
    let (_, list) = h.api(Method::GET, "/v1/links", &h.alice, None).await;
    assert_eq!(list["links"].as_array().unwrap().len(), 2);

    // Naming the key's own workspace is fine; naming another is refused
    // before anything is read, and a malformed ID is a client error.
    let send = |key: &str, ws: &str| {
        h.http
            .get(format!("{}/v1/links/{code}", h.base))
            .bearer_auth(key)
            .header("relink-workspace", ws)
            .send()
    };
    let r = send(&h.alice, &alice_ws.to_string()).await.unwrap();
    assert_eq!(r.status(), 200);
    let r = send(&h.alice, &bob_ws.to_string()).await.unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(r.json_value().await["error"]["code"], "permission_denied");
    let r = send(&h.bob, &alice_ws.to_string()).await.unwrap();
    assert_eq!(r.status(), 403, "bob cannot reach into alice's workspace");
    for bad in ["0", "-1", "abc", "1.5"] {
        let r = send(&h.alice, bad).await.unwrap();
        assert_eq!(r.status(), 400, "{bad}");
        assert_eq!(r.json_value().await["error"]["code"], "invalid_argument");
    }
    h.shutdown().await;
}

/// `rules` as the API returns them for `body`, after checking `status`.
fn rules_of(status: u16, body: &Value) -> Value {
    assert_eq!(status, 200, "{body}");
    body["rules"].clone()
}

#[tokio::test]
async fn rules_are_validated_stored_and_replaced() {
    let mut h = harness!();
    // A link without rules says so with an empty list.
    let plain = h.create(json!({"url": "https://example.com/"})).await;
    assert_eq!(plain["rules"], json!([]));

    let rules = json!([
        {"if": {"all": [{"country": ["us", "CA"]}, {"os": ["ios"]}]},
         "url": "https://Apps.Example.com/app"},
        {"if": {"any": [{"language": ["de"]}, {"region": ["CH-ZH"]}]},
         "url": "https://example.com/de"},
        {"if": {"not": {"time": {"days": ["sat", "sun"], "hours": ["09:00", "17:00"],
                                 "utc_offset_minutes": -300}}},
         "url": "https://example.com/closed"},
        {"if": {"query": {"name": "utm_source", "values": ["newsletter"]}},
         "url": "https://example.com/welcome"},
        {"if": {"referrer": ["news.example.org"]}, "url": "https://example.com/news"},
        {"if": {"device": ["mobile"]}, "url": "https://example.com/m"},
        {"if": {"browser": ["firefox"]}, "url": "https://example.com/ff"},
    ]);
    let link = h
        .create(json!({"url": "https://example.com/", "rules": rules}))
        .await;
    let code = link["code"].as_str().unwrap().to_owned();
    // Destinations are normalised as link destinations are; the rest is
    // kept as written, in order.
    let mut expected = rules.clone();
    expected[0]["url"] = json!("https://apps.example.com/app");
    assert_eq!(link["rules"], expected);
    let path = format!("/v1/links/{code}");
    let (status, got) = h.api(Method::GET, &path, &h.alice, None).await;
    assert_eq!(rules_of(status, &got), expected);
    let (status, list) = h.api(Method::GET, "/v1/links", &h.alice, None).await;
    assert_eq!(status, 200);
    let listed = list["links"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["code"] == code.as_str())
        .unwrap();
    assert_eq!(listed["rules"], expected);

    // A patch that leaves rules out keeps them.
    let (status, patched) = h
        .api(
            Method::PATCH,
            &path,
            &h.alice,
            Some(json!({"redirect_type": 301})),
        )
        .await;
    assert_eq!(rules_of(status, &patched), expected);

    // A patch with rules replaces the whole list.
    let one = json!([{"if": {"country": ["DE"]}, "url": "https://example.com/de"}]);
    let (status, patched) = h
        .api(Method::PATCH, &path, &h.alice, Some(json!({"rules": one})))
        .await;
    assert_eq!(rules_of(status, &patched), one);

    // null and [] both remove them.
    for empty in [Value::Null, json!([])] {
        let (status, patched) = h
            .api(Method::PATCH, &path, &h.alice, Some(json!({"rules": one})))
            .await;
        assert_eq!(rules_of(status, &patched), one);
        let (status, cleared) = h
            .api(
                Method::PATCH,
                &path,
                &h.alice,
                Some(json!({"rules": empty})),
            )
            .await;
        assert_eq!(rules_of(status, &cleared), json!([]));
    }

    // The bounds are inclusive: 32 rules and 64 conditions in all.
    let leaf = json!({"country": ["US"]});
    let two = json!({"all": [leaf, leaf]});
    let at_limit: Vec<Value> = (0..32)
        .map(|i| json!({"if": two, "url": format!("https://example.com/{i}")}))
        .collect();
    let (status, patched) = h
        .api(
            Method::PATCH,
            &path,
            &h.alice,
            Some(json!({"rules": at_limit})),
        )
        .await;
    assert_eq!(rules_of(status, &patched).as_array().unwrap().len(), 32);
    // So is the nesting limit: eight levels of not around a leaf.
    let mut deep = leaf.clone();
    for _ in 0..8 {
        deep = json!({"not": deep});
    }
    let (status, patched) = h
        .api(
            Method::PATCH,
            &path,
            &h.alice,
            Some(json!({"rules": [{"if": deep, "url": "https://example.com/"}]})),
        )
        .await;
    assert_eq!(rules_of(status, &patched)[0]["if"], deep);

    // A refused patch changes nothing.
    let (status, body) = h
        .api(
            Method::PATCH,
            &path,
            &h.alice,
            Some(json!({"enabled": false,
                        "rules": [{"if": {"os": ["beos"]}, "url": "https://example.com/"}]})),
        )
        .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "invalid_argument");
    assert_eq!(
        body["error"]["message"],
        "rules[0].if.os[0]: \"beos\" is not a known value"
    );
    let (status, got) = h.api(Method::GET, &path, &h.alice, None).await;
    assert_eq!(status, 200);
    assert_eq!(got["enabled"], true);
    assert_eq!(got["rules"][0]["if"], deep);
    h.shutdown().await;
}

#[tokio::test]
async fn invalid_rules_are_refused_with_their_path() {
    let mut h = harness!();
    let url = "https://example.com/r";
    // One rule with this condition.
    let rule = |cond: Value| json!([{"if": cond, "url": url}]);
    let leaf = json!({"country": ["US"]});
    let mut too_deep = leaf.clone();
    for _ in 0..9 {
        too_deep = json!({"not": too_deep});
    }
    let too_many_rules: Vec<Value> = (0..33).map(|_| json!({"if": leaf, "url": url})).collect();
    let too_many_leaves: Vec<Value> = (0..5)
        .map(|_| json!({"if": {"any": vec![leaf.clone(); 13]}, "url": url}))
        .collect();
    let countries: Vec<String> = (0..301)
        .map(|i| {
            let b = [b'A' + (i / 26 % 26) as u8, b'A' + (i % 26) as u8];
            String::from_utf8(b.to_vec()).unwrap()
        })
        .collect();

    // (rules, the start of the error message)
    let cases: Vec<(Value, &str)> = vec![
        // Shapes serde refuses before compilation.
        (json!({"if": leaf, "url": url}), "invalid JSON body"),
        (
            json!([{"if": leaf}]),
            "invalid JSON body: missing field `url`",
        ),
        (
            json!([{"url": url}]),
            "invalid JSON body: missing field `if`",
        ),
        (
            json!([{"if": leaf, "url": url, "weight": 2}]),
            "invalid JSON body: unknown field `weight`",
        ),
        (
            rule(json!({"planet": ["mars"]})),
            "invalid JSON body: unknown variant `planet`",
        ),
        (
            rule(json!({"country": "US"})),
            "invalid JSON body: invalid type",
        ),
        (
            rule(json!({"time": {"weekdays": ["mon"]}})),
            "invalid JSON body: unknown field `weekdays`",
        ),
        // Destinations follow the destination policy.
        (
            json!([{"if": leaf, "url": "ftp://example.com/"}]),
            "rules[0].url: ",
        ),
        (
            json!([{"if": leaf, "url": "http://localhost/"}]),
            "rules[0].url: ",
        ),
        // Every leaf's values, by path.
        (rule(json!({"all": []})), "rules[0].if.all: "),
        (rule(json!({"any": []})), "rules[0].if.any: "),
        (rule(json!({"country": []})), "rules[0].if.country: "),
        (
            rule(json!({"country": ["USA"]})),
            "rules[0].if.country[0]: ",
        ),
        (rule(json!({"region": ["US"]})), "rules[0].if.region[0]: "),
        (
            rule(json!({"device": ["phone"]})),
            "rules[0].if.device[0]: ",
        ),
        (rule(json!({"os": ["iOS"]})), "rules[0].if.os[0]: "),
        (rule(json!({"browser": ["ie"]})), "rules[0].if.browser[0]: "),
        (
            rule(json!({"language": ["en_US"]})),
            "rules[0].if.language[0]: ",
        ),
        (
            rule(json!({"referrer": ["https://example.com/"]})),
            "rules[0].if.referrer[0]: ",
        ),
        (rule(json!({"time": {}})), "rules[0].if.time: "),
        (
            rule(
                json!({"time": {"after": "2026-01-02T00:00:00Z", "before": "2026-01-01T00:00:00Z"}}),
            ),
            "rules[0].if.time.before: ",
        ),
        (
            rule(json!({"time": {"days": ["monday"]}})),
            "rules[0].if.time.days[0]: ",
        ),
        (
            rule(json!({"time": {"hours": ["25:00", "06:00"]}})),
            "rules[0].if.time.hours[0]: ",
        ),
        (
            rule(json!({"time": {"days": ["mon"], "utc_offset_minutes": 900}})),
            "rules[0].if.time.utc_offset_minutes: ",
        ),
        (
            rule(json!({"query": {"name": ""}})),
            "rules[0].if.query.name: ",
        ),
        (
            rule(json!({"query": {"name": "a", "values": []}})),
            "rules[0].if.query.values: ",
        ),
        // A later rule, deep inside, is named exactly.
        (
            json!([{"if": leaf, "url": url},
                   {"if": {"not": {"all": [{"os": ["ios"]}, {"os": []}]}}, "url": url}]),
            "rules[1].if.not.all[1].os: ",
        ),
        // The bounds.
        (
            rule(too_deep),
            "rules[0].if.not.not.not.not.not.not.not.not.not: conditions nest at most 8 deep",
        ),
        (json!(too_many_rules), "rules: at most 32 rules"),
        (
            json!(too_many_leaves),
            "rules[4]: rules may hold at most 64 conditions in all",
        ),
        (
            rule(json!({"country": countries})),
            "rules[0].if.country: at most 300 values",
        ),
    ];
    assert!(cases.len() >= 30, "{} cases", cases.len());
    for (rules, expected) in &cases {
        let (status, body) = h
            .api(
                Method::POST,
                "/v1/links",
                &h.alice,
                Some(json!({"url": url, "rules": rules})),
            )
            .await;
        assert_eq!(status, 400, "{rules}: {body}");
        assert_eq!(body["error"]["code"], "invalid_argument", "{rules}");
        let message = body["error"]["message"].as_str().unwrap();
        assert!(
            message.starts_with(expected),
            "{rules}: {message:?} does not start with {expected:?}"
        );
    }
    // None of them made a link.
    let (status, list) = h.api(Method::GET, "/v1/links", &h.alice, None).await;
    assert_eq!(status, 200);
    assert_eq!(list["links"], json!([]));

    // An update is checked the same way and changes nothing.
    let link = h.create(json!({"url": url})).await;
    let path = format!("/v1/links/{}", link["code"].as_str().unwrap());
    for (rules, expected) in &cases {
        let (status, body) = h
            .api(
                Method::PATCH,
                &path,
                &h.alice,
                Some(json!({"rules": rules})),
            )
            .await;
        assert_eq!(status, 400, "{rules}: {body}");
        let message = body["error"]["message"].as_str().unwrap();
        assert!(message.starts_with(expected), "{rules}: {message:?}");
    }
    let (status, got) = h.api(Method::GET, &path, &h.alice, None).await;
    assert_eq!(status, 200);
    assert_eq!(got["rules"], json!([]));
    h.shutdown().await;
}

#[tokio::test]
async fn app_targets_are_validated_and_refused_with_their_path() {
    let mut h = harness!();
    let url = "https://example.com/r";
    let android = |package: &str, link: &str| json!({"android": {"package": package, "url": link}});
    // (app, the start of the error message)
    let cases: Vec<(Value, &str)> = vec![
        (json!({"windows": {}}), "invalid JSON body"),
        (json!({"ios": {}}), "invalid JSON body"),
        (
            json!({"ios": {"store_url": url, "x": 1}}),
            "invalid JSON body",
        ),
        (
            json!({"android": {"package": "com.example.app"}}),
            "invalid JSON body",
        ),
        (
            json!({"ios": {"store_url": "ftp://apps.apple.com/"}}),
            "app.ios.store_url: ",
        ),
        (
            json!({"ios": {"store_url": "https://localhost/"}}),
            "app.ios.store_url: ",
        ),
        (android("app", "myapp://x"), "app.android.package: "),
        (android("com.1app", "myapp://x"), "app.android.package: "),
        (android("com.example.app", "myapp:x"), "app.android.url: "),
        (
            android("com.example.app", "http://example.com/"),
            "app.android.url: ",
        ),
        (
            android("com.example.app", "javascript://%0aalert(1)"),
            "app.android.url: ",
        ),
        (
            android("com.example.app", "intent://x"),
            "app.android.url: ",
        ),
        (
            android("com.example.app", "myapp://a#b"),
            "app.android.url: ",
        ),
        (
            android("com.example.app", "myapp://a b"),
            "app.android.url: ",
        ),
        (
            json!({"android": {"package": "com.example.app", "url": "myapp://x",
                               "store_url": "javascript:alert(1)"}}),
            "app.android.store_url: ",
        ),
    ];
    for (app, expected) in &cases {
        for patch in [false, true] {
            let (method, path) = if patch {
                (Method::PATCH, "/v1/links/apps-ok")
            } else {
                (Method::POST, "/v1/links")
            };
            let body = if patch {
                json!({ "app": app })
            } else {
                json!({"url": url, "alias": "apps-bad", "app": app})
            };
            if patch && h.api(Method::GET, path, &h.alice, None).await.0 == 404 {
                h.create(json!({"url": url, "alias": "apps-ok"})).await;
            }
            let (status, body) = h.api(method, path, &h.alice, Some(body)).await;
            assert_eq!(status, 400, "{app}: {body}");
            let msg = body["error"]["message"].as_str().unwrap();
            assert!(msg.starts_with(expected), "{app}: {msg}");
        }
    }
    // Nothing was created or changed.
    assert_eq!(
        h.api(Method::GET, "/v1/links/apps-bad", &h.alice, None)
            .await
            .0,
        404
    );
    let (_, l) = h
        .api(Method::GET, "/v1/links/apps-ok", &h.alice, None)
        .await;
    assert_eq!(l["app"], json!(null));

    // Stored as written, store URLs normalised; listed with the link; a
    // patch without `app` keeps it.
    let (status, l) = h
        .api(
            Method::PATCH,
            "/v1/links/apps-ok",
            &h.alice,
            Some(
                json!({"app": {"android": {"package": "com.example.app", "url": "myapp://x",
                                            "store_url": "HTTPS://Example.COM/get"}}}),
            ),
        )
        .await;
    assert_eq!(status, 200, "{l}");
    let want = json!({"android": {"package": "com.example.app", "url": "myapp://x",
                                  "store_url": "https://example.com/get"}});
    assert_eq!(l["app"], want);
    let (_, l) = h
        .api(
            Method::PATCH,
            "/v1/links/apps-ok",
            &h.alice,
            Some(json!({"enabled": true})),
        )
        .await;
    assert_eq!(l["app"], want);
    let (_, list) = h.api(Method::GET, "/v1/links", &h.alice, None).await;
    assert_eq!(list["links"][0]["app"], want);
    h.shutdown().await;
}

/// Every error code the server can answer with is in the OpenAPI document's
/// `Error.error.code` enum, which the SDKs' typed errors are generated from.
/// Reads each `ApiError::new(status, "code", ...)` in the server's sources
/// (the helpers in api.rs are written the same way) and fails naming any
/// code the document leaves out, or any it lists that nothing sends.
#[test]
fn openapi_error_codes_are_the_ones_the_server_sends() {
    let doc: Value = serde_json::from_str(relink_server::api::OPENAPI).unwrap();
    let documented: BTreeSet<String> = doc["components"]["schemas"]["Error"]["properties"]["error"]
        ["properties"]["code"]["enum"]
        .as_array()
        .expect("ErrorDetail.code is an enum")
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect();
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut sent = BTreeSet::new();
    for entry in std::fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for (at, _) in text.match_indices("ApiError::new(") {
            let rest = &text[at..];
            // The constructor's own definition has no string literal before
            // its body; skip it.
            let Some(open) = rest.find('"') else { continue };
            if rest[..open].contains('{') {
                continue;
            }
            let code: String = rest[open + 1..].chars().take_while(|c| *c != '"').collect();
            assert!(
                !code.is_empty() && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{}: an ApiError::new whose code is not a literal: {code:?}",
                path.display()
            );
            sent.insert(code);
        }
    }
    assert!(sent.len() >= 15, "found only {sent:?}");
    let missing: Vec<_> = sent.difference(&documented).collect();
    assert!(
        missing.is_empty(),
        "codes the OpenAPI document leaves out: {missing:?}"
    );
    let unused: Vec<_> = documented.difference(&sent).collect();
    assert!(
        unused.is_empty(),
        "documented codes nothing sends: {unused:?}"
    );
}
