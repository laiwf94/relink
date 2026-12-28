//! API v2 end to end (src/api_v2.rs): idempotency keys stored and replayed,
//! ETags and `If-Match` on links, domains, templates and webhooks, and the
//! deprecation headers on v1. The numbered cases are the conflict and
//! replay cases the week's plan asks for:
//!
//!  1. a create retried with its key is answered from storage, once made
//!  2. the same key with another body is refused
//!  3. the same key on another method and path is refused
//!  4. keys belong to their caller: another key's same key is its own
//!  5. an error answer is replayed with the new request's ID
//!  6. an alias conflict is replayed even once the alias is free
//!  7. a delete retried with its key is 204 again, not 404
//!  8. a key held by a running request is 409 with Retry-After
//!  9. a claim left unanswered past its time is taken over
//! 10. a key older than a day is used afresh, and purged
//! 11. concurrent requests with one key make one link
//! 12. the same key with another If-Match is refused
//! 13. unauthenticated requests claim nothing
//! 14. a link changed with a current If-Match gets a new ETag
//! 15. a link changed with a stale If-Match is 412 and unchanged
//! 16. a delete with a stale If-Match is 412 and keeps the link
//! 17. If-Match: * passes for any version, and a missing link is 404
//! 18. a link deleted and made again does not match its old ETag
//! 19. templates, webhooks and domains refuse stale If-Match too
//! 20. If-None-Match is 304 until the link changes

mod common;

use std::time::Duration;

use common::{Harness, admin_url};
use reqwest::Method;
use reqwest::header::HeaderMap;
use serde_json::{Value, json};

macro_rules! harness {
    ($($extra:expr),*) => {{
        let Some(admin) = admin_url() else { return };
        Harness::start(&admin, &[
            ("RELINK_JOBS_ENABLED", "false"),
            $($extra),*
        ]).await
    }};
}

/// One request: status, headers and JSON body (Null when empty).
async fn call(
    h: &Harness,
    method: Method,
    path: &str,
    key: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (u16, HeaderMap, Value) {
    let mut req = h
        .http
        .request(method, format!("{}{path}", h.base))
        .bearer_auth(key);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    if let Some(b) = body {
        req = req
            .header("content-type", "application/json")
            .body(b.to_string());
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let text = resp.text().await.unwrap();
    let json = if text.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or(Value::String(text))
    };
    (status, headers, json)
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

fn code(v: &Value) -> &str {
    v["error"]["code"].as_str().unwrap_or("")
}

async fn link_count(h: &Harness) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM links")
        .fetch_one(h.store.pool())
        .await
        .unwrap()
}

/// The caller name and workspace an idempotency key of `owner`'s key is
/// stored under.
async fn caller(h: &Harness, owner: &str) -> (String, i64) {
    let (id, ws): (i64, i64) =
        sqlx::query_as("SELECT id, workspace_id FROM api_keys WHERE owner = $1")
            .bind(owner)
            .fetch_one(h.store.pool())
            .await
            .unwrap();
    (format!("key:{id}"), ws)
}

#[tokio::test]
async fn writes_are_replayed_from_their_idempotency_key() {
    let mut h = harness!();
    let k = [("idempotency-key", "create-1")];
    let body = json!({"url": "https://example.com/one"});

    // 1. Made once, answered twice.
    let (s1, h1, first) = call(
        &h,
        Method::POST,
        "/v2/links",
        &h.alice,
        &k,
        Some(body.clone()),
    )
    .await;
    assert_eq!(s1, 201, "{first}");
    assert_eq!(header(&h1, "idempotent-replayed"), None);
    let code1 = first["code"].as_str().unwrap().to_owned();
    assert_eq!(
        header(&h1, "location"),
        Some(format!("/v2/links/{code1}").as_str()),
        "Location points at v2"
    );
    let etag = header(&h1, "etag").unwrap().to_owned();
    let (s2, h2, again) = call(
        &h,
        Method::POST,
        "/v2/links",
        &h.alice,
        &k,
        Some(body.clone()),
    )
    .await;
    assert_eq!(s2, 201);
    assert_eq!(again, first);
    assert_eq!(header(&h2, "idempotent-replayed"), Some("true"));
    assert_eq!(header(&h2, "location"), header(&h1, "location"));
    assert_eq!(header(&h2, "etag"), Some(etag.as_str()));
    assert_eq!(link_count(&h).await, 1);
    assert!(common::metric(&h.metrics().await, "relink_api_idempotent_replays_total") >= 1.0);

    // 2. The same key for another body.
    let (s, _, e) = call(
        &h,
        Method::POST,
        "/v2/links",
        &h.alice,
        &k,
        Some(json!({"url": "https://example.com/two"})),
    )
    .await;
    assert_eq!((s, code(&e)), (422, "idempotency_key_reused"), "{e}");

    // 3. The same key on another method and path.
    let (s, _, e) = call(
        &h,
        Method::PATCH,
        &format!("/v2/links/{code1}"),
        &h.alice,
        &k,
        Some(json!({"url": "https://example.com/one"})),
    )
    .await;
    assert_eq!((s, code(&e)), (422, "idempotency_key_reused"));
    assert_eq!(link_count(&h).await, 1);

    // 4. Bob's "create-1" is his own.
    let (s, hb, bobs) = call(
        &h,
        Method::POST,
        "/v2/links",
        &h.bob,
        &k,
        Some(body.clone()),
    )
    .await;
    assert_eq!(s, 201, "{bobs}");
    assert_eq!(header(&hb, "idempotent-replayed"), None);
    assert_ne!(bobs["code"], first["code"]);
    assert_eq!(link_count(&h).await, 2);

    // 5. An error answer is kept and given again, with this request's ID.
    let bad = [("idempotency-key", "bad-url")];
    let bad_body = json!({"url": "ftp://example.com/"});
    let (s, _, e1) = call(
        &h,
        Method::POST,
        "/v2/links",
        &h.alice,
        &bad,
        Some(bad_body.clone()),
    )
    .await;
    assert_eq!((s, code(&e1)), (400, "invalid_argument"), "{e1}");
    let (s, hr, e2) = call(
        &h,
        Method::POST,
        "/v2/links",
        &h.alice,
        &bad,
        Some(bad_body),
    )
    .await;
    assert_eq!((s, code(&e2)), (400, "invalid_argument"));
    assert_eq!(header(&hr, "idempotent-replayed"), Some("true"));
    assert_eq!(e1["error"]["message"], e2["error"]["message"]);
    assert_ne!(e1["error"]["request_id"], e2["error"]["request_id"]);
    assert_eq!(header(&hr, "content-type"), Some("application/json"));

    // 6. A conflict stays the answer to its key after the alias is freed.
    h.create(json!({"url": "https://example.com/", "alias": "taken"}))
        .await;
    let ck = [("idempotency-key", "alias-taken")];
    let alias = json!({"url": "https://example.com/mine", "alias": "taken"});
    let (s, _, e) = call(
        &h,
        Method::POST,
        "/v2/links",
        &h.alice,
        &ck,
        Some(alias.clone()),
    )
    .await;
    assert_eq!((s, code(&e)), (409, "already_exists"));
    let (s, _, _) = call(&h, Method::DELETE, "/v2/links/taken", &h.alice, &[], None).await;
    assert_eq!(s, 204);
    let (s, hr, e) = call(&h, Method::POST, "/v2/links", &h.alice, &ck, Some(alias)).await;
    assert_eq!((s, code(&e)), (409, "already_exists"));
    assert_eq!(header(&hr, "idempotent-replayed"), Some("true"));

    // 7. A delete retried is answered as it was the first time.
    let dk = [("idempotency-key", "delete-1")];
    let path = format!("/v2/links/{code1}");
    let (s, _, _) = call(&h, Method::DELETE, &path, &h.alice, &dk, None).await;
    assert_eq!(s, 204);
    let (s, hr, body) = call(&h, Method::DELETE, &path, &h.alice, &dk, None).await;
    assert_eq!((s, &body), (204, &Value::Null));
    assert_eq!(header(&hr, "idempotent-replayed"), Some("true"));
    // Without the key, the second delete is what it always was.
    let (s, _, e) = call(&h, Method::DELETE, &path, &h.alice, &[], None).await;
    assert_eq!((s, code(&e)), (404, "not_found"));

    // Keys that are not keys, and places that take none.
    for bad in ["has space", &"k".repeat(256)] {
        let (s, _, e) = call(
            &h,
            Method::POST,
            "/v2/links",
            &h.alice,
            &[("idempotency-key", bad)],
            Some(json!({"url": "https://example.com/"})),
        )
        .await;
        assert_eq!((s, code(&e)), (400, "invalid_argument"), "{bad}");
    }
    let (s, _, e) = call(&h, Method::GET, "/v2/links", &h.alice, &k, None).await;
    assert_eq!(
        (s, code(&e)),
        (400, "invalid_argument"),
        "a read takes no key"
    );
    let (s, _, e) = call(&h, Method::POST, "/v2/jobs/import", &h.alice, &k, None).await;
    assert_eq!((s, code(&e)), (400, "invalid_argument"), "{e}");
    h.shutdown().await;
}

#[tokio::test]
async fn claims_run_expire_and_are_purged() {
    let mut h = harness!();
    let (alice, ws) = caller(&h, "alice").await;
    let body = json!({"url": "https://example.com/"});
    // The fingerprint of the request below, so a planted row is "the same
    // request"; it is learnt from a first run.
    let k = [("idempotency-key", "learn")];
    let (s, _, _) = call(
        &h,
        Method::POST,
        "/v2/links",
        &h.alice,
        &k,
        Some(body.clone()),
    )
    .await;
    assert_eq!(s, 201);
    let fp: Vec<u8> = sqlx::query_scalar(
        "SELECT fingerprint FROM idempotency_keys WHERE caller = $1 AND key = 'learn'",
    )
    .bind(&alice)
    .fetch_one(h.store.pool())
    .await
    .unwrap();
    let plant = |key: &'static str, age: &'static str| {
        let alice = alice.clone();
        let fp = fp.clone();
        let pool = h.store.pool().clone();
        async move {
            sqlx::query(
                "INSERT INTO idempotency_keys (workspace_id, caller, key, fingerprint, created_at) \
                 VALUES ($1, $2, $3, $4, now() - $5::interval)",
            )
            .bind(ws)
            .bind(&alice)
            .bind(key)
            .bind(&fp)
            .bind(age)
            .execute(&pool)
            .await
            .unwrap();
        }
    };

    // 8. A request is still running with this key.
    plant("running", "1 second").await;
    let before = link_count(&h).await;
    let (s, hr, e) = call(
        &h,
        Method::POST,
        "/v2/links",
        &h.alice,
        &[("idempotency-key", "running")],
        Some(body.clone()),
    )
    .await;
    assert_eq!((s, code(&e)), (409, "idempotency_in_progress"), "{e}");
    assert_eq!(header(&hr, "retry-after"), Some("1"));
    assert_eq!(link_count(&h).await, before);

    // 9. One that never finished is taken over after five minutes.
    plant("abandoned", "6 minutes").await;
    let (s, hr, made) = call(
        &h,
        Method::POST,
        "/v2/links",
        &h.alice,
        &[("idempotency-key", "abandoned")],
        Some(body.clone()),
    )
    .await;
    assert_eq!(s, 201, "{made}");
    assert_eq!(header(&hr, "idempotent-replayed"), None);
    assert_eq!(link_count(&h).await, before + 1);

    // 10. An answer older than a day is forgotten: the key runs afresh.
    sqlx::query(
        "UPDATE idempotency_keys SET created_at = now() - interval '25 hours' WHERE key = 'learn'",
    )
    .execute(h.store.pool())
    .await
    .unwrap();
    let (s, hr, _) = call(
        &h,
        Method::POST,
        "/v2/links",
        &h.alice,
        &k,
        Some(body.clone()),
    )
    .await;
    assert_eq!(s, 201);
    assert_eq!(header(&hr, "idempotent-replayed"), None);
    assert_eq!(link_count(&h).await, before + 2);
    // 13. A caller that is not one claims nothing.
    let (s, _, _) = call(
        &h,
        Method::POST,
        "/v2/links",
        "rlk_not-a-key",
        &[("idempotency-key", "anon")],
        Some(body.clone()),
    )
    .await;
    assert_eq!(s, 401);
    let anon: i64 = sqlx::query_scalar("SELECT count(*) FROM idempotency_keys WHERE key = 'anon'")
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    assert_eq!(anon, 0);

    // ... and the maintenance purge deletes only what is past its day. Run
    // once the server has stopped: its own housekeeping purges keys too,
    // and its first pass, which starts with the server, can still be
    // running here and take the key first. Shutdown waits for it.
    h.shutdown().await;
    sqlx::query("UPDATE idempotency_keys SET created_at = now() - interval '25 hours' WHERE key = 'abandoned'")
        .execute(h.store.pool())
        .await
        .unwrap();
    assert_eq!(h.store.purge_idempotency_keys(100).await.unwrap(), 1);
    let left: Vec<String> = sqlx::query_scalar("SELECT key FROM idempotency_keys ORDER BY key")
        .fetch_all(h.store.pool())
        .await
        .unwrap();
    assert_eq!(left, ["learn", "running"]);
}

#[tokio::test]
async fn concurrent_retries_make_one_link() {
    let mut h = harness!();
    // 11. Eight at once: one runs; the others wait their turn or replay.
    let body = json!({"url": "https://example.com/race"});
    let calls = (0..8).map(|_| {
        call(
            &h,
            Method::POST,
            "/v2/links",
            &h.alice,
            &[("idempotency-key", "race")],
            Some(body.clone()),
        )
    });
    let answers = futures_util::future::join_all(calls).await;
    let made: Vec<&Value> = answers
        .iter()
        .filter(|(s, _, _)| *s == 201)
        .map(|(_, _, b)| b)
        .collect();
    for (s, _, b) in &answers {
        assert!(
            *s == 201 || (*s == 409 && code(b) == "idempotency_in_progress"),
            "{s} {b}"
        );
    }
    assert!(!made.is_empty());
    assert!(made.iter().all(|b| b["code"] == made[0]["code"]));
    assert_eq!(link_count(&h).await, 1);
    // A late retry gets the stored answer.
    let (s, hr, late) = call(
        &h,
        Method::POST,
        "/v2/links",
        &h.alice,
        &[("idempotency-key", "race")],
        Some(body),
    )
    .await;
    assert_eq!((s, header(&hr, "idempotent-replayed")), (201, Some("true")));
    assert_eq!(late["code"], made[0]["code"]);
    h.shutdown().await;
}

#[tokio::test]
async fn links_change_only_at_the_etag_they_were_read_at() {
    let mut h = harness!();
    let link = h.create(json!({"url": "https://example.com/a"})).await;
    let code_ = link["code"].as_str().unwrap().to_owned();
    let path = format!("/v2/links/{code_}");
    let (s, h0, _) = call(&h, Method::GET, &path, &h.alice, &[], None).await;
    assert_eq!(s, 200);
    let etag0 = header(&h0, "etag").unwrap().to_owned();

    // 20. Not modified while it is not.
    let (s, h304, body) = call(
        &h,
        Method::GET,
        &path,
        &h.alice,
        &[("if-none-match", &etag0)],
        None,
    )
    .await;
    assert_eq!((s, &body), (304, &Value::Null));
    assert_eq!(header(&h304, "etag"), Some(etag0.as_str()));

    // 14. A change at the current ETag.
    let (s, h1, changed) = call(
        &h,
        Method::PATCH,
        &path,
        &h.alice,
        &[("if-match", &etag0)],
        Some(json!({"url": "https://example.com/b"})),
    )
    .await;
    assert_eq!(s, 200, "{changed}");
    let etag1 = header(&h1, "etag").unwrap().to_owned();
    assert_ne!(etag1, etag0);
    assert_eq!(changed["version"], 2);
    let (s, _, _) = call(
        &h,
        Method::GET,
        &path,
        &h.alice,
        &[("if-none-match", &etag0)],
        None,
    )
    .await;
    assert_eq!(s, 200, "20. changed since");

    // 15. A change at the old ETag is refused and changes nothing.
    let (s, _, e) = call(
        &h,
        Method::PATCH,
        &path,
        &h.alice,
        &[("if-match", &etag0)],
        Some(json!({"url": "https://example.com/c"})),
    )
    .await;
    assert_eq!((s, code(&e)), (412, "precondition_failed"), "{e}");
    let (_, _, now) = call(&h, Method::GET, &path, &h.alice, &[], None).await;
    assert_eq!(now["destinations"][0]["url"], "https://example.com/b");
    assert_eq!(now["version"], 2);
    // One of several listed tags is enough.
    let list = format!("\"nope\", {etag1}");
    let (s, h2, _) = call(
        &h,
        Method::PATCH,
        &path,
        &h.alice,
        &[("if-match", &list)],
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!(s, 200);
    let etag2 = header(&h2, "etag").unwrap().to_owned();

    // 12. The same idempotency key with another If-Match is another request.
    let k = "patch-once";
    let (s, _, _) = call(
        &h,
        Method::PATCH,
        &path,
        &h.alice,
        &[("idempotency-key", k), ("if-match", &etag2)],
        Some(json!({"enabled": true})),
    )
    .await;
    assert_eq!(s, 200);
    let (s, _, e) = call(
        &h,
        Method::PATCH,
        &path,
        &h.alice,
        &[("idempotency-key", k), ("if-match", &etag1)],
        Some(json!({"enabled": true})),
    )
    .await;
    assert_eq!((s, code(&e)), (422, "idempotency_key_reused"));
    let (_, h3, _) = call(&h, Method::GET, &path, &h.alice, &[], None).await;
    let etag3 = header(&h3, "etag").unwrap().to_owned();

    // 16. A delete at a stale ETag keeps the link.
    let (s, _, e) = call(
        &h,
        Method::DELETE,
        &path,
        &h.alice,
        &[("if-match", &etag2)],
        None,
    )
    .await;
    assert_eq!((s, code(&e)), (412, "precondition_failed"));
    let (s, _, _) = call(&h, Method::GET, &path, &h.alice, &[], None).await;
    assert_eq!(s, 200, "still there");
    // A weak tag never matches If-Match.
    let weak = format!("W/{etag3}");
    let (s, _, _) = call(
        &h,
        Method::DELETE,
        &path,
        &h.alice,
        &[("if-match", &weak)],
        None,
    )
    .await;
    assert_eq!(s, 412);

    // 17. "*" is any version; a missing link is still not found.
    let (s, _, _) = call(
        &h,
        Method::DELETE,
        &path,
        &h.alice,
        &[("if-match", "*")],
        None,
    )
    .await;
    assert_eq!(s, 204);
    let (s, _, e) = call(
        &h,
        Method::DELETE,
        &path,
        &h.alice,
        &[("if-match", "*")],
        None,
    )
    .await;
    assert_eq!((s, code(&e)), (404, "not_found"));

    // 18. Made again with the same code, it is a new link to If-Match.
    let again = h
        .create(json!({"url": "https://example.com/a", "alias": code_}))
        .await;
    assert_eq!(again["version"], 1);
    let (s, _, e) = call(
        &h,
        Method::PATCH,
        &path,
        &h.alice,
        &[("if-match", &etag0)],
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!((s, code(&e)), (412, "precondition_failed"));

    // If-Match that is not one, and where v2 does not check it.
    let (s, _, e) = call(
        &h,
        Method::PATCH,
        &path,
        &h.alice,
        &[("if-match", "unquoted")],
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!((s, code(&e)), (400, "invalid_argument"));
    let (s, _, e) = call(
        &h,
        Method::POST,
        "/v2/links",
        &h.alice,
        &[("if-match", "*")],
        Some(json!({"url": "https://example.com/"})),
    )
    .await;
    assert_eq!((s, code(&e)), (400, "invalid_argument"), "{e}");
    // v1 goes on ignoring it there, as it always did.
    let (s, _, _) = call(
        &h,
        Method::POST,
        "/v1/links",
        &h.alice,
        &[("if-match", "*")],
        Some(json!({"url": "https://example.com/"})),
    )
    .await;
    assert_eq!(s, 201);
    h.shutdown().await;
}

#[tokio::test]
async fn templates_webhooks_and_domains_check_if_match() {
    let mut h = harness!();
    // 19. Each of the other three: a stale If-Match is refused on PATCH
    // and DELETE, a current one passes, and the answer carries the new
    // ETag.
    let cases = [
        (
            "/v2/templates",
            json!({"name": "news", "utm": {"source": "news"}}),
            "/v2/templates/news".to_owned(),
            json!({"description": "changed"}),
        ),
        (
            "/v2/webhooks",
            json!({"url": "https://hooks.relink-docs.net/in", "events": ["link.created"]}),
            String::new(),
            json!({"description": "changed"}),
        ),
        (
            "/v2/domains",
            json!({"hostname": "go.relink-docs.net"}),
            "/v2/domains/go.relink-docs.net".to_owned(),
            json!({"root_url": "https://example.com/"}),
        ),
    ];
    for (collection, create, path, patch) in cases {
        let (s, hc, made) = call(&h, Method::POST, collection, &h.alice, &[], Some(create)).await;
        assert_eq!(s, 201, "{collection}: {made}");
        let path = if path.is_empty() {
            header(&hc, "location").unwrap().to_owned()
        } else {
            path
        };
        assert!(path.starts_with("/v2/"), "{path}");
        let etag0 = header(&hc, "etag").unwrap().to_owned();
        let (s, hg, _) = call(&h, Method::GET, &path, &h.alice, &[], None).await;
        assert_eq!(
            (s, header(&hg, "etag")),
            (200, Some(etag0.as_str())),
            "{path}"
        );
        // updated_at moves at microsecond resolution; make sure it can.
        tokio::time::sleep(Duration::from_millis(2)).await;
        let (s, h1, _) = call(
            &h,
            Method::PATCH,
            &path,
            &h.alice,
            &[("if-match", &etag0)],
            Some(patch.clone()),
        )
        .await;
        assert_eq!(s, 200, "{path}");
        let etag1 = header(&h1, "etag").unwrap().to_owned();
        assert_ne!(etag1, etag0, "{path}");
        let (s, _, e) = call(
            &h,
            Method::PATCH,
            &path,
            &h.alice,
            &[("if-match", &etag0)],
            Some(patch),
        )
        .await;
        assert_eq!((s, code(&e)), (412, "precondition_failed"), "{path}");
        let (s, _, _) = call(
            &h,
            Method::DELETE,
            &path,
            &h.alice,
            &[("if-match", &etag0)],
            None,
        )
        .await;
        assert_eq!(s, 412, "{path}");
        let (s, _, _) = call(&h, Method::GET, &path, &h.alice, &[], None).await;
        assert_eq!(s, 200, "{path} is still there");
        let (s, _, _) = call(
            &h,
            Method::DELETE,
            &path,
            &h.alice,
            &[("if-match", &etag1)],
            None,
        )
        .await;
        assert_eq!(s, 204, "{path}");
    }
    h.shutdown().await;
}

#[tokio::test]
async fn v1_says_when_it_ends_and_v2_does_not() {
    let mut h = harness!();
    let (s, h1, _) = call(&h, Method::GET, "/v1/links", &h.alice, &[], None).await;
    assert_eq!(s, 200);
    assert_eq!(header(&h1, "deprecation"), Some("@1799020800"));
    assert_eq!(header(&h1, "sunset"), Some("Mon, 05 Jul 2027 00:00:00 GMT"));
    assert_eq!(
        header(&h1, "link"),
        Some("</v2/links>; rel=\"successor-version\"")
    );
    // Errors on v1 say so too.
    let (s, h1, _) = call(&h, Method::GET, "/v1/links/nope", &h.alice, &[], None).await;
    assert_eq!(s, 404);
    assert!(h1.contains_key("sunset"));
    let (s, h2, list) = call(&h, Method::GET, "/v2/links", &h.alice, &[], None).await;
    assert_eq!(s, 200, "{list}");
    assert!(list["links"].is_array());
    assert!(!h2.contains_key("sunset") && !h2.contains_key("deprecation"));
    // The edge's routes are not part of v2, and are not deprecated.
    let (s, _, e) = call(&h, Method::POST, "/v2/edge/clicks", &h.alice, &[], None).await;
    assert_eq!((s, code(&e)), (404, "not_found"));
    let (_, he, _) = call(&h, Method::POST, "/v1/edge/clicks", "x", &[], None).await;
    assert!(!he.contains_key("sunset"));
    // Unknown v2 paths are the API's 404.
    let (s, _, e) = call(&h, Method::GET, "/v2/nothing", &h.alice, &[], None).await;
    assert_eq!((s, code(&e)), (404, "not_found"));
    let (s, _, e) = call(&h, Method::GET, "/v2", &h.alice, &[], None).await;
    assert_eq!((s, code(&e)), (404, "not_found"));
    h.shutdown().await;
}
