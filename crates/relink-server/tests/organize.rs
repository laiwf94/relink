//! Tags, folders and search end to end: links tagged and filed at create
//! and by PATCH, list filters for tags, folders and search text alone and
//! together with paging, the tag and folder listings, workspace isolation,
//! versions and rollbacks that leave organisation alone, the audit log,
//! CSV import and export, and the indexes the filters are built for.

mod common;

use std::time::Duration;

use common::{Harness, admin_url};
use reqwest::Method;
use serde_json::{Value, json};

macro_rules! harness {
    () => {{
        let Some(admin) = admin_url() else { return };
        Harness::start(&admin, &[]).await
    }};
}

fn message(v: &Value) -> &str {
    v["error"]["message"].as_str().unwrap_or("")
}

/// The codes `GET /v1/links?{query}` lists, in order, following every page.
async fn codes(h: &Harness, key: &str, query: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut path = format!("/v1/links?limit=2&{query}");
        if let Some(c) = &cursor {
            path.push_str(&format!("&cursor={c}"));
        }
        let (status, page) = h.api(Method::GET, &path, key, None).await;
        assert_eq!(status, 200, "{path}: {page}");
        for l in page["links"].as_array().unwrap() {
            out.push(l["code"].as_str().unwrap().to_owned());
        }
        match page["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_owned()),
            None => return out,
        }
    }
}

/// `query` URL-encoded the way a browser would send it.
fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[tokio::test]
async fn links_are_tagged_filed_and_found() {
    let mut h = harness!();
    let link = h
        .create(json!({
            "alias": "spring-sale",
            "url": "https://Shop.example.com/Spring?ref=50%25_off",
            "tags": ["Launch", "q3", "launch", " Été "],
            "folder": "  Clients/Acme "
        }))
        .await;
    assert_eq!(link["tags"], json!(["launch", "q3", "été"]));
    assert_eq!(link["folder"], "Clients/Acme");
    // A fixed code: a random one could contain the text searched for.
    let plain = h
        .create(json!({"alias": "plain", "url": "https://example.org/"}))
        .await;
    assert_eq!(plain["tags"], json!([]));
    assert_eq!(plain["folder"], Value::Null);
    let plain = plain["code"].as_str().unwrap().to_owned();
    h.create(json!({
        "alias": "autumn",
        "destinations": [
            {"url": "https://blog.example.net/autumn", "weight": 1},
            {"url": "https://shop.example.com/fall", "weight": 1}
        ],
        "tags": ["q3"],
        "folder": "Clients/Acme"
    }))
    .await;
    h.create(json!({"alias": "winter", "url": "https://example.com/w", "tags": ["q4", "launch"], "folder": "clients/acme"}))
        .await;

    // Tags: every one named must be there, in any case.
    assert_eq!(
        codes(&h, &h.alice, "tag=q3").await,
        ["autumn", "spring-sale"]
    );
    assert_eq!(
        codes(&h, &h.alice, "tag=LAUNCH").await,
        ["winter", "spring-sale"]
    );
    assert_eq!(codes(&h, &h.alice, "tag=launch,q3").await, ["spring-sale"]);
    assert_eq!(
        codes(&h, &h.alice, &format!("tag={}", enc("été"))).await,
        ["spring-sale"]
    );
    assert!(codes(&h, &h.alice, "tag=q3,q4").await.is_empty());
    // Folders match exactly; empty is "in no folder".
    assert_eq!(
        codes(&h, &h.alice, &format!("folder={}", enc("Clients/Acme"))).await,
        ["autumn", "spring-sale"]
    );
    assert_eq!(
        codes(&h, &h.alice, "folder=clients%2Facme").await,
        ["winter"]
    );
    assert_eq!(codes(&h, &h.alice, "folder=").await, [plain.as_str()]);
    assert!(codes(&h, &h.alice, "folder=Nowhere").await.is_empty());
    // Search: the code or any destination, ignoring case.
    assert_eq!(
        codes(&h, &h.alice, "q=SHOP.example").await,
        ["autumn", "spring-sale"]
    );
    assert_eq!(codes(&h, &h.alice, "q=sale").await, ["spring-sale"]);
    assert_eq!(
        codes(&h, &h.alice, "q=blog.example.net%2Fau").await,
        ["autumn"]
    );
    assert_eq!(
        codes(&h, &h.alice, "q=w").await,
        ["winter"],
        "shorter than a trigram, still a substring match"
    );
    assert_eq!(
        codes(&h, &h.alice, "q=EX").await,
        ["winter", "autumn", plain.as_str(), "spring-sale"]
    );
    // LIKE wildcards are literal: the URL has "50%25_off", and "0_2"
    // would match "0%2" if _ were a wildcard.
    assert_eq!(
        codes(&h, &h.alice, &format!("q={}", enc("%25_OFF"))).await,
        ["spring-sale"]
    );
    assert!(
        codes(&h, &h.alice, &format!("q={}", enc("0_2")))
            .await
            .is_empty()
    );
    assert!(
        codes(&h, &h.alice, &format!("q={}", enc("50%off")))
            .await
            .is_empty()
    );
    // The JSON-ness of the stored destinations is not searchable.
    assert!(codes(&h, &h.alice, "q=weight").await.is_empty());
    assert!(codes(&h, &h.alice, "q=url").await.is_empty());
    // Together, every filter must match.
    assert_eq!(
        codes(&h, &h.alice, "tag=q3&folder=Clients%2FAcme&q=fall").await,
        ["autumn"]
    );
    assert!(
        codes(&h, &h.alice, "tag=q4&folder=Clients%2FAcme")
            .await
            .is_empty()
    );
    // Unfiltered, everything, newest first.
    assert_eq!(
        codes(&h, &h.alice, "").await,
        ["winter", "autumn", plain.as_str(), "spring-sale"]
    );

    for (query, why) in [
        ("tag=a,b,c,d,e,f", "tag: at most 5 tags"),
        ("tag=a,,b", "tag: a tag cannot be empty"),
        (
            "tag=100%25",
            "tag: \"100%\" has '%'; a tag is letters, digits and - _ . : / + #",
        ),
        ("folder=%20", "folder: a folder name cannot be empty"),
        ("q=", "q: cannot be empty"),
        ("q=%20%20", "q: cannot be empty"),
    ] {
        let (status, err) = h
            .api(Method::GET, &format!("/v1/links?{query}"), &h.alice, None)
            .await;
        assert_eq!(status, 400, "{query}");
        assert_eq!(message(&err), why, "{query}");
    }
    let long = "x".repeat(101);
    let (status, err) = h
        .api(Method::GET, &format!("/v1/links?q={long}"), &h.alice, None)
        .await;
    assert_eq!(status, 400);
    assert_eq!(message(&err), "q: at most 100 characters");
    let (status, err) = h.api(Method::GET, "/v1/links?tags=a", &h.alice, None).await;
    assert_eq!(status, 400, "unknown parameters are refused: {err}");

    for (body, why) in [
        (
            json!({"url": "https://example.com/x", "tags": ["two words"]}),
            "tags: \"two words\" has ' '; a tag is letters, digits and - _ . : / + #",
        ),
        (
            json!({"url": "https://example.com/x", "tags": [""]}),
            "tags: a tag cannot be empty",
        ),
        (
            json!({"url": "https://example.com/x", "tags": (0..21).map(|i| format!("t{i}")).collect::<Vec<_>>()}),
            "tags: a link has at most 20 tags",
        ),
        (
            json!({"url": "https://example.com/x", "folder": ""}),
            "folder: a folder name cannot be empty",
        ),
        (
            json!({"url": "https://example.com/x", "folder": "a\tb"}),
            "folder: a folder name cannot have control characters",
        ),
        (
            json!({"url": "https://example.com/x", "folder": "x".repeat(65)}),
            "folder: a folder name is at most 64 characters",
        ),
    ] {
        let (status, err) = h
            .api(Method::POST, "/v1/links", &h.alice, Some(body.clone()))
            .await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(message(&err), why, "{body}");
    }

    // The listings count links per tag and folder, by name.
    let (status, tags) = h.api(Method::GET, "/v1/tags", &h.alice, None).await;
    assert_eq!(status, 200);
    assert_eq!(
        tags,
        json!({"tags": [
            {"name": "launch", "links": 2},
            {"name": "q3", "links": 2},
            {"name": "q4", "links": 1},
            {"name": "été", "links": 1}
        ]})
    );
    let (status, folders) = h.api(Method::GET, "/v1/folders", &h.alice, None).await;
    assert_eq!(status, 200);
    assert_eq!(
        folders,
        json!({"folders": [
            {"name": "Clients/Acme", "links": 2},
            {"name": "clients/acme", "links": 1}
        ]})
    );

    // Another workspace sees none of it, and its own tags only.
    h.api(
        Method::POST,
        "/v1/links",
        &h.bob,
        Some(json!({"url": "https://shop.example.com/bob", "tags": ["q3"], "folder": "Clients/Acme"})),
    )
    .await;
    assert_eq!(
        codes(&h, &h.bob, "tag=q3&folder=Clients%2FAcme&q=shop")
            .await
            .len(),
        1
    );
    assert_eq!(codes(&h, &h.alice, "q=bob").await, Vec::<String>::new());
    let (_, tags) = h.api(Method::GET, "/v1/tags", &h.bob, None).await;
    assert_eq!(tags, json!({"tags": [{"name": "q3", "links": 1}]}));
    let (_, folders) = h.api(Method::GET, "/v1/folders", &h.alice, None).await;
    assert_eq!(
        folders["folders"][0],
        json!({"name": "Clients/Acme", "links": 2})
    );
    h.shutdown().await;
}

#[tokio::test]
async fn patches_retag_and_refile_without_a_new_version() {
    let mut h = harness!();
    h.create(json!({"alias": "promo", "url": "https://example.com/a", "tags": ["old"], "folder": "Drafts"}))
        .await;
    let (status, link) = h
        .api(
            Method::PATCH,
            "/v1/links/promo",
            &h.alice,
            Some(json!({"tags": ["New", "live"], "folder": "Live"})),
        )
        .await;
    assert_eq!(status, 200, "{link}");
    assert_eq!(link["tags"], json!(["live", "new"]));
    assert_eq!(link["folder"], "Live");
    assert_eq!(link["version"], 1, "organisation is not part of a version");
    assert!(codes(&h, &h.alice, "tag=old").await.is_empty());
    assert_eq!(codes(&h, &h.alice, "tag=new&folder=Live").await, ["promo"]);

    // A real change makes version 2; rolling back to 1 keeps the tags.
    let (status, link) = h
        .api(
            Method::PATCH,
            "/v1/links/promo",
            &h.alice,
            Some(json!({"url": "https://example.com/b"})),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(link["version"], 2);
    let (status, link) = h
        .api(
            Method::POST,
            "/v1/links/promo/rollback",
            &h.alice,
            Some(json!({"version": 1})),
        )
        .await;
    assert_eq!(status, 200, "{link}");
    assert_eq!(link["destinations"][0]["url"], "https://example.com/a");
    assert_eq!(link["tags"], json!(["live", "new"]));
    assert_eq!(link["folder"], "Live");

    // null and [] clear; a patch of nothing but organisation is a change.
    let (status, link) = h
        .api(
            Method::PATCH,
            "/v1/links/promo",
            &h.alice,
            Some(json!({"tags": null, "folder": null})),
        )
        .await;
    assert_eq!(status, 200, "{link}");
    assert_eq!(link["tags"], json!([]));
    assert_eq!(link["folder"], Value::Null);
    let (status, link) = h
        .api(
            Method::PATCH,
            "/v1/links/promo",
            &h.alice,
            Some(json!({"tags": ["x"]})),
        )
        .await;
    assert_eq!(status, 200);
    let (status, link_after) = h
        .api(
            Method::PATCH,
            "/v1/links/promo",
            &h.alice,
            Some(json!({"tags": []})),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(link["tags"], json!(["x"]));
    assert_eq!(link_after["tags"], json!([]));
    assert_eq!(codes(&h, &h.alice, "folder=").await, ["promo"]);
    let (_, tags) = h.api(Method::GET, "/v1/tags", &h.alice, None).await;
    assert_eq!(tags, json!({"tags": []}));
    let (status, err) = h
        .api(
            Method::PATCH,
            "/v1/links/promo",
            &h.alice,
            Some(json!({"folder": " "})),
        )
        .await;
    assert_eq!(status, 400);
    assert_eq!(message(&err), "folder: a folder name cannot be empty");

    // The audit log shows organisation before and after.
    let (before, after): (Value, Value) = sqlx::query_as(
        "SELECT before, after FROM audit_log WHERE action = 'link.update' ORDER BY seq LIMIT 1",
    )
    .fetch_one(h.store.pool())
    .await
    .unwrap();
    assert_eq!(before["tags"], json!(["old"]));
    assert_eq!(before["folder"], "Drafts");
    assert_eq!(after["tags"], json!(["live", "new"]));
    assert_eq!(after["folder"], "Live");
    h.shutdown().await;
}

#[tokio::test]
async fn csv_imports_and_exports_carry_tags_and_folders() {
    let mut h = harness!();
    let csv = "code,url,tags,folder\n\
               one,https://example.com/1,\"Launch, q3\",Clients/Acme\n\
               two,https://example.com/2,,\n\
               bad,https://example.com/3,two words,\n";
    let resp = h
        .http
        .post(format!("{}/v1/jobs/import", h.base))
        .bearer_auth(&h.alice)
        .header("content-type", "text/csv")
        .body(csv)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let job: Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
    let id = job["id"].to_string();
    let finished = |state: &'static str, id: String| {
        let h = &h;
        async move {
            common::eventually(Duration::from_secs(20), || {
                let id = id.clone();
                async move {
                    let (_, job) = h
                        .api(Method::GET, &format!("/v1/jobs/{id}"), &h.alice, None)
                        .await;
                    job["state"] == state
                }
            })
            .await
        }
    };
    assert!(
        finished("succeeded", id.clone()).await,
        "the import did not finish"
    );
    let (_, job) = h
        .api(Method::GET, &format!("/v1/jobs/{id}"), &h.alice, None)
        .await;
    assert_eq!(job["succeeded"], 2, "{job}");
    assert_eq!(job["failed"], 1);
    assert!(
        job["errors"][0]["message"]
            .as_str()
            .unwrap()
            .starts_with("tags: \"two words\" has ' '"),
        "{job}"
    );
    assert_eq!(
        codes(&h, &h.alice, "tag=launch,q3&folder=Clients%2FAcme").await,
        ["one"]
    );
    assert_eq!(codes(&h, &h.alice, "folder=").await, ["two"]);

    let (status, export) = h
        .api(
            Method::POST,
            "/v1/jobs/export",
            &h.alice,
            Some(json!({"format": "csv"})),
        )
        .await;
    assert_eq!(status, 202);
    let id = export["id"].to_string();
    assert!(
        finished("succeeded", id.clone()).await,
        "the export did not finish"
    );
    let file = h
        .http
        .get(format!("{}/v1/jobs/{id}/output", h.base))
        .bearer_auth(&h.alice)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let lines: Vec<&str> = file.lines().collect();
    assert!(lines[0].contains(",conversion_window_days,tags,folder,version,"));
    assert!(
        lines[1].starts_with("one,,") && lines[1].contains(",\"launch,q3\",Clients/Acme,1,"),
        "{}",
        lines[1]
    );
    assert!(
        lines[2].starts_with("two,,") && lines[2].contains(",,,1,"),
        "{}",
        lines[2]
    );
    h.shutdown().await;
}

/// The filters' predicates are the ones the indexes of migration 0026 are
/// built for: with sequential scans off, the planner can serve each one
/// from its index (it would not if an expression differed). Plain index
/// scans are off too: on a table that was never analyzed the planner
/// guesses its size from the width of its rows, and a walk of the primary
/// key in `ORDER BY id` order, filtering as it goes, came within a few
/// cost units of the bitmap scan, so adding a column to `links` (migration
/// 0028) tipped it. A bitmap scan needs an index whose expression matches
/// the predicate, so the check is as strict as before.
///
/// With a single row the planner still had to choose between indexes that
/// cost the same, and the columns of migration 0037 tipped `workspace_id
/// = 1 AND folder = 'F'` to the `(workspace_id, id)` key. So the workspace
/// also holds 500 links with no tag, no folder and other URLs, and the
/// table is analyzed: each filter's own index is then the one that finds
/// its row, as on a real workspace, not one that ties.
#[tokio::test]
async fn filters_are_served_by_their_indexes() {
    let mut h = harness!();
    h.create(json!({"url": "https://example.com/", "tags": ["a"], "folder": "F"}))
        .await;
    sqlx::query(
        "INSERT INTO links (code, owner, workspace_id, destinations)
         SELECT 'filler-' || g, l.owner, l.workspace_id,
                '[{\"url\": \"https://filler.test/\", \"weight\": 1}]'::jsonb
           FROM generate_series(1, 500) AS g, (SELECT owner, workspace_id FROM links LIMIT 1) AS l",
    )
    .execute(h.store.pool())
    .await
    .unwrap();
    sqlx::query("ANALYZE links")
        .execute(h.store.pool())
        .await
        .unwrap();
    let mut conn = h.store.pool().acquire().await.unwrap();
    for setting in ["SET enable_seqscan = off", "SET enable_indexscan = off"] {
        sqlx::query(setting).execute(&mut *conn).await.unwrap();
    }
    for (predicate, index) in [
        ("tags @> ARRAY['a']", "links_tags"),
        ("workspace_id = 1 AND folder = 'F'", "links_folder"),
        (
            "relink_link_search_text(code, destinations) LIKE lower('%Example.com%')",
            "links_search",
        ),
    ] {
        let plan: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "EXPLAIN SELECT id FROM links WHERE {predicate} ORDER BY id DESC LIMIT 10"
        )))
        .fetch_all(&mut *conn)
        .await
        .unwrap();
        let plan = plan.join("\n");
        assert!(plan.contains(index), "{predicate}:\n{plan}");
    }
    drop(conn);
    h.shutdown().await;
}

/// More links than relink_filter_links reads in order before it turns to
/// the tag index: a tag on the newest links fills its page from the first
/// read, one only on the oldest is found by the second, and one on both
/// ends lists each link once, across pages.
#[tokio::test]
async fn tag_filters_reach_past_the_newest_ten_thousand() {
    let mut h = harness!();
    let first = h.create(json!({"url": "https://example.com/first"})).await;
    let (workspace_id, first_id): (i64, i64) =
        sqlx::query_as("SELECT workspace_id, id FROM links WHERE code = $1")
            .bind(first["code"].as_str().unwrap())
            .fetch_one(h.store.pool())
            .await
            .unwrap();
    // Links 1 to 10,100 after the first; tags by position.
    sqlx::query(
        "INSERT INTO links (code, owner, workspace_id, destinations, tags) \
         SELECT 'bulk' || i, 'alice', $1, '[{\"url\": \"https://example.com/b\", \"weight\": 1}]', \
                CASE WHEN i <= 3 THEN ARRAY['rare', 'split'] \
                     WHEN i > 10040 THEN ARRAY['common'] \
                     ELSE '{}' END \
                || CASE WHEN i > 10098 THEN ARRAY['split'] ELSE '{}' END \
           FROM generate_series(1, 10100) i ORDER BY i",
    )
    .bind(workspace_id)
    .execute(h.store.pool())
    .await
    .unwrap();
    let max_id: i64 = sqlx::query_scalar("SELECT max(id) FROM links")
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    assert_eq!(max_id, first_id + 10_100);

    assert_eq!(
        codes(&h, &h.alice, "tag=rare").await,
        ["bulk3", "bulk2", "bulk1"]
    );
    assert_eq!(
        codes(&h, &h.alice, "tag=split").await,
        ["bulk10100", "bulk10099", "bulk3", "bulk2", "bulk1"]
    );
    assert_eq!(
        codes(&h, &h.alice, "tag=split,rare&q=BULK").await,
        ["bulk3", "bulk2", "bulk1"]
    );
    let common = codes(&h, &h.alice, "tag=common").await;
    assert_eq!(common.len(), 60);
    assert_eq!(common[0], "bulk10100");
    assert_eq!(common[59], "bulk10041");
    // One full page straight from the ordered read.
    let (status, page) = h
        .api(Method::GET, "/v1/links?tag=common&limit=50", &h.alice, None)
        .await;
    assert_eq!(status, 200);
    assert_eq!(page["links"].as_array().unwrap().len(), 50);
    assert!(page["next_cursor"].is_string());
    assert!(codes(&h, &h.alice, "tag=nowhere").await.is_empty());
    // Another workspace's links are never candidates.
    assert!(codes(&h, &h.bob, "tag=rare").await.is_empty());
    let (_, tags) = h.api(Method::GET, "/v1/tags", &h.alice, None).await;
    assert_eq!(
        tags,
        json!({"tags": [
            {"name": "common", "links": 60},
            {"name": "rare", "links": 3},
            {"name": "split", "links": 5}
        ]})
    );

    // Without a workspace in the transaction the function finds nothing,
    // and only the tenant role may call it.
    let none: Vec<i64> =
        sqlx::query_scalar("SELECT relink_filter_links(NULL, 10, '{}', false, NULL, NULL)")
            .fetch_all(h.store.pool())
            .await
            .unwrap();
    assert!(none.is_empty());
    let granted: bool = sqlx::query_scalar(
        "SELECT has_function_privilege('relink_redirect', \
         'relink_filter_links(bigint, integer, text[], boolean, text, text)', 'EXECUTE')",
    )
    .fetch_one(h.store.pool())
    .await
    .unwrap();
    assert!(!granted);
    h.shutdown().await;
}
