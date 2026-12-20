//! A transaction-mode pooler in front of Postgres
//! (`RELINK_DATABASE_POOLER=transaction`, docs/DESIGN.md, "Connection
//! poolers"): every pool goes through it, migrations and the change
//! listener go around it, and nothing is left on a server connection that
//! another client gets next.
//!
//! Runs when RELINK_TEST_POOLER_URL names a PgBouncer (1.21 or later, with
//! `pool_mode = transaction`, `max_prepared_statements` above 0 and a `*`
//! database) in front of the test Postgres, as CI starts one. Its server
//! pool should be small, so that clients share server connections.

mod common;

use std::str::FromStr;
use std::time::Duration;

use common::{Harness, admin_url, client, eventually};
use relink_server::store::link_key;
use reqwest::Method;
use serde_json::json;
use sqlx::Connection;
use sqlx::postgres::PgConnectOptions;

/// `base` with the harness's database (`{db}`) as its path.
fn on_db(base: &str) -> String {
    let mut u = url::Url::parse(base).unwrap();
    u.set_path("/{db}");
    u.to_string().replace("%7Bdb%7D", "{db}")
}

fn pooler_url() -> Option<String> {
    match std::env::var("RELINK_TEST_POOLER_URL") {
        Ok(u) if !u.is_empty() => Some(u),
        _ => {
            if std::env::var("CI").is_ok() {
                panic!("RELINK_TEST_POOLER_URL must be set in CI");
            }
            eprintln!("skipping: set RELINK_TEST_POOLER_URL to a transaction-mode PgBouncer");
            None
        }
    }
}

fn location(r: &reqwest::Response) -> String {
    r.headers()
        .get("location")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default()
}

#[tokio::test]
async fn everything_works_through_a_transaction_mode_pooler() {
    let Some(admin) = admin_url() else { return };
    let Some(pooler) = pooler_url() else { return };
    let pooled = on_db(&pooler);
    let direct = on_db(&admin);
    let vars = [
        ("RELINK_DATABASE_URL", pooled.as_str()),
        ("RELINK_DATABASE_POOLER", "transaction"),
        ("RELINK_DATABASE_DIRECT_URL", direct.as_str()),
        // The primary named as its own replica, through the pooler too.
        ("RELINK_DATABASE_REPLICA_URLS", pooled.as_str()),
        ("RELINK_REPLICA_API_READS", "true"),
        ("RELINK_CACHE_TTL_MS", "600000"),
    ];
    // Migrated through the direct URL; the change feed connected there.
    let mut h = Harness::start(&admin, &vars).await;
    assert!(h.store.pooled());
    let pooled = pooled.replace("{db}", &h.db.name);
    let direct = direct.replace("{db}", &h.db.name);

    // The statement timeout is the role's default in this database now.
    let mut fresh = sqlx::PgConnection::connect(&direct).await.unwrap();
    let timeout: String = sqlx::query_scalar("SHOW statement_timeout")
        .fetch_one(&mut fresh)
        .await
        .unwrap();
    assert_eq!(timeout, "5s");

    // One request first puts the key in the auth cache: concurrent lookups
    // of an uncached key are limited per client address.
    let (status, _) = h.api(Method::GET, "/v1/links", &h.alice, None).await;
    assert_eq!(status, 200);
    // Many more clients than the pooler has server connections, each
    // statement prepared on whichever one it lands: creates (tenant
    // transactions), reads (from the "replica") and redirect lookups.
    let codes: Vec<String> = futures_util::future::join_all((0..32).map(|i| {
        let h = &h;
        async move {
            let l = h
                .create(json!({"url": format!("https://example.com/{i}")}))
                .await;
            l["code"].as_str().unwrap().to_owned()
        }
    }))
    .await;
    let reads = futures_util::future::join_all(codes.iter().map(|code| {
        let h = &h;
        async move {
            h.api(Method::GET, &format!("/v1/links/{code}"), &h.alice, None)
                .await
        }
    }))
    .await;
    for (i, (status, body)) in reads.iter().enumerate() {
        assert_eq!(*status, 200, "{body}");
        assert_eq!(
            body["destinations"][0]["url"],
            format!("https://example.com/{i}")
        );
    }
    let lookups = futures_util::future::join_all(codes.iter().map(|code| {
        let store = &h.store;
        async move { store.link_by_code(code).await }
    }))
    .await;
    for (code, found) in codes.iter().zip(lookups) {
        assert_eq!(&found.unwrap().unwrap().link.code, code);
    }
    let lookups = futures_util::future::join_all(codes.iter().map(|code| {
        let store = &h.store;
        let key = link_key(None, code);
        async move { store.link_for_redirect(&key).await }
    }))
    .await;
    assert!(lookups.iter().all(|l| matches!(l, Ok(Some(_)))));
    assert!(h.store.replica_stats().replica > 0);

    // The redirect role never outlives a lookup: every server connection
    // the pooler hands out runs as the connecting user.
    let user = url::Url::parse(&admin).unwrap().username().to_owned();
    // (PgBouncer refuses the extra_float_digits startup parameter.)
    let options = PgConnectOptions::from_str(&pooled)
        .unwrap()
        .extra_float_digits(None);
    let mut other = sqlx::PgConnection::connect_with(&options).await.unwrap();
    for code in codes.iter().cycle().take(64) {
        let (found, current) = tokio::join!(
            h.store.link_by_code(code),
            sqlx::query_scalar::<_, String>("SELECT current_user::text").fetch_one(&mut other)
        );
        assert!(found.unwrap().is_some());
        assert_eq!(current.unwrap(), user);
    }

    // Visits, and a made-up code answered by the code filter, whose sync
    // round trip is a pg_notify through the pooler heard on the direct
    // listener.
    let r = h.visit(&codes[0], &[]).await;
    assert_eq!(
        (r.status().as_u16(), location(&r)),
        (302, "https://example.com/0".into())
    );
    assert_eq!(h.visit("madeupcode", &[]).await.status(), 404);

    // A change made through the pooler reaches another instance's cache.
    let b = h
        .second_instance(&[
            ("RELINK_DATABASE_URL", &pooled),
            ("RELINK_DATABASE_POOLER", "transaction"),
            ("RELINK_DATABASE_DIRECT_URL", &direct),
            ("RELINK_CACHE_TTL_MS", "600000"),
        ])
        .await;
    let http = client();
    let visit_b = |code: String| {
        let http = http.clone();
        let url = format!("http://{}/{code}", b.addr);
        async move { http.get(url).send().await.unwrap() }
    };
    let code = codes[1].clone();
    assert_eq!(
        location(&visit_b(code.clone()).await),
        "https://example.com/1"
    );
    let (status, _) = h
        .api(
            Method::PATCH,
            &format!("/v1/links/{code}"),
            &h.alice,
            Some(json!({"url": "https://example.com/moved"})),
        )
        .await;
    assert_eq!(status, 200);
    let moved = eventually(Duration::from_secs(5), || {
        let v = visit_b(code.clone());
        async move { location(&v.await) == "https://example.com/moved" }
    })
    .await;
    assert!(moved, "the update did not reach the other instance");
    b.shutdown().await;
    h.shutdown().await;
}
