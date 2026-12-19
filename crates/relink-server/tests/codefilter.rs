//! The code filter (docs/DESIGN.md, "Codes that do not exist"): made-up
//! codes are answered from a cuckoo filter of every link key without a
//! lookup, a code created on another instance is never answered "not
//! found" before its notification arrives, and nothing is answered from
//! the filter while the change feed is down.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Harness, admin_url, client, eventually};
use relink_server::metrics::CacheResult;
use relink_server::server::App;
use serde_json::json;

async fn ready(app: &Arc<App>) -> bool {
    let app = app.clone();
    eventually(Duration::from_secs(10), || {
        let app = app.clone();
        async move { app.resolver.filter().is_some_and(|f| f.is_ready()) }
    })
    .await
}

async fn status(base: &str, code: &str) -> u16 {
    client()
        .get(format!("{base}/{code}"))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test]
async fn made_up_codes_skip_the_lookup_and_new_codes_are_seen_at_once() {
    let Some(admin) = admin_url() else { return };
    let h = Harness::start(&admin, &[]).await;
    let mut codes = Vec::new();
    for i in 0..20 {
        let link = h
            .create(json!({"url": format!("https://example.com/{i}")}))
            .await;
        codes.push(link["code"].as_str().unwrap().to_owned());
    }
    let b = h.second_instance(&[]).await;
    let base_b = format!("http://{}", b.addr);
    assert!(ready(&b.app).await, "the filter on B was not built");
    let filter = b.app.resolver.filter().unwrap().clone();
    assert!(filter.stats().keys >= 20);
    let m = &b.app.metrics;

    // Made up: 404 with no lookup; again: from the negative cache.
    let misses = m.cache_count(CacheResult::Miss);
    assert_eq!(status(&base_b, "nosuchcode").await, 404);
    assert_eq!(status(&base_b, "nosuchcode").await, 404);
    assert_eq!(m.cache_count(CacheResult::Filtered), 1);
    assert_eq!(m.cache_count(CacheResult::Miss), misses);
    // Existing links are looked up and served.
    for code in &codes {
        assert_eq!(status(&base_b, code).await, 302, "{code}");
    }

    // A flood of different made-up codes: no lookups, a few syncs.
    let misses = m.cache_count(CacheResult::Miss);
    let syncs = filter.stats().syncs;
    let flood = futures_util::future::join_all((0..500).map(|i| {
        let base = base_b.clone();
        async move { status(&base, &format!("madeup{i}")).await }
    }))
    .await;
    assert!(flood.iter().all(|s| *s == 404));
    let looked_up = m.cache_count(CacheResult::Miss) - misses;
    // Only false positives (about 1 in 8,000) reach the database.
    assert!(looked_up <= 2, "{looked_up} lookups");
    let sent = filter.stats().syncs - syncs;
    assert!(sent < 250, "{sent} syncs for 500 made-up codes");
    let text = client()
        .get(format!("http://{}/metrics", b.admin_addr))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(text.contains("relink_code_filter_ready 1"));
    assert!(text.contains("relink_cache_requests_total{result=\"filtered\"}"));

    // Created on A and visited on B straight away, before B can have
    // heard about most of them: never a 404. The sync round trip makes B
    // wait for the notification.
    for i in 0..30 {
        let link = h
            .create(json!({"url": format!("https://example.com/new/{i}")}))
            .await;
        let code = link["code"].as_str().unwrap();
        assert_eq!(status(&base_b, code).await, 302, "new code {code}");
    }
    // A custom alias someone just asked B about while it did not exist.
    assert_eq!(status(&base_b, "launch-day").await, 404);
    h.create(json!({"url": "https://example.com/launch", "alias": "launch-day"}))
        .await;
    assert!(
        eventually(Duration::from_secs(5), || {
            let base = base_b.clone();
            async move { status(&base, "launch-day").await == 302 }
        })
        .await
    );
    b.shutdown().await;
}

#[tokio::test]
async fn nothing_is_answered_from_the_filter_while_the_feed_is_down() {
    let Some(admin) = admin_url() else { return };
    let h = Harness::start(&admin, &[]).await;
    let app = h.app().clone();
    assert!(ready(&app).await);
    assert_eq!(h.visit("nosuchcode", &[]).await.status().as_u16(), 404);
    let filtered = app.metrics.cache_count(CacheResult::Filtered);
    assert_eq!(filtered, 1);

    // The database goes away: the listener drops, the filter stops
    // answering, and a made-up code is "unavailable", not "not found".
    h.proxy.cut();
    let f = app.resolver.filter().unwrap().clone();
    assert!(
        eventually(Duration::from_secs(10), || {
            let f = f.clone();
            async move { !f.is_ready() }
        })
        .await,
        "the filter stayed ready without a change feed"
    );
    assert_eq!(h.visit("othercode", &[]).await.status().as_u16(), 503);
    assert_eq!(app.metrics.cache_count(CacheResult::Filtered), filtered);

    // Back: rebuilt, and answering again.
    h.proxy.restore();
    assert!(ready(&app).await, "the filter was not rebuilt");
    assert!(
        eventually(Duration::from_secs(5), || {
            let h = &h;
            async move { h.visit("thirdcode", &[]).await.status().as_u16() == 404 }
        })
        .await
    );
    assert_eq!(app.metrics.cache_count(CacheResult::Filtered), filtered + 1);
}

#[tokio::test]
async fn the_filter_can_be_turned_off() {
    let Some(admin) = admin_url() else { return };
    let h = Harness::start(&admin, &[("RELINK_CODE_FILTER", "false")]).await;
    let app = h.app().clone();
    assert!(app.resolver.filter().is_none());
    let misses = app.metrics.cache_count(CacheResult::Miss);
    assert_eq!(h.visit("nosuchcode", &[]).await.status().as_u16(), 404);
    assert_eq!(app.metrics.cache_count(CacheResult::Miss), misses + 1);
    assert!(h.metrics().await.contains("relink_code_filter_ready 0"));
}
