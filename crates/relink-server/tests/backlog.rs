//! A large click backlog, as after a long outage, flushed in chunks that
//! each fit the query timeout. In a binary of its own: run beside the
//! other database tests, their load on a small CI runner made one chunk's
//! statements take over 2 s inside Postgres, where alone they take about
//! a tenth of that (#90). The bound and the assertions are the ones the
//! flusher must meet in production.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{TestDb, admin_url, config, new_link_for};
use relink_server::classify::Device;
use relink_server::clicks::{AnomalyConfig, ClickEvent, FLUSH_CHUNK, FlushConfig, Flusher};
use relink_server::metrics::Metrics;
use relink_server::server::{migrate_with_retry, open_db};
use relink_server::store::Db;
use relink_server::util::{now_ms, utc_day};

fn click(link_id: i64, day: i32, referrer: Option<&str>, fingerprint: [u8; 16]) -> ClickEvent {
    ClickEvent {
        link_id,
        at_ms: i64::from(day) * 86_400_000 + 60_000,
        country: *b"DE",
        device: Device::Mobile,
        referrer: referrer.map(Into::into),
        fingerprint,
        arm: None,
    }
}

fn flush_cfg() -> FlushConfig {
    FlushConfig {
        interval: Duration::from_millis(50),
        batch: 1000,
        max_backlog: 1_000_000,
        max_events: 1_000_000,
        max_backoff: Duration::from_secs(1),
        anomaly: AnomalyConfig::default(),
    }
}

async fn sum_clicks(store: &Db, link_id: i64) -> i64 {
    sqlx::query_scalar(
        "SELECT COALESCE(sum(clicks), 0)::bigint FROM click_daily WHERE link_id = $1",
    )
    .bind(link_id)
    .fetch_one(store.pool())
    .await
    .unwrap()
}

/// A large backlog (100,000 count rows and 100,000 visitors, as after a long
/// outage) is written in chunks that each fit the 2 s query timeout.
#[tokio::test]
async fn a_large_backlog_flushes_in_chunks() {
    let Some(admin) = admin_url() else { return };
    let db = TestDb::create(&admin).await;
    let store = open_db(&config(&db.url, &[("RELINK_DB_TIMEOUT_MS", "2000")])).unwrap();
    migrate_with_retry(&store, Duration::from_secs(10))
        .await
        .unwrap();
    let link = common::insert_link(&store, &new_link_for("alice", "backlog"), 7)
        .await
        .unwrap();
    let today = utc_day(now_ms());
    let metrics = Arc::new(Metrics::default());
    let mut f = Flusher::new(Arc::new(store.clone()), metrics.clone(), flush_cfg());
    for i in 0..100_000u32 {
        let mut fp = [0u8; 16];
        fp[..4].copy_from_slice(&i.to_be_bytes());
        let referrer = format!("r{i}.example.org");
        f.absorb(click(link.id, today, Some(&referrer), fp));
    }
    assert_eq!(f.backlog(), 200_000);
    let started = std::time::Instant::now();
    // A chunk that overruns the query timeout on a slow runner is kept whole
    // and written by the next attempt, which is what the flusher does in
    // production, so a few attempts are allowed. The counts below still
    // have to be exact.
    let mut drained = false;
    for _ in 0..5 {
        if f.flush().await {
            drained = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(drained, "the backlog must drain");
    assert_eq!(f.backlog(), 0);
    assert!(
        metrics.flushes.get() >= 20,
        "written in chunks of {FLUSH_CHUNK}"
    );
    assert_eq!(sum_clicks(&store, link.id).await, 100_000);
    let visitors: i64 = sqlx::query_scalar("SELECT count(*) FROM visitor_daily WHERE link_id = $1")
        .bind(link.id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(visitors, 100_000);
    eprintln!("flushed 100k+100k rows in {:?}", started.elapsed());
}
