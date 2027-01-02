//! Edge clicks through the queue, end to end: the edge's queue consumer
//! (`relink_edge::ingest`) delivers a queue's messages to two origin
//! instances on one database. The queue delivers at least once and groups
//! retried messages with others at random; answers are lost after the
//! origin counted the batch, and the database goes away for a while. Every
//! click is counted exactly once, and messages that can never be delivered
//! do not hold back the rest.

mod common;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::time::Duration;

use common::{Harness, admin_url, client, metric};
use relink_core::wire::{ClickBatch, WireClick};
use relink_edge::ingest::{self, ClickSink, Queued, Report, Verdict};
use relink_edge::logic::EdgeError;
use reqwest::Method;
use serde_json::json;

const EDGE_TOKEN: &str = "edge-token-for-tests-0123456789abcdef";
const CLICKS: usize = 1_500;

macro_rules! harness {
    ($($extra:expr),*) => {{
        let Some(admin) = admin_url() else { return };
        Harness::start(&admin, &[$($extra),*]).await
    }};
}

fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The origins as the Worker's consumer reaches them: posts alternate
/// between the two instances, and every fourth post is counted but its
/// answer lost, as when a connection drops after the origin replied.
struct Origins {
    http: reqwest::Client,
    bases: [String; 2],
    posts: Cell<usize>,
    lost: Cell<usize>,
}

impl ClickSink for Origins {
    async fn post(&self, batch: &ClickBatch) -> Result<(u16, String), EdgeError> {
        let n = self.posts.get();
        self.posts.set(n + 1);
        let resp = self
            .http
            .post(format!("{}/v1/edge/clicks", self.bases[n % 2]))
            .bearer_auth(EDGE_TOKEN)
            .header("content-type", "application/json")
            .body(serde_json::to_string(batch).unwrap())
            .send()
            .await
            .map_err(|e| EdgeError(e.to_string()))?;
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if n % 4 == 3 {
            self.lost.set(self.lost.get() + 1);
            return Err(EdgeError("connection reset after the answer".into()));
        }
        Ok((status, body))
    }

    async fn pause(&self, _attempt: usize) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn queued_edge_clicks_are_counted_exactly_once() {
    let mut h = harness!(("RELINK_EDGE_TOKEN", EDGE_TOKEN));
    let other = h
        .second_instance(&[("RELINK_EDGE_TOKEN", EDGE_TOKEN)])
        .await;
    let mut links = Vec::new();
    for i in 0..3 {
        let l = h
            .create(json!({"url": format!("https://example.com/{i}")}))
            .await;
        let code = l["code"].as_str().unwrap().to_owned();
        let id: i64 = sqlx::query_scalar("SELECT id FROM links WHERE code = $1")
            .bind(&code)
            .fetch_one(h.store.pool())
            .await
            .unwrap();
        links.push((id, code));
    }
    let today = relink_server::util::utc_day(relink_server::util::now_ms());

    // The queue as the edge filled it: one message per click, each from a
    // different visitor, plus two that can never be delivered.
    let mut expected: BTreeMap<String, i64> = BTreeMap::new();
    let mut pending: Vec<Queued> = (0..CLICKS)
        .map(|i| {
            let (id, code) = &links[(mix(i as u64) % 3) as usize];
            *expected.entry(code.clone()).or_default() += 1;
            let click = WireClick {
                link_id: *id,
                day: today,
                country: ["DE", "NZ", "XX"][i % 3].into(),
                device: "mobile".into(),
                referrer: None,
                fingerprint: format!("{:032x}", mix(i as u64 + 7) as u128),
                arm: None,
            };
            Queued {
                id: format!("msg-{i:05}"),
                body: Some(ingest::encode(&click)),
            }
        })
        .collect();
    pending.push(Queued {
        id: "poison-json".into(),
        body: Some("{\"link_id\":".into()),
    });
    pending.push(Queued {
        id: "poison-click".into(),
        body: Some(ingest::encode(&WireClick {
            link_id: links[0].0,
            day: today - 3,
            country: "DE".into(),
            device: "mobile".into(),
            referrer: None,
            fingerprint: "00".repeat(16),
            arm: None,
        })),
    });

    let origins = Origins {
        http: client(),
        bases: [h.base.clone(), format!("http://{}", other.addr)],
        posts: Cell::new(0),
        lost: Cell::new(0),
    };
    let total = RefCell::new(Report::default());
    let mut deliveries = 0;
    let mut seed = 1u64;
    while !pending.is_empty() {
        deliveries += 1;
        assert!(deliveries < 2_000, "the queue never drained");
        // The database is away for deliveries 6 to 9.
        if deliveries == 6 {
            h.proxy.cut();
        }
        if deliveries == 10 {
            h.proxy.restore();
        }
        // A group of up to 100 messages from anywhere in the queue, so
        // retried messages come back among others.
        seed = mix(seed);
        let size = 1 + (seed % 100) as usize;
        let mut group = Vec::new();
        while group.len() < size && !pending.is_empty() {
            seed = mix(seed);
            group.push(pending.swap_remove((seed % pending.len() as u64) as usize));
        }
        let (verdicts, report) = ingest::deliver(&origins, &group).await;
        {
            let mut t = total.borrow_mut();
            t.accepted += report.accepted;
            t.duplicates += report.duplicates;
            t.dropped += report.dropped;
            t.retried += report.retried;
        }
        for (m, v) in group.into_iter().zip(verdicts) {
            if v == Verdict::Retry {
                pending.push(m);
            }
        }
    }
    let total = total.into_inner();
    // A batch whose answer was lost is answered `duplicate` on its next
    // attempt, so its clicks are reported there.
    assert_eq!(total.accepted + total.duplicates, CLICKS, "{total:?}");
    assert_eq!(total.dropped, 2, "{total:?}");
    assert!(total.duplicates > 0, "answers were lost: {total:?}");
    assert!(
        total.retried > 0,
        "the outage sent messages back: {total:?}"
    );
    assert!(origins.lost.get() > 0);

    for (code, want) in &expected {
        let path = format!("/v1/links/{code}/stats");
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let (_, s) = h.api(Method::GET, &path, &h.alice, None).await;
            if s["total_clicks"] == *want && s["days"][0]["unique_visitors"] == *want {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{code}: want {want}, have {s}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let accepted: f64 = [h.metrics().await, {
        client()
            .get(format!("http://{}/metrics", other.admin_addr))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    }]
    .iter()
    .map(|m| metric(m, "relink_edge_clicks_total"))
    .sum();
    assert_eq!(accepted, CLICKS as f64);
    other.shutdown().await;
    h.shutdown().await;
}
