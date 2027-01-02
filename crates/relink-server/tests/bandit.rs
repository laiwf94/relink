//! Optimising a split for conversions on the origin (docs/DESIGN.md,
//! "Optimising a split for conversions"): turning it on and off through
//! API v2, counting each destination's new visitors from the origin's
//! redirects and the edge's clicks, counting converted clicks since the
//! destinations last changed, and republishing the arms to every
//! instance's cache and to the edge's KV record on a schedule.

mod common;
#[path = "common/kv.rs"]
mod kv;

use std::collections::BTreeMap;
use std::time::Duration;

use common::{Harness, admin_url, eventually, metric};
use kv::{FakeKv, TOKEN, fake_kv};
use relink_core::bandit::{Arm, Bandit};
use relink_server::auth::{Scope, generate_key, hash_key};
use relink_server::bandit::Snapshot;
use relink_server::model::Link;
use relink_server::store::NewApiKey;
use reqwest::Method;
use serde_json::{Value, json};

const EDGE_TOKEN: &str = "edge-token-for-tests-0123456789abcdef";
const A: &str = "https://shop.example.com/a";
const B: &str = "https://shop.example.com/b";
const C: &str = "https://shop.example.com/c";

/// A server publishing to a fake KV, taking edge clicks, and counting
/// optimised splits every 200 ms.
async fn start(admin: &str, kv_addr: std::net::SocketAddr) -> Harness {
    let base = format!("http://{kv_addr}/client/v4");
    Harness::start(
        admin,
        &[
            ("RELINK_KV_ACCOUNT_ID", "acct1"),
            ("RELINK_KV_NAMESPACE_ID", "ns1"),
            ("RELINK_KV_API_TOKEN", TOKEN),
            ("RELINK_KV_API_BASE", &base),
            ("RELINK_KV_POLL_MS", "50"),
            ("RELINK_EDGE_TOKEN", EDGE_TOKEN),
            ("RELINK_BANDIT_PUBLISH_MS", "200"),
        ],
    )
    .await
}

/// The link record the edge would read for `code`.
fn record(kv: &FakeKv, code: &str) -> Option<Link> {
    kv.values
        .lock()
        .unwrap()
        .get(&format!("link:{code}"))
        .map(|v| serde_json::from_str(v).unwrap())
}

fn arms(counts: &[(u64, u64)]) -> Option<Bandit> {
    Some(Bandit {
        arms: counts
            .iter()
            .map(|&(visitors, conversions)| Arm {
                visitors,
                conversions,
            })
            .collect(),
    })
}

async fn poster(h: &Harness) -> String {
    let key = generate_key();
    h.store
        .create_api_key(&NewApiKey {
            owner: "alice",
            name: "conversions",
            hash: hash_key(&key),
            workspace_id: None,
            scopes: Scope::ConversionsWrite.into(),
            lifetime: None,
        })
        .await
        .unwrap();
    key
}

async fn link_id(h: &Harness, code: &str) -> i64 {
    sqlx::query_scalar("SELECT id FROM links WHERE code = $1")
        .bind(code)
        .fetch_one(h.store.pool())
        .await
        .unwrap()
}

/// What `links.bandit` holds for `code`.
async fn stored(h: &Harness, code: &str) -> Option<Snapshot> {
    let v: Option<Value> = sqlx::query_scalar("SELECT bandit FROM links WHERE code = $1")
        .bind(code)
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    v.map(|v| serde_json::from_value(v).unwrap())
}

/// One new visitor's redirect: where it went, its click id and its
/// assignment cookie.
async fn new_visitor(h: &Harness, code: &str) -> (usize, String, String) {
    let r = h.visit(code, &[]).await;
    assert_eq!(r.status(), 302);
    let to = r.headers()["location"].to_str().unwrap().to_owned();
    let cookie = r.headers()["set-cookie"].to_str().unwrap().to_owned();
    let (url, id) = to.split_once("?rl_cid=").expect("a click id");
    let dest = [A, B, C].iter().position(|u| *u == url).unwrap();
    (dest, id.to_owned(), cookie)
}

async fn post_edge(h: &Harness, clicks: Vec<Value>) -> u16 {
    h.http
        .post(format!("{}/v1/edge/clicks", h.base))
        .bearer_auth(EDGE_TOKEN)
        .header("content-type", "application/json")
        .body(json!({ "clicks": clicks }).to_string())
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test]
async fn an_optimised_split_is_counted_and_republished_to_the_cache_and_the_edge() {
    let Some(admin) = admin_url() else { return };
    let (kv_addr, kv) = fake_kv().await;
    let mut h = start(&admin, kv_addr).await;
    let poster = poster(&h).await;

    let (status, link) = h
        .api(
            Method::POST,
            "/v2/links",
            &h.alice,
            Some(json!({
                "alias": "optimised",
                "destinations": [{"url": A, "weight": 1}, {"url": B, "weight": 1}],
                "conversion_window_days": 7,
                "optimize_conversions": true,
            })),
        )
        .await;
    assert_eq!(status, 201, "{link}");
    assert_eq!(link["optimize_conversions"], true);
    let code = "optimised";
    let id = link_id(&h, code).await;

    // Before anything is counted the edge samples from empty arms: an
    // even split.
    assert!(
        eventually(Duration::from_secs(5), || async {
            record(&kv, code).is_some_and(|l| l.bandit == arms(&[(0, 0), (0, 0)]))
        })
        .await,
        "the record must say the split optimises"
    );

    // 30 new visitors at the origin; a returning visitor is not counted
    // again.
    let mut visitors = [0u64; 2];
    let mut clicks: [Vec<String>; 2] = [Vec::new(), Vec::new()];
    let mut first_cookie = String::new();
    for _ in 0..30 {
        let (dest, click, cookie) = new_visitor(&h, code).await;
        visitors[dest] += 1;
        clicks[dest].push(click);
        first_cookie = cookie;
    }
    let pair = first_cookie.split(';').next().unwrap().to_owned();
    for _ in 0..5 {
        let r = h.visit(code, &[("cookie", &pair)]).await;
        assert_eq!(r.status(), 302);
        assert!(r.headers().get("set-cookie").is_none());
    }
    // 4 new visitors at the edge on B, one assigned under destinations the
    // link no longer has (dropped), and a bot (never a visitor).
    let today = relink_server::util::utc_day(relink_server::util::now_ms());
    let edge = |fp: usize, device: &str, version: i32| {
        json!({"link_id": id, "day": today, "country": "DE", "device": device,
               "referrer": null, "fingerprint": format!("{fp:032x}"),
               "arm": {"version": version, "index": 1}})
    };
    let mut batch: Vec<Value> = (0..4).map(|i| edge(i, "mobile", 1)).collect();
    batch.push(edge(10, "mobile", 9));
    batch.push(edge(11, "bot", 1));
    assert_eq!(post_edge(&h, batch).await, 202);
    visitors[1] += 4;
    // A destination index past what a split can have is refused.
    let mut bad = edge(12, "mobile", 1);
    bad["arm"]["index"] = json!(10);
    assert_eq!(post_edge(&h, vec![bad]).await, 400);

    // Conversions: two events on one click of each destination count that
    // click once; a second click on A converts too.
    for on in &clicks {
        let Some(click) = on.first() else {
            continue;
        };
        for event in ["signup", "purchase"] {
            let (status, body) = h
                .api(
                    Method::POST,
                    "/v1/conversions",
                    &poster,
                    Some(json!({"click_id": click, "event": event})),
                )
                .await;
            assert_eq!(status, 201, "{body}");
        }
    }
    let mut converted = [
        u64::from(!clicks[0].is_empty()),
        u64::from(!clicks[1].is_empty()),
    ];
    if let Some(click) = clicks[0].get(1) {
        let (status, _) = h
            .api(
                Method::POST,
                "/v1/conversions",
                &poster,
                Some(json!({"click_id": click, "event": "signup"})),
            )
            .await;
        assert_eq!(status, 201);
        converted[0] += 1;
    }

    let want = arms(&[(visitors[0], converted[0]), (visitors[1], converted[1])]);
    assert!(
        eventually(Duration::from_secs(10), || async {
            record(&kv, code).is_some_and(|l| l.bandit == want)
        })
        .await,
        "the edge must get the counts: want {want:?}, have {:?}",
        record(&kv, code).map(|l| l.bandit)
    );
    let snapshot = stored(&h, code).await.unwrap();
    assert_eq!(snapshot.version, 1);
    assert_eq!(
        Some(Bandit {
            arms: snapshot.arms
        }),
        want
    );

    // Nothing new: the publisher keeps counting but republishes nothing.
    let republished = metric(&h.metrics().await, "relink_bandit_republished_total");
    let counted = metric(&h.metrics().await, "relink_bandit_publications_total");
    tokio::time::sleep(Duration::from_millis(700)).await;
    let m = h.metrics().await;
    assert_eq!(metric(&m, "relink_bandit_republished_total"), republished);
    assert!(metric(&m, "relink_bandit_publications_total") > counted);
    // Counting is not a change of what the link does: still version 1.
    let (status, v2) = h
        .api(Method::GET, "/v2/links/optimised", &h.alice, None)
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        (v2["version"].as_i64(), &v2["optimize_conversions"]),
        (Some(1), &json!(true))
    );

    // The origin's cache hears of publications too: once B has clearly won,
    // new visitors at the origin go there, floor aside.
    let winner: Vec<String> = (0..200).map(|i| format!("{:048}", i)).collect();
    sqlx::query(
        "INSERT INTO split_visitors (link_id, destinations_version, destination, visitors)
         VALUES ($1, 1, 0, 1000), ($1, 1, 1, 1000)
         ON CONFLICT (link_id, destinations_version, destination)
         DO UPDATE SET visitors = split_visitors.visitors + EXCLUDED.visitors",
    )
    .bind(id)
    .execute(h.store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO conversions (workspace_id, link_id, click_id, event, target, target_index,
                                  clicked_at, occurred_at)
         SELECT l.workspace_id, l.id, c, 'signup', 'destination', 1, now(), now()
           FROM links l, UNNEST($2::text[]) AS c WHERE l.id = $1",
    )
    .bind(id)
    .bind(&winner)
    .execute(h.store.pool())
    .await
    .unwrap();
    assert!(
        eventually(Duration::from_secs(10), || async {
            record(&kv, code)
                .and_then(|l| l.bandit)
                .is_some_and(|b| b.arms[1].conversions >= 200)
        })
        .await,
        "the win must be published"
    );
    let mut to_b = 0;
    for _ in 0..40 {
        let (dest, _, _) = new_visitor(&h, code).await;
        to_b += usize::from(dest == 1);
    }
    assert!(to_b >= 34, "{to_b} of 40 new visitors went to the winner");

    h.shutdown().await;
}

#[tokio::test]
async fn new_destinations_start_fresh_arms_and_turning_off_stops_publishing() {
    let Some(admin) = admin_url() else { return };
    let (kv_addr, kv) = fake_kv().await;
    let mut h = start(&admin, kv_addr).await;
    let poster = poster(&h).await;
    let link = h
        .create(json!({
            "alias": "reset",
            "destinations": [{"url": A, "weight": 1}, {"url": B, "weight": 1}],
            "conversion_window_days": 7,
            "optimize_conversions": true,
        }))
        .await;
    assert_eq!(link["optimize_conversions"], true);
    let id = link_id(&h, "reset").await;
    let mut converted_click = None;
    let mut seen = BTreeMap::new();
    for _ in 0..10 {
        let (dest, click, _) = new_visitor(&h, "reset").await;
        *seen.entry(dest).or_insert(0u64) += 1;
        converted_click.get_or_insert(click);
    }
    let (status, _) = h
        .api(
            Method::POST,
            "/v1/conversions",
            &poster,
            Some(json!({"click_id": converted_click.unwrap(), "event": "signup"})),
        )
        .await;
    assert_eq!(status, 201);
    assert!(
        eventually(Duration::from_secs(10), || async {
            stored(&h, "reset").await.is_some_and(|s| {
                s.arms.iter().map(|a| a.visitors).sum::<u64>() == 10
                    && s.arms.iter().map(|a| a.conversions).sum::<u64>() == 1
            })
        })
        .await,
        "the first destinations must be counted"
    );
    // A click id holds whole seconds, and a click in the same second as a
    // change of destinations counts for the new ones; this test wants the
    // old click on the old side.
    tokio::time::sleep(Duration::from_millis(1100)).await;

    // A third destination: version 2, whose arms start empty. Neither the
    // old visitors nor the conversion of a click from before the change
    // count for it; until the next publication the old snapshot is
    // ignored, so the split is even.
    let (status, patched) = h
        .api(
            Method::PATCH,
            "/v2/links/reset",
            &h.alice,
            Some(
                json!({"destinations": [{"url": A, "weight": 1}, {"url": B, "weight": 1},
                                          {"url": C, "weight": 1}]}),
            ),
        )
        .await;
    assert_eq!(status, 200, "{patched}");
    assert!(
        eventually(Duration::from_secs(10), || async {
            stored(&h, "reset")
                .await
                .is_some_and(|s| s.version == 2 && s.arms == vec![Arm::default(); 3])
                && record(&kv, "reset").is_some_and(|l| l.bandit == arms(&[(0, 0); 3]))
        })
        .await,
        "new destinations must start from empty arms"
    );
    let (dest, _, _) = new_visitor(&h, "reset").await;
    assert!(
        eventually(Duration::from_secs(10), || async {
            stored(&h, "reset").await.is_some_and(|s| {
                s.arms[dest].visitors == 1 && s.arms.iter().map(|a| a.visitors).sum::<u64>() == 1
            })
        })
        .await,
        "a new visitor counts under the new destinations"
    );
    // Housekeeping deletes the counts of the old destinations.
    let old: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM split_visitors WHERE link_id = $1 AND destinations_version = 1",
    )
    .bind(id)
    .fetch_one(h.store.pool())
    .await
    .unwrap();
    assert_eq!(old as usize, seen.len());
    assert_eq!(
        h.store.purge_split_visitors(1000).await.unwrap(),
        old as u64
    );
    let left: Vec<i32> =
        sqlx::query_scalar("SELECT destinations_version FROM split_visitors WHERE link_id = $1")
            .bind(id)
            .fetch_all(h.store.pool())
            .await
            .unwrap();
    assert_eq!(left, vec![2]);

    // Off: the record loses its arms and the publisher leaves it alone.
    let (status, off) = h
        .api(
            Method::PATCH,
            "/v2/links/reset",
            &h.alice,
            Some(json!({"optimize_conversions": false})),
        )
        .await;
    assert_eq!(status, 200, "{off}");
    assert_eq!(off["optimize_conversions"], false);
    assert!(
        eventually(Duration::from_secs(5), || async {
            record(&kv, "reset").is_some_and(|l| l.bandit.is_none())
        })
        .await,
        "the edge must stop optimising"
    );
    let before = stored(&h, "reset").await;
    new_visitor(&h, "reset").await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(stored(&h, "reset").await, before, "not published while off");
    // A fixed split is still counted, for its report.
    assert!(
        eventually(Duration::from_secs(5), || async {
            let n: i64 = sqlx::query_scalar(
                "SELECT COALESCE(sum(visitors), 0)::bigint FROM split_visitors WHERE link_id = $1",
            )
            .bind(id)
            .fetch_one(h.store.pool())
            .await
            .unwrap();
            n == 2
        })
        .await
    );
    h.shutdown().await;
}

#[tokio::test]
async fn optimising_needs_conversion_tracking_and_is_kept_in_versions() {
    let Some(admin) = admin_url() else { return };
    let (kv_addr, _kv) = fake_kv().await;
    let mut h = start(&admin, kv_addr).await;
    let two = json!([{"url": A, "weight": 1}, {"url": B, "weight": 1}]);

    let (status, body) = h
        .api(
            Method::POST,
            "/v2/links",
            &h.alice,
            Some(json!({"destinations": two, "optimize_conversions": true})),
        )
        .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "invalid_argument");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("optimize_conversions needs conversion_window_days"),
        "{body}"
    );

    // A fixed split, then tracking and optimising in one change.
    let link = h
        .create(json!({"alias": "grows", "destinations": two}))
        .await;
    assert_eq!(link["optimize_conversions"], false);
    let patch = |body: Value| h.api(Method::PATCH, "/v2/links/grows", &h.alice, Some(body));
    let (status, body) = patch(json!({"optimize_conversions": true})).await;
    assert_eq!(status, 400, "needs tracking first: {body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("conversion_window_days")
    );
    let (status, body) =
        patch(json!({"optimize_conversions": true, "conversion_window_days": 30})).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        (&body["optimize_conversions"], body["version"].as_i64()),
        (&json!(true), Some(2))
    );
    // The audit log records the setting, never the counts behind it.
    let (after, counts): (Value, bool) = sqlx::query_as(
        "SELECT after, after ? 'bandit' FROM audit_log WHERE action = 'link.update' \
          ORDER BY seq DESC LIMIT 1",
    )
    .fetch_one(h.store.pool())
    .await
    .unwrap();
    assert_eq!(after["optimize_conversions"], true, "{after}");
    assert!(!counts, "{after}");
    // Stopping tracking while optimising is refused, and changes nothing.
    let (status, body) = patch(json!({"conversion_window_days": null})).await;
    assert_eq!(status, 400, "{body}");
    let (_, now) = h.api(Method::GET, "/v2/links/grows", &h.alice, None).await;
    assert_eq!(now["conversion_window_days"], 30);
    // Both off in one change is fine.
    let (status, body) =
        patch(json!({"optimize_conversions": false, "conversion_window_days": null})).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["version"], 3);

    // Versions keep the setting, and a rollback restores it with the
    // tracking it needs.
    let (status, versions) = h
        .api(Method::GET, "/v2/links/grows/versions", &h.alice, None)
        .await;
    assert_eq!(status, 200, "{versions}");
    let spec = |v: i64| {
        versions["versions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["version"] == v)
            .map(|x| x["settings"]["optimize_conversions"].clone())
            .unwrap()
    };
    assert_eq!(
        (spec(1), spec(2), spec(3)),
        (json!(false), json!(true), json!(false))
    );
    let (status, back) = h
        .api(
            Method::POST,
            "/v2/links/grows/rollback",
            &h.alice,
            Some(json!({"version": 2})),
        )
        .await;
    assert_eq!(status, 200, "{back}");
    assert_eq!(
        (
            &back["optimize_conversions"],
            &back["conversion_window_days"]
        ),
        (&json!(true), &json!(30))
    );
    h.shutdown().await;
}
