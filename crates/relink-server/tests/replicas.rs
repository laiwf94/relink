//! Read replicas (docs/DESIGN.md, "Read replicas"): redirect lookups on a
//! cache miss and API reads go to a replica that has replayed what they
//! must see, and to the primary otherwise.
//!
//! CI has one Postgres, so most tests name the primary itself as the
//! replica, reached through a proxy of its own that can be cut; a server
//! that is not in recovery reports its own log position as replayed. The
//! last test runs against a real streaming standby whose replay is paused,
//! when RELINK_TEST_REPLICA_URL names one.

mod common;

use std::time::Duration;

use common::{ChaosProxy, Harness, admin_url, eventually, pg_addr};
use relink_server::audit::{Actor, Via};
use relink_server::store::{Lsn, ReplicaStats, link_key};
use reqwest::Method;
use serde_json::json;
use sqlx::Connection;

/// `admin` pointed at `addr` and the harness's database.
fn replica_url(admin: &str, addr: std::net::SocketAddr) -> String {
    let mut u = url::Url::parse(admin).unwrap();
    u.set_ip_host(addr.ip()).unwrap();
    u.set_port(Some(addr.port())).unwrap();
    u.set_path("/{db}");
    u.to_string().replace("%7Bdb%7D", "{db}")
}

fn key_actor(id: i64) -> Actor {
    Actor {
        member: Some("alice".into()),
        via: Via::Key(id),
    }
}

/// Waits until no floor for `key` (or `session`) waits for the primary.
async fn resolved(h: &Harness, key: &str, session: &str) {
    assert!(
        eventually(Duration::from_secs(5), || async {
            let (l, s) = h.store.read_floors(key, session);
            l != Lsn::PRIMARY && s != Lsn::PRIMARY
        })
        .await,
        "floors for {key} / {session} were not resolved"
    );
}

fn delta(after: ReplicaStats, before: ReplicaStats) -> (u64, u64, u64) {
    (
        after.replica - before.replica,
        after.primary - before.primary,
        after.errors - before.errors,
    )
}

#[tokio::test]
async fn redirect_misses_use_the_replica_and_announced_changes_wait_for_it() {
    let Some(admin) = admin_url() else { return };
    let replica = ChaosProxy::start(pg_addr(&admin)).await;
    let url = replica_url(&admin, replica.addr);
    let h = Harness::start(&admin, &[("RELINK_DATABASE_REPLICA_URLS", &url)]).await;
    assert!(h.store.has_replicas());

    let link = h.create(json!({"url": "https://example.com/a"})).await;
    let code = link["code"].as_str().unwrap().to_owned();
    let key = link_key(None, &code);
    resolved(&h, &key, "").await;

    // A miss with nothing announced: the replica answers, found or not.
    let before = h.store.replica_stats();
    let found = h.store.link_for_redirect(&key).await.unwrap().unwrap();
    assert_eq!(found.link.code, code);
    assert!(
        h.store
            .link_for_redirect("nosuchcode")
            .await
            .unwrap()
            .is_none()
    );
    assert!(h.store.link_for_redirect("").await.unwrap().is_none());
    assert_eq!(delta(h.store.replica_stats(), before), (2, 0, 0));

    // Announced, and the primary cannot be asked where its log ends: the
    // floor stays pending, so the lookup goes to the primary (which is
    // down) rather than to a replica that might be behind.
    h.proxy.cut();
    h.store.link_changed(&key);
    assert_eq!(h.store.read_floors(&key, "").0, Lsn::PRIMARY);
    let before = h.store.replica_stats();
    assert!(h.store.link_for_redirect(&key).await.is_err());
    assert_eq!(delta(h.store.replica_stats(), before), (0, 1, 0));
    // Other links are not held back.
    assert!(h.store.link_for_redirect("other").await.unwrap().is_none());
    assert_eq!(delta(h.store.replica_stats(), before), (1, 1, 0));

    // Once the primary answers, the floor becomes a position, and the
    // replica has replayed it.
    h.proxy.restore();
    resolved(&h, &key, "").await;
    // (Or forgotten already, if the replica was known to be past it.)
    assert!(h.store.read_floors(&key, "").0 < Lsn::PRIMARY);
    let before = h.store.replica_stats();
    assert!(h.store.link_for_redirect(&key).await.unwrap().is_some());
    assert_eq!(delta(h.store.replica_stats(), before), (1, 0, 0));

    // A reconnected change listener holds every link to the primary's
    // position until it is known.
    h.proxy.cut();
    h.store.all_links_changed();
    assert_eq!(h.store.read_floors("anything", "").0, Lsn::PRIMARY);
    h.proxy.restore();
    resolved(&h, "anything", "").await;

    // A replica that fails is passed over for a second: the primary answers.
    replica.cut();
    let before = h.store.replica_stats();
    assert!(h.store.link_for_redirect(&key).await.unwrap().is_some());
    assert!(h.store.link_for_redirect(&key).await.unwrap().is_some());
    assert_eq!(delta(h.store.replica_stats(), before), (0, 2, 1));
    replica.restore();
    assert!(
        eventually(Duration::from_secs(3), || async {
            let before = h.store.replica_stats();
            h.store.link_for_redirect(&key).await.unwrap();
            h.store.replica_stats().replica > before.replica
        })
        .await,
        "the replica was not used again after its cool-down"
    );

    // The redirect path itself serves from the cache filled this way.
    let r = h.visit(&code, &[]).await;
    assert_eq!(r.status().as_u16(), 302);
    assert_eq!(r.headers()["location"], "https://example.com/a");
}

#[tokio::test]
async fn api_reads_follow_the_session_s_own_writes() {
    let Some(admin) = admin_url() else { return };
    let replica = ChaosProxy::start(pg_addr(&admin)).await;
    let url = replica_url(&admin, replica.addr);
    let h = Harness::start(
        &admin,
        &[
            ("RELINK_DATABASE_REPLICA_URLS", &url),
            ("RELINK_REPLICA_API_READS", "true"),
        ],
    )
    .await;
    let link = h.create(json!({"url": "https://example.com/b"})).await;
    let code = link["code"].as_str().unwrap().to_owned();
    let ws = h.store.personal_workspace("alice").await.unwrap();

    // Through the API: a write answers with the position, a read does not.
    let resp = h
        .http
        .patch(format!("{}/v1/links/{code}", h.base))
        .bearer_auth(&h.alice)
        .header("content-type", "application/json")
        .body(json!({"url": "https://example.com/c"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let after: Lsn = Lsn::parse(resp.headers()["relink-read-after"].to_str().unwrap()).unwrap();
    // The read that follows sees the write, wherever it is served.
    let resp = h
        .http
        .get(format!("{}/v1/links/{code}", h.base))
        .bearer_auth(&h.alice)
        .header("relink-read-after", after.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert!(resp.headers().get("relink-read-after").is_none());
    let body: serde_json::Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
    assert_eq!(
        body["destinations"][0]["url"], "https://example.com/c",
        "{body}"
    );
    // A malformed position is ignored.
    let (status, _) = h.api(Method::GET, "/v1/tags", &h.alice, None).await;
    assert_eq!(status, 200);
    let resp = h
        .http
        .get(format!("{}/v1/folders", h.base))
        .bearer_auth(&h.alice)
        .header("relink-read-after", "not/a/position")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert!(h.app().db.replica_stats().replica > 0);

    // A write records the primary's position against the session; the
    // session's reads then need a replica that has replayed it.
    let session = "key:4242";
    let lsn = h.store.session_wrote(session).await.unwrap().unwrap();
    assert!(lsn > Lsn::ZERO);
    assert_eq!(h.store.read_floors("", session).1, lsn);
    let tenant = h.store.tenant(ws).acting_as(key_actor(4242));
    let before = h.store.replica_stats();
    assert_eq!(tenant.link(&code, None).await.unwrap().link.code, code);
    assert!(
        !tenant
            .list_links(&Default::default(), None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(tenant.list_tags().await.unwrap().is_empty());
    assert!(tenant.list_folders().await.unwrap().is_empty());
    assert_eq!(delta(h.store.replica_stats(), before), (4, 0, 0));

    // Reads for the server itself stay on the primary, uncounted.
    let before = h.store.replica_stats();
    h.store.tenant(ws).link(&code, None).await.unwrap();
    assert_eq!(h.store.replica_stats(), before);

    // A position from another instance that this one has not seen is
    // resolved by asking the primary; until then, the primary answers.
    h.proxy.cut();
    h.store.session_seen(session, Lsn(u64::MAX - 1));
    assert_eq!(h.store.read_floors("", session).1, Lsn::PRIMARY);
    let before = h.store.replica_stats();
    assert!(tenant.link(&code, None).await.is_err());
    assert_eq!(delta(h.store.replica_stats(), before), (0, 1, 0));
    h.proxy.restore();
    resolved(&h, "", session).await;
    let floor = h.store.read_floors("", session).1;
    assert!((floor == Lsn::ZERO || floor >= lsn) && floor < Lsn::PRIMARY);
    // One it has seen is taken as it is.
    h.store.session_seen(session, lsn);
    let floor = h.store.read_floors("", session).1;
    assert!(floor >= lsn && floor < Lsn::PRIMARY);

    // A replica that cannot start the transaction: the primary answers.
    replica.cut();
    let before = h.store.replica_stats();
    tenant.link(&code, None).await.unwrap();
    assert_eq!(delta(h.store.replica_stats(), before), (0, 1, 1));
    replica.restore();
}

/// Against a real standby: with its replay paused, nothing a session wrote
/// or a change announced is read from it, and once it catches up it
/// answers again. Runs when RELINK_TEST_REPLICA_URL names a standby of the
/// test Postgres (admin connection, like RELINK_TEST_DATABASE_URL).
#[tokio::test]
async fn a_paused_standby_is_not_read_past() {
    let Some(admin) = admin_url() else { return };
    let Some(standby) = std::env::var("RELINK_TEST_REPLICA_URL")
        .ok()
        .filter(|u| !u.is_empty())
    else {
        eprintln!("skipping: set RELINK_TEST_REPLICA_URL to a standby of the test Postgres");
        return;
    };
    let url = replica_url(&standby, pg_addr(&standby));
    let h = Harness::start(
        &admin,
        &[
            ("RELINK_DATABASE_REPLICA_URLS", &url),
            ("RELINK_REPLICA_API_READS", "true"),
        ],
    )
    .await;
    let mut control = sqlx::PgConnection::connect(&standby).await.unwrap();
    let on_standby = url.replace("{db}", &h.db.name);
    // The new database and its schema reach the standby first.
    assert!(
        eventually(Duration::from_secs(10), || {
            let on_standby = on_standby.clone();
            async move {
                match sqlx::PgConnection::connect(&on_standby).await {
                    Ok(mut c) => sqlx::query("SELECT 1 FROM links LIMIT 1")
                        .execute(&mut c)
                        .await
                        .is_ok(),
                    Err(_) => false,
                }
            }
        })
        .await,
        "the standby did not replay the test database"
    );
    sqlx::query("SELECT pg_wal_replay_pause()")
        .execute(&mut control)
        .await
        .unwrap();

    let link = h.create(json!({"url": "https://example.com/paused"})).await;
    let code = link["code"].as_str().unwrap().to_owned();
    let mut direct = sqlx::PgConnection::connect(&on_standby).await.unwrap();
    let there: Option<i64> = sqlx::query_scalar("SELECT id FROM links WHERE code = $1")
        .bind(&code)
        .fetch_optional(&mut direct)
        .await
        .unwrap();
    assert!(there.is_none(), "replay was not paused");

    // The writer's own read and the redirect both see the new link.
    let before = h.app().db.replica_stats();
    let (status, body) = h
        .api(Method::GET, &format!("/v1/links/{code}"), &h.alice, None)
        .await;
    assert_eq!(status, 200, "{body}");
    let r = h.visit(&code, &[]).await;
    assert_eq!(r.status().as_u16(), 302);
    let (replica, primary, errors) = delta(h.app().db.replica_stats(), before);
    assert_eq!((replica, errors), (0, 0));
    assert!(primary >= 2);

    // Someone who wrote nothing reads from the standby, as it is.
    let before = h.app().db.replica_stats();
    let (status, body) = h.api(Method::GET, "/v1/links", &h.bob, None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(delta(h.app().db.replica_stats(), before).0, 1);

    sqlx::query("SELECT pg_wal_replay_resume()")
        .execute(&mut control)
        .await
        .unwrap();
    let app = h.app().clone();
    let (alice, base, http) = (h.alice.clone(), h.base.clone(), h.http.clone());
    let code2 = code.clone();
    assert!(
        eventually(Duration::from_secs(10), || {
            let (app, alice, base, http, code) = (
                app.clone(),
                alice.clone(),
                base.clone(),
                http.clone(),
                code2.clone(),
            );
            async move {
                let before = app.db.replica_stats();
                let resp = http
                    .get(format!("{base}/v1/links/{code}"))
                    .bearer_auth(&alice)
                    .send()
                    .await
                    .unwrap();
                resp.status().as_u16() == 200 && app.db.replica_stats().replica > before.replica
            }
        })
        .await,
        "the standby was not used once it caught up"
    );
}
