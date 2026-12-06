//! Blocklist feeds end to end: feeds served from loopback, fetched on a
//! schedule with their validators, stored as hashes and loaded as prefix
//! sets; links refused at create, patch and schedule time; feed changes,
//! failures and limits; the stored feed list following the configuration;
//! an instance that does not fetch picking up what another fetched; and
//! lookalikes of protected brands counted when links are written.

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use common::{Harness, admin_url, eventually, metric};
use relink_server::abuse::{Decision, decide};
use relink_server::reputation::{Progress, REPUTATION_CHANGED, Recheck, expression_hash};
use reqwest::Method;
use serde_json::{Value, json};
use sqlx::Row;
use tokio::net::TcpListener;

/// One feed the server answers.
#[derive(Clone)]
struct Feed {
    body: Vec<u8>,
    status: u16,
    /// Answer with an ETag and honour If-None-Match.
    etag: bool,
}

#[derive(Default)]
struct FeedState {
    feeds: Mutex<std::collections::HashMap<String, Feed>>,
    /// Every request: (path, If-None-Match sent).
    requests: Mutex<Vec<(String, Option<String>)>>,
}

/// Blocklist feeds on loopback.
struct FeedServer {
    addr: SocketAddr,
    state: Arc<FeedState>,
}

impl FeedServer {
    async fn start() -> FeedServer {
        let state = Arc::new(FeedState::default());
        let app = axum::Router::new()
            .route("/moved/{name}", get(moved))
            .route("/{name}", get(serve))
            .with_state(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        FeedServer { addr, state }
    }

    fn url(&self, name: &str) -> String {
        format!("http://{}/{name}", self.addr)
    }

    fn set(&self, name: &str, body: &str) {
        self.set_feed(
            name,
            Feed {
                body: body.as_bytes().to_vec(),
                status: 200,
                etag: true,
            },
        );
    }

    fn set_feed(&self, name: &str, feed: Feed) {
        self.state
            .feeds
            .lock()
            .unwrap()
            .insert(name.to_owned(), feed);
    }

    fn fail(&self, name: &str, status: u16) {
        if let Some(f) = self.state.feeds.lock().unwrap().get_mut(name) {
            f.status = status;
        }
    }

    fn requests(&self, path: &str) -> Vec<Option<String>> {
        self.state
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == path)
            .map(|(_, e)| e.clone())
            .collect()
    }
}

fn etag_of(body: &[u8]) -> String {
    format!(
        "\"{}\"",
        relink_server::util::hex_encode(&expression_hash(&String::from_utf8_lossy(body))[..8])
    )
}

async fn serve(
    State(state): State<Arc<FeedState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    let inm = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    state
        .requests
        .lock()
        .unwrap()
        .push((format!("/{name}"), inm.clone()));
    let Some(feed) = state.feeds.lock().unwrap().get(&name).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if feed.status != 200 {
        return StatusCode::from_u16(feed.status).unwrap().into_response();
    }
    if !feed.etag {
        return feed.body.into_response();
    }
    let tag = etag_of(&feed.body);
    if inm.as_deref() == Some(tag.as_str()) {
        return StatusCode::NOT_MODIFIED.into_response();
    }
    let mut resp = feed.body.into_response();
    resp.headers_mut()
        .insert(header::ETAG, HeaderValue::from_str(&tag).unwrap());
    resp
}

async fn moved(Path(name): Path<String>) -> Response {
    (
        StatusCode::MOVED_PERMANENTLY,
        [(header::LOCATION, format!("/{name}"))],
    )
        .into_response()
}

async fn create(h: &Harness, body: Value) -> (u16, Value) {
    h.api(Method::POST, "/v1/links", &h.alice, Some(body)).await
}

fn assert_blocked(status: u16, body: &Value, field: &str, feed: &str, expression: &str) {
    assert_eq!(status, 422, "{body}");
    assert_eq!(body["error"]["code"], "destination_blocked", "{body}");
    let msg = body["error"]["message"].as_str().unwrap();
    assert!(
        msg.starts_with(&format!(
            "{field} is on the {feed} blocklist (as {expression})"
        )),
        "{msg}"
    );
}

/// The stored feed, waiting for the fetcher to store the configured list.
async fn feed_row(h: &Harness, name: &str) -> sqlx::postgres::PgRow {
    for _ in 0..200 {
        let row = sqlx::query("SELECT * FROM reputation_feeds WHERE name = $1")
            .bind(name)
            .fetch_optional(h.store.pool())
            .await
            .unwrap();
        if let Some(row) = row {
            return row;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("feed {name} was never stored");
}

/// Stores a feed named `manual` listing `expressions`, as a fetcher
/// elsewhere would: the feed and its entries in one transaction. Written in
/// two, an instance polling between them could load the new generation
/// with no entries, and would not load it again (#94).
async fn store_manual_feed(h: &Harness, expressions: &[&str]) {
    let mut tx = h.store.pool().begin().await.unwrap();
    sqlx::query(
        "INSERT INTO reputation_feeds (name, url, refresh_s, generation, entries)
         VALUES ('manual', 'https://feeds.invalid/x', 3600, 1, $1)",
    )
    .bind(expressions.len() as i64)
    .execute(&mut *tx)
    .await
    .unwrap();
    for e in expressions {
        sqlx::query("INSERT INTO reputation_hashes (hash, feed) VALUES ($1, 'manual')")
            .bind(expression_hash(e).to_vec())
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
}

/// Waits until the instance's prefix set has `n` prefixes.
async fn wait_prefixes(app: &Arc<relink_server::server::App>, n: usize) {
    assert!(
        eventually(Duration::from_secs(10), || {
            let app = app.clone();
            async move { app.reputation.prefixes().len() == n }
        })
        .await,
        "expected {n} prefixes, have {}",
        app.reputation.prefixes().len()
    );
}

#[tokio::test]
async fn feeds_refuse_links_and_follow_their_changes() {
    let Some(admin) = admin_url() else { return };
    let feeds = FeedServer::start().await;
    feeds.set(
        "phish.txt",
        "# a test feed\n\
         evil.example.net\n\
         http://phish.example.net/login/\n\
         0.0.0.0 ads.example.net # tracker\n\
         this line is not understood\n\
         evil.example.net\n",
    );
    let feed_cfg = format!("phish={}", feeds.url("phish.txt"));
    let h = Harness::start(
        &admin,
        &[
            ("RELINK_REPUTATION_FEEDS", &feed_cfg),
            ("RELINK_REPUTATION_REFRESH_S", "1"),
            ("RELINK_REPUTATION_POLL_MS", "50"),
        ],
    )
    .await;
    wait_prefixes(h.app(), 3).await;
    let row = feed_row(&h, "phish").await;
    assert_eq!(row.get::<i32, _>("entries"), 3);
    assert_eq!(row.get::<i32, _>("skipped"), 1);
    assert_eq!(row.get::<i32, _>("failures"), 0);
    assert_eq!(row.get::<i64, _>("generation"), 1);
    assert!(row.get::<Option<String>, _>("etag").is_some());
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM reputation_hashes")
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    assert_eq!(stored, 3);

    // A host entry covers the host, its subdomains and every path.
    let (s, b) = create(&h, json!({"url": "https://www.evil.example.net/a/b?c=d"})).await;
    assert_blocked(s, &b, "destinations[0].url", "phish", "evil.example.net/");
    let (s, b) = create(&h, json!({"url": "https://ADS.Example.NET"})).await;
    assert_blocked(s, &b, "destinations[0].url", "phish", "ads.example.net/");
    // A URL entry covers that directory and what is under it, nothing else.
    let (s, b) = create(
        &h,
        json!({"url": "https://phish.example.net/login/index.html"}),
    )
    .await;
    assert_blocked(
        s,
        &b,
        "destinations[0].url",
        "phish",
        "phish.example.net/login/",
    );
    let (s, b) = create(&h, json!({"url": "https://phish.example.net/about"})).await;
    assert_eq!(s, 201, "{b}");
    let (s, b) = create(&h, json!({"url": "https://notevil.example.net/"})).await;
    assert_eq!(s, 201, "{b}");
    // Every URL a visitor can be sent to is screened.
    let (s, b) = create(
        &h,
        json!({"destinations": [
            {"url": "https://fine.example.net/", "weight": 1},
            {"url": "https://evil.example.net/", "weight": 1},
        ]}),
    )
    .await;
    assert_blocked(s, &b, "destinations[1].url", "phish", "evil.example.net/");
    let (s, b) = create(
        &h,
        json!({"url": "https://fine.example.net/", "fallback_url": "http://evil.example.net/sorry"}),
    )
    .await;
    assert_blocked(s, &b, "fallback_url", "phish", "evil.example.net/");
    let (s, b) = create(
        &h,
        json!({"url": "https://fine.example.net/", "rules": [
            {"if": {"country": ["DE"]}, "url": "https://de.evil.example.net/"}
        ]}),
    )
    .await;
    assert_blocked(s, &b, "rules[0].url", "phish", "evil.example.net/");
    let (s, b) = create(
        &h,
        json!({"url": "https://fine.example.net/", "app": {"android": {
            "package": "com.example.app", "url": "myapp://x", "store_url": "https://evil.example.net/apk"
        }}}),
    )
    .await;
    assert_blocked(s, &b, "app.android.store_url", "phish", "evil.example.net/");

    // Changes and scheduled changes are screened too.
    let link = h
        .create(json!({"url": "https://fine.example.net/", "alias": "fine"}))
        .await;
    assert_eq!(link["code"], "fine");
    let (s, b) = h
        .api(
            Method::PATCH,
            "/v1/links/fine",
            &h.alice,
            Some(json!({"url": "https://evil.example.net/"})),
        )
        .await;
    assert_blocked(s, &b, "destinations[0].url", "phish", "evil.example.net/");
    let run_at = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    let (s, b) = h
        .api(
            Method::POST,
            "/v1/links/fine/schedules",
            &h.alice,
            Some(json!({"run_at": run_at, "url": "https://ads.example.net/"})),
        )
        .await;
    assert_blocked(s, &b, "destinations[0].url", "phish", "ads.example.net/");
    let (s, b) = h.api(Method::GET, "/v1/links/fine", &h.alice, None).await;
    assert_eq!(s, 200);
    assert_eq!(b["destinations"][0]["url"], "https://fine.example.net/");

    // Fetches after the first send the ETag back and get 304s. The feed
    // server sees a request before the fetcher has handled its answer, so
    // wait for the count of 304s handled, not only for the requests.
    assert!(
        eventually(Duration::from_secs(10), || async {
            feeds
                .requests("/phish.txt")
                .iter()
                .filter(|e| e.is_some())
                .count()
                >= 2
                && metric(&h.metrics().await, "relink_reputation_feed_unchanged_total") >= 2.0
        })
        .await
    );
    let m = h.metrics().await;
    assert_eq!(metric(&m, "relink_reputation_feed_updates_total"), 1.0);
    assert_eq!(metric(&m, "relink_reputation_prefixes"), 3.0);
    assert_eq!(metric(&m, "relink_reputation_blocked_total"), 9.0);
    assert!(metric(&m, "relink_reputation_checks_total") >= 12.0);
    assert_eq!(feed_row(&h, "phish").await.get::<i64, _>("generation"), 1);

    // An instance that does not fetch holds the same entries.
    let second = h
        .second_instance(&[
            ("RELINK_REPUTATION_FETCH", "false"),
            ("RELINK_REPUTATION_POLL_MS", "60000"),
        ])
        .await;
    wait_prefixes(&second.app, 3).await;
    let second_base = format!("http://{}", second.addr);
    let on_second = |url: &'static str| {
        let http = h.http.clone();
        let base = second_base.clone();
        let key = h.alice.clone();
        async move {
            let resp = http
                .post(format!("{base}/v1/links"))
                .bearer_auth(key)
                .header("content-type", "application/json")
                .body(json!({ "url": url }).to_string())
                .send()
                .await
                .unwrap();
            let status = resp.status().as_u16();
            (
                status,
                serde_json::from_str::<Value>(&resp.text().await.unwrap()).unwrap(),
            )
        }
    };
    let (s, b) = on_second("https://evil.example.net/").await;
    assert_blocked(s, &b, "destinations[0].url", "phish", "evil.example.net/");

    // The feed drops one host and adds another; both instances follow, the
    // second through the change notification alone (its poll is a minute).
    feeds.set(
        "phish.txt",
        "http://phish.example.net/login/\nads.example.net\nnew-threat.example.net\n",
    );
    assert!(
        eventually(Duration::from_secs(10), || async {
            create(&h, json!({"url": "https://evil.example.net/"}))
                .await
                .0
                == 201
        })
        .await,
        "evil.example.net is still refused"
    );
    let (s, b) = create(&h, json!({"url": "https://new-threat.example.net/"})).await;
    assert_blocked(
        s,
        &b,
        "destinations[0].url",
        "phish",
        "new-threat.example.net/",
    );
    assert!(
        eventually(Duration::from_secs(10), || async {
            on_second("https://new-threat.example.net/").await.0 == 422
        })
        .await,
        "the second instance did not reload"
    );
    assert_eq!(on_second("https://evil.example.net/x").await.0, 201);
    let row = feed_row(&h, "phish").await;
    assert_eq!(row.get::<i32, _>("entries"), 3);
    assert_eq!(row.get::<i32, _>("skipped"), 0);
    assert_eq!(row.get::<i64, _>("generation"), 2);
    assert_eq!(
        metric(&h.metrics().await, "relink_reputation_feed_updates_total"),
        2.0
    );

    // A failing feed keeps its entries and backs off.
    feeds.fail("phish.txt", 503);
    assert!(
        eventually(Duration::from_secs(10), || async {
            feed_row(&h, "phish").await.get::<i32, _>("failures") >= 2
        })
        .await
    );
    let row = feed_row(&h, "phish").await;
    assert_eq!(
        row.get::<Option<String>, _>("last_error").as_deref(),
        Some("answered 503")
    );
    assert!(metric(&h.metrics().await, "relink_reputation_feed_failures_total") >= 2.0);
    let (s, _) = create(&h, json!({"url": "https://new-threat.example.net/"})).await;
    assert_eq!(s, 422);

    // So does one that suddenly lists nothing.
    feeds.set("phish.txt", "# nothing today\n");
    assert!(
        eventually(Duration::from_secs(10), || async {
            feed_row(&h, "phish")
                .await
                .get::<Option<String>, _>("last_error")
                .is_some_and(|e| e.starts_with("has no entries"))
        })
        .await
    );
    assert_eq!(feed_row(&h, "phish").await.get::<i32, _>("entries"), 3);
    let (s, _) = create(&h, json!({"url": "https://new-threat.example.net/"})).await;
    assert_eq!(s, 422);

    // Once it answers again the failures are cleared.
    feeds.set("phish.txt", "new-threat.example.net\n");
    assert!(
        eventually(Duration::from_secs(10), || async {
            let row = feed_row(&h, "phish").await;
            row.get::<i32, _>("failures") == 0 && row.get::<i32, _>("entries") == 1
        })
        .await
    );
    wait_prefixes(h.app(), 1).await;
    wait_prefixes(&second.app, 1).await;
    assert_eq!(
        create(&h, json!({"url": "https://ads.example.net/"}))
            .await
            .0,
        201
    );
    second.shutdown().await;
}

#[tokio::test]
async fn the_stored_feeds_follow_the_configuration() {
    let Some(admin) = admin_url() else { return };
    let feeds = FeedServer::start().await;
    feeds.set("a.txt", "a-listed.example.net\nshared.example.net\n");
    // No validators: the body digest is what tells an unchanged feed.
    feeds.set_feed(
        "b.txt",
        Feed {
            body: b"b-listed.example.net\nshared.example.net\n".to_vec(),
            status: 200,
            etag: false,
        },
    );
    feeds.set("c.txt", "c-listed.example.net\n");
    // b is reached through a redirect, which a loopback feed may follow.
    let both = format!(
        "a={},b=http://{}/moved/b.txt",
        feeds.url("a.txt"),
        feeds.addr
    );
    let h = Harness::start(
        &admin,
        &[
            ("RELINK_REPUTATION_FEEDS", &both),
            ("RELINK_REPUTATION_REFRESH_S", "1"),
            ("RELINK_REPUTATION_POLL_MS", "50"),
        ],
    )
    .await;
    // shared.example.net is in both feeds: four hashes, three prefixes.
    wait_prefixes(h.app(), 3).await;
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM reputation_hashes")
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    assert_eq!(stored, 4);
    let (s, b) = create(&h, json!({"url": "https://shared.example.net/"})).await;
    // The first feed by name is the one reported.
    assert_blocked(s, &b, "destinations[0].url", "a", "shared.example.net/");
    let (s, b) = create(&h, json!({"url": "https://b-listed.example.net/"})).await;
    assert_blocked(s, &b, "destinations[0].url", "b", "b-listed.example.net/");
    // b is fetched again and again, and found unchanged by its digest.
    assert!(
        eventually(Duration::from_secs(10), || async {
            feeds.requests("/b.txt").len() >= 3
        })
        .await
    );
    assert_eq!(feed_row(&h, "b").await.get::<i64, _>("generation"), 1);
    assert!(feeds.requests("/b.txt").iter().all(Option::is_none));

    // Another instance configured with a and c only: b and its entries
    // go, c is added, and every instance reloads.
    let ac = format!("a={},c={}", feeds.url("a.txt"), feeds.url("c.txt"));
    let second = h
        .second_instance(&[
            ("RELINK_REPUTATION_FEEDS", &ac),
            ("RELINK_REPUTATION_REFRESH_S", "1"),
            ("RELINK_REPUTATION_POLL_MS", "50"),
        ])
        .await;
    assert!(
        eventually(Duration::from_secs(10), || async {
            let names: Vec<String> =
                sqlx::query_scalar("SELECT name FROM reputation_feeds ORDER BY name")
                    .fetch_all(h.store.pool())
                    .await
                    .unwrap();
            names == ["a", "c"]
        })
        .await
    );
    wait_prefixes(&second.app, 3).await;
    wait_prefixes(h.app(), 3).await;
    let feeds_of: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT feed FROM reputation_hashes ORDER BY feed")
            .fetch_all(h.store.pool())
            .await
            .unwrap();
    assert_eq!(feeds_of, ["a", "c"]);
    assert_eq!(
        create(&h, json!({"url": "https://b-listed.example.net/"}))
            .await
            .0,
        201
    );
    let (s, b) = create(&h, json!({"url": "https://c-listed.example.net/x"})).await;
    assert_blocked(s, &b, "destinations[0].url", "c", "c-listed.example.net/");

    // Moving a feed to another URL starts it over there.
    feeds.set("a2.txt", "a-moved.example.net\n");
    let moved = format!("a={},c={}", feeds.url("a2.txt"), feeds.url("c.txt"));
    let third = h
        .second_instance(&[
            ("RELINK_REPUTATION_FEEDS", &moved),
            ("RELINK_REPUTATION_REFRESH_S", "1"),
            ("RELINK_REPUTATION_POLL_MS", "50"),
        ])
        .await;
    assert!(
        eventually(Duration::from_secs(10), || async {
            create(&h, json!({"url": "https://a-moved.example.net/"}))
                .await
                .0
                == 422
        })
        .await
    );
    assert!(feeds.requests("/a2.txt")[0].is_none());
    // The first instance still lists the old URL but never stores it again:
    // only a configuration change at start-up writes the list.
    third.shutdown().await;
    second.shutdown().await;
    assert_eq!(
        feed_row(&h, "a").await.get::<String, _>("url"),
        feeds.url("a2.txt")
    );
}

#[tokio::test]
async fn oversized_feeds_are_refused_and_keep_nothing() {
    let Some(admin) = admin_url() else { return };
    let feeds = FeedServer::start().await;
    feeds.set(
        "many.txt",
        "one.example.net\ntwo.example.net\nthree.example.net\n",
    );
    // Over 1 MiB of comments and one entry.
    let mut big = "# padding\n".repeat(110_000);
    big.push_str("big.example.net\n");
    feeds.set("big.txt", &big);
    feeds.set("ok.txt", "ok-listed.example.net\nok-two.example.net\n");
    let cfg = format!(
        "many={},big={},ok={}",
        feeds.url("many.txt"),
        feeds.url("big.txt"),
        feeds.url("ok.txt")
    );
    let h = Harness::start(
        &admin,
        &[
            ("RELINK_REPUTATION_FEEDS", &cfg),
            ("RELINK_REPUTATION_REFRESH_S", "1"),
            ("RELINK_REPUTATION_POLL_MS", "50"),
            ("RELINK_REPUTATION_MAX_ENTRIES", "2"),
            ("RELINK_REPUTATION_MAX_FEED_MB", "1"),
        ],
    )
    .await;
    assert!(
        eventually(Duration::from_secs(10), || async {
            let many = feed_row(&h, "many").await;
            let big = feed_row(&h, "big").await;
            many.get::<Option<String>, _>("last_error").is_some()
                && big.get::<Option<String>, _>("last_error").is_some()
        })
        .await
    );
    assert_eq!(
        feed_row(&h, "many")
            .await
            .get::<Option<String>, _>("last_error")
            .as_deref(),
        Some("has more than 2 entries")
    );
    assert_eq!(
        feed_row(&h, "big")
            .await
            .get::<Option<String>, _>("last_error")
            .as_deref(),
        Some("is larger than 1048576 bytes")
    );
    wait_prefixes(h.app(), 2).await;
    let per_feed: Vec<(String, i64)> = sqlx::query(
        "SELECT feed, count(*) AS n FROM reputation_hashes GROUP BY feed ORDER BY feed",
    )
    .fetch_all(h.store.pool())
    .await
    .unwrap()
    .iter()
    .map(|r| (r.get("feed"), r.get("n")))
    .collect();
    assert_eq!(per_feed, [("ok".to_owned(), 2)]);
    assert_eq!(
        create(&h, json!({"url": "https://one.example.net/"}))
            .await
            .0,
        201
    );
    assert_eq!(
        create(&h, json!({"url": "https://ok-two.example.net/"}))
            .await
            .0,
        422
    );
}

#[tokio::test]
async fn a_lost_notification_is_caught_by_the_poll() {
    let Some(admin) = admin_url() else { return };
    let h = Harness::start(
        &admin,
        &[
            ("RELINK_REPUTATION_FETCH", "false"),
            ("RELINK_REPUTATION_POLL_MS", "50"),
        ],
    )
    .await;
    // Written straight to the table, as a fetcher elsewhere would, without
    // a notification.
    store_manual_feed(&h, &["quiet.example.net/"]).await;
    wait_prefixes(h.app(), 1).await;
    let (s, b) = create(&h, json!({"url": "https://quiet.example.net/"})).await;
    assert_blocked(s, &b, "destinations[0].url", "manual", "quiet.example.net/");
    // A notification alone (no new generation) changes nothing.
    sqlx::query("SELECT pg_notify('relink_link_changes', $1)")
        .bind(REPUTATION_CHANGED)
        .execute(h.store.pool())
        .await
        .unwrap();
    // This instance does not fetch, so the feed is never claimed.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let fetched: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT fetched_at FROM reputation_feeds WHERE name = 'manual'")
            .fetch_one(h.store.pool())
            .await
            .unwrap();
    assert!(fetched.is_none());
    // With the database gone, a URL whose prefix matches cannot be
    // confirmed, so it is not let through.
    h.proxy.cut();
    let (s, b) = create(&h, json!({"url": "https://quiet.example.net/"})).await;
    assert_eq!(s, 503, "{b}");
    h.proxy.restore();
    assert_eq!(
        metric(&h.metrics().await, "relink_reputation_prefixes"),
        1.0
    );
}

async fn flagged(h: &Harness) -> f64 {
    metric(&h.metrics().await, "relink_lookalike_flagged_total")
}

#[tokio::test]
async fn lookalikes_of_protected_brands_are_counted_and_written() {
    let Some(admin) = admin_url() else { return };
    let h = Harness::start(
        &admin,
        &[("RELINK_LOOKALIKE_BRANDS", "paypal.com,paypal.me")],
    )
    .await;
    assert_eq!(flagged(&h).await, 0.0);

    // The brand's own domains, and hosts like nothing, are not counted.
    for url in [
        "https://www.paypal.com/signin",
        "https://paypal.me/someone",
        "https://shop.example.net/",
    ] {
        let (s, b) = create(&h, json!({ "url": url })).await;
        assert_eq!(s, 201, "{url}: {b}");
    }
    assert_eq!(flagged(&h).await, 0.0);

    // A homograph (Cyrillic а, sent in Unicode and stored as punycode), a
    // typo and the name inside a label are each counted once, and the link
    // is still written: a score is for review, not a refusal.
    let (s, b) = create(&h, json!({"url": "https://p\u{430}ypal.com/login"})).await;
    assert_eq!(s, 201, "{b}");
    assert_eq!(
        b["destinations"][0]["url"],
        "https://xn--pypal-4ve.com/login"
    );
    assert_eq!(flagged(&h).await, 1.0);
    let (s, b) = create(&h, json!({"url": "https://paypall.com/"})).await;
    assert_eq!(s, 201, "{b}");
    assert_eq!(flagged(&h).await, 2.0);

    // Every URL a visitor can be sent to is scored, each distinct URL once.
    let (s, b) = create(
        &h,
        json!({"destinations": [
            {"url": "https://paypal-verify.example.net/", "weight": 1},
            {"url": "https://paypal-verify.example.net/", "weight": 1},
            {"url": "https://shop.example.net/", "weight": 1},
        ], "alias": "split"}),
    )
    .await;
    assert_eq!(s, 201, "{b}");
    assert_eq!(flagged(&h).await, 3.0);

    // Changes are scored too.
    let (s, b) = h
        .api(
            Method::PATCH,
            "/v1/links/split",
            &h.alice,
            Some(json!({"url": "https://xn--pypal-4ve.com/"})),
        )
        .await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(flagged(&h).await, 4.0);
}

/// Redirects on loopback: `/to/{n}` answers 302 to the URL stored as `n`,
/// anything else 200, and every request is recorded.
#[derive(Default)]
struct Redirects {
    targets: Mutex<std::collections::HashMap<String, String>>,
    asked: Mutex<Vec<String>>,
}

async fn redirect_to(State(st): State<Arc<Redirects>>, Path(name): Path<String>) -> Response {
    st.asked.lock().unwrap().push(format!("/to/{name}"));
    match st.targets.lock().unwrap().get(&name) {
        Some(to) => (StatusCode::FOUND, [(header::LOCATION, to.clone())]).into_response(),
        None => "a page".into_response(),
    }
}

async fn record_page(State(st): State<Arc<Redirects>>, uri: axum::http::Uri) -> Response {
    st.asked.lock().unwrap().push(uri.path().to_owned());
    "a page".into_response()
}

#[tokio::test]
async fn redirect_chains_to_listed_urls_are_refused_at_every_hop() {
    let Some(admin) = admin_url() else { return };
    let st = Arc::new(Redirects::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = axum::Router::new()
        .route("/to/{name}", get(redirect_to))
        .fallback(record_page)
        .with_state(st.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let remote = |name: &str| format!("http://localhost:{port}/to/{name}");
    // The page that will be listed, also on loopback, so nothing in this
    // test leaves the machine. Listed as `localhost/kit/`.
    let kit = format!("http://localhost:{port}/kit/login");
    let h = Harness::start(
        &admin,
        &[
            ("RELINK_PUBLIC_BASE_URL", "https://s.example.test"),
            ("RELINK_CHAIN_FOLLOW", "all"),
            // The remote redirects are served on loopback.
            ("RELINK_ALLOW_PRIVATE_DESTINATIONS", "true"),
            ("RELINK_REPUTATION_FETCH", "false"),
            ("RELINK_REPUTATION_POLL_MS", "50"),
            ("RELINK_LOOKALIKE_BRANDS", "paypal.com"),
        ],
    )
    .await;

    // Written while nothing is listed: inner sends visitors to the page
    // that will be listed, mid to inner, and a remote redirect to inner.
    let (s, b) = create(&h, json!({"url": kit, "alias": "inner"})).await;
    assert_eq!(s, 201, "{b}");
    let (s, b) = create(
        &h,
        json!({"url": "https://s.example.test/inner", "alias": "mid"}),
    )
    .await;
    assert_eq!(s, 201, "{b}");
    st.targets
        .lock()
        .unwrap()
        .insert("phish".into(), format!("http://localhost:{port}/kit/other"));
    st.targets
        .lock()
        .unwrap()
        .insert("inner".into(), "https://s.example.test/inner".into());
    st.targets
        .lock()
        .unwrap()
        .insert("page".into(), "/to/end".into());
    st.targets
        .lock()
        .unwrap()
        .insert("lookalike".into(), "https://paypa1.com/".into());

    let kit_asked = || {
        st.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|p| p.starts_with("/kit/"))
            .count()
    };
    // Screening inner and mid asked the page where it leads (nowhere).
    assert_eq!(kit_asked(), 2);
    store_manual_feed(&h, &["localhost/kit/", "paypa1.com/"]).await;
    wait_prefixes(h.app(), 2).await;
    let hops_refused = |status: u16, body: &Value, field: &str, hops: &str| {
        assert_eq!(status, 422, "{body}");
        assert_eq!(body["error"]["code"], "destination_blocked", "{body}");
        assert_eq!(
            body["error"]["message"],
            format!(
                "{field} leads, {hops} on, to a URL on the manual blocklist (as localhost/kit/)"
            ),
        );
    };

    // Through links here, one and two hops, in a destination or a rule.
    let (s, b) = create(&h, json!({"url": "https://s.example.test/inner"})).await;
    hops_refused(s, &b, "destinations[0].url", "1 hop");
    let (s, b) = create(
        &h,
        json!({"url": "https://s.example.test/", "rules": [
            {"if": {"country": ["US"]}, "url": "https://s.example.test/mid"}
        ]}),
    )
    .await;
    hops_refused(s, &b, "rules[0].url", "2 hops");
    // Through another site's redirect, and through a redirect back to a
    // link here.
    let (s, b) = create(
        &h,
        json!({"url": "https://s.example.test/", "fallback_url": remote("phish")}),
    )
    .await;
    hops_refused(s, &b, "fallback_url", "1 hop");
    let (s, b) = create(&h, json!({"url": remote("inner")})).await;
    hops_refused(s, &b, "destinations[0].url", "2 hops");
    // A chain stops at its first listed URL: the listed page is not asked
    // where it leads.
    assert_eq!(kit_asked(), 2);
    // Changes and schedules are screened the same way.
    let (s, b) = h
        .api(
            Method::PATCH,
            "/v1/links/mid",
            &h.alice,
            Some(json!({"url": remote("phish")})),
        )
        .await;
    hops_refused(s, &b, "destinations[0].url", "1 hop");
    let run_at = (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339();
    let (s, b) = h
        .api(
            Method::POST,
            "/v1/links/mid/schedules",
            &h.alice,
            Some(json!({"run_at": run_at, "url": "https://s.example.test/inner"})),
        )
        .await;
    hops_refused(s, &b, "destinations[0].url", "1 hop");

    // A clean chain is written, and every hop is counted.
    let before = h.metrics().await;
    let (s, b) = create(&h, json!({"url": remote("page"), "alias": "clean"})).await;
    assert_eq!(s, 201, "{b}");
    assert_eq!(
        st.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|p| *p == "/to/end")
            .count(),
        1
    );
    let after = h.metrics().await;
    assert_eq!(
        metric(&after, "relink_chain_redirect_hops_total")
            - metric(&before, "relink_chain_redirect_hops_total"),
        1.0
    );
    assert!(metric(&after, "relink_chain_link_hops_total") >= 3.0);
    // A hop that does not answer is counted and does not block the write.
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let (s, b) = create(&h, json!({"url": format!("http://localhost:{dead}/")})).await;
    assert_eq!(s, 201, "{b}");
    assert_eq!(
        metric(&h.metrics().await, "relink_chain_unresolved_total"),
        1.0
    );
    // Lookalikes are scored at every hop too; this one is also listed.
    let flagged_before = flagged(&h).await;
    let (s, b) = create(&h, json!({"url": remote("lookalike")})).await;
    assert_eq!(s, 422, "{b}");
    assert!(
        b["error"]["message"]
            .as_str()
            .unwrap()
            .contains("(as paypa1.com/)"),
        "{b}"
    );
    assert_eq!(flagged(&h).await, flagged_before + 1.0);
}

#[tokio::test]
async fn chains_are_followed_only_as_far_as_configured() {
    let Some(admin) = admin_url() else { return };
    for (follow, refused) in [("off", false), ("links", true)] {
        let h = Harness::start(
            &admin,
            &[
                ("RELINK_PUBLIC_BASE_URL", "https://s.example.com"),
                ("RELINK_CHAIN_FOLLOW", follow),
                ("RELINK_REPUTATION_FETCH", "false"),
                ("RELINK_REPUTATION_POLL_MS", "50"),
            ],
        )
        .await;
        let (s, b) = create(
            &h,
            json!({"url": "https://phish.example.net/", "alias": "inner"}),
        )
        .await;
        assert_eq!(s, 201, "{b}");
        store_manual_feed(&h, &["phish.example.net/"]).await;
        wait_prefixes(h.app(), 1).await;
        let (s, b) = create(&h, json!({"url": "https://s.example.com/inner"})).await;
        assert_eq!(s == 422, refused, "{follow}: {b}");
        assert!(
            h.app().hops.is_none(),
            "no client unless chains go elsewhere"
        );
    }
}

/// Adds `expression` to the feed `manual`, moving its generation, as a
/// fetcher would.
async fn add_to_manual_feed(h: &Harness, expression: &str) {
    let mut tx = h.store.pool().begin().await.unwrap();
    sqlx::query("INSERT INTO reputation_hashes (hash, feed) VALUES ($1, 'manual')")
        .bind(expression_hash(expression).to_vec())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE reputation_feeds SET generation = generation + 1, entries = entries + 1
          WHERE name = 'manual'",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// The recheck sweep's row: (active, links, taken down, finished).
async fn sweep(h: &Harness) -> (bool, i64, i64, bool) {
    let r = sqlx::query(
        "SELECT active, links, taken_down, finished_at IS NOT NULL AS finished FROM reputation_sweep",
    )
    .fetch_one(h.store.pool())
    .await
    .unwrap();
    (
        r.get("active"),
        r.get("links"),
        r.get("taken_down"),
        r.get("finished"),
    )
}

/// Waits until a sweep has ended with `links` links rechecked.
async fn wait_sweep_ended(h: &Harness, links: i64) {
    assert!(
        eventually(Duration::from_secs(20), || async {
            let (active, n, _, finished) = sweep(h).await;
            !active && finished && n == links
        })
        .await,
        "the sweep did not end with {links} links: {:?}",
        sweep(h).await
    );
}

/// The codes of the links that are down, in code order.
async fn down_codes(h: &Harness) -> Vec<String> {
    sqlx::query_scalar("SELECT code FROM links WHERE takedown_reason IS NOT NULL ORDER BY code")
        .fetch_all(h.store.pool())
        .await
        .unwrap()
}

/// Every case of `code`'s link: (id, status, decided_by, reason, note,
/// reporters).
async fn cases_of(h: &Harness, code: &str) -> Vec<(i64, String, String, String, String, i32)> {
    sqlx::query(
        "SELECT c.id, c.status, coalesce(c.decided_by, '') AS by, coalesce(c.reason, '') AS reason,
                coalesce(c.note, '') AS note, c.reporters
           FROM moderation_cases c JOIN links l ON l.id = c.link_id
          WHERE l.code = $1 ORDER BY c.id",
    )
    .bind(code)
    .fetch_all(h.store.pool())
    .await
    .unwrap()
    .iter()
    .map(|r| {
        (
            r.get("id"),
            r.get("status"),
            r.get("by"),
            r.get("reason"),
            r.get("note"),
            r.get("reporters"),
        )
    })
    .collect()
}

/// A metric summed over two instances.
async fn both(h: &Harness, other: &relink_server::server::Running, name: &str) -> f64 {
    let theirs = common::client()
        .get(format!("http://{}/metrics", other.admin_addr))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    metric(&h.metrics().await, name) + metric(&theirs, name)
}

#[tokio::test]
async fn stored_links_are_rechecked_on_a_schedule_and_taken_down_when_listed() {
    let Some(admin) = admin_url() else { return };
    let vars = [
        ("RELINK_PUBLIC_BASE_URL", "https://s.example.com"),
        ("RELINK_REPUTATION_FETCH", "false"),
        ("RELINK_REPUTATION_POLL_MS", "50"),
        // A sweep an hour, so one runs during the test unless it is moved.
        ("RELINK_REPUTATION_RECHECK_S", "3600"),
        ("RELINK_REPUTATION_RECHECK_BATCH", "2"),
        ("RELINK_REPUTATION_RECHECK_CONCURRENCY", "2"),
    ];
    let mut h = Harness::start(&admin, &vars).await;
    let other = h.second_instance(&vars).await;
    // Written while no feed listed anything: one link straight to the host
    // a feed will list, one through its fallback, one through a link here,
    // one already reported, and four clean ones.
    for body in [
        json!({"alias": "direct", "url": "https://kit.later.example.net/login"}),
        json!({"alias": "fallback", "url": "https://example.com/a",
               "fallback_url": "https://later.example.net/f"}),
        json!({"alias": "outer", "url": "https://s.example.com/direct"}),
        json!({"alias": "reported", "url": "https://later.example.net/r"}),
        json!({"alias": "clean1", "url": "https://example.com/1"}),
        json!({"alias": "clean2", "url": "https://example.com/2"}),
        json!({"alias": "clean3", "url": "https://example.com/3"}),
        json!({"alias": "clean4", "url": "https://example.com/4"}),
    ] {
        let (s, b) = create(&h, body).await;
        assert_eq!(s, 201, "{b}");
    }
    // Two malware reports on `reported` wait in its open case.
    let open_case: i64 = sqlx::query_scalar(
        "INSERT INTO moderation_cases (link_id, reporters, malware)
         SELECT id, 2, 2 FROM links WHERE code = 'reported' RETURNING id",
    )
    .fetch_one(h.store.pool())
    .await
    .unwrap();
    // With no feed listing anything, no sweep begins: no link could fail.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(sweep(&h).await, (false, 0, 0, false));
    assert_eq!(
        both(&h, &other, "relink_reputation_rechecked_total").await,
        0.0
    );

    store_manual_feed(&h, &["later.example.net/"]).await;
    wait_prefixes(h.app(), 1).await;
    wait_prefixes(&other.app, 1).await;
    wait_sweep_ended(&h, 8).await;
    assert_eq!(sweep(&h).await, (false, 8, 4, true));
    assert_eq!(
        down_codes(&h).await,
        ["direct", "fallback", "outer", "reported"]
    );
    // The two instances shared the sweep: every link once, and one of
    // them ended it.
    for (name, want) in [
        ("relink_reputation_rechecked_total", 8.0),
        ("relink_reputation_recheck_takedowns_total", 4.0),
        ("relink_reputation_recheck_sweeps_total", 1.0),
        ("relink_takedowns_automatic_total", 4.0),
        ("relink_reputation_blocked_total", 0.0),
        ("relink_lookalike_flagged_total", 0.0),
    ] {
        assert_eq!(both(&h, &other, name).await, want, "{name}");
    }
    let empty: i64 = sqlx::query_scalar("SELECT count(*) FROM reputation_sweep_batches")
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    assert_eq!(empty, 0);

    // Each takedown is a decided case, as a report's would be, with what
    // was found in its note.
    let direct = cases_of(&h, "direct").await;
    assert_eq!(direct.len(), 1);
    let (_, status, by, reason, note, reporters) = &direct[0];
    assert_eq!(
        (status.as_str(), by.as_str(), reason.as_str(), *reporters),
        ("taken_down", "blocklist:manual", "phishing", 0)
    );
    assert_eq!(
        note,
        "Recheck: destinations[0].url https://kit.later.example.net/login is on the manual \
         blocklist (as later.example.net/)"
    );
    let (_, _, _, _, note, _) = &cases_of(&h, "fallback").await[0];
    assert!(
        note.starts_with("Recheck: fallback_url https://later.example.net/f is on"),
        "{note}"
    );
    let (_, _, _, _, note, _) = &cases_of(&h, "outer").await[0];
    assert_eq!(
        note,
        "Recheck: destinations[0].url https://s.example.com/direct leads, 1 hop on, to \
         https://kit.later.example.net/login, on the manual blocklist (as later.example.net/)"
    );
    // The reported link went down through its open case, for the reason
    // its reports gave.
    let reported = cases_of(&h, "reported").await;
    assert_eq!(reported.len(), 1);
    let (id, status, by, reason, _, reporters) = &reported[0];
    assert_eq!(
        (
            *id,
            status.as_str(),
            by.as_str(),
            reason.as_str(),
            *reporters
        ),
        (open_case, "taken_down", "blocklist:manual", "malware", 2)
    );
    for (code, status) in [("direct", 410), ("outer", 410), ("clean1", 302)] {
        assert!(
            eventually(Duration::from_secs(5), || async {
                h.visit(code, &[]).await.status() == status
            })
            .await,
            "{code} should answer {status}"
        );
    }

    // A moderator overrules the feed for `direct`: the next sweeps leave
    // it up until it is changed.
    let direct_case = cases_of(&h, "direct").await[0].0;
    decide(&h.store, direct_case, Decision::Restore, "ana", None)
        .await
        .unwrap();
    // A link written after that sweep, to a host listed after it, waits
    // for the next sweep, an interval after the last began.
    let (s, b) = create(
        &h,
        json!({"alias": "next", "url": "https://second.example.net/"}),
    )
    .await;
    assert_eq!(s, 201, "{b}");
    add_to_manual_feed(&h, "second.example.net/").await;
    wait_prefixes(h.app(), 2).await;
    wait_prefixes(&other.app, 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(h.visit("next", &[]).await.status(), 302);
    sqlx::query("UPDATE reputation_sweep SET started_at = started_at - interval '1 hour'")
        .execute(h.store.pool())
        .await
        .unwrap();
    // The four clean links and `next`; not the restored `direct`.
    wait_sweep_ended(&h, 5).await;
    assert_eq!(sweep(&h).await, (false, 5, 1, true));
    assert_eq!(
        down_codes(&h).await,
        ["fallback", "next", "outer", "reported"]
    );
    assert_eq!(
        both(&h, &other, "relink_reputation_recheck_sweeps_total").await,
        2.0
    );

    // An instance that stopped holding a batch: once its lease runs out,
    // another instance rechecks those links and ends the sweep.
    let (s, b) = create(
        &h,
        json!({"alias": "third", "url": "https://third.example.net/"}),
    )
    .await;
    assert_eq!(s, 201, "{b}");
    add_to_manual_feed(&h, "third.example.net/").await;
    // Once its owner changes it, the restored link is rechecked again.
    let (s, b) = h
        .api(
            Method::PATCH,
            "/v1/links/direct",
            &h.alice,
            Some(json!({"tags": ["spring"]})),
        )
        .await;
    assert_eq!(s, 200, "{b}");
    wait_prefixes(h.app(), 3).await;
    wait_prefixes(&other.app, 3).await;
    let mut tx = h.store.pool().begin().await.unwrap();
    sqlx::query(
        "UPDATE reputation_sweep SET active = true, started_at = now(), links = 0, taken_down = 0,
                next_id = (SELECT max(id) FROM links)",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO reputation_sweep_batches (first_id, last_id, lease_until, token)
         SELECT min(id), max(id), now() - interval '1 second', 42 FROM links",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    // The four clean links, `third` and the changed `direct`.
    wait_sweep_ended(&h, 6).await;
    assert_eq!(sweep(&h).await, (false, 6, 2, true));
    let down = down_codes(&h).await;
    assert!(down.contains(&"third".to_owned()) && down.contains(&"direct".to_owned()));
    // Through a new case: the restored one stays as the moderator left it.
    let statuses: Vec<String> = cases_of(&h, "direct")
        .await
        .into_iter()
        .map(|c| c.1)
        .collect();
    assert_eq!(statuses, ["restored", "taken_down"]);

    // Without the database nothing is claimed, and the round says so.
    let recheck = Recheck::new(h.app().clone()).expect("rechecks are on");
    h.proxy.cut();
    assert_eq!(recheck.round().await, Progress::Idle);
    h.proxy.restore();
    other.shutdown().await;
    h.shutdown().await;
}
