//! Write forwarding between regional origins (docs/DESIGN.md, "Regional
//! origins"): a regional origin sends API writes to the primary region's
//! origin as they came, passes the answer back unchanged, and holds the
//! caller's reads here to what the write wrote.
//!
//! The first test runs a real pair of origins on one database; the others
//! put a fake primary origin in front of a regional one, to see exactly
//! what crosses between them and what happens when it fails.

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use common::{ChaosProxy, Harness, admin_url, eventually, pg_addr};
use relink_server::metrics::ForwardOutcome;
use relink_server::oidc::IdClaims;
use relink_server::server::Running;
use relink_server::session::NewUser;
use relink_server::store::Lsn;
use reqwest::Method;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

/// `admin` pointed at `addr` and the database `db`.
fn replica_url(admin: &str, addr: SocketAddr, db: &str) -> String {
    let mut u = url::Url::parse(admin).unwrap();
    u.set_ip_host(addr.ip()).unwrap();
    u.set_port(Some(addr.port())).unwrap();
    u.set_path(&format!("/{db}"));
    // Harness::start fills in a `{db}` left for it.
    u.to_string().replace("%7Bdb%7D", "{db}")
}

/// A request body sent in `n` chunks of `size` bytes, with no length.
struct Chunks {
    n: usize,
    size: usize,
}

impl http_body::Body for Chunks {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, std::io::Error>>> {
        if self.n == 0 {
            return std::task::Poll::Ready(None);
        }
        self.n -= 1;
        let chunk = Bytes::from(vec![b'y'; self.size]);
        std::task::Poll::Ready(Some(Ok(http_body::Frame::data(chunk))))
    }
}

fn forwarded(r: &Running, o: ForwardOutcome) -> u64 {
    r.app.metrics.forwarded_count(o)
}

async fn body_json(resp: reqwest::Response) -> Value {
    let text = resp.text().await.unwrap();
    serde_json::from_str(&text).unwrap_or(Value::String(text))
}

#[tokio::test]
async fn a_regional_origin_forwards_writes_and_reads_its_own_writes() {
    let Some(admin) = admin_url() else { return };
    // The primary itself stands in for each region's replica.
    let replica = ChaosProxy::start(pg_addr(&admin)).await;
    let client_ip = ("RELINK_CLIENT_IP_HEADER", "x-forwarded-for");
    let h = Harness::start(
        &admin,
        &[
            client_ip,
            (
                "RELINK_DATABASE_REPLICA_URLS",
                &replica_url(&admin, replica.addr, "{db}"),
            ),
            ("RELINK_REPLICA_API_READS", "true"),
        ],
    )
    .await;
    let replica_db = replica_url(&admin, replica.addr, &h.db.name);
    let region = h
        .second_instance(&[
            client_ip,
            ("RELINK_PRIMARY_ORIGIN", &h.base),
            ("RELINK_DATABASE_REPLICA_URLS", &replica_db),
            ("RELINK_REPLICA_API_READS", "true"),
        ])
        .await;
    let rbase = format!("http://{}", region.addr);
    let alice_key: i64 = sqlx::query_scalar("SELECT id FROM api_keys WHERE owner = 'alice'")
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    let alice_session = format!("key:{alice_key}");

    // A write at the regional origin is answered by the primary origin.
    let primary_api = h.app().metrics.api_requests.get();
    let resp = h
        .http
        .post(format!("{rbase}/v1/links"))
        .bearer_auth(&h.alice)
        .header("content-type", "application/json")
        .body(json!({"url": "https://example.com/region"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    let after = Lsn::parse(resp.headers()["relink-read-after"].to_str().unwrap()).unwrap();
    let link = body_json(resp).await;
    let code = link["code"].as_str().unwrap().to_owned();
    assert_eq!(forwarded(&region, ForwardOutcome::Answered), 1);
    assert_eq!(h.app().metrics.api_requests.get(), primary_api + 1);

    // The regional origin holds alice's reads to what she wrote: at once
    // to the primary, then, once it knows the position, to a replica that
    // has replayed it.
    let floor = region.app.db.read_floors("", &alice_session).1;
    assert!(floor > Lsn::ZERO, "no floor for {alice_session}");
    assert!(
        eventually(Duration::from_secs(5), || async {
            let f = region.app.db.read_floors("", &alice_session).1;
            f != Lsn::PRIMARY
        })
        .await,
        "the forwarded write's floor was not resolved"
    );
    assert!(
        region.app.db.read_floors("", &alice_session).1 >= after || {
            // Or forgotten already, once the replica was known to be past it.
            region.app.db.read_floors("", &alice_session).1 == Lsn::ZERO
        }
    );

    // Reads, and redirects, are served by the regional origin itself.
    let primary_api = h.app().metrics.api_requests.get();
    let resp = h
        .http
        .get(format!("{rbase}/v1/links/{code}"))
        .bearer_auth(&h.alice)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(body_json(resp).await["code"], code.as_str());
    let resp = h.http.get(format!("{rbase}/{code}")).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 302);
    assert_eq!(resp.headers()["location"], "https://example.com/region");
    assert_eq!(h.app().metrics.api_requests.get(), primary_api);
    assert_eq!(forwarded(&region, ForwardOutcome::Answered), 1);

    // A change through the regional origin reaches the redirect there.
    let resp = h
        .http
        .patch(format!("{rbase}/v1/links/{code}"))
        .bearer_auth(&h.alice)
        .header("content-type", "application/json")
        .body(json!({"url": "https://example.com/moved"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert!(
        eventually(Duration::from_secs(5), || async {
            let r = h.http.get(format!("{rbase}/{code}")).send().await.unwrap();
            r.headers()["location"] == "https://example.com/moved"
        })
        .await,
        "the change did not reach the regional origin's cache"
    );

    // The primary origin's errors come back as it wrote them, with the
    // regional origin's request ID, which it forwarded.
    let resp = h
        .http
        .post(format!("{rbase}/v1/links"))
        .bearer_auth(&h.alice)
        .header("content-type", "application/json")
        .body(json!({"url": "ftp://example.com/"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
    let id = resp.headers()["x-request-id"].to_str().unwrap().to_owned();
    let err = body_json(resp).await;
    assert_eq!(err["error"]["code"], "invalid_argument", "{err}");
    assert_ne!(
        err["error"]["message"], "the request could not be parsed",
        "{err}"
    );
    assert_eq!(err["error"]["request_id"], id.as_str());
    let resp = h
        .http
        .delete(format!("{rbase}/v1/links/{code}"))
        .bearer_auth("rlk_not_a_real_key")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
    assert_eq!(resp.headers()["www-authenticate"], "Bearer");
    assert_eq!(forwarded(&region, ForwardOutcome::Answered), 4);

    // A signed-in person's writes are tracked by their session.
    let user = h
        .store
        .sign_in_user(&NewUser {
            issuer: "https://idp.example.com",
            claims: &IdClaims {
                subject: "carol".into(),
                email: None,
                email_verified: false,
                name: None,
                preferred_username: Some("carol".into()),
            },
        })
        .await
        .unwrap();
    let (cookie, csrf) = h
        .store
        .create_session(user.id, Duration::from_secs(3_600))
        .await
        .unwrap();
    let carol_session = format!("session:{}", user.id);
    assert_eq!(region.app.db.read_floors("", &carol_session).1, Lsn::ZERO);
    let resp = h
        .http
        .post(format!("{rbase}/v1/links"))
        .header("cookie", format!("relink_session={cookie}"))
        .header("x-csrf-token", &csrf)
        .header("content-type", "application/json")
        .body(json!({"url": "https://example.com/carol"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201, "{}", body_json(resp).await);
    assert!(region.app.db.read_floors("", &carol_session).1 > Lsn::ZERO);

    // A write that was forwarded once is never forwarded again: it runs
    // where it lands, so origins that name each other cannot loop.
    let primary_api = h.app().metrics.api_requests.get();
    let resp = h
        .http
        .post(format!("{rbase}/v1/links"))
        .bearer_auth(&h.alice)
        .header("relink-forwarded", "1")
        .header("content-type", "application/json")
        .body(json!({"url": "https://example.com/local"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    assert_eq!(forwarded(&region, ForwardOutcome::Answered), 5);
    assert_eq!(h.app().metrics.api_requests.get(), primary_api);

    let text = h
        .http
        .get(format!("http://{}/metrics", region.admin_addr))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(text.contains("relink_region_forwards_total{outcome=\"answered\"} 5"));
    assert!(text.contains("relink_region_forward_duration_seconds_count 5"));
    region.shutdown().await;
}

/// What the fake primary origin saw of one request.
#[derive(Clone, Debug)]
struct Seen {
    method: String,
    uri: String,
    headers: HeaderMap,
    body_len: usize,
}

#[derive(Clone, Default)]
struct Fake {
    seen: Arc<Mutex<Vec<Seen>>>,
}

async fn fake_origin(State(fake): State<Fake>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path().to_owned();
    if path == "/v1/slow" {
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    let body: Bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    fake.seen.lock().unwrap().push(Seen {
        method: parts.method.to_string(),
        uri: parts.uri.to_string(),
        headers: parts.headers.clone(),
        body_len: body.len(),
    });
    match path.as_str() {
        "/v1/teapot" => (
            StatusCode::IM_A_TEAPOT,
            [
                ("x-upstream", "yes"),
                ("keep-alive", "timeout=5"),
                ("set-cookie", "relink_session=; Max-Age=0; Path=/v1"),
            ],
            "short and stout",
        )
            .into_response(),
        _ => (StatusCode::CREATED, body.len().to_string()).into_response(),
    }
}

async fn start_fake() -> (String, Fake) {
    let fake = Fake::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new()
        .fallback(fake_origin)
        .with_state(fake.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), fake)
}

/// A server that reads a request and hangs up without answering.
async fn start_hang_up() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = conn.read(&mut buf).await;
                drop(conn);
            });
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn requests_and_answers_cross_unchanged_but_for_hop_headers() {
    let Some(admin) = admin_url() else { return };
    let (origin, fake) = start_fake().await;
    let h = Harness::start(
        &admin,
        &[
            ("RELINK_CLIENT_IP_HEADER", "x-forwarded-for"),
            ("RELINK_PRIMARY_ORIGIN", &origin),
            ("RELINK_PRIMARY_ORIGIN_TIMEOUT_MS", "500"),
        ],
    )
    .await;

    // Headers: the client's address as this origin determined it, its
    // country (from a proxy this origin trusts), the credential, the
    // request ID and the mark; the path and query as sent.
    let resp = h
        .http
        .post(format!("{}/v1/teapot?pot=1&x=%20", h.base))
        .bearer_auth(&h.alice)
        .header("x-forwarded-for", "203.0.113.7")
        .header("cf-ipcountry", "DE")
        .header("x-custom", "kept")
        .body("ping")
        .send()
        .await
        .unwrap();
    // The answer: status, headers and body as the primary origin wrote
    // them, without its hop-by-hop headers; not replaced by an error body
    // of this origin's.
    assert_eq!(resp.status().as_u16(), 418);
    assert_eq!(resp.headers()["x-upstream"], "yes");
    assert!(resp.headers().get("keep-alive").is_none());
    assert_eq!(
        resp.headers()["set-cookie"],
        "relink_session=; Max-Age=0; Path=/v1"
    );
    let id = resp.headers()["x-request-id"].to_str().unwrap().to_owned();
    assert_eq!(resp.text().await.unwrap(), "short and stout");
    let seen = fake.seen.lock().unwrap().pop().unwrap();
    assert_eq!(seen.method, "POST");
    assert_eq!(seen.uri, "/v1/teapot?pot=1&x=%20");
    assert_eq!(seen.headers["x-forwarded-for"], "203.0.113.7");
    assert_eq!(seen.headers["cf-ipcountry"], "DE");
    assert_eq!(seen.headers["x-custom"], "kept");
    assert_eq!(seen.headers["relink-forwarded"], "1");
    assert_eq!(seen.headers["x-request-id"], id.as_str());
    assert_eq!(
        seen.headers["authorization"],
        format!("Bearer {}", h.alice).as_str()
    );
    assert_eq!(seen.body_len, 4);

    // An upload streams through: 8 MiB, never refused for size here.
    let big = vec![b'x'; 8 << 20];
    let resp = h
        .http
        .post(format!("{}/v1/jobs/import", h.base))
        .bearer_auth(&h.alice)
        .header("content-type", "text/csv")
        .body(big)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    assert_eq!(resp.text().await.unwrap(), (8 << 20).to_string());
    // As does a chunked one.
    let resp = h
        .http
        .delete(format!("{}/v1/links/abc", h.base))
        .body(reqwest::Body::wrap(Chunks { n: 64, size: 1000 }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "64000");

    // Reads are not forwarded.
    let before = fake.seen.lock().unwrap().len();
    let (status, _) = h.api(Method::GET, "/v1/links", &h.alice, None).await;
    assert_eq!(status, 200);
    let resp = h
        .http
        .get(format!("{}/v1/teapot", h.base))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 404);
    assert_eq!(fake.seen.lock().unwrap().len(), before);
    let region = h.app();
    assert_eq!(region.metrics.forwarded_count(ForwardOutcome::Answered), 3);

    // A client that is not behind a trusted proxy has its own address
    // sent, and its claims about where it is are not passed on.
    let peer: std::net::IpAddr = "127.0.0.2".parse().unwrap();
    let untrusted = reqwest::Client::builder()
        .local_address(peer)
        .no_proxy()
        .build()
        .unwrap();
    let resp = untrusted
        .post(format!("{}/v1/teapot", h.base))
        .header("x-forwarded-for", "198.51.100.1")
        .header("cf-ipcountry", "NZ")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 418);
    let seen = fake.seen.lock().unwrap().pop().unwrap();
    assert_eq!(seen.headers["x-forwarded-for"], "127.0.0.2");
    assert!(seen.headers.get("cf-ipcountry").is_none());

    // No answer within the timeout: 504, and the write may have happened.
    let start = Instant::now();
    let resp = h
        .http
        .post(format!("{}/v1/slow", h.base))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 504);
    assert!(start.elapsed() < Duration::from_secs(2));
    let err = body_json(resp).await;
    assert_eq!(err["error"]["code"], "gateway_timeout", "{err}");
    assert!(
        err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("may have been applied")
    );
    assert_eq!(region.metrics.forwarded_count(ForwardOutcome::Failed), 1);
}

/// A primary origin that does not read from replicas itself answers
/// without a position; the regional origin still holds the caller's reads
/// to the primary's log as it is after the write. So it does after a write
/// that may have been applied.
#[tokio::test]
async fn reads_are_held_without_a_position_from_the_primary_origin() {
    let Some(admin) = admin_url() else { return };
    let (origin, _fake) = start_fake().await;
    let replica = ChaosProxy::start(pg_addr(&admin)).await;
    let h = Harness::start(
        &admin,
        &[
            ("RELINK_CLIENT_IP_HEADER", "x-forwarded-for"),
            ("RELINK_PRIMARY_ORIGIN", &origin),
            ("RELINK_PRIMARY_ORIGIN_TIMEOUT_MS", "500"),
            (
                "RELINK_DATABASE_REPLICA_URLS",
                &replica_url(&admin, replica.addr, "{db}"),
            ),
            ("RELINK_REPLICA_API_READS", "true"),
        ],
    )
    .await;
    let mut sessions = Vec::new();
    for owner in ["alice", "bob"] {
        let id: i64 = sqlx::query_scalar("SELECT id FROM api_keys WHERE owner = $1")
            .bind(owner)
            .fetch_one(h.store.pool())
            .await
            .unwrap();
        sessions.push(format!("key:{id}"));
    }
    // Both keys are in the auth cache, so the region knows whose reads to
    // hold while it cannot ask the primary anything.
    for key in [&h.alice, &h.bob] {
        let (status, _) = h.api(Method::GET, "/v1/links", key, None).await;
        assert_eq!(status, 200);
    }
    let floor = |s: &str| h.app().db.read_floors("", s).1;
    assert_eq!(floor(&sessions[0]), Lsn::ZERO);
    h.proxy.cut();

    // Answered, without Relink-Read-After.
    let resp = h
        .http
        .post(format!("{}/v1/teapot", h.base))
        .bearer_auth(&h.alice)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 418);
    assert!(resp.headers().get("relink-read-after").is_none());
    assert_eq!(floor(&sessions[0]), Lsn::PRIMARY);
    // Not answered in time: the write may have been applied.
    let resp = h
        .http
        .post(format!("{}/v1/slow", h.base))
        .bearer_auth(&h.bob)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 504);
    assert_eq!(floor(&sessions[1]), Lsn::PRIMARY);
    // While the primary's position is unknown, their reads go there.
    let (status, _) = h.api(Method::GET, "/v1/links", &h.alice, None).await;
    assert_eq!(status, 503);

    // Once the primary answers, the floors become its position, which the
    // replica (the primary itself here) has reached.
    h.proxy.restore();
    for s in &sessions {
        assert!(
            eventually(Duration::from_secs(5), || async {
                floor(s) != Lsn::PRIMARY
            })
            .await,
            "{s} stayed held to the primary"
        );
    }
    let before = h.app().db.replica_stats().replica;
    let (status, _) = h.api(Method::GET, "/v1/links", &h.alice, None).await;
    assert_eq!(status, 200);
    assert!(h.app().db.replica_stats().replica > before);
}

#[tokio::test]
async fn an_unreachable_or_failing_primary_origin_is_reported_as_such() {
    let Some(admin) = admin_url() else { return };
    // Nothing listens here.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let h = Harness::start(
        &admin,
        &[
            ("RELINK_CLIENT_IP_HEADER", "x-forwarded-for"),
            ("RELINK_PRIMARY_ORIGIN", &format!("http://{closed}")),
        ],
    )
    .await;
    let (status, err) = h
        .api(
            Method::POST,
            "/v1/links",
            &h.alice,
            Some(json!({"url": "https://example.com/"})),
        )
        .await;
    assert_eq!(status, 503);
    assert_eq!(err["error"]["code"], "unavailable", "{err}");
    assert!(
        err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("nothing was written"),
        "{err}"
    );
    let resp = h
        .http
        .post(format!("{}/v1/links", h.base))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.headers()["retry-after"], "5");
    // Reads and redirects carry on without it.
    let (status, _) = h.api(Method::GET, "/v1/links", &h.alice, None).await;
    assert_eq!(status, 200);
    assert_eq!(
        h.app().metrics.forwarded_count(ForwardOutcome::Unreachable),
        2
    );

    // Reached, but it hangs up: 502, and the write may have happened.
    let hang_up = start_hang_up().await;
    let other = h
        .second_instance(&[
            ("RELINK_CLIENT_IP_HEADER", "x-forwarded-for"),
            ("RELINK_PRIMARY_ORIGIN", &hang_up),
        ])
        .await;
    let resp = h
        .http
        .post(format!("http://{}/v1/links", other.addr))
        .bearer_auth(&h.alice)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 502);
    let err = body_json(resp).await;
    assert_eq!(err["error"]["code"], "bad_gateway", "{err}");
    assert_eq!(other.app.metrics.forwarded_count(ForwardOutcome::Failed), 1);
    other.shutdown().await;
}
