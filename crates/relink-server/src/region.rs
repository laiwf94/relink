//! Write forwarding between regional origins (docs/DESIGN.md, "Regional
//! origins").
//!
//! An origin in another region than the primary database serves redirects
//! from memory and from a nearby read replica, but every statement of a
//! write it ran itself would cross to the primary and back: a link
//! creation takes a dozen round trips (tenant settings, the quota, the
//! code, the audit chain, the outbox), each of them the full distance.
//! With `RELINK_PRIMARY_ORIGIN` set, it sends each API write instead, as
//! one HTTP request, to an origin next to the primary, and passes the
//! answer back unchanged: one long round trip in place of a dozen.
//!
//! What is forwarded: every request under `/v1/` or `/v2/` with a method that may
//! write (anything but GET, HEAD and OPTIONS), the edge's click batches
//! and leases among them, and the web console's form posts under
//! `/console/`, which make the same changes. Reads stay here and go to the replica, held to
//! the caller's own writes by the `Relink-Read-After` position the primary
//! origin answered with, which this origin records for the caller too.
//! Redirects, protected links' forms and sign-in callbacks are not API
//! writes and stay here; they reach the primary database directly.
//!
//! The request travels as it came, with three changes: hop-by-hop headers
//! are dropped, the client's address is written into
//! `RELINK_CLIENT_IP_HEADER` (and the country and region headers are
//! dropped unless they came from a proxy this origin trusts, since the
//! primary origin trusts this one), and `Relink-Forwarded` marks it, so an
//! origin never forwards a request that was forwarded to it, whatever its
//! own configuration says. Bodies stream both ways: an import of hundreds
//! of megabytes is never held in memory.
//!
//! A write is never retried here: once any of it has been sent, it may
//! have been applied. If the primary origin cannot be reached at all,
//! nothing was sent, and the answer is 503 `unavailable` with
//! `Retry-After`; if it was reached and did not answer, 504
//! `gateway_timeout` after `RELINK_PRIMARY_ORIGIN_TIMEOUT_MS` without a
//! byte, or 502 `bad_gateway` when the connection failed, both saying that
//! the write may have been applied.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::api::{ApiError, READ_AFTER_HEADER, RequestId};
use crate::audit::{Actor, Via};
use crate::config::{Config, PrimaryOrigin};
use crate::metrics::ForwardOutcome;
use crate::server::App;
use crate::session;
use crate::store::Lsn;

/// Request header on a forwarded write. An origin never forwards a request
/// that carries it, so two origins that each name the other cannot pass a
/// write back and forth. A client may send it too; the write then runs on
/// the origin it reached, which is slower but no less correct.
pub const FORWARDED_HEADER: &str = "relink-forwarded";

/// Longest wait for a connection to the primary origin. A write that
/// cannot be sent is refused quickly, and can be retried at once, since
/// nothing of it reached the primary.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Marks a response that came from the primary origin, so that
/// [`crate::api::request_context`] passes its body through as it is
/// instead of rendering its own error for an error status.
#[derive(Clone, Copy, Debug)]
pub struct Forwarded;

/// Forwards API writes to the primary region's origin.
pub struct Forwarder {
    client: reqwest::Client,
    /// `RELINK_PRIMARY_ORIGIN`, without a trailing slash.
    base: String,
}

impl Forwarder {
    pub fn new(origin: &PrimaryOrigin) -> Result<Forwarder, reqwest::Error> {
        let client = reqwest::Client::builder()
            .no_proxy()
            // Redirects are the caller's to follow; none are expected.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT.min(origin.timeout))
            .read_timeout(origin.timeout)
            .build()?;
        Ok(Forwarder {
            client,
            base: origin.base.clone(),
        })
    }

    /// Sends `req` to the primary origin and returns its answer.
    async fn forward(&self, app: &App, req: Request) -> Response {
        let (parts, body) = req.into_parts();
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |c| c.0.ip());
        let client = crate::api::client_addr(app, &parts);
        let request_id = parts.extensions.get::<RequestId>().map(|r| r.0.as_str());
        let headers = outbound_headers(&parts.headers, &app.cfg, peer, client, request_id);
        let url = format!(
            "{}{}",
            self.base,
            parts.uri.path_and_query().map_or("/", |p| p.as_str())
        );
        let start = Instant::now();
        let sent = self
            .client
            .request(parts.method.clone(), url)
            .headers(headers)
            .body(reqwest::Body::wrap(SyncBody::new(body)))
            .send()
            .await;
        let answer = match sent {
            Ok(answer) => answer,
            Err(e) => {
                // A write that reached the primary origin may have been
                // applied: hold the caller's reads to wherever the
                // primary's log is now.
                if !e.is_connect() {
                    note_write(app, &parts.headers, client, Lsn::PRIMARY).await;
                }
                return refused(app, &e);
            }
        };
        app.metrics.forward_latency.observe(start.elapsed());
        app.metrics.forwarded(ForwardOutcome::Answered);
        let (mut head, body) = http_response(answer).into_parts();
        strip_hop_by_hop(&mut head.headers);
        // The primary origin sends its position only when it reads from
        // replicas itself; without one, the caller's reads here are held
        // to the primary until its current position is known, which is
        // past the write, since the answer came after the commit.
        let lsn = head
            .headers
            .get(READ_AFTER_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(Lsn::parse)
            .unwrap_or(Lsn::PRIMARY);
        note_write(app, &parts.headers, client, lsn).await;
        head.extensions.clear();
        head.extensions.insert(Forwarded);
        Response::from_parts(head, Body::new(body))
    }
}

fn http_response(r: reqwest::Response) -> axum::http::Response<reqwest::Body> {
    r.into()
}

/// The answer to a write that the primary origin did not answer.
fn refused(app: &App, e: &reqwest::Error) -> Response {
    let (outcome, err) = if e.is_connect() {
        (
            ForwardOutcome::Unreachable,
            ApiError::unavailable_msg(
                "the primary region's origin cannot be reached; nothing was written; retry later",
            ),
        )
    } else if e.is_timeout() {
        (
            ForwardOutcome::Failed,
            ApiError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "gateway_timeout",
                "the primary region's origin did not answer in time; the write may have been \
                 applied",
            ),
        )
    } else {
        (
            ForwardOutcome::Failed,
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "bad_gateway",
                "the connection to the primary region's origin failed; the write may have been \
                 applied",
            ),
        )
    };
    app.metrics.forwarded(outcome);
    tracing::warn!(error = %e, outcome = ?outcome, "write not forwarded to the primary region");
    err.into_response()
}

/// Holds the caller's reads on this origin to the position its forwarded
/// write was answered with, as [`crate::api::request_context`] does for a
/// write made here, or to the primary's current position when `lsn` is
/// [`Lsn::PRIMARY`]. The primary origin has authenticated the caller
/// already; here the credential is only looked up (from the auth cache,
/// usually) to learn whose reads to hold, without counting the request
/// against a rate limit a second time.
async fn note_write(app: &App, headers: &HeaderMap, client: IpAddr, lsn: Lsn) {
    if !app.db.replica_api_reads() {
        return;
    }
    let authorization = headers.get(header::AUTHORIZATION);
    let via = match session::read_cookie(headers, session::SESSION_COOKIE) {
        Some(token) if authorization.is_none() => app
            .auth
            .session(token, client)
            .await
            .map(|s| Via::Session(s.user_id))
            .ok(),
        _ => app
            .auth
            .authenticate(authorization.map(HeaderValue::as_bytes), client)
            .await
            .map(|p| Actor::from(&p).via)
            .ok(),
    };
    match via {
        Some(via) => app.db.session_seen(&via.to_string(), lsn),
        // The client still has the position in the header it was answered
        // with, and can send it back.
        None => tracing::debug!("forwarded write's caller not known here"),
    }
}

/// Whether a request is forwarded to the primary origin: an API request or
/// console form that may write and was not forwarded already.
pub fn forwards(method: &Method, path: &str, headers: &HeaderMap) -> bool {
    !method.is_safe()
        && (path.starts_with("/v1/") || path.starts_with("/v2/") || path.starts_with("/console/"))
        && !headers.contains_key(FORWARDED_HEADER)
}

/// Middleware for a regional origin's public router: API writes go to the
/// primary origin, everything else to this origin's own handlers.
pub async fn forward_writes(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    match app.forwarder.as_ref() {
        Some(f) if forwards(req.method(), req.uri().path(), req.headers()) => {
            f.forward(&app, req).await
        }
        _ => next.run(req).await,
    }
}

/// Headers that describe one connection rather than the request
/// (RFC 9110, section 7.6.1), and `Host`, which names this origin.
const HOP_BY_HOP: [HeaderName; 9] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
    header::HOST,
];

/// Drops hop-by-hop headers, those `Connection` names included.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in HOP_BY_HOP.iter().chain(&named) {
        headers.remove(name);
    }
    // A 100-continue exchange is between the client and this origin.
    headers.remove(header::EXPECT);
}

/// The headers a write is forwarded with (see the module docs).
fn outbound_headers(
    inbound: &HeaderMap,
    cfg: &Config,
    peer: IpAddr,
    client: IpAddr,
    request_id: Option<&str>,
) -> HeaderMap {
    let mut out = inbound.clone();
    strip_hop_by_hop(&mut out);
    // The primary origin believes these from this one; pass on only what
    // this origin believed itself.
    if !cfg.trusted_proxies.contains(peer) {
        for name in [&cfg.country_header, &cfg.region_header]
            .into_iter()
            .flatten()
        {
            out.remove(name);
        }
    }
    if let Some(name) = &cfg.client_ip_header {
        out.insert(
            name.clone(),
            HeaderValue::from_str(&client.to_string()).expect("an address is header-safe"),
        );
    }
    if let Some(v) = request_id.and_then(|id| HeaderValue::from_str(id).ok()) {
        out.insert("x-request-id", v);
    }
    out.insert(FORWARDED_HEADER, HeaderValue::from_static("1"));
    out
}

/// The client's request body, streamed to the primary origin. reqwest
/// takes only bodies that are `Sync`, and axum's is not; it is only ever
/// polled through `&mut`, so a mutex that is never locked makes it so.
struct SyncBody(Mutex<Body>);

impl SyncBody {
    fn new(body: Body) -> SyncBody {
        SyncBody(Mutex::new(body))
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Body> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl HttpBody for SyncBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, axum::Error>>> {
        let body = self
            .get_mut()
            .0
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        Pin::new(body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner().is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner().size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(pairs: &[(&str, &str)]) -> Config {
        let mut vars: Vec<(String, String)> = vec![
            ("RELINK_DATABASE_URL".into(), "postgres://x/y".into()),
            ("RELINK_TRUSTED_PROXIES".into(), "10.0.0.0/8".into()),
            ("RELINK_CLIENT_IP_HEADER".into(), "x-forwarded-for".into()),
            ("RELINK_COUNTRY_HEADER".into(), "cf-ipcountry".into()),
            ("RELINK_REGION_HEADER".into(), "cf-region-code".into()),
            (
                "RELINK_PRIMARY_ORIGIN".into(),
                "http://primary.example".into(),
            ),
        ];
        vars.extend(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        Config::from_vars(&move |k| {
            vars.iter()
                .rev()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
        })
        .unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn forwards_api_writes_once() {
        let none = HeaderMap::new();
        for m in [Method::POST, Method::PATCH, Method::PUT, Method::DELETE] {
            assert!(forwards(&m, "/v1/links", &none), "{m}");
        }
        assert!(forwards(&Method::POST, "/v1/edge/clicks", &none));
        // v2 writes go as they came, so the primary origin claims their
        // idempotency keys.
        assert!(forwards(&Method::POST, "/v2/links", &none));
        assert!(!forwards(&Method::GET, "/v2/links", &none));
        for m in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert!(!forwards(&m, "/v1/links", &none), "{m}");
        }
        // Redirects and protected links' forms stay here.
        assert!(!forwards(&Method::POST, "/abc123", &none));
        assert!(!forwards(&Method::POST, "/v1", &none));
        // The console's forms change sessions and data on the primary too.
        assert!(forwards(&Method::POST, "/console/signout", &none));
        assert!(!forwards(&Method::GET, "/console/", &none));
        let mut marked = HeaderMap::new();
        marked.insert(FORWARDED_HEADER, HeaderValue::from_static("1"));
        assert!(!forwards(&Method::POST, "/v1/links", &marked));
    }

    #[test]
    fn hop_by_hop_headers_are_dropped() {
        let mut h = HeaderMap::new();
        for (k, v) in [
            ("connection", "keep-alive, x-private-hop"),
            ("keep-alive", "timeout=5"),
            ("x-private-hop", "1"),
            ("transfer-encoding", "chunked"),
            ("te", "trailers"),
            ("upgrade", "h2c"),
            ("host", "eu.example"),
            ("expect", "100-continue"),
            ("proxy-authorization", "Basic x"),
            ("authorization", "Bearer rlk_x"),
            ("content-type", "application/json"),
            ("content-length", "12"),
        ] {
            h.append(HeaderName::from_static(k), HeaderValue::from_static(v));
        }
        strip_hop_by_hop(&mut h);
        let mut left: Vec<&str> = h.keys().map(HeaderName::as_str).collect();
        left.sort_unstable();
        assert_eq!(left, ["authorization", "content-length", "content-type"]);
    }

    #[test]
    fn the_client_address_travels_and_untrusted_geography_does_not() {
        let c = cfg(&[]);
        let mut inbound = HeaderMap::new();
        for (k, v) in [
            ("x-forwarded-for", "192.0.2.9, 10.0.0.5"),
            ("cf-ipcountry", "DE"),
            ("cf-region-code", "BE"),
            ("authorization", "Bearer rlk_x"),
            ("host", "eu.example"),
        ] {
            inbound.insert(HeaderName::from_static(k), HeaderValue::from_static(v));
        }
        // From a proxy this origin trusts: its geography is passed on.
        let out = outbound_headers(&inbound, &c, ip("10.0.0.5"), ip("192.0.2.9"), Some("req-1"));
        assert_eq!(out["x-forwarded-for"], "192.0.2.9");
        assert_eq!(out["cf-ipcountry"], "DE");
        assert_eq!(out["cf-region-code"], "BE");
        assert_eq!(out["authorization"], "Bearer rlk_x");
        assert_eq!(out["x-request-id"], "req-1");
        assert_eq!(out[FORWARDED_HEADER], "1");
        assert!(!out.contains_key("host"));
        // From anyone else: the client said it, nobody vouches for it.
        let out = outbound_headers(&inbound, &c, ip("198.51.100.7"), ip("198.51.100.7"), None);
        assert_eq!(out["x-forwarded-for"], "198.51.100.7");
        assert!(!out.contains_key("cf-ipcountry"));
        assert!(!out.contains_key("cf-region-code"));
        assert!(!out.contains_key("x-request-id"));
    }

    #[tokio::test]
    async fn bodies_stream_through_the_sync_wrapper() {
        use http_body::Body as _;
        let body = SyncBody::new(Body::from("hello"));
        assert!(!body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(5));
        let mut body = std::pin::pin!(body);
        let frame = std::future::poll_fn(|cx| body.as_mut().poll_frame(cx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame.into_data().unwrap(), "hello");
        assert!(
            std::future::poll_fn(|cx| body.as_mut().poll_frame(cx))
                .await
                .is_none()
        );
        let empty = SyncBody::new(Body::empty());
        assert!(empty.is_end_stream());
    }

    #[test]
    fn builds_from_the_configuration() {
        let c = cfg(&[("RELINK_PRIMARY_ORIGIN_TIMEOUT_MS", "500")]);
        let f = Forwarder::new(c.primary_origin.as_ref().unwrap()).unwrap();
        assert_eq!(f.base, "http://primary.example");
    }
}
