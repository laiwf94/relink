//! The API v2 client the commands use: the same retry, idempotency and
//! error rules as the three SDKs (docs/DESIGN.md, "The TypeScript
//! client"), on reqwest, which the workspace already builds.

use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde_json::Value;

pub const USER_AGENT: &str = concat!("relink-cli/", env!("CARGO_PKG_VERSION"));

/// What went wrong, and the exit status it gives.
#[derive(Debug, PartialEq)]
pub enum Error {
    /// The command line was wrong (exit 2).
    Usage(String),
    /// The API answered with an error (exit 1).
    Api(ApiError),
    /// Anything else: no connection, a file, a sign-in that failed (exit 1).
    Other(String),
}

impl Error {
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::Usage(_) => 2,
            _ => 1,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Usage(m) | Error::Other(m) => f.write_str(m),
            Error::Api(e) => {
                write!(f, "{} ({}, HTTP {}", e.message, e.code, e.status)?;
                if let Some(id) = &e.request_id {
                    write!(f, ", request {id}")?;
                }
                if let Some(s) = e.retry_after {
                    write!(f, ", retry after {}s", s.as_secs())?;
                }
                f.write_str(")")
            }
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct ApiError {
    pub status: u16,
    pub code: String,
    pub message: String,
    pub request_id: Option<String>,
    pub retry_after: Option<Duration>,
}

/// A successful answer.
#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    pub etag: Option<String>,
    /// The JSON body; Null for 204.
    pub body: Value,
}

/// A request body.
pub enum Body {
    None,
    Json(Value),
    /// A raw upload with its content type: sent without an idempotency
    /// key and never retried, as the server refuses keys for imports.
    Raw(Vec<u8>, &'static str),
}

/// Options of one call.
#[derive(Default)]
pub struct Call<'a> {
    pub if_match: Option<&'a str>,
    pub idempotency_key: Option<&'a str>,
}

pub struct Client {
    http: reqwest::Client,
    base: url::Url,
    key: String,
    workspace: Option<String>,
    pub max_retries: u32,
    pub max_retry_delay: Duration,
    /// The first backoff without Retry-After; doubled each attempt.
    pub base_delay: Duration,
}

/// A client for unauthenticated calls and for the API: no redirects (so
/// the key is never sent anywhere else) and a 30 s limit per attempt.
pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .expect("HTTP client")
}

/// The server's URL, checked: http or https, nothing after the host but
/// an optional path prefix.
pub fn parse_base(server: &str) -> Result<url::Url, Error> {
    let mut u = url::Url::parse(server)
        .map_err(|e| Error::Usage(format!("--server {server:?} is not a URL: {e}")))?;
    if !matches!(u.scheme(), "http" | "https") || u.host().is_none() {
        return Err(Error::Usage(format!(
            "--server {server:?} must be an http or https URL"
        )));
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err(Error::Usage(format!(
            "--server {server:?} must not have a query or fragment"
        )));
    }
    if !u.path().ends_with('/') {
        let p = format!("{}/", u.path());
        u.set_path(&p);
    }
    Ok(u)
}

impl Client {
    pub fn new(base: url::Url, key: String, workspace: Option<String>) -> Client {
        Client {
            http: http_client(),
            base,
            key,
            workspace,
            max_retries: 3,
            max_retry_delay: Duration::from_secs(30),
            base_delay: Duration::from_millis(250),
        }
    }

    /// The URL of an API path given as segments (each percent-encoded as
    /// needed), with `query` pairs appended (empty values left out).
    pub fn url(&self, segments: &[&str], query: &[(&str, &str)]) -> url::Url {
        let mut u = self.base.clone();
        u.path_segments_mut()
            .expect("an http URL has a path")
            .pop_if_empty()
            .extend(segments);
        let pairs: Vec<_> = query.iter().filter(|(_, v)| !v.is_empty()).collect();
        if !pairs.is_empty() {
            let mut q = u.query_pairs_mut();
            for (k, v) in pairs {
                q.append_pair(k, v);
            }
        }
        u
    }

    pub async fn get(&self, url: url::Url) -> Result<Answer, Error> {
        self.send(Method::GET, url, Body::None, &Call::default())
            .await
    }

    /// One call, retried as the SDKs retry: a 429, a 503 or a key still in
    /// use, up to `max_retries` times, waiting as `Retry-After` says or
    /// with jittered backoff; a failed connection only when sending again
    /// is safe (a read, or a write with its key).
    pub async fn send(
        &self,
        method: Method,
        url: url::Url,
        body: Body,
        call: &Call<'_>,
    ) -> Result<Answer, Error> {
        let raw = matches!(body, Body::Raw(..));
        let key = match (&method, raw) {
            (&Method::GET, _) | (_, true) => None,
            _ => Some(
                call.idempotency_key
                    .map(str::to_owned)
                    .unwrap_or_else(random_key),
            ),
        };
        let retriable = !raw;
        let mut attempt = 0;
        loop {
            let mut req = self
                .http
                .request(method.clone(), url.clone())
                .bearer_auth(&self.key)
                .header("accept", "application/json");
            if let Some(ws) = &self.workspace {
                req = req.header("relink-workspace", ws);
            }
            if let Some(k) = &key {
                req = req.header("idempotency-key", k);
            }
            if let Some(m) = call.if_match {
                req = req.header("if-match", m);
            }
            req = match &body {
                Body::None => req,
                Body::Json(v) => req
                    .header("content-type", "application/json")
                    .body(v.to_string()),
                Body::Raw(bytes, ty) => req.header("content-type", *ty).body(bytes.clone()),
            };
            let wait = match req.send().await {
                Err(e) => {
                    if retriable && attempt < self.max_retries {
                        self.backoff(attempt)
                    } else {
                        return Err(Error::Other(format!(
                            "could not reach {}: {}",
                            origin(&url),
                            error_chain(&e)
                        )));
                    }
                }
                Ok(resp) => {
                    let status = resp.status();
                    let etag = header(&resp, "etag");
                    let retry_after = header(&resp, "retry-after")
                        .and_then(|v| parse_retry_after(&v, chrono::Utc::now()));
                    let request_id = header(&resp, "x-request-id");
                    let text = resp.text().await.map_err(|e| {
                        Error::Other(format!("reading the answer failed: {}", error_chain(&e)))
                    })?;
                    if status.is_success() {
                        let body = if text.is_empty() {
                            Value::Null
                        } else {
                            serde_json::from_str(&text).map_err(|e| {
                                Error::Other(format!("the server's answer is not JSON: {e}"))
                            })?
                        };
                        return Ok(Answer {
                            status: status.as_u16(),
                            etag,
                            body,
                        });
                    }
                    let err = api_error(status, &text, request_id, retry_after);
                    let again = status == StatusCode::TOO_MANY_REQUESTS
                        || status == StatusCode::SERVICE_UNAVAILABLE
                        || err.code == "idempotency_in_progress";
                    if !(retriable && again && attempt < self.max_retries) {
                        return Err(Error::Api(err));
                    }
                    match err.retry_after {
                        Some(d) if d > self.max_retry_delay => return Err(Error::Api(err)),
                        Some(d) => d,
                        None => self.backoff(attempt),
                    }
                }
            };
            tokio::time::sleep(wait).await;
            attempt += 1;
        }
    }

    /// Full jitter: a random wait up to base × 2^attempt.
    fn backoff(&self, attempt: u32) -> Duration {
        let cap = self.base_delay.saturating_mul(1 << attempt.min(16));
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).expect("OS random numbers");
        let frac = (u64::from_le_bytes(b) >> 11) as f64 / (1u64 << 53) as f64;
        cap.mul_f64(frac)
    }
}

fn header(resp: &reqwest::Response, name: &str) -> Option<String> {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// The scheme, host and port, for messages.
pub fn origin(url: &url::Url) -> String {
    url.origin().ascii_serialization()
}

/// An error and its causes, as one line.
pub fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let m = c.to_string();
        if !s.contains(&m) {
            s.push_str(": ");
            s.push_str(&m);
        }
        cur = c.source();
    }
    s
}

/// The API's error body, or a code from the status for a page that is not
/// the API's JSON (a proxy's), as the SDKs do.
fn api_error(
    status: StatusCode,
    text: &str,
    request_id: Option<String>,
    retry_after: Option<Duration>,
) -> ApiError {
    let parsed: Option<Value> = serde_json::from_str(text).ok();
    let detail = parsed.as_ref().and_then(|v| v.get("error"));
    if let Some(Value::Object(e)) = detail
        && let (Some(code), Some(message)) = (
            e.get("code").and_then(Value::as_str),
            e.get("message").and_then(Value::as_str),
        )
    {
        return ApiError {
            status: status.as_u16(),
            code: code.to_owned(),
            message: message.to_owned(),
            request_id: e
                .get("request_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or(request_id),
            retry_after,
        };
    }
    let code = match status.as_u16() {
        400 => "invalid_argument",
        401 => "unauthenticated",
        403 => "permission_denied",
        404 => "not_found",
        405 => "method_not_allowed",
        409 => "already_exists",
        412 => "precondition_failed",
        413 => "payload_too_large",
        415 => "unsupported_media_type",
        429 => "resource_exhausted",
        502 => "bad_gateway",
        503 => "unavailable",
        504 => "gateway_timeout",
        s if s >= 500 => "internal",
        _ => "invalid_argument",
    };
    let first_line = text.lines().next().unwrap_or("").trim();
    let message = if first_line.is_empty() {
        status
            .canonical_reason()
            .unwrap_or("unexpected answer")
            .to_owned()
    } else {
        first_line.chars().take(200).collect()
    };
    ApiError {
        status: status.as_u16(),
        code: code.to_owned(),
        message,
        request_id,
        retry_after,
    }
}

/// `Retry-After` (RFC 9110, 10.2.3): delay-seconds or an HTTP date, as a
/// wait from `now`. None when unreadable.
pub fn parse_retry_after(v: &str, now: chrono::DateTime<chrono::Utc>) -> Option<Duration> {
    let v = v.trim();
    if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
        return v.parse::<u64>().ok().map(Duration::from_secs);
    }
    // IMF-fixdate, the form servers send; RFC 2822 parsing accepts it.
    let at = chrono::DateTime::parse_from_rfc2822(v).ok()?;
    let ms = (at.with_timezone(&chrono::Utc) - now)
        .num_milliseconds()
        .max(0);
    Some(Duration::from_millis(ms as u64))
}

/// A version 4 UUID, as the SDKs' keys are.
pub fn random_key() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("OS random numbers");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testserver::{Reply, TestServer};

    #[test]
    fn retry_after_in_seconds_or_as_a_date() {
        let now = chrono::DateTime::parse_from_rfc3339("2027-01-04T10:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert_eq!(parse_retry_after("7", now), Some(Duration::from_secs(7)));
        assert_eq!(
            parse_retry_after("Mon, 04 Jan 2027 10:00:03 GMT", now),
            Some(Duration::from_secs(3))
        );
        assert_eq!(
            parse_retry_after("Mon, 04 Jan 2027 09:00:00 GMT", now),
            Some(Duration::ZERO)
        );
        assert_eq!(parse_retry_after("soon", now), None);
        assert_eq!(parse_retry_after("", now), None);
        assert_eq!(parse_retry_after("-1", now), None);
    }

    #[test]
    fn keys_are_version_4_uuids() {
        let k = random_key();
        assert_eq!(k.len(), 36);
        assert_eq!(&k[14..15], "4");
        assert!(matches!(&k[19..20], "8" | "9" | "a" | "b"), "{k}");
        assert_ne!(k, random_key());
    }

    #[test]
    fn server_urls_are_checked() {
        assert_eq!(
            parse_base("https://r.example.com").unwrap().as_str(),
            "https://r.example.com/"
        );
        assert_eq!(
            parse_base("http://h/prefix").unwrap().as_str(),
            "http://h/prefix/"
        );
        for bad in [
            "r.example.com",
            "ftp://h",
            "http://h/?a=1",
            "http://h/#x",
            "::",
        ] {
            assert!(matches!(parse_base(bad), Err(Error::Usage(_))), "{bad}");
        }
    }

    #[test]
    fn errors_read_as_one_line() {
        let e = Error::Api(ApiError {
            status: 429,
            code: "velocity_exceeded".into(),
            message: "too many links".into(),
            request_id: Some("r1".into()),
            retry_after: Some(Duration::from_secs(60)),
        });
        assert_eq!(
            e.to_string(),
            "too many links (velocity_exceeded, HTTP 429, request r1, retry after 60s)"
        );
        assert_eq!(e.exit_code(), 1);
        assert_eq!(Error::Usage("x".into()).exit_code(), 2);
        assert_eq!(Error::Other("y".into()).to_string(), "y");
        // A page that is not the API's JSON gets a code from its status.
        let e = api_error(
            StatusCode::BAD_GATEWAY,
            "<html>bad gateway</html>\nmore",
            None,
            None,
        );
        assert_eq!(
            (e.code.as_str(), e.message.as_str()),
            ("bad_gateway", "<html>bad gateway</html>")
        );
        let e = api_error(StatusCode::from_u16(599).unwrap(), "", None, None);
        assert_eq!(
            (e.code.as_str(), e.message.as_str()),
            ("internal", "unexpected answer")
        );
        let e = api_error(StatusCode::IM_A_TEAPOT, "", Some("rid".into()), None);
        assert_eq!(e.code, "invalid_argument");
        assert_eq!(e.request_id.as_deref(), Some("rid"));
        for (s, c) in [
            (400, "invalid_argument"),
            (401, "unauthenticated"),
            (403, "permission_denied"),
            (404, "not_found"),
            (405, "method_not_allowed"),
            (409, "already_exists"),
            (412, "precondition_failed"),
            (413, "payload_too_large"),
            (415, "unsupported_media_type"),
            (429, "resource_exhausted"),
            (503, "unavailable"),
            (504, "gateway_timeout"),
            (500, "internal"),
        ] {
            assert_eq!(
                api_error(StatusCode::from_u16(s).unwrap(), "", None, None).code,
                c
            );
        }
    }

    fn client(server: &TestServer) -> Client {
        let mut c = Client::new(
            parse_base(&server.base()).unwrap(),
            "rlk_test".into(),
            Some("42".into()),
        );
        c.base_delay = Duration::from_millis(1);
        c
    }

    const LIMITED: &str =
        r#"{"error":{"code":"rate_limited","message":"slow down","request_id":"a"}}"#;

    #[tokio::test]
    async fn retries_429_and_503_with_the_same_key_honouring_retry_after() {
        let server = TestServer::start(vec![
            Reply::new(429, LIMITED).header("retry-after", "0"),
            Reply::new(503, "unavailable"),
            Reply::new(201, r#"{"code":"x"}"#).header("etag", "\"1.1\""),
        ])
        .await;
        let c = client(&server);
        let a = c
            .send(
                Method::POST,
                c.url(&["v2", "links"], &[("q", ""), ("a", "b c")]),
                Body::Json(serde_json::json!({"url": "https://example.com"})),
                &Call::default(),
            )
            .await
            .unwrap();
        assert_eq!(a.status, 201);
        assert_eq!(a.etag.as_deref(), Some("\"1.1\""));
        assert_eq!(a.body["code"], "x");
        let reqs = server.requests();
        assert_eq!(reqs.len(), 3);
        let key = reqs[0].header("idempotency-key").unwrap();
        assert_eq!(key.len(), 36);
        for r in &reqs {
            assert_eq!(r.line, "POST /v2/links?a=b+c HTTP/1.1");
            assert_eq!(r.header("idempotency-key"), Some(key));
            assert_eq!(r.header("authorization"), Some("Bearer rlk_test"));
            assert_eq!(r.header("relink-workspace"), Some("42"));
            assert_eq!(r.header("user-agent"), Some(USER_AGENT));
            assert_eq!(r.body, r#"{"url":"https://example.com"}"#);
        }
    }

    #[tokio::test]
    async fn gives_up_after_the_last_retry_or_a_long_retry_after() {
        let server = TestServer::start(vec![Reply::new(503, ""); 4]).await;
        let c = client(&server);
        let err = c.get(c.url(&["v2", "domains"], &[])).await.unwrap_err();
        assert!(
            matches!(&err, Error::Api(e) if e.code == "unavailable"),
            "{err:?}"
        );
        assert_eq!(server.requests().len(), 4);
        assert!(server.requests()[0].header("idempotency-key").is_none());

        let server =
            TestServer::start(vec![Reply::new(429, LIMITED).header("retry-after", "3600")]).await;
        let c = client(&server);
        match c.get(c.url(&["v2", "domains"], &[])).await {
            Err(Error::Api(e)) => {
                assert_eq!(e.retry_after, Some(Duration::from_secs(3600)));
                assert_eq!(e.request_id.as_deref(), Some("a"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(server.requests().len(), 1);
    }

    #[tokio::test]
    async fn other_errors_and_uploads_are_not_retried() {
        let server = TestServer::start(vec![Reply::new(
            404,
            r#"{"error":{"code":"not_found","message":"no such link","request_id":"r"}}"#,
        )])
        .await;
        let c = client(&server);
        let err = c
            .send(
                Method::DELETE,
                c.url(&["v2", "links", "x/y"], &[]),
                Body::None,
                &Call {
                    if_match: Some("\"a\""),
                    idempotency_key: Some("mine"),
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(&err, Error::Api(e) if e.status == 404 && e.code == "not_found"));
        let r = &server.requests()[0];
        assert_eq!(r.line, "DELETE /v2/links/x%2Fy HTTP/1.1");
        assert_eq!(r.header("if-match"), Some("\"a\""));
        assert_eq!(r.header("idempotency-key"), Some("mine"));

        let server = TestServer::start(vec![Reply::new(503, "")]).await;
        let c = client(&server);
        let err = c
            .send(
                Method::POST,
                c.url(&["v2", "jobs", "import"], &[]),
                Body::Raw(b"url\nhttps://a.example\n".to_vec(), "text/csv"),
                &Call::default(),
            )
            .await
            .unwrap_err();
        assert!(matches!(&err, Error::Api(e) if e.status == 503));
        let reqs = server.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].header("idempotency-key"), None);
        assert_eq!(reqs[0].header("content-type"), Some("text/csv"));
    }

    #[tokio::test]
    async fn bad_answers_and_dead_servers() {
        let server =
            TestServer::start(vec![Reply::new(200, "not json"), Reply::new(204, "")]).await;
        let c = client(&server);
        let err = c.get(c.url(&["v2", "links"], &[])).await.unwrap_err();
        assert!(err.to_string().contains("not JSON"), "{err}");
        let a = c.get(c.url(&["v2", "links"], &[])).await.unwrap();
        assert_eq!((a.status, a.body), (204, Value::Null));

        // Nothing listens: a read is retried, then reported.
        let dead = TestServer::closed_port().await;
        let mut c = Client::new(parse_base(&dead).unwrap(), "k".into(), None);
        c.base_delay = Duration::from_millis(1);
        let err = c.get(c.url(&["v2", "links"], &[])).await.unwrap_err();
        assert!(
            err.to_string()
                .starts_with("could not reach http://127.0.0.1:"),
            "{err}"
        );
    }
}
