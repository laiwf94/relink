//! Week 9 end to end (docs/DESIGN.md, "The console, start to finish"): a
//! team run from the web console alone, on a real server and Postgres, with
//! people signed in through an OpenID Connect provider.
//!
//! Grace, the team's owner, opens a console page and is sent through the
//! provider and back to it. She adds the team's domain and verifies it with
//! its DNS record, creates a link on it with a targeting rule, changes its
//! settings and downloads its QR code. Real visits from several countries,
//! devices and referrers (and a crawler) are answered by the redirect path,
//! and the dashboard draws them as the analytics API counts them. She
//! invites Carol, who signs in and joins with the invitation's link, and
//! registers a webhook whose signed delivery of Carol's new link is in the
//! delivery log. She makes an API key that reads what the dashboard shows,
//! imports links from a CSV file and exports them all on the job queue, and
//! reads every change in the audit log, whose head the binary verifies.
//! Carol is moved to viewer and can no longer change anything, and signing
//! out ends Grace's session.

mod common;
#[path = "common/idp.rs"]
mod idp;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{FakeDns, Harness, eventually};
use idp::*;
use reqwest::header;
use serde_json::{Value, json};
use sqlx::Row;

const HOST: &str = "go.team-walk.net";
const BOUNDARY: &str = "----relinkConsoleWalk";
const BROWSER: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36";
const IPHONE: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 \
                      Version/17.4 Mobile/15E148 Safari/604.1";
const CRAWLER: &str = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";

async fn page(h: &Harness, path: &str, jar: Option<&str>) -> (u16, Option<String>, String) {
    let mut req = h.http.get(format!("{}{path}", h.base));
    if let Some(c) = jar {
        req = req.header(header::COOKIE, c);
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let location = resp
        .headers()
        .get(header::LOCATION)
        .map(|v| v.to_str().unwrap().to_owned());
    (status, location, resp.text().await.unwrap())
}

/// Asserts a page answered 200 and returns its HTML.
async fn ok_page(h: &Harness, path: &str, jar: &str) -> String {
    let (status, _, html) = page(h, path, Some(jar)).await;
    assert_eq!(status, 200, "{path}: {html}");
    html
}

async fn form(h: &Harness, path: &str, jar: &str, body: &str) -> reqwest::Response {
    h.http
        .post(format!("{}{path}", h.base))
        .header(header::COOKIE, jar)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body.to_owned())
        .send()
        .await
        .unwrap()
}

/// Asserts a form was answered with a redirect to `to`.
async fn posted(resp: reqwest::Response, to: &str) {
    let status = resp.status();
    let location = resp
        .headers()
        .get(header::LOCATION)
        .map(|v| v.to_str().unwrap().to_owned());
    assert_eq!(
        (status.as_u16(), location.as_deref()),
        (303, Some(to)),
        "{}",
        resp.text().await.unwrap()
    );
}

fn esc(s: &str) -> String {
    relink_console::query_escape(s)
}

/// The text after `marker` in `html` up to the next `end`.
fn after(html: &str, marker: &str, end: char) -> String {
    let at = html
        .find(marker)
        .unwrap_or_else(|| panic!("{marker} in {html}"))
        + marker.len();
    html[at..at + html[at..].find(end).unwrap()].to_owned()
}

fn csrf_in(html: &str) -> String {
    after(html, "name=\"csrf\" value=\"", '"')
}

fn version_in(html: &str) -> String {
    after(html, "name=\"version\" value=\"", '"')
}

/// A sign-in that starts at a console page: the console sends the browser
/// to sign in, the provider approves `claims`, and the callback lands back
/// on the page. Returns the session cookie's value.
async fn sign_in_at(h: &Harness, idp: &Idp, path: &str, claims: Value) -> String {
    let (status, location, _) = page(h, path, None).await;
    assert_eq!(status, 303);
    let signin = location.unwrap();
    assert_eq!(signin, format!("/console/signin?return_to={path}"));
    let html = ok_page(h, &signin, "").await;
    let login = after(&html, "href=\"/v1/auth/login?return_to=", '"');
    assert_eq!(login, path);
    let s = begin(h, Some(&login)).await;
    let code = idp.approve(&s.authorize, claims);
    let resp = callback(
        h,
        &q(&[("code", &code), ("state", &s.authorize["state"])]),
        Some(&s.login_cookie),
    )
    .await;
    assert_eq!(resp.status(), 302, "{:?}", resp.text().await);
    assert_eq!(resp.headers()[header::LOCATION], path);
    cookie_value(&set_cookies(&resp), "relink_session").expect("a session")
}

/// A delivery's `Relink-Signature` header and body.
type Signed = (String, Vec<u8>);

/// A webhook endpoint on loopback that answers 204 and keeps each
/// delivery's signature and body.
struct Receiver {
    url: String,
    got: Arc<Mutex<Vec<Signed>>>,
}

impl Receiver {
    async fn start() -> Receiver {
        let got = Arc::new(Mutex::new(Vec::new()));
        let g = got.clone();
        let app = axum::Router::new().route(
            "/hook",
            axum::routing::post(
                move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                    let g = g.clone();
                    async move {
                        let sig = headers
                            .get("relink-signature")
                            .map(|v| v.to_str().unwrap().to_owned())
                            .unwrap_or_default();
                        g.lock().unwrap().push((sig, body.to_vec()));
                        axum::http::StatusCode::NO_CONTENT
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Receiver { url, got }
    }
}

/// The import form as a browser sends it.
fn import_form(csrf: &str, file: &[u8]) -> Vec<u8> {
    let mut body = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{csrf}\r\n\
         --{BOUNDARY}\r\nContent-Disposition: form-data; name=\"format\"\r\n\r\nauto\r\n\
         --{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"spring.csv\"\r\n\
         Content-Type: text/csv\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(file);
    body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    body
}

/// The job a form's redirect names: `/console/jobs/{id}?done=...`.
fn job_in(resp: &reqwest::Response) -> i64 {
    let location = resp.headers()[header::LOCATION].to_str().unwrap();
    let rest = location.strip_prefix("/console/jobs/").expect(location);
    rest.split('?').next().unwrap().parse().unwrap()
}

/// Runs the job queue until no job is left to run.
async fn drain_jobs(h: &Harness) {
    let worker = relink_server::jobs::JobWorker::new(h.app().clone());
    for _ in 0..10_000 {
        if !worker.round().await {
            return;
        }
    }
    panic!("jobs never finished");
}

/// A visit to `code` on the team's domain from `ip` in `country`.
async fn visit(
    h: &Harness,
    code: &str,
    ip: &str,
    country: &str,
    agent: &str,
    referer: &str,
) -> reqwest::Response {
    let mut req = h
        .http
        .get(format!("{}/{code}", h.base))
        .header(header::HOST, HOST)
        .header("x-forwarded-for", ip)
        .header("cf-ipcountry", country)
        .header(header::USER_AGENT, agent);
    if !referer.is_empty() {
        req = req.header(header::REFERER, referer);
    }
    req.send().await.unwrap()
}

#[tokio::test]
async fn a_team_runs_from_the_console() {
    let idp = Idp::start().await;
    let dns = FakeDns::start().await;
    let rx = Receiver::start().await;
    let dns_addr = dns.addr.to_string();
    let Some(mut h) = start(
        &idp,
        &[
            ("RELINK_DNS_SERVERS", &dns_addr),
            ("RELINK_ALLOW_PRIVATE_DESTINATIONS", "true"),
            ("RELINK_WEBHOOK_POLL_MS", "20"),
            ("RELINK_WEBHOOK_TIMEOUT_MS", "2000"),
            ("RELINK_JOBS_ENABLED", "false"),
        ],
    )
    .await
    else {
        return;
    };
    // The operator gives the team a workspace, owned by Grace once she has
    // signed in for the first time.
    let team: i64 =
        sqlx::query_scalar("INSERT INTO workspaces (name) VALUES ('team') RETURNING id")
            .fetch_one(h.store.pool())
            .await
            .unwrap();

    // 1. Grace opens the links page, signs in with the provider and lands
    //    back on it, in her own workspace; she switches to the team's.
    let grace = sign_in_at(
        &h,
        &idp,
        "/console/links",
        json!({"sub": "grace-1", "email": "grace@example.com", "email_verified": true,
               "name": "Grace Hopper", "preferred_username": "grace"}),
    )
    .await;
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member, role) VALUES ($1, 'grace', 'owner')",
    )
    .bind(team)
    .execute(h.store.pool())
    .await
    .unwrap();
    let own = format!("relink_session={grace}");
    let html = ok_page(&h, "/console/links", &own).await;
    assert!(html.contains("Workspace <strong>grace</strong>"), "{html}");
    let html = ok_page(&h, "/console/", &own).await;
    assert!(
        html.contains("<dt>Name</dt><dd>Grace Hopper</dd>"),
        "{html}"
    );
    let csrf = csrf_in(&html);
    let resp = form(
        &h,
        "/console/workspace",
        &own,
        &format!("csrf={csrf}&workspace={team}"),
    )
    .await;
    assert_eq!(resp.status(), 303);
    assert_eq!(
        cookie_value(&set_cookies(&resp), "relink_console_ws"),
        Some(team.to_string())
    );
    let jar = format!("relink_session={grace}; relink_console_ws={team}");
    let html = ok_page(&h, "/console/links", &jar).await;
    assert!(html.contains("Workspace <strong>team</strong>"), "{html}");
    assert!(html.contains("This workspace has no links yet."));

    // 2. The team's domain, proved with its TXT record.
    posted(
        form(
            &h,
            "/console/domains",
            &jar,
            &format!("csrf={csrf}&hostname={HOST}"),
        )
        .await,
        "/console/domains?done=added",
    )
    .await;
    let html = ok_page(&h, "/console/domains", &jar).await;
    assert!(
        html.contains("<strong>Waiting for its record</strong>"),
        "{html}"
    );
    let challenge = format!("<code class=\"url\">_relink-challenge.{HOST}</code>");
    let rest = &html[html.find(&challenge).expect("the record's name") + challenge.len()..];
    let record = after(rest, "<code class=\"url\">", '<');
    assert!(
        record.starts_with("relink-domain-verification="),
        "{record}"
    );
    dns.set_txt(&format!("_relink-challenge.{HOST}"), &[&record]);
    posted(
        form(
            &h,
            "/console/domains/verify",
            &jar,
            &format!("csrf={csrf}&hostname={HOST}"),
        )
        .await,
        "/console/domains?done=verified",
    )
    .await;
    let html = ok_page(&h, "/console/domains", &jar).await;
    assert!(html.contains("<strong>Verified</strong>"), "{html}");

    // 3. A link on it: created, a rule for Germany added, its settings
    //    changed, and its QR code downloaded.
    let html = ok_page(&h, "/console/links/new", &jar).await;
    assert!(html.contains(&format!("<option value=\"{HOST}\">{HOST}</option>")));
    let resp = form(
        &h,
        "/console/links",
        &jar,
        &format!(
            "csrf={csrf}&alias=launch&domain={HOST}&destinations={}&redirect_type=302\
             &tags=launch&folder=Campaigns&enabled=on",
            esc("https://example.com/launch")
        ),
    )
    .await;
    posted(
        resp,
        &format!("/console/links/launch?domain={HOST}&done=created"),
    )
    .await;
    let link_page = format!("/console/links/launch?domain={HOST}");
    let rules_page = format!("/console/links/launch/rules?domain={HOST}");
    let html = ok_page(&h, &rules_page, &jar).await;
    let resp = form(
        &h,
        &rules_page,
        &jar,
        &format!(
            "csrf={csrf}&version={}&action=add&url={}&countries=de",
            version_in(&html),
            esc("https://example.com/de/launch")
        ),
    )
    .await;
    assert_eq!(resp.status(), 303, "{}", resp.text().await.unwrap());
    let html = ok_page(&h, &link_page, &jar).await;
    let resp = form(
        &h,
        &link_page,
        &jar,
        &format!(
            "csrf={csrf}&version={}&destinations={}&redirect_type=302&tags=launch%2Cq1\
             &folder=Campaigns&enabled=on",
            version_in(&html),
            esc("https://example.com/launch?utm_source=short")
        ),
    )
    .await;
    assert_eq!(resp.status(), 303, "{}", resp.text().await.unwrap());
    let resp = h
        .http
        .get(format!(
            "{}/console/links/launch/qr?domain={HOST}&format=svg&download=1",
            h.base
        ))
        .header(header::COOKIE, &jar)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()[header::CONTENT_TYPE], "image/svg+xml");
    let svg = resp.text().await.unwrap();
    let expected = relink_core::qr::QrCode::encode(
        format!("http://{HOST}/launch").as_bytes(),
        relink_core::qr::EcLevel::Medium,
    )
    .unwrap()
    .to_svg(&relink_core::qr::Render::default())
    .unwrap();
    assert_eq!(svg, expected, "the QR code holds the short URL");
    let html = ok_page(&h, "/console/links?q=launch", &jar).await;
    assert!(
        html.contains(&format!(">http://{HOST}/launch</a>")),
        "{html}"
    );
    assert!(html.contains("<span class=\"tag\">q1</span>"));

    // 4. Visitors follow it, each answered by the rules Grace set.
    let visits = [
        (
            "203.0.113.1",
            "DE",
            IPHONE,
            "https://news.example.org/story",
        ),
        ("203.0.113.2", "DE", BROWSER, ""),
        (
            "203.0.113.3",
            "US",
            IPHONE,
            "https://news.example.org/story",
        ),
        ("203.0.113.4", "US", BROWSER, "https://social.example.net/p"),
        ("203.0.113.5", "US", BROWSER, ""),
        ("203.0.113.6", "FR", IPHONE, ""),
        ("66.249.66.1", "US", CRAWLER, ""),
    ];
    for (ip, country, agent, referer) in visits {
        let r = visit(&h, "launch", ip, country, agent, referer).await;
        assert_eq!(r.status(), 302);
        let to = if country == "DE" {
            "https://example.com/de/launch"
        } else {
            "https://example.com/launch?utm_source=short"
        };
        assert_eq!(r.headers()[header::LOCATION], to, "from {country}");
    }

    // 5. The dashboard shows them as the API counts them: six people, the
    //    crawler left out unless asked for.
    // The analytics API, asked with her session as a script in the page
    // would.
    let team_id = team.to_string();
    let as_grace = |path: String| {
        let (grace, team_id) = (grace.clone(), team_id.clone());
        let h = &h;
        async move {
            with_session(
                h,
                reqwest::Method::GET,
                &path,
                &grace,
                None,
                Some(&team_id),
                None,
            )
            .await
        }
    };
    let stats = format!("/v1/analytics?link={HOST}/launch&granularity=all&include_bots=true");
    let counted = eventually(Duration::from_secs(10), || async {
        let (_, api) = as_grace(stats.clone()).await;
        api["total"]["clicks"] == 7
    })
    .await;
    assert!(counted, "every visit is counted");
    let today = chrono::Utc::now().date_naive();
    let from = today - chrono::Duration::days(6);
    let query = format!(
        "from={from}&to={today}&granularity=day&link={}",
        esc(&format!("{HOST}/launch"))
    );
    let html = ok_page(&h, &format!("/console/analytics?{query}"), &jar).await;
    assert!(
        html.contains("<dt>Clicks</dt>\n    <dd class=\"big\">6</dd>"),
        "{html}"
    );
    assert!(html.contains("<svg"), "a chart drawn on the server");
    for (row, clicks) in [
        ("US", 3),
        ("DE", 2),
        ("FR", 1),
        ("mobile", 3),
        ("desktop", 3),
        ("news.example.org", 2),
        ("social.example.net", 1),
    ] {
        assert!(
            html.contains(&format!(
                "<th scope=\"row\" class=\"url\">{row}</th><td class=\"num\">{clicks}</td>"
            )),
            "{row}: {html}"
        );
    }
    assert!(!html.contains(">bot<"));
    let (_, api) = as_grace(format!("/v1/analytics?{query}")).await;
    assert_eq!(api["total"]["clicks"], 6, "{api}");
    let html = ok_page(&h, &format!("/console/analytics?{query}&bots=on"), &jar).await;
    assert!(html.contains("<dd class=\"big\">7</dd>"), "{html}");
    assert!(html.contains("<th scope=\"row\" class=\"url\">bot</th><td class=\"num\">1</td>"));

    // 6. Grace invites Carol, who signs in and joins with the link.
    let html = ok_page(&h, "/console/members", &jar).await;
    assert!(
        html.contains(
            "<th scope=\"row\">grace <span class=\"tag\">you</span></th>\n  <td>owner</td>"
        ),
        "{html}"
    );
    let resp = form(
        &h,
        "/console/invitations",
        &jar,
        &format!("csrf={csrf}&invitee=carol%40example.com&role=editor&days=7"),
    )
    .await;
    assert_eq!(resp.status(), 201);
    let html = resp.text().await.unwrap();
    let invite = format!(
        "/console/invites/{}",
        after(&html, "/console/invites/", '"')
    );
    let carol = sign_in_at(
        &h,
        &idp,
        &invite,
        json!({"sub": "carol-1", "email": "carol@example.com", "email_verified": true,
               "preferred_username": "carol"}),
    )
    .await;
    let carol_own = format!("relink_session={carol}");
    let html = ok_page(&h, &invite, &carol_own).await;
    assert!(
        html.contains("grace invited you to the workspace <strong>team</strong> as editor."),
        "{html}"
    );
    let carol_csrf = csrf_in(&html);
    let resp = form(&h, &invite, &carol_own, &format!("csrf={carol_csrf}")).await;
    assert_eq!(resp.status(), 303);
    assert_eq!(
        cookie_value(&set_cookies(&resp), "relink_console_ws"),
        Some(team.to_string())
    );
    let carol_jar = format!("relink_session={carol}; relink_console_ws={team}");

    // 7. A webhook for new links: Carol's link is delivered to it, signed
    //    with the secret the console showed once, and is in its log.
    let resp = form(
        &h,
        "/console/webhooks",
        &jar,
        &format!(
            "csrf={csrf}&url={}&event=link.created&description=CRM&enabled=1",
            esc(&rx.url)
        ),
    )
    .await;
    assert_eq!(resp.status(), 201);
    let html = resp.text().await.unwrap();
    let secret = after(&html, "id=\"webhook-secret\" type=\"text\" value=\"", '"');
    assert!(secret.starts_with("whsec_"));
    let hook: i64 = sqlx::query_scalar("SELECT id FROM webhooks WHERE workspace_id = $1")
        .bind(team)
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    let html = ok_page(&h, "/console/links/new", &carol_jar).await;
    assert!(
        html.contains("Create link"),
        "an editor creates links: {html}"
    );
    posted(
        form(
            &h,
            "/console/links",
            &carol_jar,
            &format!(
                "csrf={carol_csrf}&alias=careers&domain={HOST}&destinations={}\
                 &redirect_type=302&enabled=on",
                esc("https://example.com/jobs")
            ),
        )
        .await,
        &format!("/console/links/careers?domain={HOST}&done=created"),
    )
    .await;
    let delivered = eventually(Duration::from_secs(20), || async {
        sqlx::query_scalar::<_, String>(
            "SELECT state FROM webhook_deliveries WHERE webhook_id = $1",
        )
        .bind(hook)
        .fetch_optional(h.store.pool())
        .await
        .unwrap()
        .as_deref()
            == Some("delivered")
    })
    .await;
    assert!(delivered, "the delivery succeeds");
    let (sig, body) = rx.got.lock().unwrap()[0].clone();
    relink_server::webhooks::verify(
        &secret,
        &sig,
        &body,
        chrono::Utc::now().timestamp(),
        Duration::from_secs(300),
    )
    .expect("signed with the secret the console showed");
    let event: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(event["type"], "link.created", "{event}");
    assert_eq!(event["data"]["link"]["code"], "careers", "{event}");
    let html = ok_page(
        &h,
        &format!("/console/webhooks/{hook}?state=delivered"),
        &jar,
    )
    .await;
    assert!(html.contains("<td class=\"num\">1</td>"), "{html}");
    assert!(html.contains("HTTP 204"), "{html}");

    // 8. An API key made in the console reads what the dashboard showed;
    //    its secret is shown once and it cannot write.
    let resp = form(
        &h,
        "/console/keys",
        &jar,
        &format!("csrf={csrf}&name=reporting&scope=stats%3Aread&scope=links%3Aread&days=30"),
    )
    .await;
    assert_eq!(resp.status(), 201);
    let html = resp.text().await.unwrap();
    let reporting = after(&html, "id=\"key-secret\" type=\"text\" value=\"", '"');
    assert!(reporting.starts_with("rlk_"));
    let (status, api) = h
        .api(
            reqwest::Method::GET,
            &format!("/v1/analytics?{query}"),
            &reporting,
            None,
        )
        .await;
    assert_eq!(status, 200, "{api}");
    assert_eq!(api["total"]["clicks"], 6);
    let (status, _) = h
        .api(
            reqwest::Method::POST,
            "/v1/links",
            &reporting,
            Some(json!({"url": "https://example.com/"})),
        )
        .await;
    assert_eq!(status, 403);
    let html = ok_page(&h, "/console/keys", &jar).await;
    assert!(html.contains("reporting"));
    assert!(!html.contains(&reporting), "shown once");

    // 9. A CSV import and an export of every link, on the job queue.
    let resp = h
        .http
        .post(format!("{}/console/jobs/import", h.base))
        .header(header::COOKIE, &jar)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={BOUNDARY}"),
        )
        .body(import_form(
            &csrf,
            b"code,url,tags\nspring1,https://example.com/spring/1,spring\nspring2,https://example.com/spring/2,spring\n",
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);
    let import = job_in(&resp);
    drain_jobs(&h).await;
    let html = ok_page(&h, &format!("/console/jobs/{import}"), &jar).await;
    assert!(html.contains("<strong>succeeded</strong>"), "{html}");
    assert!(html.contains("<dt>Succeeded</dt><dd>2</dd>"));
    let html = ok_page(&h, "/console/links?tag=spring", &jar).await;
    assert_eq!(
        html.matches("<span class=\"tag\">spring</span>").count(),
        2,
        "{html}"
    );
    let resp = form(
        &h,
        "/console/jobs/export",
        &jar,
        &format!("csrf={csrf}&format=csv"),
    )
    .await;
    assert_eq!(resp.status(), 303);
    let export = job_in(&resp);
    drain_jobs(&h).await;
    let resp = h
        .http
        .get(format!("{}/console/jobs/{export}/download", h.base))
        .header(header::COOKIE, &jar)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let csv = resp.text().await.unwrap();
    let codes: Vec<&str> = csv
        .lines()
        .skip(1)
        .map(|l| l.split(',').next().unwrap())
        .collect();
    let mut sorted = codes.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, ["careers", "launch", "spring1", "spring2"], "{csv}");

    // 10. The audit log: every change above, each by the person's session,
    //     newest first, and a head the binary verifies.
    let rows = sqlx::query(
        "SELECT actor, via, action FROM audit_log WHERE workspace_id = $1 ORDER BY seq",
    )
    .bind(team)
    .fetch_all(h.store.pool())
    .await
    .unwrap();
    let mut changes: Vec<(String, String)> = Vec::new();
    for r in &rows {
        let via: String = r.get("via");
        let actor: Option<String> = r.get("actor");
        assert!(via.starts_with("session:"), "{via}");
        let action: String = r.get("action");
        if changes.last().map(|(a, b)| (a.as_str(), b.as_str()))
            != Some((actor.as_deref().unwrap(), &action))
        {
            changes.push((actor.unwrap(), action));
        }
    }
    let changes: Vec<(&str, &str)> = changes
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    assert_eq!(
        changes,
        [
            ("grace", "domain.create"),
            ("grace", "domain.verify"),
            ("grace", "link.create"),
            ("grace", "link.update"),
            ("grace", "invitation.create"),
            ("carol", "invitation.accept"),
            ("grace", "webhook.create"),
            ("carol", "link.create"),
            ("grace", "key.create"),
            // The import, its two links, and the export.
            ("grace", "job.create"),
            ("grace", "link.create"),
            ("grace", "job.create"),
        ]
    );
    let html = ok_page(&h, "/console/audit", &jar).await;
    let at = |s: &str| html.find(s).unwrap_or_else(|| panic!("{s}: {html}"));
    assert!(at("<code>key.create</code>") < at("<code>webhook.create</code>"));
    assert!(at("<code>webhook.create</code>") < at("<code>domain.create</code>"));
    assert!(html.contains("<td>carol<br><span class=\"hint\">signed in</span></td>"));
    let anchor = after(&html, "as an anchor: <code class=\"url\">", '<');
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_relink"))
        .args(["audit-verify", "--anchors", &anchor])
        .env("RELINK_DATABASE_URL", &h.db.url)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 11. Carol, moved to viewer, reads but changes nothing.
    posted(
        form(
            &h,
            "/console/members/role",
            &jar,
            &format!("csrf={csrf}&member=carol&role=viewer"),
        )
        .await,
        "/console/members?done=role",
    )
    .await;
    let html = ok_page(&h, "/console/links", &carol_jar).await;
    assert!(!html.contains("New link"), "{html}");
    let html = ok_page(&h, &link_page, &carol_jar).await;
    assert!(
        !html.contains("name=\"version\""),
        "no settings form: {html}"
    );
    let current = version_in(&ok_page(&h, &link_page, &jar).await);
    let resp = form(
        &h,
        &link_page,
        &carol_jar,
        &format!(
            "csrf={carol_csrf}&version={}&destinations={}&redirect_type=302&enabled=on",
            current,
            esc("https://evil.example/")
        ),
    )
    .await;
    assert_eq!(resp.status(), 403);
    let r = visit(&h, "launch", "203.0.113.9", "US", BROWSER, "").await;
    assert_eq!(
        r.headers()[header::LOCATION],
        "https://example.com/launch?utm_source=short"
    );

    // 12. Signing out ends Grace's session.
    let resp = form(&h, "/console/signout", &jar, &format!("csrf={csrf}")).await;
    assert_eq!(resp.status(), 303);
    let (status, location, _) = page(&h, "/console/links", Some(&jar)).await;
    assert_eq!(status, 303);
    assert_eq!(
        location.as_deref(),
        Some("/console/signin?return_to=/console/links")
    );
    let (status, _) = h
        .api(reqwest::Method::GET, "/v1/links", &reporting, None)
        .await;
    assert_eq!(status, 200, "her key outlives her session");
    h.shutdown().await;
}
