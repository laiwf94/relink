//! One corpus, two implementations: 10,000 generated links and 10,000
//! requests for them, answered by the origin and by the edge, every
//! decision compared.
//!
//! The corpus is drawn from a fixed seed, so a failure names a request that
//! fails the same way on every run. Its links mix every feature a link can
//! have (weighted destinations with health checks, redirect statuses,
//! expiry, disabling, geo rules with and without a fallback, targeting
//! rules, app targets, passwords and consent pages, conversion tracking,
//! splits optimised by Thompson sampling, takedowns, probation and click
//! limits) on the default domain and on
//! three verified custom domains with different settings. Each link is
//! published twice: into the origin's link source and domain map, and into
//! the KV records the origin syncs to the edge.
//!
//! Each request asks for its link the way visitors do (the code, its
//! preview, another case, a domain prefix, an unknown code or junk; on any
//! spelling of the host) with random visitor facts and cookies: A/B
//! assignments, grants (valid, expired or for an older password) and
//! junk. The origin answers it directly, behind the CDN; the edge answers
//! it from KV, its click counters and, for what it cannot answer, that same
//! origin, called the way the Worker calls it.
//!
//! The two answers must be the same response. Two things are chosen at
//! random on each side and are compared for what they mean instead: a new
//! visitor's A/B variant (each side's cookie, replayed at the other, must
//! get that side's answer) and a conversion click id (both must verify
//! under the shared key and name the same link, target and URL).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use axum::response::Response;
use chrono::{TimeZone, Utc};
use relink_core::abtest::{Signer, cookie_name};
use relink_core::bandit::{Arm, Bandit};
use relink_core::conversion::{ClickId, PARAM};
use relink_core::deeplink::AppLink;
use relink_core::destination::Policy;
use relink_core::gate::grant_cookie_name;
use relink_core::model::{AbuseCategory, Destination, GeoMode, GeoRule, Link, Takedown};
use relink_core::rules::Settings;
use relink_core::rules_v2::{Rule, RuleSet};
use relink_core::site::{DomainSettings, NOT_FOUND_TEXT};
use relink_core::wire::{EdgeDomain, domain_kv_key, host_kv_key, kv_key};
use relink_edge::counter::Admit;
use relink_edge::logic::{
    Counters, EdgeError, EdgeRequest, EdgeResponse, Kv, Origin, REGION_HEADER, Served,
    forwarded_host, handle_counted,
};
use relink_server::config::Config;
use relink_server::domains::VerifiedDomain;
use relink_server::kvsync::edge_record;
use relink_server::limiter::{LeaseStore, StoreUnavailable};
use relink_server::metrics::{Metrics, Outcome};
use relink_server::resolver::LinkSource;
use relink_server::server::{App, open_db};
use relink_server::store::{DbError, link_key};
use relink_server::util::{BoxFuture, now_ms};

const SEED: u64 = 0x5eed_0007_d1ff_0001;
const LINKS: usize = 10_000;

const KEY_HEX: &str = "6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d";
const DEFAULT_HOST: &str = "relink.example";
/// The CDN in front of the origin, and the edge as the origin sees it.
const PROXY: &str = "10.0.0.7";
const COUNTRY_HEADER: &str = "cf-ipcountry";

/// Long after any run, and long before: instants both sides see on the
/// same side of now.
const FUTURE_MS: i64 = 4_000_000_000_000;
const PAST_MS: i64 = 1_000_000_000_000;

const HOSTS: [&str; 3] = [
    "go.example.com",
    "links.example.org",
    "xn--bcher-kva.example",
];

const UAS: [&str; 7] = [
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPad; CPU OS 16_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36 Edg/124.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    "Googlebot/2.1 (+http://www.google.com/bot.html)",
];
const COUNTRIES: [&str; 5] = ["US", "DE", "FR", "BR", "JP"];
const REGIONS: [&str; 4] = ["CA", "NY", "BY", "by"];
const LANGUAGES: [&str; 4] = ["en-US,en;q=0.9", "de-DE,de;q=0.8,en;q=0.5", "fr-CA", "*"];
const REFERERS: [&str; 3] = [
    "https://news.example/story",
    "https://example.com/",
    "not a url",
];
const QUERIES: [&str; 5] = [
    "src=mail",
    "src=ads&x=1",
    "utm_source=news+letter",
    "",
    "a=%zz",
];

/// Targeting rule lists a link may have.
const RULES: [&str; 6] = [
    r#"[{"if": {"language": ["de"]}, "url": "https://rule.example/de"}]"#,
    r#"[{"if": {"all": [{"os": ["ios"]}, {"not": {"device": ["tablet"]}}]},
         "url": "https://rule.example/ios"},
        {"if": {"query": {"name": "src", "values": ["mail"]}}, "url": "https://rule.example/mail"}]"#,
    r#"[{"if": {"any": [{"country": ["US"]}, {"region": ["DE-BY"]}]},
         "url": "https://rule.example/us-or-bavaria"}]"#,
    r#"[{"if": {"referrer": ["news.example"]}, "url": "https://rule.example/news"},
        {"if": {"browser": ["firefox", "edge"]}, "url": "https://rule.example/browser"}]"#,
    r#"[{"if": {"device": ["bot"]}, "url": "https://rule.example/bot"},
        {"if": {"time": {"after": "2001-01-01T00:00:00Z"}}, "url": "https://rule.example/now"}]"#,
    r#"[{"if": {"time": {"before": "2001-01-01T00:00:00Z"}}, "url": "https://rule.example/never"}]"#,
];

/// App targets a link may have.
const APPS: [&str; 3] = [
    r#"{"ios": {"store_url": "https://apps.apple.com/app/id1"}}"#,
    r#"{"android": {"package": "com.example.app", "url": "myapp://item/7"}}"#,
    r#"{"ios": {"store_url": "https://apps.apple.com/app/id1"},
        "android": {"package": "com.example.app", "url": "https://dest.example/app",
                    "store_url": "https://dest.example/get?the=app"}}"#,
];

/// splitmix64: small, fast and the same everywhere.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// True `percent` times in 100.
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }

    fn maybe<T: Copy>(&mut self, percent: u64, items: &[T]) -> Option<T> {
        self.chance(percent).then(|| self.pick(items))
    }
}

/// What the click counters and the lease store say about a limited link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Limit {
    /// Clicks left at both.
    Open,
    /// At its limit at both.
    Reached,
    /// The edge's counter cannot say, so the origin decides.
    CounterDown,
}

struct Corpus {
    domains: Vec<VerifiedDomain>,
    /// Each link, on a custom domain (an index into `domains`) or the
    /// default domain.
    links: Vec<(Option<usize>, Link)>,
    limits: HashMap<i64, Limit>,
}

fn domains() -> Vec<VerifiedDomain> {
    let policy = Policy {
        allow_ip_literals: false,
        allow_private: false,
    };
    let settings = [
        DomainSettings {
            root_url: Some("https://example.com/home".into()),
            not_found_page: Some("<h1>{{code}} is not on {{host}}</h1>".into()),
            gone_page: Some("<p>{{code}} has gone</p>".into()),
            prefixes: vec!["campaign".into()],
            case_insensitive: true,
            ..DomainSettings::default()
        },
        DomainSettings::default(),
        DomainSettings {
            gone_page: Some("<p>{{code}} on {{host}} has gone</p>".into()),
            prefixes: vec!["promo".into(), "x1".into()],
            apps: serde_json::from_str(
                r#"{"ios": [{"team_id": "ABCDE12345", "bundle_id": "com.example.app"}]}"#,
            )
            .unwrap(),
            ..DomainSettings::default()
        },
    ];
    HOSTS
        .iter()
        .zip(settings)
        .enumerate()
        .map(|(i, (h, s))| VerifiedDomain {
            hostname: (*h).to_owned(),
            id: 100 + i as i64,
            settings: s.validated(policy).unwrap(),
        })
        .collect()
}

/// Some splits optimise for conversions, a few from a snapshot with one
/// arm too many that both sides must ignore. Drawn from a stream of its
/// own, keyed by the link, so the rest of the corpus is what it was before
/// links had arms.
fn bandit(id: i64, destinations: usize) -> Option<Bandit> {
    let mut rng = Rng(SEED ^ (id as u64).wrapping_mul(0xa076_1d64_78bd_642f));
    (destinations > 1 && rng.chance(30)).then(|| Bandit {
        arms: (0..destinations + usize::from(rng.chance(10)))
            .map(|_| {
                let visitors = rng.below(5_000) as u64;
                Arm {
                    visitors,
                    conversions: rng.below(1 + visitors as usize / 5) as u64,
                }
            })
            .collect(),
    })
}

fn corpus(rng: &mut Rng) -> Corpus {
    let domains = domains();
    let rules: Vec<RuleSet> = RULES
        .iter()
        .map(|r| RuleSet::new(serde_json::from_str::<Vec<Rule>>(r).unwrap()).unwrap())
        .collect();
    let mut links = Vec::with_capacity(LINKS);
    let mut limits = HashMap::new();
    for i in 0..LINKS {
        let id = i as i64 + 1;
        // Half on the default domain, the rest spread over the custom ones.
        let domain = rng.chance(50).then(|| rng.below(domains.len()));
        let stem = rng.pick(&["go", "Promo", "sale", "Ab", "x_y"]);
        let mut code = format!("{stem}{i:x}");
        // Codes on a case-insensitive domain are stored lowercase.
        if domain.is_some_and(|d| domains[d].settings.case_insensitive) {
            code.make_ascii_lowercase();
        }
        let n = 1 + rng.below(3) * usize::from(rng.chance(40));
        let destinations: Vec<Destination> = (0..n)
            .map(|j| Destination {
                url: format!("https://dest.example/{id}/{j}"),
                weight: 1 + rng.below(4) as u32,
            })
            .collect();
        let health_check = rng.chance(20);
        // Some destinations down, or (to reach the fallback URL) all.
        let all_down = health_check && rng.chance(25);
        let unhealthy: Vec<bool> = (0..n)
            .map(|_| all_down || (health_check && rng.chance(30)))
            .collect();
        let geo = rng.chance(12).then(|| GeoRule {
            mode: if rng.chance(50) {
                GeoMode::Allow
            } else {
                GeoMode::Deny
            },
            countries: (0..1 + rng.below(2))
                .map(|_| rng.pick(&COUNTRIES).as_bytes().try_into().unwrap())
                .collect(),
        });
        let mut link = Link {
            id,
            code,
            destinations,
            destinations_version: 1 + rng.below(3) as i32,
            redirect_status: rng.pick(&[301, 302, 302, 307, 308]),
            expires_at: rng
                .maybe(10, &[PAST_MS, FUTURE_MS])
                .map(|ms| Utc.timestamp_millis_opt(ms).unwrap()),
            max_clicks: None,
            geo,
            fallback_url: rng
                .chance(50)
                .then(|| format!("https://fallback.example/{id}")),
            enabled: !rng.chance(5),
            health_check,
            unhealthy,
            rules: rng
                .maybe(20, &[0, 1, 2, 3, 4, 5])
                .map(|r| rules[r].clone())
                .unwrap_or_default(),
            app: rng
                .maybe(12, &APPS)
                .map(|a| serde_json::from_str::<AppLink>(a).unwrap().compile())
                .unwrap_or_default(),
            protection: Default::default(),
            conversion_window_days: rng.chance(15).then_some(30),
            takedown: rng.chance(3).then(|| Takedown {
                reason: rng.pick(&AbuseCategory::ALL),
            }),
            bandit: bandit(id, n),
            probation_until_ms: rng.maybe(6, &[PAST_MS, FUTURE_MS]),
        };
        if rng.chance(10) {
            let password = rng.chance(60);
            let consent = !password || rng.chance(40);
            link.protection.password = password;
            link.protection.max_attempts = password.then_some(10);
            link.protection.consent = consent.then(|| format!("Over 18 & <{id}>?"));
            link.protection.password_hash =
                password.then(|| format!("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA${id}"));
        }
        if rng.chance(12) {
            link.max_clicks = Some(1_000);
            let limit = rng.pick(&[Limit::Open, Limit::Open, Limit::Reached, Limit::CounterDown]);
            limits.insert(id, limit);
        }
        links.push((domain, link));
    }
    Corpus {
        domains,
        links,
        limits,
    }
}

/// One request of the corpus.
#[derive(Clone, Debug, Default)]
struct Request {
    host: Option<String>,
    path: String,
    query: Option<&'static str>,
    country: Option<&'static str>,
    region: Option<&'static str>,
    user_agent: Option<&'static str>,
    accept_language: Option<&'static str>,
    referer: Option<&'static str>,
    cookie: Option<String>,
    /// Whether the request names its link exactly, on a host the link is
    /// on: the edge must answer it itself unless its counter is down.
    exact: bool,
    /// Whether the visitor sent a valid A/B cookie for the link.
    assigned: bool,
}

/// `host` as a client may write it.
fn spell(rng: &mut Rng, host: &str) -> String {
    let mut s = match rng.below(4) {
        0 => host.to_ascii_uppercase(),
        _ => host.to_owned(),
    };
    if rng.chance(10) {
        s.push('.');
    }
    if rng.chance(15) {
        s.push_str(rng.pick(&[":443", ":8443"]));
    }
    s
}

fn request(rng: &mut Rng, corpus: &Corpus, signer: &Signer, i: usize) -> Request {
    let (domain, link) = &corpus.links[i];
    let site = domain.map(|d| &corpus.domains[d]);
    let own_host = site.map_or(DEFAULT_HOST, |d| d.hostname.as_str());
    // Mostly the link's own host; sometimes another one.
    let wrong_host = rng.chance(4);
    let host = if wrong_host {
        rng.pick(&[
            DEFAULT_HOST,
            HOSTS[0],
            HOSTS[1],
            HOSTS[2],
            "other.example.net",
        ])
    } else {
        own_host
    };
    let mut req = Request {
        host: Some(spell(rng, host)),
        query: rng.maybe(40, &QUERIES),
        country: rng.maybe(80, &COUNTRIES),
        region: rng.maybe(40, &REGIONS),
        user_agent: rng.maybe(90, &UAS),
        accept_language: rng.maybe(60, &LANGUAGES),
        referer: rng.maybe(30, &REFERERS),
        ..Request::default()
    };
    let prefix = site.and_then(|d| d.settings.prefixes.first().cloned());
    req.path = match rng.below(100) {
        0..80 => {
            req.exact = !wrong_host;
            link.code.clone()
        }
        80..87 => format!("{}+", link.code),
        87..91 => link.code.to_ascii_uppercase(),
        91..94 => match &prefix {
            Some(p) => format!("{p}/{}", link.code),
            None => format!("campaign/{}", link.code),
        },
        94..96 => format!("nope{i:x}q"),
        _ => rng
            .pick(&[
                "",
                "",
                "",
                "abc.php",
                "a%62c",
                ".well-known/apple-app-site-association",
                ".well-known/assetlinks.json",
                "x1/",
            ])
            .to_owned(),
    };
    if host == DEFAULT_HOST && rng.chance(5) {
        req.host = None;
        req.exact = false;
    }

    let mut cookies = Vec::new();
    if link.destinations.len() > 1 {
        if rng.chance(50) {
            let variant = rng.below(link.destinations.len());
            let value = signer.sign(link.id, link.destinations_version, variant);
            cookies.push(format!("{}={value}", cookie_name(&link.code)));
            // A variant whose destination is down is drawn again.
            req.assigned = link.is_healthy(variant);
        } else if rng.chance(20) {
            cookies.push(format!("{}=0.00ff", cookie_name(&link.code)));
        }
    }
    if link.is_protected() {
        let now = now_ms().div_euclid(1000);
        let name = grant_cookie_name(&link.code);
        match rng.below(10) {
            0..5 => cookies.push(format!(
                "{name}={}",
                signer.grant(link.id, &link.protection, now + 3600)
            )),
            5 => cookies.push(format!(
                "{name}={}",
                signer.grant(link.id, &link.protection, now - 1)
            )),
            6 => {
                let mut older = link.protection.clone();
                older.consent = Some("an older text".into());
                older.password_hash = Some("$argon2id$v=19$m=19456,t=2,p=1$b2xk$0".into());
                cookies.push(format!(
                    "{name}={}",
                    signer.grant(link.id, &older, now + 3600)
                ));
            }
            _ => {}
        }
    }
    if rng.chance(10) {
        cookies.push("theme=dark".into());
    }
    if !cookies.is_empty() {
        req.cookie = Some(cookies.join("; "));
    }
    req
}

struct Links(HashMap<String, Link>);

impl LinkSource for Links {
    fn load<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Link>, DbError>> {
        Box::pin(async move { Ok(self.0.get(key).cloned()) })
    }
}

/// The origin's lease store: clicks for every limited link except those
/// at their limit.
struct Leases(HashSet<i64>);

impl LeaseStore for Leases {
    fn reserve(&self, link_id: i64, max: i64) -> BoxFuture<'_, Result<i64, StoreUnavailable>> {
        Box::pin(async move { Ok(if self.0.contains(&link_id) { 0 } else { max }) })
    }
    fn release(&self, _: i64, _: i64) -> BoxFuture<'_, Result<(), StoreUnavailable>> {
        Box::pin(async { Ok(()) })
    }
}

/// The edge's click counters, agreeing with [`Leases`]; a counter that is
/// down leaves the click to the origin.
struct Counted<'a>(&'a HashMap<i64, Limit>);

impl Counters for Counted<'_> {
    fn enabled(&self) -> bool {
        true
    }

    async fn admit(&self, link: &Link) -> Admit {
        match self.0.get(&link.id) {
            Some(Limit::Open) => Admit::Yes,
            Some(Limit::Reached) => Admit::LimitReached,
            Some(Limit::CounterDown) => Admit::Unavailable,
            None => panic!("{} has no limit but was counted", link.code),
        }
    }
}

fn origin(corpus: &Corpus) -> Arc<App> {
    let cfg = Config::from_vars(&|k| match k {
        // Never contacted: links come from `Links`.
        "RELINK_DATABASE_URL" => Some("postgres://x:x@127.0.0.1:1/x".into()),
        "RELINK_PUBLIC_BASE_URL" => Some(format!("https://{DEFAULT_HOST}")),
        "RELINK_COOKIE_KEY" => Some(KEY_HEX.into()),
        "RELINK_TRUSTED_PROXIES" => Some("10.0.0.0/8".into()),
        "RELINK_COUNTRY_HEADER" => Some(COUNTRY_HEADER.into()),
        "RELINK_REGION_HEADER" => Some(REGION_HEADER.into()),
        _ => None,
    })
    .unwrap();
    let db = open_db(&cfg).unwrap();
    let links = corpus
        .links
        .iter()
        .map(|(d, l)| {
            (
                link_key(d.map(|d| corpus.domains[d].id), &l.code),
                l.clone(),
            )
        })
        .collect();
    let reached = corpus
        .limits
        .iter()
        .filter(|(_, l)| **l == Limit::Reached)
        .map(|(id, _)| *id)
        .collect();
    let (app, _rx) = App::new(
        cfg,
        db,
        Arc::new(Links(links)),
        Arc::new(Leases(reached)),
        Arc::new(Metrics::default()),
    );
    app.domains.replace(corpus.domains.clone());
    app
}

/// The KV namespace the origin publishes for the corpus.
struct MemoryKv(HashMap<String, String>);

impl MemoryKv {
    fn of(corpus: &Corpus) -> MemoryKv {
        let mut kv = HashMap::new();
        for d in &corpus.domains {
            let record = EdgeDomain::publish(d.id, d.settings.clone());
            kv.insert(
                host_kv_key(&d.hostname),
                serde_json::to_string(&record).unwrap(),
            );
        }
        for (d, l) in &corpus.links {
            let key = match d {
                None => kv_key(&l.code),
                Some(d) => domain_kv_key(&corpus.domains[*d].hostname, &l.code),
            };
            kv.insert(key, serde_json::to_string(&edge_record(l)).unwrap());
        }
        MemoryKv(kv)
    }
}

impl Kv for MemoryKv {
    async fn get(&self, key: &str) -> Result<Option<String>, EdgeError> {
        Ok(self.0.get(key).cloned())
    }
}

fn set(headers: &mut HeaderMap, name: &str, value: Option<&[u8]>) {
    if let Some(v) = value {
        headers.insert(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_bytes(v).unwrap(),
        );
    }
}

/// The origin behind the edge, called with exactly the headers the Worker
/// sends, from a trusted address, with the visitor's host in
/// `x-forwarded-host` and `Host` the origin's own.
struct Behind(Arc<App>);

impl Origin for Behind {
    async fn redirect(&self, req: &EdgeRequest) -> Result<EdgeResponse, EdgeError> {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static(DEFAULT_HOST));
        let cookie = req
            .cookies
            .iter()
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<Vec<_>>()
            .join("; ");
        set(
            &mut headers,
            "cookie",
            (!cookie.is_empty()).then_some(cookie.as_bytes()),
        );
        set(&mut headers, "user-agent", req.user_agent.as_deref());
        set(&mut headers, "referer", req.referer.as_deref());
        set(
            &mut headers,
            "accept-language",
            req.accept_language.as_deref(),
        );
        if let Some(h) = forwarded_host(req) {
            headers.insert(
                relink_server::redirect::FORWARDED_HOST,
                HeaderValue::from_str(&h).map_err(|e| EdgeError(e.to_string()))?,
            );
        }
        set(
            &mut headers,
            COUNTRY_HEADER,
            req.country.as_ref().map(|c| &c[..]),
        );
        set(&mut headers, REGION_HEADER, req.region.as_deref());
        let target = relink_edge::logic::origin_path(req);
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (target.as_str(), None),
        };
        let peer: IpAddr = PROXY.parse().unwrap();
        let (resp, _) = relink_server::redirect::handle(&self.0, path, query, &headers, peer).await;
        Ok(answer(resp).await)
    }
}

/// The parts of a response both sides must agree on.
async fn answer(resp: Response) -> EdgeResponse {
    let status = resp.status().as_u16();
    let mut headers = Vec::new();
    for name in [
        "location",
        "cache-control",
        "set-cookie",
        "retry-after",
        "content-type",
        "content-security-policy",
        "x-content-type-options",
        "referrer-policy",
    ] {
        if let Some(v) = resp.headers().get(name) {
            headers.push((name.to_owned(), v.to_str().unwrap().to_owned()));
        }
    }
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    EdgeResponse {
        status,
        headers,
        body: String::from_utf8(body.to_vec()).unwrap(),
    }
}

fn signer() -> Signer {
    Signer::new(
        relink_core::hex::decode(KEY_HEX)
            .unwrap()
            .try_into()
            .unwrap(),
    )
}

/// The origin's answer to `req` with `cookie`, reached through the CDN.
async fn at_origin(app: &Arc<App>, req: &Request, cookie: Option<&str>) -> (EdgeResponse, Outcome) {
    let mut headers = HeaderMap::new();
    set(&mut headers, "host", req.host.as_deref().map(str::as_bytes));
    set(&mut headers, "cookie", cookie.map(str::as_bytes));
    set(
        &mut headers,
        "user-agent",
        req.user_agent.map(str::as_bytes),
    );
    set(&mut headers, "referer", req.referer.map(str::as_bytes));
    set(
        &mut headers,
        "accept-language",
        req.accept_language.map(str::as_bytes),
    );
    set(&mut headers, COUNTRY_HEADER, req.country.map(str::as_bytes));
    set(&mut headers, REGION_HEADER, req.region.map(str::as_bytes));
    let peer: IpAddr = PROXY.parse().unwrap();
    let (resp, outcome) =
        relink_server::redirect::handle(app, &req.path, req.query, &headers, peer).await;
    (answer(resp).await, outcome)
}

/// The edge's answer to `req` with `cookie`, and where it came from.
async fn at_edge(
    app: &Arc<App>,
    kv: &MemoryKv,
    counters: &Counted<'_>,
    req: &Request,
    cookie: Option<&str>,
    random: u64,
) -> (EdgeResponse, Served) {
    let signer = signer();
    let settings = Settings {
        signer: &signer,
        cookie_secure: true,
    };
    let bytes = |s: Option<&str>| s.map(|s| s.as_bytes().to_vec());
    let edge_req = EdgeRequest {
        code: req.path.clone(),
        host: bytes(req.host.as_deref()),
        cookies: bytes(cookie).into_iter().collect(),
        country: req.country.map(|c| c.as_bytes().try_into().unwrap()),
        region: bytes(req.region),
        user_agent: bytes(req.user_agent),
        accept_language: bytes(req.accept_language),
        referer: bytes(req.referer),
        query: req.query.map(str::to_owned),
        now_ms: now_ms(),
        random,
        ..EdgeRequest::default()
    };
    let behind = Behind(app.clone());
    let out = handle_counted(kv, &behind, counters, &settings, DEFAULT_HOST, &edge_req).await;
    (out.response, out.served)
}

/// `r` with each click id in its location and body checked and replaced
/// by what it says apart from its time and nonce, `cache-control` reduced
/// to whether it forbids storing the answer (redirects the origin keeps
/// private, so it sees every click, the edge lets the CDN keep for a
/// short time; neither may keep an answer chosen per visitor), and its
/// headers sorted. `None` when an id does not
/// verify under the shared key.
fn normalized(mut r: EdgeResponse, signer: &Signer) -> Option<EdgeResponse> {
    fn ids(s: &str, signer: &Signer) -> Option<String> {
        let marker = format!("{PARAM}=");
        let mut out = String::with_capacity(s.len());
        let mut rest = s;
        while let Some(at) = rest.find(&marker) {
            let start = at + marker.len();
            out.push_str(&rest[..start]);
            let tail = &rest[start..];
            let end = tail
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                .unwrap_or(tail.len());
            let id = ClickId::decode(signer, &tail[..end])?;
            out.push_str(&format!(
                "<link {} {:?} {:02x?}>",
                id.link_id, id.target, id.url_hash
            ));
            rest = &tail[end..];
        }
        out.push_str(rest);
        Some(out)
    }
    for (k, v) in r.headers.iter_mut() {
        *v = if k == "cache-control" {
            if v.contains("no-store") {
                "no-store"
            } else {
                "may be stored"
            }
            .to_owned()
        } else {
            ids(v, signer)?
        };
    }
    r.body = ids(&r.body, signer)?;
    r.headers.sort();
    Some(r)
}

/// The cookie pair (`name=value`) of an A/B assignment in `r`, if any.
fn assignment(r: &EdgeResponse, code: &str) -> Option<String> {
    let name = format!("{}=", cookie_name(code));
    r.headers
        .iter()
        .filter(|(k, _)| k == "set-cookie")
        .filter_map(|(_, v)| v.split(';').next())
        .find(|pair| pair.starts_with(&name))
        .map(str::to_owned)
}

/// `cookie` with `pair` in place of any cookie of the same name.
fn with_cookie(cookie: Option<&str>, pair: &str) -> String {
    let name = pair.split('=').next().unwrap();
    cookie
        .into_iter()
        .flat_map(|c| c.split("; "))
        .filter(|p| p.split('=').next() != Some(name))
        .chain([pair])
        .collect::<Vec<_>>()
        .join("; ")
}

/// Whether `o` and `e` differ only in which of `link`'s destinations a
/// visitor without an assignment is shown (a preview names one drawn at
/// random, and assigns nothing), each drawn from those that are up, or
/// from all of them when none is.
fn same_but_drawn(link: &Link, o: &EdgeResponse, e: &EdgeResponse) -> bool {
    let all = 0..link.destinations.len();
    let mut up: Vec<usize> = all.clone().filter(|&i| link.is_healthy(i)).collect();
    if up.is_empty() {
        up = all.collect();
    }
    let up: Vec<&str> = up
        .into_iter()
        .map(|i| link.destinations[i].url.as_str())
        .collect();
    let drawn = |r: &EdgeResponse| {
        let found: Vec<&str> = up.iter().copied().filter(|u| r.body.contains(u)).collect();
        let mut r = r.clone();
        for u in &found {
            r.body = r.body.replace(u, "<a destination>");
        }
        (found.len() == 1).then_some(r)
    };
    link.destinations.len() > 1
        && o.header("set-cookie").is_none()
        && e.header("set-cookie").is_none()
        && matches!((drawn(o), drawn(e)), (Some(a), Some(b)) if a == b)
}

/// The one difference allowed: on the default domain, `/` and paths with
/// a `/` are unknown API paths at the origin (an API 404, whose JSON body
/// the API's error layer adds later), while the edge, which serves no API,
/// answers its plain 404.
fn api_404(origin: &EdgeResponse, edge: &EdgeResponse) -> bool {
    origin.status == 404
        && origin.headers.is_empty()
        && origin.body.is_empty()
        && edge.status == 404
        && edge.body == NOT_FOUND_TEXT
}

#[derive(Default)]
struct Tally {
    outcomes: BTreeMap<String, usize>,
    statuses: BTreeMap<u16, usize>,
    at_edge: usize,
    replayed: usize,
    click_ids: usize,
}

#[test]
fn origin_and_edge_decide_ten_thousand_requests_alike() {
    let mut rng = Rng(SEED);
    let corpus = corpus(&mut rng);
    let signer = signer();
    let requests: Vec<Request> = (0..LINKS)
        .map(|i| request(&mut rng, &corpus, &signer, i))
        .collect();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let tally = rt.block_on(async {
        let app = origin(&corpus);
        let kv = MemoryKv::of(&corpus);
        let counters = Counted(&corpus.limits);
        let mut tally = Tally::default();
        let mut failures = Vec::new();
        for (i, req) in requests.iter().enumerate() {
            let link = &corpus.links[i].1;
            let cookie = req.cookie.as_deref();
            let random = rng.next();
            let (o, outcome) = at_origin(&app, req, cookie).await;
            let (e, served) = at_edge(&app, &kv, &counters, req, cookie, random).await;
            *tally.outcomes.entry(format!("{outcome:?}")).or_default() += 1;
            *tally.statuses.entry(o.status).or_default() += 1;
            if served == Served::Edge {
                tally.at_edge += 1;
            }
            if o.header("location").unwrap_or(&o.body).contains(PARAM) {
                tally.click_ids += 1;
            }
            let limit = corpus.limits.get(&link.id).copied();
            let mut problems: Vec<&str> = Vec::new();
            if req.exact && served != Served::Edge && limit != Some(Limit::CounterDown) {
                problems.push("the edge sent a request for a link it holds to the origin");
            }
            let (on, en) = match (normalized(o.clone(), &signer), normalized(e.clone(), &signer)) {
                (Some(on), Some(en)) => (on, en),
                _ => {
                    problems.push("a click id did not verify");
                    (o.clone(), e.clone())
                }
            };
            let agree = on == en
                || api_404(&on, &en)
                || (!req.assigned && same_but_drawn(link, &on, &en));
            // A new visitor's A/B variant is drawn at random on each side:
            // each side's assignment, replayed at the other, must get that
            // side's own answer.
            let (oa, ea) = (assignment(&o, &link.code), assignment(&e, &link.code));
            if !agree && !req.assigned && oa.is_some() && ea.is_some() {
                tally.replayed += 1;
                let keep = |mut r: EdgeResponse| {
                    r.headers.retain(|(k, _)| k != "set-cookie");
                    normalized(r, &signer)
                };
                let oc = with_cookie(cookie, oa.as_deref().unwrap());
                let ec = with_cookie(cookie, ea.as_deref().unwrap());
                let (o_at_edge, _) = at_edge(&app, &kv, &counters, req, Some(&oc), random).await;
                let (e_at_origin, _) = at_origin(&app, req, Some(&ec)).await;
                if keep(o_at_edge) != keep(o.clone()) {
                    problems.push("the origin's assignment was not kept at the edge");
                }
                if keep(e_at_origin) != keep(e.clone()) {
                    problems.push("the edge's assignment was not kept at the origin");
                }
            } else if !agree {
                problems.push("the answers differ");
            }
            if !problems.is_empty() {
                failures.push(format!(
                    "request {i}: {}\n  {req:?}\n  link {}\n  origin: {o:?}\n  edge ({served:?}): {e:?}",
                    problems.join("; "),
                    serde_json::to_string(&edge_record(link)).unwrap(),
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "{} of {LINKS} requests decided differently; the first:\n{}",
            failures.len(),
            failures[..failures.len().min(5)].join("\n\n")
        );
        tally
    });

    // The comparison above would pass vacuously if the corpus missed a
    // decision or the edge forwarded everything: every decision is made,
    // and most are made at the edge itself.
    eprintln!(
        "{LINKS} requests: {} answered at the edge, {} A/B assignments replayed, {} click ids\n\
         outcomes: {:?}\nstatuses: {:?}",
        tally.at_edge, tally.replayed, tally.click_ids, tally.outcomes, tally.statuses
    );
    for outcome in [
        "Redirect",
        "Fallback",
        "NotFound",
        "Gone",
        "GeoBlocked",
        "Root",
        "Rule",
        "App",
        "AppFile",
        "Preview",
        "Gate",
        "TakenDown",
        "Probation",
    ] {
        let n = tally.outcomes.get(outcome).copied().unwrap_or(0);
        assert!(n >= 10, "only {n} requests decided {outcome}");
    }
    for status in [301, 302, 307, 308, 200, 404, 410, 451] {
        let n = tally.statuses.get(&status).copied().unwrap_or(0);
        assert!(n >= 10, "only {n} requests answered {status}");
    }
    assert!(
        tally.at_edge * 100 >= LINKS * 80,
        "only {} of {LINKS} requests answered at the edge",
        tally.at_edge
    );
    assert!(tally.replayed >= 50, "{} replayed", tally.replayed);
    assert!(tally.click_ids >= 100, "{} click ids", tally.click_ids);
}

/// The corpus is the same on every run, so a failure can be reproduced by
/// its request number.
#[test]
fn the_corpus_is_repeatable() {
    let signer = signer();
    let summary = |seed| {
        let mut rng = Rng(seed);
        let c = corpus(&mut rng);
        let reqs: Vec<String> = (0..50)
            .map(|i| request(&mut rng, &c, &signer, i))
            .map(|r| format!("{:?} {}", r.host, r.path))
            .collect();
        let links: Vec<String> = c.links.iter().map(|(_, l)| l.code.clone()).collect();
        (links, reqs)
    };
    assert_eq!(summary(SEED), summary(SEED));
    assert_ne!(summary(SEED).0, summary(SEED + 1).0);
}
