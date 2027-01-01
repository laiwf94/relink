//! Benchmarks for the redirect hot path and the parsers it runs.
//!
//! `cargo bench` runs everything in-process: no sockets, no database. The
//! full-router cases go through axum routing, the request middleware and the
//! redirect handler exactly as a real request would.

use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request};
use criterion::{Criterion, criterion_group, criterion_main};
use relink_core::bandit::{Arm, Bandit};
use relink_core::conversion::{self, ClickId, Target};
use relink_core::lookalike::{BrandList, MAX_BRAND_DOMAINS, skeleton};
use relink_core::qr::{EcLevel, QrCode, Render};
use relink_server::abtest::{Signer, choose};
use relink_server::cache::{Cache, Config as CacheConfig};
use relink_server::classify::{device_class, referrer_host};
use relink_server::codefilter::Cuckoo;
use relink_server::config::Config;
use relink_server::destination::{Policy, normalize};
use relink_server::hll::Hll;
use relink_server::limiter::{LeaseStore, StoreUnavailable};
use relink_server::metrics::Metrics;
use relink_server::model::{Destination, Link};
use relink_server::redirect::handle;
use relink_server::resolver::LinkSource;
use relink_server::rules_v2::{self, Rule, RuleSet};
use relink_server::server::{App, public_router};
use relink_server::store::{Db, DbConfig, DbError};
use relink_server::util::BoxFuture;
use sqlx::postgres::PgConnectOptions;
use tower::ServiceExt;

const UA: &str =
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148";

fn link(code: &str, destinations: usize) -> Link {
    Link {
        id: 1,
        code: code.into(),
        destinations: (0..destinations)
            .map(|i| Destination {
                url: format!("https://example.com/landing/{i}?utm_source=bench"),
                weight: 1,
            })
            .collect(),
        destinations_version: 1,
        redirect_status: 302,
        expires_at: None,
        max_clicks: None,
        geo: None,
        fallback_url: None,
        enabled: true,
        health_check: false,
        unhealthy: vec![false; destinations],
        rules: Default::default(),
        app: Default::default(),
        protection: Default::default(),
        conversion_window_days: None,
        takedown: None,
        bandit: None,
        probation_until_ms: None,
    }
}

/// In-memory links; unknown codes are "not found".
struct Links(Vec<Link>);

impl LinkSource for Links {
    fn load<'a>(&'a self, code: &'a str) -> BoxFuture<'a, Result<Option<Link>, DbError>> {
        Box::pin(async move { Ok(self.0.iter().find(|l| l.code == code).cloned()) })
    }
}

struct NoLeases;

impl LeaseStore for NoLeases {
    fn reserve(&self, _: i64, _: i64) -> BoxFuture<'_, Result<i64, StoreUnavailable>> {
        Box::pin(async { Err(StoreUnavailable) })
    }
    fn release(&self, _: i64, _: i64) -> BoxFuture<'_, Result<(), StoreUnavailable>> {
        Box::pin(async { Ok(()) })
    }
}

fn app(rt: &tokio::runtime::Runtime) -> Arc<App> {
    let cfg = Config::from_vars(&|k| match k {
        // Never contacted: links come from memory.
        "RELINK_DATABASE_URL" => Some("postgres://bench:bench@127.0.0.1:1/bench".into()),
        "RELINK_COOKIE_KEY" => Some("11".repeat(32)),
        _ => None,
    })
    .unwrap();
    let _guard = rt.enter();
    let db = Db::connect(
        PgConnectOptions::from_str(&cfg.database_url).unwrap(),
        &DbConfig {
            max_connections: 1,
            lookup_connections: 1,
            timeout: Duration::from_secs(1),
            health_threshold: 2,
            kv_outbox: false,
            public_base_url: cfg.public_base_url.clone(),
            velocity: cfg.velocity,
            replicas: Vec::new(),
            replica_api_reads: false,
            direct: None,
        },
    );
    let mut ruled = link("ruled", 1);
    ruled.rules = serde_json::from_str(&worst_rules_for_handler()).unwrap();
    let mut tracked = link("tracked", 1);
    tracked.conversion_window_days = Some(30);
    let source = Arc::new(Links(vec![
        link("bench", 1),
        link("split", 3),
        ruled,
        tracked,
    ]));
    let (app, mut rx) = App::new(
        cfg,
        db,
        source,
        Arc::new(NoLeases),
        Arc::new(Metrics::default()),
    );
    // Drain the click queue the way the flusher would.
    rt.spawn(async move { while rx.recv().await.is_some() {} });
    app
}

fn redirect_path(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let app = app(&rt);
    let mut headers = HeaderMap::new();
    headers.insert("user-agent", UA.parse().unwrap());
    headers.insert("referer", "https://news.example.org/story".parse().unwrap());
    headers.insert("cf-ipcountry", "DE".parse().unwrap());
    let peer = "203.0.113.9".parse().unwrap();
    rt.block_on(handle(&app, "bench", None, &headers, peer));
    rt.block_on(handle(&app, "split", None, &headers, peer));

    let mut g = c.benchmark_group("redirect");
    g.bench_function("handler_cache_hit", |b| {
        b.to_async(&rt)
            .iter(|| handle(&app, "bench", None, &headers, peer))
    });
    g.bench_function("handler_ab_split_new_visitor", |b| {
        b.to_async(&rt)
            .iter(|| handle(&app, "split", None, &headers, peer))
    });
    // A cached link whose rules are compiled already: all 64 leaves are
    // tested and the eighth rule answers.
    let mut ruled_headers = headers.clone();
    ruled_headers.insert("accept-language", "en-US,en;q=0.9".parse().unwrap());
    let query = Some("utm_source=newsletter&utm_medium=email");
    let (resp, _) = rt.block_on(handle(&app, "ruled", query, &ruled_headers, peer));
    assert_eq!(resp.headers()["location"], "https://r7.example.com/");
    g.bench_function("handler_cache_hit_64_rule_conditions", |b| {
        b.to_async(&rt)
            .iter(|| handle(&app, "ruled", query, &ruled_headers, peer))
    });
    // A link that tracks conversions: each click gets a signed click id.
    let (resp, _) = rt.block_on(handle(&app, "tracked", None, &headers, peer));
    assert!(
        resp.headers()["location"]
            .to_str()
            .unwrap()
            .contains("&rl_cid=")
    );
    g.bench_function("handler_cache_hit_click_id", |b| {
        b.to_async(&rt)
            .iter(|| handle(&app, "tracked", None, &headers, peer))
    });
    g.bench_function("handler_negative_hit", |b| {
        rt.block_on(handle(&app, "missing", None, &headers, peer));
        b.to_async(&rt)
            .iter(|| handle(&app, "missing", None, &headers, peer))
    });
    let router = public_router(app.clone());
    let addr: SocketAddr = "203.0.113.9:4000".parse().unwrap();
    g.bench_function("full_router_cache_hit", |b| {
        b.to_async(&rt).iter(|| {
            let mut req = Request::get("/bench")
                .header("user-agent", UA)
                .body(Body::empty())
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(addr));
            router.clone().oneshot(req)
        })
    });
    g.finish();
}

fn components(c: &mut Criterion) {
    let cache = Cache::new(CacheConfig {
        capacity: 100_000,
        ttl: Duration::from_secs(60),
        negative_ttl: Duration::from_secs(10),
        stale_while_revalidate: Duration::from_secs(60),
        stale_if_error: Duration::from_secs(3600),
    });
    let codes: Vec<String> = (0..100_000).map(|i| format!("c{i:06}")).collect();
    let l = Arc::new(link("x", 1));
    for code in &codes {
        cache.insert(code, Some(l.clone()), Instant::now(), cache.begin_load());
    }
    let mut i = 0;
    c.bench_function("cache_get_100k_entries", |b| {
        b.iter(|| {
            i = (i + 7919) % codes.len();
            cache.get(&codes[i], Instant::now())
        })
    });

    // The code filter at a million links: a 4 MiB table, larger than most
    // L2 caches, so this includes the memory reads a check costs.
    let mut filter = Cuckoo::with_capacity(1_000_000);
    for i in 0..1_000_000 {
        filter.insert(&format!("L{i:07}")).unwrap();
    }
    let unknown: Vec<String> = (0..100_000).map(|i| format!("U{i:07}")).collect();
    let mut i = 0;
    c.bench_function("code_filter_check_unknown_1m_links", |b| {
        b.iter(|| {
            i = (i + 7919) % unknown.len();
            filter.contains(&unknown[i])
        })
    });

    c.bench_function("normalize_url", |b| {
        b.iter(|| {
            normalize(
                "https://Example.com:443/path/to/page?utm_source=x&id=42#top",
                Policy::default(),
            )
        })
    });
    c.bench_function("device_class", |b| {
        b.iter(|| device_class(Some(UA.as_bytes())))
    });
    c.bench_function("referrer_host", |b| {
        b.iter(|| referrer_host(Some(b"https://news.example.org/story?id=1")))
    });
    let signer = Signer::new([9; 32]);
    let cookie = signer.sign(42, 3, 1);
    c.bench_function("ab_cookie_verify", |b| {
        b.iter(|| signer.verify(42, 3, &cookie, 3))
    });
    let click = ClickId::new(
        42,
        1_764_000_000_000,
        Target::Destination(1),
        "https://example.com/landing",
        7,
    );
    c.bench_function("click_id_mint_and_tag", |b| {
        let mut r = 0u64;
        b.iter(|| {
            r = r.wrapping_add(1);
            let id = ClickId::new(
                42,
                1_764_000_000_000,
                Target::Destination(1),
                "https://example.com/landing?utm_source=x",
                r,
            );
            conversion::tag(
                "https://example.com/landing?utm_source=x",
                &id.encode(&signer),
            )
        })
    });
    let encoded = click.encode(&signer);
    c.bench_function("click_id_verify", |b| {
        b.iter(|| ClickId::decode(&signer, &encoded))
    });
    c.bench_function("ab_choose_10_variants", |b| {
        let w = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000];
        let mut r = 0u64;
        b.iter(|| {
            r = r.wrapping_add(0x9e37_79b9_7f4a_7c15);
            choose(&w, |_| true, r)
        })
    });
    // Thompson sampling: twenty Gamma draws for ten arms with busy
    // counts, against the weighted choice above.
    c.bench_function("bandit_choose_10_arms", |b| {
        let bandit = Bandit {
            arms: (0..10u64)
                .map(|i| Arm {
                    visitors: 100_000 + i * 1_000,
                    conversions: 2_000 + i * 150,
                })
                .collect(),
        };
        let mut r = 0u64;
        b.iter(|| {
            r = r.wrapping_add(0x9e37_79b9_7f4a_7c15);
            bandit.choose(|_| true, r)
        })
    });
    c.bench_function("bandit_choose_2_arms", |b| {
        let bandit = Bandit {
            arms: vec![
                Arm {
                    visitors: 5_000,
                    conversions: 250,
                },
                Arm {
                    visitors: 5_000,
                    conversions: 150,
                },
            ],
        };
        let mut r = 0u64;
        b.iter(|| {
            r = r.wrapping_add(0x9e37_79b9_7f4a_7c15);
            bandit.choose(|_| true, r)
        })
    });

    rules(c);
    sketches(c);
}

/// HyperLogLog++ unique-visitor sketches: adding a visitor, merging a
/// month of daily sketches, estimating and the stored form.
fn sketches(c: &mut Criterion) {
    let mix = |mut z: u64| {
        z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    let sketch = |from: u64, n: u64| {
        let mut s = Hll::new();
        for i in from..from + n {
            s.insert_hash(mix(i));
        }
        s
    };
    let mut sparse = sketch(0, 1_000);
    let mut i = 0u64;
    c.bench_function("hll_insert_sparse_1000", |b| {
        b.iter(|| {
            // Re-adding known visitors keeps the sketch at 1,000 entries.
            i = (i + 7) % 1_000;
            sparse.insert_hash(mix(i));
        })
    });
    let mut dense = sketch(0, 100_000);
    c.bench_function("hll_insert_dense", |b| {
        b.iter(|| {
            i = i.wrapping_add(1);
            dense.insert_hash(mix(i));
        })
    });
    c.bench_function("hll_insert_bytes_sha256", |b| {
        b.iter(|| {
            i = i.wrapping_add(1);
            dense.insert(&i.to_le_bytes());
        })
    });
    let small_days: Vec<Hll> = (0..30).map(|d| sketch(d * 50, 100)).collect();
    c.bench_function("hll_merge_30_sparse_days", |b| {
        b.iter(|| {
            let mut total = Hll::new();
            for d in &small_days {
                total.merge(d);
            }
            total
        })
    });
    let busy_days: Vec<Hll> = (0..30).map(|d| sketch(d * 5_000, 10_000)).collect();
    c.bench_function("hll_merge_30_dense_days", |b| {
        b.iter(|| {
            let mut total = Hll::new();
            for d in &busy_days {
                total.merge(d);
            }
            total
        })
    });
    c.bench_function("hll_estimate_sparse", |b| b.iter(|| sparse.estimate()));
    c.bench_function("hll_estimate_dense", |b| b.iter(|| dense.estimate()));
    let stored = dense.to_bytes();
    c.bench_function("hll_encode_dense", |b| b.iter(|| dense.to_bytes()));
    c.bench_function("hll_decode_dense", |b| {
        b.iter(|| Hll::from_bytes(&stored).unwrap())
    });
    let stored_sparse = sparse.to_bytes();
    c.bench_function("hll_decode_sparse_1000", |b| {
        b.iter(|| Hll::from_bytes(&stored_sparse).unwrap())
    });
}

/// Targeting rules: a typical one-leaf list, and the worst case the bound
/// allows, where every one of 64 leaves is tested and each User-Agent,
/// Accept-Language, Referer and query fact is read.
fn rules(c: &mut Criterion) {
    let compile = |json: &str| {
        let list: Vec<Rule> = serde_json::from_str(json).expect("rules parse");
        rules_v2::compile(&list, Policy::default()).expect("rules compile")
    };
    let req = rules_v2::Request {
        now_ms: 1_794_832_200_000,
        country: Some(*b"US"),
        region: Some(b"CA"),
        user_agent: Some(UA.as_bytes()),
        accept_language: Some(b"en-US,en;q=0.9,de;q=0.8"),
        referer: Some(b"https://news.example.org/story?id=1"),
        query: Some(b"utm_source=newsletter&utm_medium=email&id=42"),
    };
    let one = compile(r#"[{"if": {"country": ["DE", "US"]}, "url": "https://a.example.com/"}]"#);
    c.bench_function("rules_v2_one_country_leaf", |b| {
        b.iter(|| one.evaluate(&req))
    });

    let worst = compile(&worst_rules());
    assert_eq!(worst.evaluate_counted(&req), (Some(7), 64));
    c.bench_function("rules_v2_64_conditions_worst_case", |b| {
        b.iter(|| worst.evaluate(&req))
    });
    // What the edge pays per KV read of such a link: parsing the rule list
    // and compiling it.
    let json = worst_rules();
    c.bench_function("rules_v2_parse_and_compile_64_conditions", |b| {
        b.iter(|| serde_json::from_str::<RuleSet>(&json).unwrap())
    });
}

/// Eight rules of eight leaves, read at 2026-11-16 09:30 UTC (a Monday)
/// by an iPhone in California with `utm_source=newsletter`: the last leaf
/// of each of the first seven fails, so all 64 are tested before the
/// eighth rule matches.
fn worst_rules() -> String {
    eight_by_eight([
        r#"{"country": ["US"]}"#,
        r#"{"region": ["US-CA"]}"#,
        r#"{"device": ["mobile"]}"#,
        r#"{"os": ["ios"]}"#,
        r#"{"language": ["en"]}"#,
        r#"{"referrer": ["example.org"]}"#,
        r#"{"time": {"days": ["mon"], "hours": ["09:00", "17:00"]}}"#,
    ])
}

/// The same shape for the handler benchmark's request, which comes from an
/// untrusted peer (so no country or region) at whatever time it runs: every
/// leaf but the last of each rule still holds, so again all 64 are tested.
fn worst_rules_for_handler() -> String {
    eight_by_eight([
        r#"{"not": {"country": ["ZZ"]}}"#,
        r#"{"not": {"region": ["US-NY"]}}"#,
        r#"{"device": ["mobile"]}"#,
        r#"{"os": ["ios"]}"#,
        r#"{"language": ["en"]}"#,
        r#"{"referrer": ["example.org"]}"#,
        r#"{"query": {"name": "utm_medium", "values": ["email"]}}"#,
    ])
}

/// Eight rules, each `all` of `leaves` and a `utm_source` leaf that holds
/// only in the eighth.
fn eight_by_eight(leaves: [&str; 7]) -> String {
    let mut list = Vec::new();
    for r in 0..8 {
        let last = if r < 7 {
            r#"{"query": {"name": "utm_source", "values": ["ads"]}}"#
        } else {
            r#"{"query": {"name": "utm_source", "values": ["newsletter"]}}"#
        };
        let all = leaves.iter().copied().chain([last]).collect::<Vec<_>>();
        list.push(format!(
            r#"{{"if": {{"all": [{}]}}, "url": "https://r{r}.example.com/"}}"#,
            all.join(",")
        ));
    }
    format!("[{}]", list.join(","))
}

/// A short link's QR code: encoding (version 2-M, all eight masks scored)
/// and both writers at their defaults; and the largest symbol.
fn qr_codes(c: &mut Criterion) {
    let url = b"https://rl.example/Xy7_q-2";
    c.bench_function("qr_encode_short_link", |b| {
        b.iter(|| QrCode::encode(std::hint::black_box(url), EcLevel::Medium))
    });
    let q = QrCode::encode(url, EcLevel::Medium).unwrap();
    let render = Render::default();
    c.bench_function("qr_svg_short_link", |b| b.iter(|| q.to_svg(&render)));
    c.bench_function("qr_png_short_link", |b| b.iter(|| q.to_png(&render)));
    let data = vec![b'x'; 2953];
    c.bench_function("qr_encode_version_40", |b| {
        b.iter(|| QrCode::encode(std::hint::black_box(&data), EcLevel::Low))
    });
}

/// Scoring a destination host against the most brand domains allowed:
/// paid once per distinct URL when a link is written, never per click.
fn lookalikes(c: &mut Criterion) {
    let domains: Vec<String> = (0..MAX_BRAND_DOMAINS - 1)
        .map(|i| format!("brandname{i}.example"))
        .chain(["paypal.com".to_owned()])
        .collect();
    let brands = BrandList::parse(&domains.join(",")).unwrap();
    c.bench_function("lookalike_clean_host_256_brands", |b| {
        b.iter(|| brands.assess(std::hint::black_box("shop.example-store.net")))
    });
    c.bench_function("lookalike_homograph_256_brands", |b| {
        b.iter(|| brands.assess(std::hint::black_box("login.xn--pypal-4ve.com")))
    });
    c.bench_function("lookalike_skeleton", |b| {
        b.iter(|| skeleton(std::hint::black_box("secure-p\u{430}yp\u{430}l-verify")))
    });
}

criterion_group!(benches, redirect_path, components, qr_codes, lookalikes);
criterion_main!(benches);
