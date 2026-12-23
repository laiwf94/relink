//! The analytics dashboard against an in-memory backend: the period form
//! and its defaults, the series and breakdowns as SVG with their tables,
//! comparison, one link's dashboard, and the form's and the origin's
//! refusals.

mod common;

use axum::http::{StatusCode, header};
use chrono::{DateTime, Duration, NaiveDate};
use common::*;
use relink_console::{Compare, Granularity};

fn today() -> NaiveDate {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    DateTime::from_timestamp(secs as i64, 0)
        .unwrap()
        .date_naive()
}

fn d(s: &str) -> NaiveDate {
    s.parse().unwrap()
}

#[tokio::test]
async fn dashboard_defaults_to_the_last_30_days() {
    let (fake, app) = console(true, true);

    // Without a session, sign-in comes back here with the query.
    let r = get(&app, "/console/analytics?compare=year", None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(
        r.location(),
        "/console/signin?return_to=/console/analytics%3Fcompare%3Dyear"
    );

    let r = get(&app, "/console/analytics", Some(&session())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_secure_page(&r);
    assert!(
        r.body
            .contains("<a href=\"/console/analytics\" aria-current=\"page\">Analytics</a>")
    );
    let (from, to) = (today() - Duration::days(29), today());
    {
        let qs = fake.stats_queries.lock().unwrap();
        assert_eq!(qs.len(), 1);
        let q = &qs[0];
        assert_eq!((q.from, q.to), (from, to));
        assert_eq!(q.granularity, Granularity::Day);
        assert_eq!((q.compare, &q.link, q.include_bots), (None, &None, false));
        assert_eq!(q.top, 10);
    }
    assert!(r.body.contains(&format!(
        "<input id=\"from\" name=\"from\" type=\"date\" value=\"{from}\" required>"
    )));
    assert!(r.body.contains(&format!("type=\"date\" value=\"{to}\"")));
    assert!(
        r.body
            .contains("<option value=\"auto\" selected>Automatic</option>")
    );
    assert!(
        r.body
            .contains("<option value=\"none\" selected>Nothing</option>")
    );
    assert!(r.body.contains(&format!(
        "<li><a href=\"/console/analytics?from={from}&#38;to={to}\" aria-current=\"true\">Last 30 days</a></li>"
    )));
    assert!(
        r.body
            .contains(&format!("Clicks on every link, {from} to {to}."))
    );

    // 1 + 2 + ... + 30 clicks, no visitors across every link.
    assert!(
        r.body
            .contains("<dt>Clicks</dt>\n    <dd class=\"big\">465</dd>")
    );
    assert!(!r.body.contains("Unique visitors"));
    assert!(!r.body.contains("class=\"legend\""));

    // The series: an image with a title and a description, and a table.
    assert!(r.body.contains("<h2 id=\"series-h\">Clicks per day</h2>"));
    assert!(r.body.contains("<svg class=\"chart\" viewBox=\"0 0 720 240\" role=\"img\" aria-labelledby=\"series-t series-d\""));
    assert!(r.body.contains(&format!(
        "<desc id=\"series-d\">465 clicks over 30 points, from {from} to {to}; the most was 30 at {to}.</desc>"
    )));
    assert!(!r.body.contains("class=\"prev\""));
    assert!(r.body.contains(&format!(
        "<tr><th scope=\"row\">{to}</th><td class=\"num\">30</td></tr>"
    )));

    // The breakdowns, with the unknown country named and a referrer's
    // markup escaped in the SVG and in the table.
    for id in ["countries", "devices", "referrers"] {
        assert!(
            r.body
                .contains(&format!("aria-labelledby=\"{id}-t {id}-d\"")),
            "{id}"
        );
    }
    assert!(r.body.contains("<th scope=\"row\" class=\"url\">Unknown</th><td class=\"num\">1</td><td class=\"num\">0.2%</td>"));
    assert!(r.body.contains("<th scope=\"row\" class=\"url\">US</th><td class=\"num\">464</td><td class=\"num\">99.8%</td>"));
    assert!(r.body.contains(">&lt;evil&gt;.example</text>"));
    assert!(r.body.contains("&#60;evil&#62;.example</th>"));
    assert!(!r.body.contains("<evil>"));
    assert!(
        r.body
            .contains("<caption>Top referrers by clicks</caption>")
    );
}

#[tokio::test]
async fn compares_periods_for_one_link() {
    let (fake, app) = console(false, true);
    let mut l = stored("spring", "https://example.com/spring");
    l.domain = Some("go.example.com".into());
    fake.links.lock().unwrap().insert(10, vec![l]);

    let r = get(
        &app,
        "/console/analytics?from=2026-12-01&to=2026-12-07&granularity=day&compare=previous\
         &link=go.example.com%2Fspring&bots=on",
        Some(&session()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    {
        let qs = fake.stats_queries.lock().unwrap();
        let q = qs.last().unwrap();
        assert_eq!((q.from, q.to), (d("2026-12-01"), d("2026-12-07")));
        assert_eq!(q.compare, Some(Compare::Previous));
        let k = q.link.as_ref().unwrap();
        assert_eq!(
            (k.code.as_str(), k.domain.as_deref()),
            ("spring", Some("go.example.com"))
        );
        assert!(q.include_bots);
    }
    assert!(r.body.contains(
        "Clicks on <a href=\"/console/links/spring?domain=go.example.com\">go.example.com/spring</a>, \
         2026-12-01 to 2026-12-07, compared with 2026-11-24 to 2026-11-30."
    ));
    assert!(
        r.body
            .contains("<option value=\"previous\" selected>The period before</option>")
    );
    assert!(
        r.body
            .contains("<input type=\"checkbox\" name=\"bots\" checked>")
    );
    // Ready-made periods keep the comparison, the link and bots.
    assert!(r.body.contains(&format!(
        "?from={}&#38;to={}&#38;compare=previous&#38;link=go.example.com/spring&#38;bots=on\">Last 7 days",
        today() - Duration::days(6),
        today()
    )));
    assert!(!r.body.contains("aria-current=\"true\""));

    // 28 clicks against 14 (the fake halves them), visitors for one link.
    assert!(
        r.body
            .contains("<dd class=\"big\">28</dd>\n    <dd>+100.0% from 14</dd>")
    );
    assert!(r.body.contains("<dt>Unique visitors (estimated)</dt>\n    <dd class=\"big\">3</dd>\n    <dd>+50.0% from 2</dd>"));
    // The comparison is dashed in the chart, named in the legend, and a
    // column in each table.
    assert!(r.body.contains("class=\"legend\""));
    assert!(r.body.contains("<path class=\"prev\""));
    assert!(r.body.contains("class=\"prev-bar\""));
    assert!(
        r.body
            .contains("<title>2026-12-07: 7 (compared: 3)</title>")
    );
    assert!(r.body.contains("<th scope=\"col\">Compared</th>"));
    assert!(r.body.contains(
        "<tr><th scope=\"row\">2026-12-07</th><td class=\"num\">7</td><td class=\"num\">3</td></tr>"
    ));
    assert!(
        r.body
            .contains("<th scope=\"col\">Before</th><th scope=\"col\">Change</th>")
    );
    assert!(
        r.body
            .contains("<td class=\"num\">13</td><td class=\"num\">+107.7%</td>")
    );

    // The link's page leads here.
    let r = get(
        &app,
        "/console/links/spring?domain=go.example.com",
        Some(&session()),
    )
    .await;
    assert!(r.body.contains(
        "<a href=\"/console/analytics?link=go.example.com/spring\">Analytics for this link</a>"
    ));
}

#[tokio::test]
async fn hours_and_large_numbers() {
    let (fake, app) = console(false, true);
    *fake.stats.lock().unwrap() = Some(Stats {
        from: "2026-12-22T00:00:00Z".into(),
        to: "2026-12-23T00:00:00Z".into(),
        clicks: 12_345_678,
        series: (0..24)
            .map(|h| Point {
                t: format!("2026-12-22T{h:02}:00:00Z"),
                clicks: if h == 9 { 12_345_678 } else { 0 },
            })
            .collect(),
        ..Stats::default()
    });
    let r = get(
        &app,
        "/console/analytics?from=2026-12-22&to=2026-12-22",
        Some(&session()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        fake.stats_queries.lock().unwrap()[0].granularity,
        Granularity::Hour,
        "a day is shown by the hour"
    );
    assert!(r.body.contains("<h2 id=\"series-h\">Clicks per hour</h2>"));
    assert!(r.body.contains("<dd class=\"big\">12,345,678</dd>"));
    assert!(r.body.contains("<title>12-22 09:00: 12,345,678</title>"));
    assert!(r.body.contains(">15M</text>"), "the axis' top is shortened");
    // Breakdowns without clicks say so instead of an empty table.
    assert_eq!(r.body.matches("No clicks in this period").count(), 3);
    assert!(!r.body.contains("<caption>Top countries"));
}

#[tokio::test]
async fn refusals_keep_the_form() {
    let (fake, app) = console(false, true);

    // The form's own checks: nothing is asked of the origin.
    let r = get(
        &app,
        "/console/analytics?from=2026-12-09&to=2026-12-01&granularity=week&compare=year&link=x",
        Some(&session()),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_secure_page(&r);
    assert!(
        r.body
            .contains("<p class=\"error\" role=\"alert\">From must be on or before To</p>")
    );
    assert!(r.body.contains("value=\"2026-12-09\""));
    assert!(
        r.body
            .contains("<option value=\"week\" selected>Weeks</option>")
    );
    assert!(
        r.body
            .contains("<option value=\"year\" selected>A year earlier</option>")
    );
    assert!(r.body.contains("name=\"link\" type=\"text\" value=\"x\""));
    assert!(!r.body.contains("<svg"));
    assert!(fake.stats_queries.lock().unwrap().is_empty());
    let r = get(&app, "/console/analytics?from=soon", Some(&session())).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("From: give a date, such as 2026-12-01"));

    // The origin's: a link the workspace does not have.
    let r = get(&app, "/console/analytics?link=nope", Some(&session())).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(
        r.body
            .contains("<p class=\"error\" role=\"alert\">link: no link nope</p>")
    );
    *fake.fail_stats.lock().unwrap() = Some(BackendError::Rejected {
        status: 422,
        message: "this query would read more than 1000 rollup rows".into(),
    });
    let r = get(&app, "/console/analytics", Some(&session())).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(r.body.contains("more than 1000 rollup rows"));

    // Failures that are not about the form are the console's own pages.
    *fake.fail_stats.lock().unwrap() = Some(BackendError::Busy { retry_after_s: 4 });
    let r = get(&app, "/console/analytics", Some(&session())).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.headers[header::RETRY_AFTER], "4");
    *fake.fail_stats.lock().unwrap() = Some(BackendError::Unavailable);
    let r = get(&app, "/console/analytics", Some(&session())).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);

    // Someone with no workspace has no dashboard.
    fake.people
        .lock()
        .unwrap()
        .get_mut(TOKEN)
        .unwrap()
        .workspaces
        .clear();
    let r = get(&app, "/console/analytics", Some(&session())).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}
