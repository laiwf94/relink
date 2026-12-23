//! The analytics dashboard: clicks over a chosen period as a time series,
//! and the top countries, devices and referrers, each drawn on the server
//! as SVG ([`crate::chart`]) with the same numbers in a table. A period can
//! be compared with the one just before it or with the same dates a year
//! earlier, and the page can be narrowed to one link.
//!
//! The page is a GET form, so a dashboard is a URL that can be bookmarked
//! or shared with someone else in the workspace. The origin answers it
//! with the API's analytics (`GET /v1/analytics`): the same rollups,
//! limits on period and cost, bot filtering and `stats:read` check.

use std::sync::Arc;

use askama::Template;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::Response;
use chrono::{DateTime, Duration, NaiveDate};
use serde::Deserialize;

use crate::chart::{self, Bar, SeriesPoint};
use crate::{Backend, BackendError, Chrome, Console, LinkKey, page, query_escape, signed_in};

/// Longest period the form asks for, as the API allows.
pub const MAX_DAYS: i64 = 366;
/// Groups shown per breakdown.
pub const TOP: u32 = 10;
/// The country code of clicks whose country is not known.
pub const UNKNOWN_COUNTRY: &str = "XX";

/// The resolution of the time series.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Granularity {
    Hour,
    Day,
    Week,
    Month,
}

impl Granularity {
    /// The API's name for it.
    pub fn as_str(self) -> &'static str {
        match self {
            Granularity::Hour => "hour",
            Granularity::Day => "day",
            Granularity::Week => "week",
            Granularity::Month => "month",
        }
    }

    fn parse(s: &str) -> Option<Granularity> {
        Some(match s {
            "hour" => Granularity::Hour,
            "day" => Granularity::Day,
            "week" => Granularity::Week,
            "month" => Granularity::Month,
            _ => return None,
        })
    }

    /// What a period of `days` days is shown in when the form says "auto":
    /// hours for up to two days, days up to about a quarter, then weeks.
    pub fn auto(days: i64) -> Granularity {
        match days {
            ..=2 => Granularity::Hour,
            3..=92 => Granularity::Day,
            _ => Granularity::Week,
        }
    }

    /// A point's label from its start (RFC 3339 in UTC): `12-23 14:00` for
    /// an hour, the date for a day or a week (its Monday), `2026-12` for a
    /// month.
    pub fn label(self, t: &str) -> String {
        let part = |r: std::ops::Range<usize>| t.get(r).unwrap_or(t);
        match self {
            Granularity::Hour => format!("{} {}", part(5..10), part(11..16)),
            Granularity::Day | Granularity::Week => part(0..10).to_owned(),
            Granularity::Month => part(0..7).to_owned(),
        }
    }

    fn noun(self) -> &'static str {
        match self {
            Granularity::Hour => "hour",
            Granularity::Day => "day",
            Granularity::Week => "week",
            Granularity::Month => "month",
        }
    }
}

/// The period a dashboard is compared with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compare {
    /// The period of the same length just before.
    Previous,
    /// The same dates a year earlier.
    Year,
}

impl Compare {
    /// The API's name for it.
    pub fn as_str(self) -> &'static str {
        match self {
            Compare::Previous => "previous",
            Compare::Year => "year",
        }
    }
}

/// What a dashboard shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatsQuery {
    /// The first and last day, both included, in UTC.
    pub from: NaiveDate,
    pub to: NaiveDate,
    pub granularity: Granularity,
    pub compare: Option<Compare>,
    /// One link, or (`None`) the whole workspace.
    pub link: Option<LinkKey>,
    /// Whether clicks classified as bots count; they do not by default.
    pub include_bots: bool,
    /// Most groups per breakdown.
    pub top: u32,
}

/// One point of the series: its start (RFC 3339 in UTC) and its clicks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Point {
    pub t: String,
    pub clicks: i64,
}

/// One group of a breakdown (a country code, a device class, a referrer
/// host or `(direct)`), with its clicks and, when comparing, those of the
/// compared period.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    pub key: String,
    pub clicks: i64,
    pub previous: Option<i64>,
}

/// The answer to a [`StatsQuery`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// The period, `[from, to)`, RFC 3339 in UTC.
    pub from: String,
    pub to: String,
    /// The compared period, when there is one.
    pub compared: Option<(String, String)>,
    pub clicks: i64,
    /// Unique visitors, estimated; `None` when they cannot be counted.
    pub visitors: Option<u64>,
    pub previous_clicks: Option<i64>,
    pub previous_visitors: Option<u64>,
    /// Every point of the period, including those without clicks.
    pub series: Vec<Point>,
    /// The compared period's clicks, point for point, when comparing.
    pub previous_series: Option<Vec<i64>>,
    /// The top groups by clicks, most first.
    pub countries: Vec<Share>,
    pub devices: Vec<Share>,
    pub referrers: Vec<Share>,
}

/// The dashboard's form, as entered.
#[derive(Clone, Debug, Default, Deserialize)]
pub(crate) struct DashboardParams {
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
    #[serde(default)]
    granularity: String,
    #[serde(default)]
    compare: String,
    #[serde(default)]
    link: String,
    bots: Option<String>,
}

/// `code` or `host/code`, as the API's `link` filter takes it.
pub fn parse_link(s: &str) -> Option<LinkKey> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    Some(match s.rsplit_once('/') {
        Some((host, code)) if !host.is_empty() => LinkKey {
            code: code.to_owned(),
            domain: Some(host.to_owned()),
        },
        _ => LinkKey {
            code: s.trim_start_matches('/').to_owned(),
            domain: None,
        },
    })
}

/// The link filter written back as `code` or `host/code`.
pub fn link_param(k: &LinkKey) -> String {
    match &k.domain {
        Some(d) => format!("{d}/{}", k.code),
        None => k.code.clone(),
    }
}

impl DashboardParams {
    /// The query the form asks for, with `today` filling in an empty
    /// period (the 30 days that end today).
    fn query(&self, today: NaiveDate) -> Result<StatsQuery, String> {
        let date = |name: &str, raw: &str| {
            NaiveDate::parse_from_str(raw.trim(), "%Y-%m-%d")
                .map_err(|_| format!("{name}: give a date, such as 2026-12-01"))
        };
        let to = match self.to.trim() {
            "" => today,
            raw => date("To", raw)?,
        };
        let from = match self.from.trim() {
            "" => to - Duration::days(29),
            raw => date("From", raw)?,
        };
        if from > to {
            return Err("From must be on or before To".into());
        }
        let days = (to - from).num_days() + 1;
        if days > MAX_DAYS {
            return Err(format!("Choose a period of at most {MAX_DAYS} days"));
        }
        let granularity = match self.granularity.trim() {
            "" | "auto" => Granularity::auto(days),
            g => Granularity::parse(g)
                .ok_or_else(|| "Show by: choose hours, days, weeks or months".to_owned())?,
        };
        let compare = match self.compare.trim() {
            "" | "none" => None,
            "previous" => Some(Compare::Previous),
            "year" => Some(Compare::Year),
            _ => return Err("Compare with: choose the period before or a year earlier".into()),
        };
        Ok(StatsQuery {
            from,
            to,
            granularity,
            compare,
            link: parse_link(&self.link),
            include_bots: self.bots.is_some(),
            top: TOP,
        })
    }
}

/// A breakdown as the page shows it.
pub(crate) struct Breakdown {
    id: &'static str,
    title: &'static str,
    /// The column heading of its table.
    noun: &'static str,
    svg: String,
    rows: Vec<Row>,
}

/// One row of a breakdown's table.
pub(crate) struct Row {
    label: String,
    clicks: String,
    share: String,
    previous: Option<String>,
    change: Option<String>,
}

/// One row of the series' table.
pub(crate) struct SeriesRow {
    label: String,
    clicks: String,
    previous: Option<String>,
}

/// A headline number.
pub(crate) struct Figure {
    name: &'static str,
    value: String,
    previous: Option<String>,
    change: Option<String>,
}

/// A link to a ready-made period.
pub(crate) struct Preset {
    name: &'static str,
    href: String,
    current: bool,
}

#[derive(Template)]
#[template(path = "analytics.html")]
struct DashboardPage<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    from: String,
    to: String,
    granularity: String,
    compare: String,
    link: String,
    bots: bool,
    presets: Vec<Preset>,
    error: Option<String>,
    /// Everything below the form, when there is an answer.
    report: Option<Report>,
}

pub(crate) struct Report {
    period: String,
    compared: Option<String>,
    link: Option<(String, String)>,
    figures: Vec<Figure>,
    series_title: String,
    series_svg: String,
    series_rows: Vec<SeriesRow>,
    breakdowns: Vec<Breakdown>,
}

fn country_label(code: &str) -> String {
    if code == UNKNOWN_COUNTRY {
        "Unknown".into()
    } else {
        code.to_owned()
    }
}

fn breakdown(
    id: &'static str,
    title: &'static str,
    noun: &'static str,
    shares: &[Share],
    total: i64,
    label: impl Fn(&str) -> String,
) -> Breakdown {
    let bars: Vec<Bar> = shares
        .iter()
        .map(|s| Bar {
            label: label(&s.key),
            value: s.clicks,
            previous: s.previous,
        })
        .collect();
    let rows = shares
        .iter()
        .map(|s| Row {
            label: label(&s.key),
            clicks: chart::thousands(s.clicks),
            share: if total > 0 {
                format!("{:.1}%", s.clicks as f64 * 100.0 / total as f64)
            } else {
                "0.0%".into()
            },
            previous: s.previous.map(chart::thousands),
            change: s.previous.map(|p| chart::change(s.clicks, p)),
        })
        .collect();
    Breakdown {
        id,
        title,
        noun,
        svg: chart::bars(id, title, &bars),
        rows,
    }
}

/// The day before an exclusive RFC 3339 end, for showing a period as the
/// dates it includes.
fn last_day(end: &str) -> String {
    match end.get(..10).and_then(|d| d.parse::<NaiveDate>().ok()) {
        Some(d) if end.get(10..).is_some_and(|t| t.starts_with("T00:00:00")) => {
            (d - Duration::days(1)).to_string()
        }
        _ => end.to_owned(),
    }
}

fn period(from: &str, to: &str) -> String {
    format!("{} to {}", from.get(..10).unwrap_or(from), last_day(to))
}

fn report(q: &StatsQuery, s: &Stats) -> Report {
    let g = q.granularity;
    let points: Vec<SeriesPoint> = s
        .series
        .iter()
        .map(|p| SeriesPoint {
            label: g.label(&p.t),
            value: p.clicks,
        })
        .collect();
    let series_title = format!("Clicks per {}", g.noun());
    let series_svg = chart::series(
        "series",
        &series_title,
        &points,
        s.previous_series.as_deref(),
    );
    let series_rows = points
        .iter()
        .enumerate()
        .map(|(i, p)| SeriesRow {
            label: p.label.clone(),
            clicks: chart::thousands(p.value),
            previous: s.previous_series.as_ref().map(|prev| {
                prev.get(i)
                    .map_or_else(|| "–".into(), |v| chart::thousands(*v))
            }),
        })
        .collect();

    let mut figures = vec![Figure {
        name: "Clicks",
        value: chart::thousands(s.clicks),
        previous: s.previous_clicks.map(chart::thousands),
        change: s.previous_clicks.map(|p| chart::change(s.clicks, p)),
    }];
    if let Some(v) = s.visitors {
        let v = i64::try_from(v).unwrap_or(i64::MAX);
        let pv = s
            .previous_visitors
            .map(|p| i64::try_from(p).unwrap_or(i64::MAX));
        figures.push(Figure {
            name: "Unique visitors (estimated)",
            value: chart::thousands(v),
            previous: pv.map(chart::thousands),
            change: pv.map(|p| chart::change(v, p)),
        });
    }

    let total = s.clicks;
    Report {
        period: period(&s.from, &s.to),
        compared: s.compared.as_ref().map(|(f, t)| period(f, t)),
        link: q.link.as_ref().map(|k| (link_param(k), k.href(""))),
        figures,
        series_title,
        series_svg,
        series_rows,
        breakdowns: vec![
            breakdown(
                "countries",
                "Countries",
                "Country",
                &s.countries,
                total,
                country_label,
            ),
            breakdown(
                "devices",
                "Devices",
                "Device",
                &s.devices,
                total,
                str::to_owned,
            ),
            breakdown(
                "referrers",
                "Referrers",
                "Referrer",
                &s.referrers,
                total,
                str::to_owned,
            ),
        ],
    }
}

/// Links to the last 7, 30 and 90 days and 12 months, ending today, which
/// keep the rest of the form.
fn presets(p: &DashboardParams, today: NaiveDate, current: Option<&StatsQuery>) -> Vec<Preset> {
    [
        ("Last 7 days", 7),
        ("Last 30 days", 30),
        ("Last 90 days", 90),
        ("Last 12 months", 365),
    ]
    .into_iter()
    .map(|(name, days)| {
        let from = today - Duration::days(days - 1);
        let mut href = format!("/console/analytics?from={from}&to={today}");
        if !p.compare.trim().is_empty() {
            href.push_str(&format!("&compare={}", query_escape(p.compare.trim())));
        }
        if !p.link.trim().is_empty() {
            href.push_str(&format!("&link={}", query_escape(p.link.trim())));
        }
        if p.bots.is_some() {
            href.push_str("&bots=on");
        }
        Preset {
            name,
            href,
            current: current.is_some_and(|q| q.from == from && q.to == today),
        }
    })
    .collect()
}

/// Today's date in UTC. (The workspace's chrono leaves out its clock.)
fn today() -> NaiveDate {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    DateTime::from_timestamp(i64::try_from(secs).unwrap_or(0), 0)
        .unwrap_or_default()
        .date_naive()
}

/// `GET /console/analytics`: the dashboard for the period, comparison and
/// link the form asks for.
pub(crate) async fn show<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Query(p): Query<DashboardParams>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let ws = match s.in_workspace() {
        Ok(w) => w.clone(),
        Err(resp) => return *resp,
    };
    let today = today();
    let checked = p.query(today);
    let (status, report, error) = match &checked {
        Err(e) => (StatusCode::BAD_REQUEST, None, Some(e.clone())),
        Ok(q) => match c.backend.stats(&parts, &s.caller, ws.id, q).await {
            Ok(stats) => (StatusCode::OK, Some(report(q, &stats)), None),
            Err(BackendError::Rejected { status, message }) => (
                StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
                None,
                Some(message),
            ),
            Err(e) => return s.failed(e),
        },
    };
    let q = checked.as_ref().ok();
    page(
        status,
        &DashboardPage {
            chrome: Some(s.chrome("analytics")),
            title: "Analytics",
            from: q.map_or_else(|| p.from.trim().to_owned(), |q| q.from.to_string()),
            to: q.map_or_else(|| p.to.trim().to_owned(), |q| q.to.to_string()),
            granularity: match p.granularity.trim() {
                "" => "auto".to_owned(),
                g => g.to_owned(),
            },
            compare: match p.compare.trim() {
                "" => "none".to_owned(),
                c => c.to_owned(),
            },
            link: p.link.trim().to_owned(),
            bots: p.bots.is_some(),
            presets: presets(&p, today, q),
            error,
            report,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> NaiveDate {
        s.parse().unwrap()
    }

    fn params(from: &str, to: &str, granularity: &str, compare: &str) -> DashboardParams {
        DashboardParams {
            from: from.into(),
            to: to.into(),
            granularity: granularity.into(),
            compare: compare.into(),
            ..DashboardParams::default()
        }
    }

    #[test]
    fn reads_the_form() {
        let today = d("2026-12-23");
        let q = DashboardParams::default().query(today).unwrap();
        assert_eq!((q.from, q.to), (d("2026-11-24"), today));
        assert_eq!(q.granularity, Granularity::Day);
        assert_eq!((q.compare, q.link, q.include_bots), (None, None, false));
        assert_eq!(q.top, TOP);

        let q = params(" 2026-12-22 ", "2026-12-23", "auto", "previous")
            .query(today)
            .unwrap();
        assert_eq!(q.granularity, Granularity::Hour);
        assert_eq!(q.compare, Some(Compare::Previous));
        let q = params("2026-01-01", "2026-12-31", "", "year")
            .query(today)
            .unwrap();
        assert_eq!(q.granularity, Granularity::Week);
        assert_eq!(q.compare, Some(Compare::Year));
        let q = params("2026-01-01", "2026-12-31", "month", "none")
            .query(today)
            .unwrap();
        assert_eq!(q.granularity, Granularity::Month);
        assert_eq!(q.compare, None);

        let mut p = params("", "2026-02-10", "", "");
        p.link = " go.example.com/spring ".into();
        p.bots = Some("on".into());
        let q = p.query(today).unwrap();
        assert_eq!(q.from, d("2026-01-12"));
        assert_eq!(
            q.link,
            Some(LinkKey {
                code: "spring".into(),
                domain: Some("go.example.com".into())
            })
        );
        assert!(q.include_bots);

        for (p, msg) in [
            (params("12/01/2026", "", "", ""), "From: give a date"),
            (params("", "tomorrow", "", ""), "To: give a date"),
            (params("2026-12-02", "2026-12-01", "", ""), "on or before"),
            (
                params("2025-01-01", "2026-12-31", "", ""),
                "at most 366 days",
            ),
            (params("", "", "minute", ""), "Show by"),
            (params("", "", "", "decade"), "Compare with"),
        ] {
            let e = p.query(today).unwrap_err();
            assert!(e.contains(msg), "{e}");
        }
        assert!(
            params("2025-12-23", "2026-12-23", "", "")
                .query(today)
                .is_ok(),
            "366 days"
        );
    }

    #[test]
    fn granularities() {
        assert_eq!(Granularity::auto(1), Granularity::Hour);
        assert_eq!(Granularity::auto(2), Granularity::Hour);
        assert_eq!(Granularity::auto(3), Granularity::Day);
        assert_eq!(Granularity::auto(92), Granularity::Day);
        assert_eq!(Granularity::auto(93), Granularity::Week);
        let t = "2026-12-23T14:00:00Z";
        assert_eq!(Granularity::Hour.label(t), "12-23 14:00");
        assert_eq!(Granularity::Day.label(t), "2026-12-23");
        assert_eq!(Granularity::Week.label(t), "2026-12-23");
        assert_eq!(Granularity::Month.label(t), "2026-12");
        assert_eq!(Granularity::Hour.label("odd"), "odd odd");
        for g in [
            Granularity::Hour,
            Granularity::Day,
            Granularity::Week,
            Granularity::Month,
        ] {
            assert_eq!(Granularity::parse(g.as_str()), Some(g));
        }
        assert_eq!(Compare::Previous.as_str(), "previous");
        assert_eq!(Compare::Year.as_str(), "year");
    }

    #[test]
    fn link_filters() {
        assert_eq!(parse_link("  "), None);
        let k = parse_link("spring").unwrap();
        assert_eq!((k.code.as_str(), k.domain.as_deref()), ("spring", None));
        assert_eq!(link_param(&k), "spring");
        let k = parse_link("/spring").unwrap();
        assert_eq!((k.code.as_str(), k.domain.as_deref()), ("spring", None));
        let k = parse_link("go.example.com/a").unwrap();
        assert_eq!(link_param(&k), "go.example.com/a");
    }

    #[test]
    fn periods_show_the_days_they_include() {
        assert_eq!(
            period("2026-12-01T00:00:00Z", "2026-12-08T00:00:00Z"),
            "2026-12-01 to 2026-12-07"
        );
        assert_eq!(
            period("2026-12-01T00:00:00Z", "2026-12-01T05:00:00Z"),
            "2026-12-01 to 2026-12-01T05:00:00Z"
        );
        assert_eq!(last_day("soon"), "soon");
    }

    #[test]
    fn builds_the_report() {
        let q = params("2026-12-01", "2026-12-03", "day", "previous")
            .query(d("2026-12-23"))
            .unwrap();
        let s = Stats {
            from: "2026-12-01T00:00:00Z".into(),
            to: "2026-12-04T00:00:00Z".into(),
            compared: Some(("2026-11-28T00:00:00Z".into(), "2026-12-01T00:00:00Z".into())),
            clicks: 40,
            visitors: Some(30),
            previous_clicks: Some(20),
            previous_visitors: Some(30),
            series: vec![
                Point {
                    t: "2026-12-01T00:00:00Z".into(),
                    clicks: 10,
                },
                Point {
                    t: "2026-12-02T00:00:00Z".into(),
                    clicks: 30,
                },
                Point {
                    t: "2026-12-03T00:00:00Z".into(),
                    clicks: 0,
                },
            ],
            previous_series: Some(vec![5, 15]),
            countries: vec![
                Share {
                    key: "US".into(),
                    clicks: 30,
                    previous: Some(10),
                },
                Share {
                    key: "XX".into(),
                    clicks: 10,
                    previous: Some(0),
                },
            ],
            devices: vec![],
            referrers: vec![Share {
                key: "(direct)".into(),
                clicks: 40,
                previous: Some(20),
            }],
        };
        let r = report(&q, &s);
        assert_eq!(r.period, "2026-12-01 to 2026-12-03");
        assert_eq!(r.compared.as_deref(), Some("2026-11-28 to 2026-11-30"));
        assert_eq!(r.figures.len(), 2);
        assert_eq!(r.figures[0].change.as_deref(), Some("+100.0%"));
        assert_eq!(r.figures[1].change.as_deref(), Some("no change"));
        assert_eq!(r.series_title, "Clicks per day");
        assert_eq!(r.series_rows[2].previous.as_deref(), Some("–"));
        assert_eq!(r.breakdowns[0].rows[0].share, "75.0%");
        assert_eq!(r.breakdowns[0].rows[1].label, "Unknown");
        assert_eq!(r.breakdowns[0].rows[1].change.as_deref(), Some("new"));
        assert!(r.breakdowns[1].rows.is_empty());
        assert!(r.link.is_none());

        let empty = report(
            &q,
            &Stats {
                devices: vec![Share {
                    key: "mobile".into(),
                    clicks: 0,
                    previous: None,
                }],
                ..Stats::default()
            },
        );
        assert_eq!(empty.figures.len(), 1, "no visitors figure without them");
        assert_eq!(empty.breakdowns[1].rows[0].share, "0.0%");
        assert!(empty.compared.is_none());
    }
}
