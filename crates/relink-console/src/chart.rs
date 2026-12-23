//! Charts drawn on the server as inline SVG: a time series with an
//! optional dashed comparison line, and horizontal bars for a breakdown.
//!
//! The SVG carries no script, no inline style and no colours of its own:
//! every mark has a class that `console.css` colours, so charts follow the
//! light or dark scheme with the rest of the page. The comparison is drawn
//! dashed as well as in another colour, so it does not rely on colour
//! alone (WCAG 2.2, 1.4.1). Each chart is an image with a title and a
//! description that screen readers announce, and the pages put the same
//! numbers in a table next to it.
//!
//! Every text that comes from data (a referrer, a link) is escaped here,
//! since the page includes the SVG as markup.

use std::fmt::Write;

/// Width and height of the time series' coordinate space; it is scaled to
/// the width of the page.
pub const SERIES_W: f64 = 720.0;
pub const SERIES_H: f64 = 240.0;
/// Room for the axis labels, left and below.
const LEFT: f64 = 56.0;
const RIGHT: f64 = 12.0;
const TOP: f64 = 12.0;
const BOTTOM: f64 = 28.0;
/// At most this many dated labels along the time axis.
const MAX_X_LABELS: usize = 6;
/// Points get a dot with a tooltip only up to this many, which keeps an
/// hourly month from adding a thousand elements to the page.
const MAX_DOTS: usize = 96;

/// Width of a bar chart's coordinate space, the height of one bar's row,
/// and the room for labels on either side of the bars.
pub const BARS_W: f64 = 480.0;
const BAR_ROW: f64 = 28.0;
const BAR_LABEL: f64 = 150.0;
const BAR_VALUE: f64 = 90.0;

/// Escapes text for SVG (XML) content and attribute values.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            // XML 1.0 has no place for these.
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => out.push('\u{fffd}'),
            c => out.push(c),
        }
    }
    out
}

/// `n` with a thin separator between thousands: `12,345`.
pub fn thousands(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    if n < 0 {
        out.push('-');
    }
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// The change from `previous` to `current` in words: `+12.5%`, `−3.0%`,
/// `no change`, or `new` when there was nothing before.
pub fn change(current: i64, previous: i64) -> String {
    if current == previous {
        return "no change".into();
    }
    if previous == 0 {
        return "new".into();
    }
    let pct = (current - previous) as f64 * 100.0 / previous as f64;
    if pct > 0.0 {
        format!("+{pct:.1}%")
    } else {
        // A real minus sign, which screen readers read as "minus".
        format!("\u{2212}{:.1}%", -pct)
    }
}

/// The top of the value axis and the step between its gridlines: a step
/// of 1, 2 or 5 times a power of ten that puts at most five lines above 0.
pub fn axis(max: i64) -> (i64, i64) {
    if max <= 0 {
        return (1, 1);
    }
    let mut magnitude = 1i64;
    loop {
        for m in [1, 2, 5] {
            let step = m * magnitude;
            let lines = (max + step - 1) / step;
            if lines <= 5 {
                return (lines * step, step);
            }
        }
        magnitude = magnitude.saturating_mul(10);
    }
}

/// Shortens a large axis value: `1.5k`, `12M`.
fn short(n: i64) -> String {
    let (div, unit) = match n.abs() {
        a if a >= 1_000_000_000 => (1e9, "G"),
        a if a >= 1_000_000 => (1e6, "M"),
        a if a >= 10_000 => (1e3, "k"),
        _ => return thousands(n),
    };
    let v = n as f64 / div;
    if v.fract() == 0.0 || v.abs() >= 100.0 {
        format!("{v:.0}{unit}")
    } else {
        format!("{v:.1}{unit}")
    }
}

/// One point of a time series: its label (shown along the axis and in its
/// tooltip) and its value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeriesPoint {
    pub label: String,
    pub value: i64,
}

/// A time series as an SVG line chart. `previous`, if given, is drawn as a
/// dashed line point for point under the same labels (a compared period
/// with more points is cut off, one with fewer simply ends). `id` makes
/// the title and description ids unique in the page.
pub fn series(id: &str, title: &str, points: &[SeriesPoint], previous: Option<&[i64]>) -> String {
    let max = points
        .iter()
        .map(|p| p.value)
        .chain(previous.unwrap_or(&[]).iter().copied())
        .max()
        .unwrap_or(0);
    let (top, step) = axis(max);
    let plot_w = SERIES_W - LEFT - RIGHT;
    let plot_h = SERIES_H - TOP - BOTTOM;
    let n = points.len();
    let x = |i: usize| {
        if n <= 1 {
            LEFT + plot_w / 2.0
        } else {
            LEFT + plot_w * i as f64 / (n - 1) as f64
        }
    };
    let y = |v: i64| TOP + plot_h - plot_h * v as f64 / top as f64;

    let total: i64 = points.iter().map(|p| p.value).sum();
    let peak = points.iter().max_by_key(|p| p.value);
    let mut desc = format!(
        "{} clicks over {} points",
        thousands(total),
        thousands(n as i64)
    );
    if let (Some(first), Some(last)) = (points.first(), points.last()) {
        let _ = write!(desc, ", from {} to {}", first.label, last.label);
    }
    if let Some(p) = peak.filter(|p| p.value > 0) {
        let _ = write!(desc, "; the most was {} at {}", thousands(p.value), p.label);
    }
    if let Some(prev) = previous {
        let _ = write!(
            desc,
            "; the compared period, dashed, had {}",
            thousands(prev.iter().sum())
        );
    }
    desc.push('.');

    let mut s = String::with_capacity(4096);
    let _ = write!(
        s,
        "<svg class=\"chart\" viewBox=\"0 0 {SERIES_W} {SERIES_H}\" role=\"img\" \
         aria-labelledby=\"{id}-t {id}-d\" xmlns=\"http://www.w3.org/2000/svg\">\
         <title id=\"{id}-t\">{}</title><desc id=\"{id}-d\">{}</desc>",
        escape(title),
        escape(&desc)
    );

    // Gridlines and their values.
    let mut v = 0;
    while v <= top {
        let gy = y(v);
        let _ = write!(
            s,
            "<line class=\"grid\" x1=\"{LEFT}\" x2=\"{:.1}\" y1=\"{gy:.1}\" y2=\"{gy:.1}\"/>\
             <text class=\"tick\" x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"end\">{}</text>",
            SERIES_W - RIGHT,
            LEFT - 6.0,
            gy + 4.0,
            short(v)
        );
        v += step;
    }

    // Labels along the time axis, evenly spaced, always the first and last.
    if n > 0 {
        let every = n.div_ceil(MAX_X_LABELS).max(1);
        let mut shown: Vec<usize> = (0..n).step_by(every).collect();
        if *shown.last().expect("n > 0") != n - 1 {
            // Drop the one before the last if they would touch.
            if shown.len() > 1 && n - 1 - shown[shown.len() - 1] < every / 2 + 1 {
                shown.pop();
            }
            shown.push(n - 1);
        }
        for i in shown {
            let anchor = if n == 1 {
                "middle"
            } else if i == 0 {
                "start"
            } else if i == n - 1 {
                "end"
            } else {
                "middle"
            };
            let _ = write!(
                s,
                "<text class=\"tick\" x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"{anchor}\">{}</text>",
                x(i),
                SERIES_H - 8.0,
                escape(&points[i].label)
            );
        }
    }

    let line = |values: &mut dyn Iterator<Item = i64>| {
        let mut d = String::new();
        for (i, v) in values.enumerate() {
            let _ = write!(
                d,
                "{}{:.1},{:.1}",
                if i == 0 { "M" } else { "L" },
                x(i),
                y(v)
            );
        }
        d
    };
    if let Some(prev) = previous {
        let d = line(&mut prev.iter().take(n).copied());
        if !d.is_empty() {
            let _ = write!(s, "<path class=\"prev\" d=\"{d}\"/>");
        }
    }
    if n > 0 {
        let d = line(&mut points.iter().map(|p| p.value));
        let base = y(0);
        let _ = write!(
            s,
            "<path class=\"area\" d=\"{d}L{:.1},{base:.1}L{:.1},{base:.1}Z\"/>\
             <path class=\"cur\" d=\"{d}\"/>",
            x(n - 1),
            x(0)
        );
    }
    if n <= MAX_DOTS {
        for (i, p) in points.iter().enumerate() {
            let mut tip = format!("{}: {}", p.label, thousands(p.value));
            if let Some(pv) = previous.and_then(|prev| prev.get(i)) {
                let _ = write!(tip, " (compared: {})", thousands(*pv));
            }
            let _ = write!(
                s,
                "<circle class=\"dot\" cx=\"{:.1}\" cy=\"{:.1}\" r=\"3\"><title>{}</title></circle>",
                x(i),
                y(p.value),
                escape(&tip)
            );
        }
    }
    s.push_str("</svg>");
    s
}

/// One bar of a breakdown: its label, its value and, when comparing, the
/// compared period's value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bar {
    pub label: String,
    pub value: i64,
    pub previous: Option<i64>,
}

/// A breakdown as horizontal bars, largest first as given, each with its
/// label on the left and its value on the right. A compared value is a
/// thin dashed outline at its length, under the bar.
pub fn bars(id: &str, title: &str, rows: &[Bar]) -> String {
    let max = rows
        .iter()
        .flat_map(|b| [b.value, b.previous.unwrap_or(0)])
        .max()
        .unwrap_or(0)
        .max(1);
    let h = (rows.len().max(1) as f64) * BAR_ROW + 4.0;
    let plot_w = BARS_W - BAR_LABEL - BAR_VALUE;
    let width = |v: i64| (plot_w * v as f64 / max as f64).max(if v > 0 { 1.0 } else { 0.0 });

    let mut desc = String::new();
    if rows.is_empty() {
        desc.push_str("No clicks.");
    } else {
        for (i, b) in rows.iter().enumerate() {
            if i > 0 {
                desc.push_str("; ");
            }
            let _ = write!(desc, "{} {}", b.label, thousands(b.value));
            if let Some(p) = b.previous {
                let _ = write!(desc, " ({} before)", thousands(p));
            }
        }
        desc.push('.');
    }

    let mut s = String::with_capacity(2048);
    let _ = write!(
        s,
        "<svg class=\"chart bars\" viewBox=\"0 0 {BARS_W} {h}\" role=\"img\" \
         aria-labelledby=\"{id}-t {id}-d\" xmlns=\"http://www.w3.org/2000/svg\">\
         <title id=\"{id}-t\">{}</title><desc id=\"{id}-d\">{}</desc>",
        escape(title),
        escape(&desc)
    );
    if rows.is_empty() {
        let _ = write!(
            s,
            "<text class=\"tick\" x=\"0\" y=\"{:.1}\">No clicks in this period</text>",
            BAR_ROW * 0.6
        );
    }
    for (i, b) in rows.iter().enumerate() {
        let top = i as f64 * BAR_ROW + 2.0;
        let mid = top + BAR_ROW / 2.0 + 4.0;
        let mut label = b.label.clone();
        if label.chars().count() > 22 {
            label = label.chars().take(21).collect::<String>() + "\u{2026}";
        }
        let _ = write!(
            s,
            "<text class=\"label\" x=\"{:.1}\" y=\"{mid:.1}\" text-anchor=\"end\">{}</text>",
            BAR_LABEL - 8.0,
            escape(&label)
        );
        if let Some(p) = b.previous {
            let _ = write!(
                s,
                "<rect class=\"prev-bar\" x=\"{BAR_LABEL}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\"/>",
                top + 3.0,
                width(p),
                BAR_ROW - 8.0
            );
        }
        let _ = write!(
            s,
            "<rect class=\"bar\" x=\"{BAR_LABEL}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\">\
             <title>{}: {}</title></rect>\
             <text class=\"value\" x=\"{:.1}\" y=\"{mid:.1}\">{}</text>",
            top + 6.0,
            width(b.value),
            BAR_ROW - 14.0,
            escape(&b.label),
            thousands(b.value),
            BAR_LABEL + width(b.value) + 6.0,
            thousands(b.value)
        );
    }
    s.push_str("</svg>");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pts(values: &[i64]) -> Vec<SeriesPoint> {
        values
            .iter()
            .enumerate()
            .map(|(i, v)| SeriesPoint {
                label: format!("d{i}"),
                value: *v,
            })
            .collect()
    }

    #[test]
    fn formats_numbers_and_changes() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1_000), "1,000");
        assert_eq!(thousands(-1_234_567), "-1,234,567");
        assert_eq!(thousands(i64::MIN), "-9,223,372,036,854,775,808");
        assert_eq!(change(110, 100), "+10.0%");
        assert_eq!(change(97, 100), "\u{2212}3.0%");
        assert_eq!(change(5, 0), "new");
        assert_eq!(change(0, 0), "no change");
        assert_eq!(change(7, 7), "no change");
        assert_eq!(change(0, 4), "\u{2212}100.0%");
        assert_eq!(short(9_999), "9,999");
        assert_eq!(short(15_000), "15k");
        assert_eq!(short(12_500), "12.5k");
        assert_eq!(short(2_000_000), "2M");
        assert_eq!(short(250_000_000), "250M");
        assert_eq!(short(3_000_000_000), "3G");
    }

    #[test]
    fn axes_use_round_steps() {
        assert_eq!(axis(0), (1, 1));
        assert_eq!(axis(-3), (1, 1));
        assert_eq!(axis(1), (1, 1));
        assert_eq!(axis(5), (5, 1));
        assert_eq!(axis(7), (8, 2));
        assert_eq!(axis(11), (15, 5));
        assert_eq!(axis(26), (30, 10));
        assert_eq!(axis(100), (100, 20));
        assert_eq!(axis(101), (150, 50));
        assert_eq!(axis(987_654), (1_000_000, 200_000));
        for max in [1, 3, 9, 13, 49, 51, 999, 1_234_567, i64::MAX / 4] {
            let (top, step) = axis(max);
            assert!(top >= max && top / step <= 5, "{max}: {top} {step}");
        }
    }

    #[test]
    fn escapes_data_text() {
        assert_eq!(
            escape("<a href=\"x\">'&'</a>\u{1}"),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;\u{fffd}"
        );
    }

    #[test]
    fn draws_a_series_with_a_comparison() {
        let svg = series(
            "ts",
            "Clicks per day",
            &pts(&[0, 4, 10, 6]),
            Some(&[2, 2, 2]),
        );
        assert!(svg.starts_with("<svg class=\"chart\" viewBox=\"0 0 720 240\" role=\"img\""));
        assert!(svg.contains("aria-labelledby=\"ts-t ts-d\""));
        assert!(svg.contains("<title id=\"ts-t\">Clicks per day</title>"));
        assert!(svg.contains(
            "<desc id=\"ts-d\">20 clicks over 4 points, from d0 to d3; the most was 10 at d2; \
             the compared period, dashed, had 6.</desc>"
        ));
        // Gridlines at 0, 2, ..., 10, the line, its area and the comparison.
        assert_eq!(svg.matches("class=\"grid\"").count(), 6);
        assert_eq!(svg.matches("class=\"cur\"").count(), 1);
        assert_eq!(svg.matches("class=\"area\"").count(), 1);
        assert_eq!(svg.matches("class=\"prev\"").count(), 1);
        // The comparison stops where its data does: three points.
        let prev = svg.split("class=\"prev\" d=\"").nth(1).unwrap();
        let prev = &prev[..prev.find('"').unwrap()];
        assert_eq!(prev.matches('L').count(), 2, "{prev}");
        // The plot's corners: the first point on the left edge at 0, the
        // peak at the top.
        assert!(svg.contains("<circle class=\"dot\" cx=\"56.0\" cy=\"212.0\""));
        assert!(svg.contains("cy=\"12.0\" r=\"3\"><title>d2: 10 (compared: 2)</title>"));
        assert!(svg.contains("<title>d3: 6</title>"), "no compared point");
        assert!(!svg.contains("style="), "colours come from the stylesheet");
        assert!(svg.ends_with("</svg>"));
    }

    #[test]
    fn long_and_empty_series() {
        let many: Vec<i64> = (0..720).map(|i| i % 24).collect();
        let svg = series("h", "Clicks per hour", &pts(&many), None);
        assert!(!svg.contains("<circle"), "no dots past {MAX_DOTS} points");
        assert!(!svg.contains("class=\"prev\""));
        let labels = svg.matches("text-anchor=\"middle\"").count()
            + svg.matches("text-anchor=\"start\"").count()
            + svg.matches("text-anchor=\"end\">d").count();
        assert!(labels <= MAX_X_LABELS + 1, "{labels}");
        assert!(svg.contains(">d0</text>") && svg.contains(">d719</text>"));

        let svg = series("e", "Nothing", &[], None);
        assert!(svg.contains("<desc id=\"e-d\">0 clicks over 0 points.</desc>"));
        assert!(!svg.contains("class=\"cur\""));

        let one = series("o", "One", &pts(&[3]), Some(&[1, 9]));
        assert!(one.contains("cx=\"382.0\""), "a single point is centred");
        assert!(one.contains("text-anchor=\"middle\">d0</text>"));
    }

    #[test]
    fn draws_bars() {
        let rows = vec![
            Bar {
                label: "US".into(),
                value: 300,
                previous: Some(150),
            },
            Bar {
                label: "<b>".into(),
                value: 0,
                previous: Some(0),
            },
            Bar {
                label: "a-very-long-referrer-host.example.com".into(),
                value: 1,
                previous: None,
            },
        ];
        let svg = bars("c", "Countries", &rows);
        assert!(svg.contains("viewBox=\"0 0 480 88\""));
        assert!(svg.contains(
            "<desc id=\"c-d\">US 300 (150 before); &lt;b&gt; 0 (0 before); \
             a-very-long-referrer-host.example.com 1.</desc>"
        ));
        // The largest bar fills the plot; half as many is half as long.
        assert!(svg.contains("class=\"bar\" x=\"150\" y=\"8.0\" width=\"240.0\""));
        assert!(svg.contains("class=\"prev-bar\" x=\"150\" y=\"5.0\" width=\"120.0\""));
        // A bar of one click is still visible; none is not drawn wider.
        assert!(svg.contains("width=\"1.0\""));
        assert!(svg.contains("width=\"0.0\""));
        assert!(svg.contains(">a-very-long-referrer-\u{2026}</text>"));
        assert!(svg.contains("<title>&lt;b&gt;: 0</title>"));
        assert!(!svg.contains("<b>"));

        let none = bars("n", "Devices", &[]);
        assert!(none.contains("<desc id=\"n-d\">No clicks.</desc>"));
        assert!(none.contains("No clicks in this period"));
    }
}
