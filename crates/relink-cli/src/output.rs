//! Tables for people. `--output json` prints the API's JSON instead.

use serde_json::Value;

/// Columns padded to their widest cell (counted in characters), two
/// spaces apart, with no trailing spaces.
pub fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }
    let mut out = String::new();
    let line = |cells: Vec<&str>, out: &mut String| {
        let mut s = String::new();
        for (i, c) in cells.iter().enumerate() {
            if i > 0 {
                s.push_str("  ");
            }
            s.push_str(c);
            if i + 1 < cells.len() {
                s.extend(std::iter::repeat_n(' ', widths[i] - c.chars().count()));
            }
        }
        out.push_str(s.trim_end());
        out.push('\n');
    };
    line(headers.to_vec(), &mut out);
    for row in rows {
        line(row.iter().map(String::as_str).collect(), &mut out);
    }
    out
}

/// A record as `field  value` lines.
pub fn fields(pairs: &[(&str, String)]) -> String {
    let w = pairs
        .iter()
        .map(|(k, _)| k.chars().count())
        .max()
        .unwrap_or(0);
    let mut out = String::new();
    for (k, v) in pairs {
        out.push_str(k);
        out.extend(std::iter::repeat_n(' ', w - k.chars().count() + 2));
        out.push_str(v);
        out.push('\n');
    }
    out
}

/// A JSON value as a table cell: strings bare, null as `-`, arrays
/// comma-separated.
pub fn cell(v: &Value) -> String {
    match v {
        Value::Null => "-".to_owned(),
        Value::String(s) if s.is_empty() => "-".to_owned(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => if *b { "yes" } else { "no" }.to_owned(),
        Value::Array(a) if a.is_empty() => "-".to_owned(),
        Value::Array(a) => a.iter().map(cell).collect::<Vec<_>>().join(","),
        other => other.to_string(),
    }
}

/// A link's code, prefixed with its custom domain if it has one.
pub fn link_code(link: &Value) -> String {
    match link["domain"].as_str() {
        Some(d) => format!("{d}/{}", cell(&link["code"])),
        None => cell(&link["code"]),
    }
}

/// The first destination, and how many more there are.
pub fn destination(link: &Value) -> String {
    let dests = link["destinations"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    match dests {
        [] => "-".to_owned(),
        [one] => cell(&one["url"]),
        [first, rest @ ..] => format!("{} (+{})", cell(&first["url"]), rest.len()),
    }
}

pub fn links_table(links: &[Value]) -> String {
    let rows: Vec<Vec<String>> = links
        .iter()
        .map(|l| {
            vec![
                link_code(l),
                cell(&l["short_url"]),
                destination(l),
                cell(&l["enabled"]),
                cell(&l["tags"]),
                cell(&l["folder"]),
            ]
        })
        .collect();
    table(
        &[
            "CODE",
            "SHORT URL",
            "DESTINATION",
            "ENABLED",
            "TAGS",
            "FOLDER",
        ],
        &rows,
    )
}

pub fn link_fields(link: &Value, etag: Option<&str>) -> String {
    let mut pairs = vec![
        ("code", link_code(link)),
        ("short_url", cell(&link["short_url"])),
    ];
    let dests = link["destinations"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    for d in dests {
        let weight = if dests.len() > 1 {
            format!(" (weight {})", cell(&d["weight"]))
        } else {
            String::new()
        };
        pairs.push(("destination", format!("{}{weight}", cell(&d["url"]))));
    }
    for k in [
        "enabled",
        "redirect_type",
        "expires_at",
        "max_clicks",
        "tags",
        "folder",
        "version",
        "created_at",
        "updated_at",
    ] {
        pairs.push((k, cell(&link[k])));
    }
    if let Some(t) = etag {
        pairs.push(("etag", t.to_owned()));
    }
    fields(&pairs)
}

pub fn domains_table(domains: &[Value]) -> String {
    let rows: Vec<Vec<String>> = domains
        .iter()
        .map(|d| {
            vec![
                cell(&d["hostname"]),
                cell(&d["verified"]),
                cell(&d["certificate"]["status"]),
                cell(&d["checked_at"]),
                cell(&d["created_at"]),
            ]
        })
        .collect();
    table(
        &["HOSTNAME", "VERIFIED", "CERTIFICATE", "CHECKED", "CREATED"],
        &rows,
    )
}

pub fn domain_fields(d: &Value, etag: Option<&str>) -> String {
    let mut pairs = vec![
        ("hostname", cell(&d["hostname"])),
        ("verified", cell(&d["verified"])),
        ("verified_at", cell(&d["verified_at"])),
        ("checked_at", cell(&d["checked_at"])),
        ("check_error", cell(&d["check_error"])),
        ("certificate", cell(&d["certificate"]["status"])),
        ("created_by", cell(&d["created_by"])),
        ("created_at", cell(&d["created_at"])),
    ];
    if d["verified"] != Value::Bool(true) {
        let v = &d["verification"];
        pairs.push((
            "publish",
            format!(
                "{} {} \"{}\"",
                cell(&v["name"]),
                cell(&v["type"]),
                cell(&v["value"])
            ),
        ));
    }
    if let Some(t) = etag {
        pairs.push(("etag", t.to_owned()));
    }
    fields(&pairs)
}

pub fn job_fields(job: &Value) -> String {
    let mut out = fields(&[
        ("id", cell(&job["id"])),
        ("state", cell(&job["state"])),
        (
            "progress",
            format!("{} of {}", cell(&job["processed"]), cell(&job["total"])),
        ),
        ("succeeded", cell(&job["succeeded"])),
        ("failed", cell(&job["failed"])),
        ("error", cell(&job["error"])),
        ("created_at", cell(&job["created_at"])),
        ("finished_at", cell(&job["finished_at"])),
    ]);
    let errors = job["errors"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    if !errors.is_empty() {
        out.push('\n');
        let rows: Vec<Vec<String>> = errors
            .iter()
            .map(|e| vec![cell(&e["row"]), cell(&e["code"]), cell(&e["message"])])
            .collect();
        out.push_str(&table(&["ROW", "CODE", "MESSAGE"], &rows));
    }
    out
}

pub fn stats_text(s: &Value) -> String {
    let mut out = format!(
        "{} clicks on {} from {} to {}\n",
        cell(&s["total_clicks"]),
        cell(&s["code"]),
        cell(&s["from"]),
        cell(&s["to"])
    );
    let days: Vec<Vec<String>> = s["days"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .iter()
        .map(|d| {
            vec![
                cell(&d["day"]),
                cell(&d["clicks"]),
                cell(&d["unique_visitors"]),
            ]
        })
        .collect();
    if !days.is_empty() {
        out.push('\n');
        out.push_str(&table(&["DAY", "CLICKS", "VISITORS"], &days));
    }
    for (key, title) in [
        ("countries", "COUNTRY"),
        ("devices", "DEVICE"),
        ("referrers", "REFERRER"),
    ] {
        let rows: Vec<Vec<String>> = s[key]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .map(|b| vec![cell(&b["value"]), cell(&b["clicks"])])
            .collect();
        if !rows.is_empty() {
            out.push('\n');
            out.push_str(&table(&[title, "CLICKS"], &rows));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn columns_line_up_by_characters() {
        let t = table(
            &["A", "BB", "C"],
            &[
                vec!["ünï".into(), "x".into(), "".into()],
                vec!["1".into(), "22222".into(), "3".into()],
            ],
        );
        assert_eq!(t, "A    BB     C\nünï  x\n1    22222  3\n");
        assert_eq!(
            fields(&[("a", "1".into()), ("bbb", "2".into())]),
            "a    1\nbbb  2\n"
        );
        assert_eq!(fields(&[]), "");
    }

    #[test]
    fn cells() {
        assert_eq!(cell(&json!(null)), "-");
        assert_eq!(cell(&json!("")), "-");
        assert_eq!(cell(&json!([])), "-");
        assert_eq!(cell(&json!(["a", "b"])), "a,b");
        assert_eq!(cell(&json!(true)), "yes");
        assert_eq!(cell(&json!(false)), "no");
        assert_eq!(cell(&json!(3)), "3");
        assert_eq!(cell(&json!({"a": 1})), "{\"a\":1}");
    }

    #[test]
    fn links_and_domains() {
        let link = json!({
            "code": "spring", "domain": "go.example.com",
            "short_url": "https://go.example.com/spring",
            "destinations": [{"url": "https://a.example", "weight": 3}, {"url": "https://b.example", "weight": 1}],
            "enabled": true, "tags": ["x"], "folder": null, "version": 2,
        });
        assert_eq!(link_code(&link), "go.example.com/spring");
        assert_eq!(destination(&link), "https://a.example (+1)");
        assert_eq!(destination(&json!({})), "-");
        let t = links_table(std::slice::from_ref(&link));
        assert!(t.starts_with("CODE"), "{t}");
        assert!(t.contains("go.example.com/spring  https://go.example.com/spring  https://a.example (+1)  yes      x     -"), "{t}");
        let f = link_fields(&link, Some("\"1.2\""));
        assert!(
            f.contains("destination    https://a.example (weight 3)\n"),
            "{f}"
        );
        assert!(f.contains("etag           \"1.2\"\n"), "{f}");

        let d = json!({"hostname": "go.example.com", "verified": false,
            "verification": {"type": "TXT", "name": "_relink.go.example.com", "value": "relink-verify=abc"},
            "certificate": null});
        let f = domain_fields(&d, Some("\"9\""));
        assert!(
            f.contains("publish      _relink.go.example.com TXT \"relink-verify=abc\"\n"),
            "{f}"
        );
        let verified =
            json!({"hostname": "h", "verified": true, "certificate": {"status": "issued"}});
        assert!(!domain_fields(&verified, None).contains("publish"));
        assert!(
            domains_table(&[verified]).contains("h         yes       issued       -        -\n")
        );
    }

    #[test]
    fn jobs_and_stats() {
        let job = json!({"id": 4, "state": "succeeded", "processed": 3, "total": 3,
            "succeeded": 2, "failed": 1, "error": null,
            "errors": [{"row": 2, "code": "invalid_argument", "message": "url is not a URL"}]});
        let t = job_fields(&job);
        assert!(t.contains("progress     3 of 3\n"), "{t}");
        assert!(
            t.ends_with(
                "ROW  CODE              MESSAGE\n2    invalid_argument  url is not a URL\n"
            ),
            "{t}"
        );
        assert!(!job_fields(&json!({"id": 1})).contains("ROW"));

        let s = json!({"code": "x", "from": "2027-01-01", "to": "2027-01-02", "total_clicks": 5,
            "days": [{"day": "2027-01-01", "clicks": 5, "unique_visitors": 2}],
            "countries": [{"value": "DE", "clicks": 5}], "devices": [], "referrers": []});
        let t = stats_text(&s);
        assert!(
            t.starts_with("5 clicks on x from 2027-01-01 to 2027-01-02\n\nDAY"),
            "{t}"
        );
        assert!(t.contains("COUNTRY  CLICKS\nDE       5\n"), "{t}");
        assert!(!t.contains("DEVICE"));
        assert_eq!(stats_text(&json!({})), "- clicks on - from - to -\n");
    }
}
