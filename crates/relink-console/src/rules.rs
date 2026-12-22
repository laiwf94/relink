//! The rules editor: a link's targeting rules in order, each described in
//! words, with buttons that move and remove them; a form that adds a rule
//! from the common conditions without writing JSON; and the whole list as
//! JSON for conditions the form does not cover (nested `any`, `not`
//! inside `all`). Every change sends the whole new list, with the version
//! it was made from, through the same checks as the API.

use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use relink_core::classify::{Browser, Device, Os};
use relink_core::rules_v2::{Condition, MAX_RULES, QueryMatch, Rule, TimeWindow};
use serde::Deserialize;

use crate::links::{Link, LinkKey, parse_expiry};
use crate::{
    Backend, BackendError, Chrome, Console, Session, can_edit, page, see_other, signed_in,
};

/// Days of the week as rules write them, Monday first.
pub const DAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

/// The add-a-rule form, as entered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddRule {
    pub url: String,
    /// `any` to need one condition; anything else needs all of them.
    pub combine: String,
    /// Sends visitors to `url` when the conditions do not hold instead.
    pub negate: bool,
    pub countries: String,
    pub regions: String,
    pub languages: String,
    pub referrers: String,
    pub devices: Vec<String>,
    pub oses: Vec<String>,
    pub browsers: Vec<String>,
    pub query_name: String,
    pub query_values: String,
    pub days: Vec<String>,
    pub hours_from: String,
    pub hours_to: String,
    pub utc_offset: String,
    pub after: String,
    pub before: String,
}

/// The words of a list field: split on commas and white space.
fn words(s: &str) -> Vec<String> {
    s.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}

impl AddRule {
    /// The form from its fields; repeated checkbox names give lists.
    pub fn from_pairs(pairs: &[(String, String)]) -> AddRule {
        let one = |name: &str| {
            pairs
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        let all = |name: &str| {
            pairs
                .iter()
                .filter(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
                .collect()
        };
        AddRule {
            url: one("url"),
            combine: one("combine"),
            negate: !one("negate").is_empty(),
            countries: one("countries"),
            regions: one("regions"),
            languages: one("languages"),
            referrers: one("referrers"),
            devices: all("device"),
            oses: all("os"),
            browsers: all("browser"),
            query_name: one("query_name"),
            query_values: one("query_values"),
            days: all("day"),
            hours_from: one("hours_from"),
            hours_to: one("hours_to"),
            utc_offset: one("utc_offset"),
            after: one("after"),
            before: one("before"),
        }
    }

    /// The rule the form describes. Only the form's own shape is checked
    /// here (a URL and at least one condition, hours given in pairs,
    /// numbers that are numbers); the origin checks the values.
    pub fn rule(&self) -> Result<Rule, String> {
        let url = self.url.trim();
        if url.is_empty() {
            return Err("Give the URL the rule sends visitors to.".into());
        }
        let mut leaves = Vec::new();
        let upper = |s: &str| {
            words(s)
                .into_iter()
                .map(|w| w.to_ascii_uppercase())
                .collect()
        };
        let lower = |s: &str| {
            words(s)
                .into_iter()
                .map(|w| w.to_ascii_lowercase())
                .collect()
        };
        if !self.countries.trim().is_empty() {
            leaves.push(Condition::Country(upper(&self.countries)));
        }
        if !self.regions.trim().is_empty() {
            leaves.push(Condition::Region(upper(&self.regions)));
        }
        if !self.devices.is_empty() {
            leaves.push(Condition::Device(self.devices.clone()));
        }
        if !self.oses.is_empty() {
            leaves.push(Condition::Os(self.oses.clone()));
        }
        if !self.browsers.is_empty() {
            leaves.push(Condition::Browser(self.browsers.clone()));
        }
        if !self.languages.trim().is_empty() {
            leaves.push(Condition::Language(words(&self.languages)));
        }
        if !self.referrers.trim().is_empty() {
            leaves.push(Condition::Referrer(lower(&self.referrers)));
        }
        let name = self.query_name.trim();
        let values = words(&self.query_values);
        if !name.is_empty() {
            leaves.push(Condition::Query(QueryMatch {
                name: name.to_owned(),
                values: (!values.is_empty()).then_some(values),
            }));
        } else if !values.is_empty() {
            return Err("Query parameter: give its name as well as its values.".into());
        }
        if let Some(t) = self.time()? {
            leaves.push(Condition::Time(t));
        }
        let condition = match leaves.len() {
            0 => return Err("Give at least one condition for the rule.".into()),
            1 => leaves.pop().expect("one leaf"),
            _ if self.combine == "any" => Condition::Any(leaves),
            _ => Condition::All(leaves),
        };
        let condition = if self.negate {
            Condition::Not(Box::new(condition))
        } else {
            condition
        };
        Ok(Rule {
            condition,
            url: url.to_owned(),
        })
    }

    fn time(&self) -> Result<Option<TimeWindow>, String> {
        let from = self.hours_from.trim();
        let to = self.hours_to.trim();
        let hours = match (from.is_empty(), to.is_empty()) {
            (true, true) => None,
            (false, false) => Some([from.to_owned(), to.to_owned()]),
            _ => return Err("Hours: give both the start and the end.".into()),
        };
        let instant = |field: &str, raw: &str| {
            parse_expiry(raw)
                .map_err(|_| format!("{field}: give a date and time, such as 2027-01-31T12:00"))?
                .map(|s| {
                    chrono::DateTime::parse_from_rfc3339(&s)
                        .map(|t| t.to_utc())
                        .map_err(|_| format!("{field}: that date does not exist"))
                })
                .transpose()
        };
        let after = instant("From", &self.after)?;
        let before = instant("Until", &self.before)?;
        let days = (!self.days.is_empty()).then(|| self.days.clone());
        if hours.is_none() && days.is_none() && after.is_none() && before.is_none() {
            return Ok(None);
        }
        let utc_offset_minutes = match self.utc_offset.trim() {
            "" => 0,
            s => s.parse().map_err(|_| {
                "Time zone: give the offset from UTC in minutes, such as 60 or -300".to_owned()
            })?,
        };
        Ok(Some(TimeWindow {
            after,
            before,
            days,
            hours,
            utc_offset_minutes,
        }))
    }

    pub fn has_device(&self, v: &str) -> bool {
        self.devices.iter().any(|d| d == v)
    }

    pub fn has_os(&self, v: &str) -> bool {
        self.oses.iter().any(|d| d == v)
    }

    pub fn has_browser(&self, v: &str) -> bool {
        self.browsers.iter().any(|d| d == v)
    }

    pub fn has_day(&self, v: &str) -> bool {
        self.days.iter().any(|d| d == v)
    }
}

/// A condition in words, for the list of rules: `country is US or CA and
/// device is mobile`.
pub fn describe(c: &Condition) -> String {
    fn list(v: &[String]) -> String {
        match v {
            [] => "nothing".into(),
            [one] => one.clone(),
            [rest @ .., last] => format!("{} or {last}", rest.join(", ")),
        }
    }
    fn nested(c: &Condition) -> String {
        match c {
            Condition::All(v) | Condition::Any(v) if v.len() > 1 => format!("({})", describe(c)),
            _ => describe(c),
        }
    }
    let join = |v: &[Condition], word: &str| {
        v.iter()
            .map(nested)
            .collect::<Vec<_>>()
            .join(&format!(" {word} "))
    };
    match c {
        Condition::All(v) if v.is_empty() => "always".into(),
        Condition::Any(v) if v.is_empty() => "never".into(),
        Condition::All(v) => join(v, "and"),
        Condition::Any(v) => join(v, "or"),
        Condition::Not(inner) => format!(
            "not {}",
            match **inner {
                Condition::All(_) | Condition::Any(_) | Condition::Not(_) => {
                    format!("({})", describe(inner))
                }
                _ => describe(inner),
            }
        ),
        Condition::Country(v) => format!("country is {}", list(v)),
        Condition::Region(v) => format!("region is {}", list(v)),
        Condition::Device(v) => format!("device is {}", list(v)),
        Condition::Os(v) => format!("operating system is {}", list(v)),
        Condition::Browser(v) => format!("browser is {}", list(v)),
        Condition::Language(v) => format!("language is {}", list(v)),
        Condition::Referrer(v) => format!("referrer is {} or a subdomain", list(v)),
        Condition::Query(q) => match &q.values {
            None => format!("query parameter {} is present", q.name),
            Some(v) => format!("query parameter {} is {}", q.name, list(v)),
        },
        Condition::Time(t) => {
            let mut parts = Vec::new();
            if let Some(a) = t.after {
                parts.push(format!("from {}", a.format("%Y-%m-%d %H:%M UTC")));
            }
            if let Some(b) = t.before {
                parts.push(format!("until {}", b.format("%Y-%m-%d %H:%M UTC")));
            }
            if let Some(d) = &t.days {
                parts.push(format!("on {}", list(d)));
            }
            if let Some([from, to]) = &t.hours {
                parts.push(format!("between {from} and {to}"));
            }
            let mut s = format!("time is {}", parts.join(", "));
            if (t.days.is_some() || t.hours.is_some()) && t.utc_offset_minutes != 0 {
                let m = t.utc_offset_minutes;
                let sign = if m < 0 { '-' } else { '+' };
                s.push_str(&format!(
                    " (UTC{sign}{:02}:{:02})",
                    m.abs() / 60,
                    m.abs() % 60
                ));
            }
            s
        }
    }
}

/// What a post to the rules editor asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleChange {
    Add(Rule),
    Remove(usize),
    /// Swaps the rule with the one before it.
    Up(usize),
    /// Swaps the rule with the one after it.
    Down(usize),
    /// The whole list, as JSON.
    Replace(Vec<Rule>),
}

impl RuleChange {
    /// The list after this change to `rules`, or why it cannot be made.
    pub fn apply(self, rules: &[Rule]) -> Result<Vec<Rule>, String> {
        let gone = || "That rule is no longer there; reload the page.".to_owned();
        let mut out = rules.to_vec();
        match self {
            RuleChange::Add(r) => {
                if out.len() >= MAX_RULES {
                    return Err(format!("A link has at most {MAX_RULES} rules."));
                }
                out.push(r);
            }
            RuleChange::Remove(i) => {
                if i >= out.len() {
                    return Err(gone());
                }
                out.remove(i);
            }
            RuleChange::Up(i) => {
                if i == 0 || i >= out.len() {
                    return Err(gone());
                }
                out.swap(i - 1, i);
            }
            RuleChange::Down(i) => {
                if i + 1 >= out.len() {
                    return Err(gone());
                }
                out.swap(i, i + 1);
            }
            RuleChange::Replace(list) => out = list,
        }
        Ok(out)
    }
}

/// The whole list as JSON, as the editor's text area shows it.
pub fn rules_json(rules: &[Rule]) -> String {
    serde_json::to_string_pretty(rules).unwrap_or_else(|_| "[]".into())
}

/// The list from the text area: empty for no rules.
pub fn parse_rules_json(text: &str) -> Result<Vec<Rule>, String> {
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(text).map_err(|e| format!("Rules as JSON: {e}"))
}

// ---- Page ---------------------------------------------------------------

#[derive(Template)]
#[template(path = "rules.html")]
struct RulesPage<'a> {
    chrome: Option<Chrome>,
    title: &'a str,
    csrf: String,
    editable: bool,
    link: &'a Link,
    /// Each rule's condition in words, and its URL.
    described: Vec<(String, String)>,
    add: AddRule,
    json: String,
    devices: Vec<&'static str>,
    oses: Vec<&'static str>,
    browsers: Vec<&'static str>,
    days: [&'static str; 7],
    notice: Option<&'a str>,
    error: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct KeyParams {
    domain: Option<String>,
    done: Option<String>,
}

impl KeyParams {
    fn key(&self, code: String) -> LinkKey {
        LinkKey {
            code,
            domain: self
                .domain
                .as_deref()
                .map(str::trim)
                .filter(|d| !d.is_empty())
                .map(str::to_owned),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn rules_page<C>(
    s: &Session<C>,
    editable: bool,
    status: StatusCode,
    link: &Link,
    add: AddRule,
    json: Option<String>,
    notice: Option<&str>,
    error: Option<String>,
) -> Response {
    page(
        status,
        &RulesPage {
            chrome: Some(s.chrome("links")),
            title: &format!("Rules for {}", link.code),
            csrf: s.person.csrf_token.clone(),
            editable,
            described: link
                .rules
                .iter()
                .map(|r| (describe(&r.condition), r.url.clone()))
                .collect(),
            json: json.unwrap_or_else(|| rules_json(&link.rules)),
            link,
            add,
            devices: Device::ALL
                .iter()
                .map(|d| d.as_str())
                .filter(|d| *d != "other")
                .collect(),
            oses: Os::ALL
                .iter()
                .map(|d| d.as_str())
                .filter(|d| *d != "other")
                .collect(),
            browsers: Browser::ALL
                .iter()
                .map(|d| d.as_str())
                .filter(|d| *d != "other")
                .collect(),
            days: DAYS,
            notice,
            error,
        },
    )
}

/// `GET /console/links/{code}/rules`: the editor.
pub(crate) async fn show<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Path(code): Path<String>,
    Query(p): Query<KeyParams>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let ws = match s.in_workspace() {
        Ok(w) => w.clone(),
        Err(resp) => return *resp,
    };
    let link = match c.backend.link(&parts, &s.caller, ws.id, &p.key(code)).await {
        Ok(l) => l,
        Err(e) => return s.failed(e),
    };
    let notice = p.done.is_some().then_some("Rules saved.");
    rules_page(
        &s,
        can_edit(&ws.role),
        StatusCode::OK,
        &link,
        AddRule::default(),
        None,
        notice,
        None,
    )
}

fn field<'a>(pairs: &'a [(String, String)], name: &str) -> &'a str {
    pairs
        .iter()
        .find(|(k, _)| k == name)
        .map_or("", |(_, v)| v.as_str())
}

/// `POST /console/links/{code}/rules`: one change to the list (`action`
/// is `add`, `remove`, `up`, `down` or `replace`), made from `version`.
pub(crate) async fn save<B: Backend>(
    State(c): State<Arc<Console<B>>>,
    parts: Parts,
    Path(code): Path<String>,
    Query(p): Query<KeyParams>,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Response {
    let s = match signed_in(&c, &parts).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Some(resp) = s.refuse_csrf(field(&pairs, crate::CSRF_FIELD)) {
        return resp;
    }
    let ws = match s.in_workspace() {
        Ok(w) => w.clone(),
        Err(resp) => return *resp,
    };
    let key = p.key(code);
    let link = match c.backend.link(&parts, &s.caller, ws.id, &key).await {
        Ok(l) => l,
        Err(e) => return s.failed(e),
    };
    let add = AddRule::from_pairs(&pairs);
    let json = field(&pairs, "json").to_owned();
    let index = || {
        field(&pairs, "index")
            .parse::<usize>()
            .map_err(|_| "The form names no rule; reload the page.".to_owned())
    };
    let change = match field(&pairs, "action") {
        "add" => add.rule().map(RuleChange::Add),
        "remove" => index().map(RuleChange::Remove),
        "up" => index().map(RuleChange::Up),
        "down" => index().map(RuleChange::Down),
        "replace" => parse_rules_json(&json).map(RuleChange::Replace),
        _ => Err("The form asks for nothing; reload the page.".to_owned()),
    };
    let version = field(&pairs, "version").parse::<i32>();
    let outcome = match (change.and_then(|ch| ch.apply(&link.rules)), version) {
        (Ok(rules), Ok(version)) => {
            c.backend
                .set_rules(&parts, &s.caller, ws.id, &key, &rules, version)
                .await
        }
        (Err(message), _) => Err(BackendError::Rejected {
            status: 400,
            message,
        }),
        (_, Err(_)) => Err(BackendError::Rejected {
            status: 400,
            message: "The form has no version; reload the page and try again.".into(),
        }),
    };
    match outcome {
        Ok(saved) => {
            let href = saved.rules_href();
            let sep = if href.contains('?') { '&' } else { '?' };
            see_other(&format!("{href}{sep}done=saved"), HeaderMap::new())
        }
        Err(BackendError::Rejected { status, message }) => {
            // Shown with the list as it is now, and what was typed kept.
            let is_replace = field(&pairs, "action") == "replace";
            rules_page(
                &s,
                can_edit(&ws.role),
                StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
                &link,
                add,
                is_replace.then_some(json),
                None,
                Some(message),
            )
        }
        Err(e) => s.failed(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn one_condition_is_the_rule_itself() {
        let add = AddRule::from_pairs(&pairs(&[
            ("url", " https://example.com/us "),
            ("countries", "us, ca  gb"),
        ]));
        assert_eq!(
            add.rule().unwrap(),
            Rule {
                condition: Condition::Country(vec!["US".into(), "CA".into(), "GB".into()]),
                url: "https://example.com/us".into(),
            }
        );
    }

    #[test]
    fn several_conditions_combine_and_negate() {
        let form = pairs(&[
            ("url", "https://example.com/x"),
            ("combine", "any"),
            ("negate", "on"),
            ("regions", "us-ca"),
            ("languages", "de en-GB"),
            ("referrers", "News.Example.com"),
            ("device", "mobile"),
            ("device", "tablet"),
            ("os", "ios"),
            ("browser", "safari"),
            ("query_name", "utm_source"),
            ("query_values", "mail,ads"),
            ("day", "sat"),
            ("day", "sun"),
            ("hours_from", "09:00"),
            ("hours_to", "17:00"),
            ("utc_offset", "-300"),
            ("after", "2027-01-01T00:00"),
            ("before", "2027-02-01T00:00"),
        ]);
        let add = AddRule::from_pairs(&form);
        assert!(add.has_device("tablet") && !add.has_device("desktop"));
        assert!(add.has_os("ios") && add.has_browser("safari") && add.has_day("sun"));
        let rule = add.rule().unwrap();
        let Condition::Not(inner) = &rule.condition else {
            panic!("{:?}", rule.condition)
        };
        let Condition::Any(leaves) = &**inner else {
            panic!("{inner:?}")
        };
        assert_eq!(leaves.len(), 8);
        assert_eq!(leaves[0], Condition::Region(vec!["US-CA".into()]));
        assert_eq!(
            leaves[4],
            Condition::Language(vec!["de".into(), "en-GB".into()])
        );
        assert_eq!(
            leaves[5],
            Condition::Referrer(vec!["news.example.com".into()])
        );
        assert_eq!(
            leaves[6],
            Condition::Query(QueryMatch {
                name: "utm_source".into(),
                values: Some(vec!["mail".into(), "ads".into()]),
            })
        );
        let Condition::Time(t) = &leaves[7] else {
            panic!("{:?}", leaves[7])
        };
        assert_eq!(t.utc_offset_minutes, -300);
        assert_eq!(t.hours, Some(["09:00".into(), "17:00".into()]));
        assert_eq!(t.after.unwrap().to_rfc3339(), "2027-01-01T00:00:00+00:00");
        // The same rule reads back as JSON the API accepts.
        let json = rules_json(std::slice::from_ref(&rule));
        assert_eq!(parse_rules_json(&json).unwrap(), vec![rule]);

        let all = AddRule {
            combine: "all".into(),
            negate: false,
            ..add
        };
        assert!(matches!(all.rule().unwrap().condition, Condition::All(_)));
    }

    #[test]
    fn the_form_needs_a_url_a_condition_and_whole_fields() {
        let base = AddRule {
            url: "https://example.com/".into(),
            ..AddRule::default()
        };
        let err = |a: AddRule| a.rule().unwrap_err();
        assert!(err(AddRule::default()).contains("URL"));
        assert!(err(base.clone()).contains("at least one condition"));
        assert!(
            err(AddRule {
                query_values: "a".into(),
                ..base.clone()
            })
            .contains("name")
        );
        assert!(
            err(AddRule {
                hours_from: "09:00".into(),
                ..base.clone()
            })
            .contains("both")
        );
        assert!(
            err(AddRule {
                days: vec!["mon".into()],
                utc_offset: "east".into(),
                ..base.clone()
            })
            .contains("Time zone")
        );
        assert!(
            err(AddRule {
                after: "soon".into(),
                ..base.clone()
            })
            .contains("From")
        );
        assert!(
            err(AddRule {
                before: "2027-02-30T00:00".into(),
                ..base.clone()
            })
            .contains("Until")
        );
        // A query parameter that only has to be present.
        let present = AddRule {
            query_name: "ref".into(),
            ..base
        }
        .rule()
        .unwrap();
        assert_eq!(
            describe(&present.condition),
            "query parameter ref is present"
        );
    }

    #[test]
    fn conditions_in_words() {
        let c: Condition = serde_json::from_str(
            r#"{"all": [{"country": ["US", "CA", "MX"]},
                        {"any": [{"os": ["ios"]}, {"not": {"device": ["tablet"]}}]},
                        {"not": {"any": [{"language": ["de"]}, {"browser": ["edge"]}]}},
                        {"referrer": ["news.example"]},
                        {"region": ["US-CA"]},
                        {"query": {"name": "src", "values": ["a"]}},
                        {"time": {"days": ["sat", "sun"], "hours": ["22:00", "06:00"],
                                  "utc_offset_minutes": 330}},
                        {"time": {"after": "2027-01-01T00:00:00Z", "before": "2027-02-01T00:00:00Z"}},
                        {"time": {"days": ["mon"], "utc_offset_minutes": -90}}]}"#,
        )
        .unwrap();
        assert_eq!(
            describe(&c),
            "country is US, CA or MX and (operating system is ios or not device is tablet) \
             and not (language is de or browser is edge) and referrer is news.example or a \
             subdomain and region is US-CA and query parameter src is a and time is on sat \
             or sun, between 22:00 and 06:00 (UTC+05:30) and time is from 2027-01-01 00:00 \
             UTC, until 2027-02-01 00:00 UTC and time is on mon (UTC-01:30)"
        );
        assert_eq!(describe(&Condition::All(vec![])), "always");
        assert_eq!(describe(&Condition::Any(vec![])), "never");
        assert_eq!(describe(&Condition::Country(vec![])), "country is nothing");
        let one = Condition::All(vec![Condition::Device(vec!["mobile".into()])]);
        assert_eq!(describe(&Condition::Any(vec![one])), "device is mobile");
    }

    fn rule(url: &str) -> Rule {
        Rule {
            condition: Condition::Country(vec!["US".into()]),
            url: url.into(),
        }
    }

    #[test]
    fn changes_to_the_list() {
        let list = vec![rule("a"), rule("b"), rule("c")];
        let urls = |v: Vec<Rule>| v.into_iter().map(|r| r.url).collect::<Vec<_>>();
        assert_eq!(
            urls(RuleChange::Add(rule("d")).apply(&list).unwrap()),
            ["a", "b", "c", "d"]
        );
        assert_eq!(
            urls(RuleChange::Remove(1).apply(&list).unwrap()),
            ["a", "c"]
        );
        assert_eq!(
            urls(RuleChange::Up(2).apply(&list).unwrap()),
            ["a", "c", "b"]
        );
        assert_eq!(
            urls(RuleChange::Down(0).apply(&list).unwrap()),
            ["b", "a", "c"]
        );
        assert_eq!(
            urls(RuleChange::Replace(vec![rule("z")]).apply(&list).unwrap()),
            ["z"]
        );
        for bad in [
            RuleChange::Remove(3),
            RuleChange::Up(0),
            RuleChange::Up(3),
            RuleChange::Down(2),
        ] {
            assert!(bad.apply(&list).unwrap_err().contains("reload"));
        }
        let full = vec![rule("x"); MAX_RULES];
        assert!(
            RuleChange::Add(rule("y"))
                .apply(&full)
                .unwrap_err()
                .contains("at most")
        );
    }

    #[test]
    fn rules_as_json() {
        assert_eq!(parse_rules_json("  \n").unwrap(), Vec::<Rule>::new());
        assert!(
            parse_rules_json("[{\"if\": {\"planet\": [\"mars\"]}, \"url\": \"x\"}]")
                .unwrap_err()
                .starts_with("Rules as JSON:")
        );
        let list = vec![rule("https://example.com/")];
        assert_eq!(parse_rules_json(&rules_json(&list)).unwrap(), list);
    }
}
