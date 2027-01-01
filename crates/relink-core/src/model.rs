//! The link as the redirect path sees it. The server caches it, and the
//! same JSON is what gets published to the edge, so field names here are a
//! wire format: add fields with defaults, never rename.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::bandit::Bandit;
use crate::deeplink::AppTargets;
use crate::gate::Protection;
use crate::rules_v2::RuleSet;

/// One place a link can send visitors, with its share of an A/B split.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub url: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
}

fn default_weight() -> u32 {
    1
}

/// Whether a country list is an allow list or a deny list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GeoMode {
    Allow,
    Deny,
}

impl GeoMode {
    pub fn as_str(self) -> &'static str {
        match self {
            GeoMode::Allow => "allow",
            GeoMode::Deny => "deny",
        }
    }

    pub fn parse(s: &str) -> Option<GeoMode> {
        match s {
            "allow" => Some(GeoMode::Allow),
            "deny" => Some(GeoMode::Deny),
            _ => None,
        }
    }
}

/// A country rule, with countries as uppercase two-letter codes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "GeoWire", into = "GeoWire")]
pub struct GeoRule {
    pub mode: GeoMode,
    pub countries: Vec<[u8; 2]>,
}

#[derive(Serialize, Deserialize)]
struct GeoWire {
    mode: GeoMode,
    countries: Vec<String>,
}

impl TryFrom<GeoWire> for GeoRule {
    type Error = String;
    fn try_from(w: GeoWire) -> Result<GeoRule, String> {
        let countries = w
            .countries
            .iter()
            .map(|c| <[u8; 2]>::try_from(c.as_bytes()).map_err(|_| format!("bad country {c:?}")))
            .collect::<Result<_, _>>()?;
        Ok(GeoRule {
            mode: w.mode,
            countries,
        })
    }
}

impl From<GeoRule> for GeoWire {
    fn from(g: GeoRule) -> GeoWire {
        GeoWire {
            mode: g.mode,
            countries: g.country_strings(),
        }
    }
}

impl GeoRule {
    /// Whether a visitor from `country` (None when unknown) may follow the link.
    pub fn permits(&self, country: Option<[u8; 2]>) -> bool {
        let listed = country.is_some_and(|c| self.countries.contains(&c));
        match self.mode {
            GeoMode::Allow => listed,
            GeoMode::Deny => !listed,
        }
    }

    pub fn country_strings(&self) -> Vec<String> {
        self.countries
            .iter()
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect()
    }
}

/// Everything needed to answer `GET /{code}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    pub id: i64,
    pub code: String,
    pub destinations: Vec<Destination>,
    /// Bumped whenever `destinations` change; part of the A/B cookie MAC.
    pub destinations_version: i32,
    pub redirect_status: u16,
    #[serde(default, deserialize_with = "rfc3339")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub max_clicks: Option<i64>,
    #[serde(default)]
    pub geo: Option<GeoRule>,
    #[serde(default)]
    pub fallback_url: Option<String>,
    pub enabled: bool,
    #[serde(default)]
    pub health_check: bool,
    /// Per destination: true once health checks failed often enough.
    #[serde(default)]
    pub unhealthy: Vec<bool>,
    /// Targeting rules ([`crate::rules_v2`]), as validated by the API, with
    /// destinations normalised, and compiled when the link is read. On the
    /// wire they are the compiled decision list
    /// ([`crate::rules_v2::program`]), omitted when empty, so the edge never
    /// compiles. Records published before rules were evaluated carry the
    /// written list here instead; it does not parse as a decision list, so
    /// the edge sends such a link to the origin until it is next published.
    #[serde(
        default,
        skip_serializing_if = "RuleSet::is_empty",
        with = "crate::rules_v2::program"
    )]
    pub rules: RuleSet,
    /// Where phones go instead of the destinations ([`crate::deeplink`]),
    /// compiled from the link's written app targets when it was read: the
    /// App Store for iOS, an `intent:` URL for Android. Omitted when empty.
    #[serde(default, skip_serializing_if = "AppTargets::is_empty")]
    pub app: AppTargets,
    /// A password or consent page in front of the redirect
    /// ([`crate::gate`]). Serialised without the password hash: the edge is
    /// sent [`Protection::published`], which carries the tag grants are
    /// signed over instead, so it can show the page and check a grant but
    /// never a password. Omitted when there is none.
    #[serde(default, skip_serializing_if = "Protection::is_empty")]
    pub protection: Protection,
    /// Days after a click that a conversion is attributed to it, when the
    /// link tracks conversions ([`crate::conversion`]): every redirect
    /// then carries a click id. Omitted when off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversion_window_days: Option<u16>,
    /// Set while an operator has taken the link down after an abuse report
    /// (the server's `src/abuse.rs`): every visit gets the warning page
    /// instead of a redirect, whatever else the link says. Omitted when
    /// the link is live. The edge is sent a [`Link::tombstone`], not the
    /// link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub takedown: Option<Takedown>,
    /// Until when the link's workspace is on probation (the server's
    /// `src/velocity.rs`), in milliseconds since the epoch: before then every
    /// redirect is answered with a page that names where it goes and asks
    /// the visitor to continue ([`crate::gate::probation_page`]) instead.
    /// Fixed when the link is created, so it ends by itself; omitted when
    /// the link was created outside probation or the operator lifted it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probation_until_ms: Option<i64>,
    /// Set when the link optimises its split for conversions
    /// ([`crate::bandit`]): the counts behind each destination's posterior,
    /// in the destinations' order, as the origin last published them. New
    /// visitors are then assigned by Thompson sampling instead of by the
    /// destinations' weights. Ignored unless there is one arm per
    /// destination. Omitted when the split is fixed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandit: Option<Bandit>,
}

/// What an abuse report says is wrong with a link, and why a link was
/// taken down. A wire format, like the rest of the link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AbuseCategory {
    /// A page made to look like one the visitor trusts, to take a password
    /// or payment details.
    Phishing,
    /// Malicious software, or a page that tries to install it.
    Malware,
    /// Unsolicited bulk messages.
    Spam,
    /// Anything else against the operator's rules.
    Other,
}

impl AbuseCategory {
    pub const ALL: [AbuseCategory; 4] = [
        AbuseCategory::Phishing,
        AbuseCategory::Malware,
        AbuseCategory::Spam,
        AbuseCategory::Other,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            AbuseCategory::Phishing => "phishing",
            AbuseCategory::Malware => "malware",
            AbuseCategory::Spam => "spam",
            AbuseCategory::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Option<AbuseCategory> {
        AbuseCategory::ALL.into_iter().find(|c| c.as_str() == s)
    }
}

/// A link taken down by an operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Takedown {
    pub reason: AbuseCategory,
}

/// Reads an optional RFC 3339 time, as chrono writes it, with chrono's
/// strict RFC 3339 parser. Its `FromStr` would also accept the looser
/// forms, through a general format parser that costs the Worker bundle
/// about 2 KB gzipped; every record is written by chrono, so the strict
/// parser reads them all.
fn rfc3339<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<DateTime<Utc>>, D::Error> {
    match Option::<String>::deserialize(d)? {
        None => Ok(None),
        Some(s) => DateTime::parse_from_rfc3339(&s)
            .map(|t| Some(t.with_timezone(&Utc)))
            .map_err(serde::de::Error::custom),
    }
}

impl Link {
    /// Whether destination `i` should receive traffic.
    pub fn is_healthy(&self, i: usize) -> bool {
        !self.health_check || !self.unhealthy.get(i).copied().unwrap_or(false)
    }

    /// Whether visitors must pass a password or consent page first.
    pub fn is_protected(&self) -> bool {
        !self.protection.is_none()
    }

    /// What the edge is sent for a link that is taken down: its ID, code
    /// and takedown, with no destinations, rules, fallback or app targets,
    /// and disabled. The new edge answers it with the warning page; an
    /// edge deployed before takedowns existed reads a disabled link with
    /// nowhere to go and answers 404. Neither can redirect, and the
    /// destination the link was taken down for never leaves the origin.
    pub fn tombstone(&self) -> Link {
        Link {
            id: self.id,
            code: self.code.clone(),
            destinations: Vec::new(),
            destinations_version: self.destinations_version,
            redirect_status: self.redirect_status,
            expires_at: None,
            max_clicks: None,
            geo: None,
            fallback_url: None,
            enabled: false,
            health_check: false,
            unhealthy: Vec::new(),
            rules: RuleSet::default(),
            app: AppTargets::default(),
            protection: Protection::default(),
            conversion_window_days: None,
            takedown: self.takedown,
            bandit: None,
            probation_until_ms: None,
        }
    }

    /// Whether a redirect at `now_ms` gets the probation page instead.
    pub fn on_probation(&self, now_ms: i64) -> bool {
        self.probation_until_ms.is_some_and(|until| now_ms < until)
    }

    pub fn weights(&self) -> Vec<u32> {
        self.destinations.iter().map(|d| d.weight).collect()
    }

    /// Every web URL the link can send a visitor to: its destinations, its
    /// targeting rules' URLs and its fallback, in that order, each once.
    /// App targets are not included: they are deep links into an app, not
    /// pages a redirect chain continues through.
    pub fn web_urls(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::with_capacity(self.destinations.len() + 1);
        let all = self
            .destinations
            .iter()
            .map(|d| d.url.as_str())
            .chain(self.rules.rules().iter().map(|r| r.url.as_str()))
            .chain(self.fallback_url.as_deref());
        for url in all {
            if !out.contains(&url) {
                out.push(url);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probation_ends_at_its_instant_and_is_omitted_when_unset() {
        let json = r#"{"id":1,"code":"new","destinations":[{"url":"https://x.example.com/","weight":1}],
                "destinations_version":1,"redirect_status":302,"enabled":true,
                "probation_until_ms":5000}"#;
        let mut link: Link = serde_json::from_str(json).unwrap();
        assert_eq!(link.probation_until_ms, Some(5000));
        assert!(link.on_probation(0) && link.on_probation(4999));
        assert!(!link.on_probation(5000) && !link.on_probation(i64::MAX));
        assert!(
            serde_json::to_string(&link)
                .unwrap()
                .contains("\"probation_until_ms\":5000")
        );
        // A tombstone carries no probation: it never redirects anyway.
        assert_eq!(link.tombstone().probation_until_ms, None);
        link.probation_until_ms = None;
        assert!(!link.on_probation(0));
        assert!(!serde_json::to_string(&link).unwrap().contains("probation"));
    }

    #[test]
    fn abuse_categories_and_tombstones() {
        for c in AbuseCategory::ALL {
            assert_eq!(AbuseCategory::parse(c.as_str()), Some(c));
            let json = serde_json::to_string(&c).unwrap();
            assert_eq!(json, format!("\"{}\"", c.as_str()));
        }
        assert_eq!(AbuseCategory::parse("Phishing"), None);
        let link: Link = serde_json::from_str(
            r#"{"id":4,"code":"lure","destinations":[{"url":"https://x.example.com/","weight":3}],
                "destinations_version":7,"redirect_status":301,"enabled":true,
                "max_clicks":9,"fallback_url":"https://y.example.com/",
                "protection":{"password":true,"consent":"ok"},"conversion_window_days":3,
                "takedown":{"reason":"phishing"}}"#,
        )
        .unwrap();
        let tomb = link.tombstone();
        assert_eq!((tomb.id, tomb.code.as_str()), (4, "lure"));
        assert_eq!((tomb.destinations_version, tomb.redirect_status), (7, 301));
        assert_eq!(tomb.takedown, link.takedown);
        assert!(!tomb.enabled && tomb.destinations.is_empty() && tomb.web_urls().is_empty());
        assert!(tomb.max_clicks.is_none() && !tomb.is_protected());
        assert!(tomb.conversion_window_days.is_none());
        let json = serde_json::to_string(&tomb).unwrap();
        assert!(!json.contains("example.com"), "{json}");
        assert_eq!(serde_json::from_str::<Link>(&json).unwrap(), tomb);
        // A live link's JSON has no takedown field at all.
        let mut live = link.clone();
        live.takedown = None;
        assert!(!serde_json::to_string(&live).unwrap().contains("takedown"));
    }

    #[test]
    fn geo_rules() {
        let allow = GeoRule {
            mode: GeoMode::Allow,
            countries: vec![*b"US", *b"DE"],
        };
        assert!(allow.permits(Some(*b"US")));
        assert!(!allow.permits(Some(*b"FR")));
        assert!(!allow.permits(None));
        let deny = GeoRule {
            mode: GeoMode::Deny,
            countries: vec![*b"US"],
        };
        assert!(!deny.permits(Some(*b"US")));
        assert!(deny.permits(Some(*b"FR")));
        assert!(deny.permits(None));
        assert_eq!(allow.country_strings(), vec!["US", "DE"]);
        assert_eq!(GeoMode::parse("allow"), Some(GeoMode::Allow));
        assert_eq!(GeoMode::parse("deny"), Some(GeoMode::Deny));
        assert_eq!(GeoMode::parse("x"), None);
        assert_eq!(GeoMode::Deny.as_str(), "deny");
    }

    #[test]
    fn web_urls_lists_every_page_a_visitor_can_reach_once() {
        let json = r#"{"id":7,"code":"abc","destinations":[
            {"url":"https://a.example.com/","weight":1},
            {"url":"https://b.example.com/","weight":1},
            {"url":"https://a.example.com/","weight":1}],
            "destinations_version":1,"redirect_status":302,"enabled":true,
            "fallback_url":"https://fallback.example.com/"}"#;
        let mut link: Link = serde_json::from_str(json).unwrap();
        let rules: Vec<crate::rules_v2::Rule> = serde_json::from_str(
            r#"[{"if":{"country":["US"]},"url":"https://us.example.com/"},
                {"if":{"country":["DE"]},"url":"https://b.example.com/"}]"#,
        )
        .unwrap();
        link.rules = RuleSet::new(rules).unwrap();
        assert_eq!(
            link.web_urls(),
            [
                "https://a.example.com/",
                "https://b.example.com/",
                "https://us.example.com/",
                "https://fallback.example.com/",
            ]
        );
    }

    #[test]
    fn destination_weight_defaults_to_one() {
        let d: Destination = serde_json::from_str(r#"{"url":"https://a.example.com/"}"#).unwrap();
        assert_eq!(d.weight, 1);
        assert!(serde_json::from_str::<Destination>(r#"{"url":"x","extra":1}"#).is_err());
    }

    #[test]
    fn link_json_round_trips_and_tolerates_missing_options() {
        let json = r#"{"id":7,"code":"abc","destinations":[{"url":"https://example.com/","weight":2}],
            "destinations_version":3,"redirect_status":301,"enabled":true,
            "geo":{"mode":"deny","countries":["DE"]}}"#;
        let link: Link = serde_json::from_str(json).unwrap();
        assert_eq!(link.geo.as_ref().unwrap().countries, vec![*b"DE"]);
        assert!(link.expires_at.is_none() && link.unhealthy.is_empty());
        let again: Link = serde_json::from_str(&serde_json::to_string(&link).unwrap()).unwrap();
        assert_eq!(again, link);
        assert!(serde_json::from_str::<Link>(&json.replace("\"DE\"", "\"DEU\"")).is_err());
    }

    #[test]
    fn expiry_reads_what_chrono_writes() {
        let json = r#"{"id":7,"code":"abc","destinations":[{"url":"https://example.com/"}],
            "destinations_version":1,"redirect_status":302,"enabled":true,
            "expires_at":"2026-11-14T02:53:00.123456Z"}"#;
        let link: Link = serde_json::from_str(json).unwrap();
        let t = link.expires_at.unwrap();
        assert_eq!(t.timestamp_micros(), 1_794_624_780_123_456);
        // A round trip through chrono's own form, whole seconds and offsets.
        let again: Link = serde_json::from_str(&serde_json::to_string(&link).unwrap()).unwrap();
        assert_eq!(again, link);
        for (raw, micros) in [
            ("2026-11-14T02:53:00Z", 1_794_624_780_000_000),
            ("2026-11-14T03:53:00+01:00", 1_794_624_780_000_000),
        ] {
            let l: Link =
                serde_json::from_str(&json.replace("2026-11-14T02:53:00.123456Z", raw)).unwrap();
            assert_eq!(l.expires_at.unwrap().timestamp_micros(), micros, "{raw}");
        }
        let null: Link =
            serde_json::from_str(&json.replace(r#""2026-11-14T02:53:00.123456Z""#, "null"))
                .unwrap();
        assert!(null.expires_at.is_none());
        assert!(serde_json::from_str::<Link>(&json.replace("2026-11-14T", "tomorrow ")).is_err());
    }
}
