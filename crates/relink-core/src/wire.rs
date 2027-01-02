//! JSON shapes that cross between the edge worker and the origin.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::code::is_plausible_code;
use crate::deeplink::AppFiles;
use crate::host::is_valid_hostname;
use crate::site::DomainSettings;

/// KV key for a link on the default domain. The value is the `model::Link`
/// JSON.
pub fn kv_key(code: &str) -> String {
    format!("{KV_PREFIX}{code}")
}

/// KV key for a link on the custom domain `host` (lowercase, as stored in
/// `domains`): `link:<host>/<code>`. Codes never contain `/` and hostnames
/// never do either, so this cannot collide with a default-domain key or
/// another domain's.
pub fn domain_kv_key(host: &str, code: &str) -> String {
    format!("{KV_PREFIX}{host}/{code}")
}

/// KV key saying `host` is a verified custom domain. The value is an
/// [`EdgeDomain`] JSON. The edge reads it only when a host's link is not in
/// KV, to tell "no such link on this domain" from "not a custom domain".
pub fn host_kv_key(host: &str) -> String {
    format!("{HOST_PREFIX}{host}")
}

pub const KV_PREFIX: &str = "link:";
pub const HOST_PREFIX: &str = "host:";

/// A KV key the origin publishes, parsed. Only canonical keys parse: a
/// plausible code and a lowercase hostname the `domains` table accepts, so
/// each record has exactly one key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvKey<'a> {
    /// A link: on the default domain when `host` is `None`.
    Link {
        host: Option<&'a str>,
        code: &'a str,
    },
    /// The record of a verified custom domain.
    Host(&'a str),
}

impl<'a> KvKey<'a> {
    pub fn parse(key: &'a str) -> Option<KvKey<'a>> {
        if let Some(rest) = key.strip_prefix(KV_PREFIX) {
            let (host, code) = match rest.split_once('/') {
                None => (None, rest),
                Some((h, c)) if is_valid_hostname(h) => (Some(h), c),
                Some(_) => return None,
            };
            return is_plausible_code(code).then_some(KvKey::Link { host, code });
        }
        let host = key.strip_prefix(HOST_PREFIX)?;
        is_valid_hostname(host).then_some(KvKey::Host(host))
    }
}

impl std::fmt::Display for KvKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KvKey::Link { host: None, code } => write!(f, "{KV_PREFIX}{code}"),
            KvKey::Link {
                host: Some(h),
                code,
            } => write!(f, "{KV_PREFIX}{h}/{code}"),
            KvKey::Host(h) => write!(f, "{HOST_PREFIX}{h}"),
        }
    }
}

/// The value of a [`host_kv_key`]: what the edge knows about a verified
/// custom domain. Unknown fields are ignored, so an origin may publish
/// fields a Worker deployed earlier does not read yet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeDomain {
    /// The domain's ID at the origin.
    pub id: i64,
    /// Its root redirect, pages, prefixes and case rule; left out when they
    /// are the defaults.
    #[serde(default, skip_serializing_if = "DomainSettings::is_default")]
    pub settings: DomainSettings,
    /// Its app association files, rendered from `settings.apps` (which the
    /// record leaves out); absent when it names no app.
    #[serde(default, skip_serializing_if = "AppFiles::is_empty")]
    pub files: AppFiles,
}

impl EdgeDomain {
    /// The record the origin publishes for a verified domain: its settings
    /// without the app list, and the association files rendered from it.
    pub fn publish(id: i64, mut settings: DomainSettings) -> EdgeDomain {
        let apps = std::mem::take(&mut settings.apps);
        EdgeDomain {
            id,
            files: AppFiles::render(&apps),
            settings,
        }
    }
}

/// Most clicks in one batch sent from the edge.
pub const MAX_BATCH: usize = 1000;

/// One click served at the edge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireClick {
    pub link_id: i64,
    /// UTC days since the Unix epoch.
    pub day: i32,
    /// Two-letter country, `XX` when unknown.
    pub country: String,
    /// `desktop`, `mobile`, `tablet`, `bot` or `other`.
    pub device: String,
    pub referrer: Option<String>,
    /// 32 hex characters: `visitor::fingerprint`.
    pub fingerprint: String,
    /// The destination a split assigned a new visitor to, for the link's
    /// per-destination visitor counts ([`crate::bandit`]); absent for every
    /// other click. An origin that predates the field refuses a batch that
    /// carries it, so the origin is deployed first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arm: Option<WireArm>,
}

/// A new visitor's destination: its index in the link's destinations at
/// `version` (`Link::destinations_version`), so a count taken under
/// destinations that have since changed is not added to the new ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireArm {
    pub version: i32,
    pub index: u8,
}

/// `POST /v1/edge/clicks` body.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClickBatch {
    /// 32 lowercase hex characters naming the batch, for a sender that may
    /// send it more than once: the origin counts the clicks of a batch id
    /// once, however often it arrives. The queue consumer derives it from
    /// the queue's message ids ([`batch_id`]); a batch without one is
    /// always counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub clicks: Vec<WireClick>,
}

/// The id of the batch holding the queue messages `message_ids`: the first
/// 16 bytes of the SHA-256 of the sorted, distinct ids, one per line, in
/// hex. The same messages make the same id in any order, so a delivery
/// that is sent again, by a retry in the same invocation or a redelivery
/// of the same group, is recognised at the origin.
pub fn batch_id<S: AsRef<str>>(message_ids: &[S]) -> String {
    let mut ids: Vec<&str> = message_ids.iter().map(AsRef::as_ref).collect();
    ids.sort_unstable();
    ids.dedup();
    let mut h = Sha256::new();
    for id in ids {
        h.update(id.as_bytes());
        h.update(b"\n");
    }
    crate::hex::encode(&h.finalize()[..16])
}

/// A batch id as sent: exactly 32 lowercase hex characters.
pub fn parse_batch_id(id: &str) -> Option<[u8; 16]> {
    if id.len() != 32 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    crate::hex::decode(id)?.try_into().ok()
}

/// Every published record starts with its version, `{"rv":<n>,...`: the
/// number the origin's outbox gave the change it was published for
/// (`kv_record_version`, a database sequence), so a later change to the
/// same key always carries a larger one. The edge compares it with the
/// versions it has been told about through the invalidation channel and
/// does not trust a record older than the newest it heard of. Readers of
/// the record ignore the field like any unknown one.
pub fn versioned(json: &str, version: u64) -> String {
    match json.strip_prefix('{') {
        Some(rest) if rest.trim_start().starts_with('}') => format!("{{\"rv\":{version}}}"),
        Some(rest) => format!("{{\"rv\":{version},{rest}"),
        // Not an object: nothing the edge would parse, left as it is.
        None => json.to_owned(),
    }
}

/// The version a record was published with ([`versioned`]), 0 for one
/// published before records carried versions. Only the leading field is
/// looked at, so this costs a few byte comparisons, not a parse.
pub fn record_version(text: &str) -> u64 {
    let Some(rest) = text.strip_prefix("{\"rv\":") else {
        return 0;
    };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    match rest.as_bytes().get(digits) {
        Some(b',' | b'}') if digits > 0 && digits <= 19 => rest[..digits].parse().unwrap_or(0),
        _ => 0,
    }
}

/// How long the edge keeps an invalidation: past KV's own propagation
/// (about 60 s) plus the Worker's colo cache of a read (60 s), with room to
/// spare. After that KV says what the invalidation said, so it can go.
pub const INVALIDATION_RETAIN_MS: i64 = 300_000;

/// Most invalidations in one push. The origin sends one per outbox round,
/// which holds at most 100.
pub const MAX_INVALIDATIONS: usize = 1_000;

/// A record that changed: its KV key and the version KV holds now (or, for
/// a deleted key, the version of the delete). On the wire `[key, version]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invalidation(pub String, pub u64);

/// `POST /.relink/invalidate` body: what the origin just published.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvalidationBatch {
    pub keys: Vec<Invalidation>,
}

/// The invalidation hub's answer to an isolate asking what changed after
/// the sequence number it last saw.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvalidationLog {
    /// Which numbering `seq` belongs to: a hub that lost its storage starts
    /// a new one, and an isolate that asks with an old one is sent
    /// everything the hub holds.
    pub epoch: u64,
    /// The number of the newest entry; the isolate asks after it next.
    pub seq: u64,
    /// The entries after the one asked for, oldest first.
    pub entries: Vec<Invalidation>,
    /// Set when entries the isolate never saw were dropped early (the hub
    /// holds a bounded number): no record at or below this version may be
    /// trusted until [`INVALIDATION_RETAIN_MS`] has passed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub floor: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_round_trips() {
        let b = ClickBatch {
            id: Some(batch_id(&["m1"])),
            clicks: vec![WireClick {
                link_id: 1,
                day: 20_000,
                country: "DE".into(),
                device: "mobile".into(),
                referrer: None,
                fingerprint: "00".repeat(16),
                arm: Some(WireArm {
                    version: 3,
                    index: 1,
                }),
            }],
        };
        let json = serde_json::to_string(&b).unwrap();
        assert!(json.contains(r#""arm":{"version":3,"index":1}"#), "{json}");
        assert_eq!(serde_json::from_str::<ClickBatch>(&json).unwrap(), b);
        // A click without an arm is sent without the field, and one from a
        // Worker that predates it still parses.
        let mut plain = b.clicks[0].clone();
        plain.arm = None;
        let text = serde_json::to_string(&plain).unwrap();
        assert!(!text.contains("arm"), "{text}");
        assert_eq!(serde_json::from_str::<WireClick>(&text).unwrap(), plain);
        assert_eq!(kv_key("abc"), "link:abc");
        // A batch from a Worker that sends no id still parses, and one
        // without an id is sent without the field.
        let old: ClickBatch = serde_json::from_str(r#"{"clicks":[]}"#).unwrap();
        assert_eq!(old.id, None);
        assert_eq!(serde_json::to_string(&old).unwrap(), r#"{"clicks":[]}"#);
    }

    #[test]
    fn batch_ids_name_the_set_of_messages() {
        let id = batch_id(&["b", "a", "c"]);
        assert_eq!(id.len(), 32);
        assert_eq!(
            parse_batch_id(&id).map(|b| crate::hex::encode(&b)),
            Some(id.clone())
        );
        // Order and repeats do not matter; membership does.
        assert_eq!(batch_id(&["c", "a", "b", "a"]), id);
        assert_ne!(batch_id(&["a", "b"]), id);
        assert_ne!(batch_id(&["a", "b", "c", "d"]), id);
        // Ids are separated, so concatenations cannot collide.
        assert_ne!(batch_id(&["ab", "c"]), batch_id(&["a", "bc"]));
        assert_eq!(
            batch_id::<&str>(&[]),
            "e3b0c44298fc1c149afbf4c8996fb924",
            "the empty set is the digest of nothing"
        );
        for bad in [
            "",
            "00",
            &"0".repeat(31),
            &"0".repeat(33),
            &"A".repeat(32),
            &"g".repeat(32),
        ] {
            assert_eq!(parse_batch_id(bad), None, "{bad:?}");
        }
        assert_eq!(parse_batch_id(&"0f".repeat(16)), Some([0x0f; 16]));
    }

    #[test]
    fn keys_parse_and_print_canonically() {
        for (key, parsed) in [
            (
                "link:abc",
                KvKey::Link {
                    host: None,
                    code: "abc",
                },
            ),
            (
                "link:go.example.com/abc",
                KvKey::Link {
                    host: Some("go.example.com"),
                    code: "abc",
                },
            ),
            ("host:go.example.com", KvKey::Host("go.example.com")),
        ] {
            assert_eq!(KvKey::parse(key), Some(parsed), "{key}");
            assert_eq!(parsed.to_string(), key);
        }
        assert_eq!(
            domain_kv_key("go.example.com", "abc"),
            "link:go.example.com/abc"
        );
        assert_eq!(host_kv_key("go.example.com"), "host:go.example.com");
        for bad in [
            "",
            "link:",
            "link:ab",
            "link:a/b/c",
            "link:/abc",
            "link:Go.example.com/abc",
            "link:localhost/abc",
            "link:go.example.com/",
            "link:go.example.com/a.b",
            "host:",
            "host:Go.example.com",
            "host:10.0.0.1",
            "other:abc",
        ] {
            assert_eq!(KvKey::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn domain_records_ignore_fields_they_do_not_know() {
        let d: EdgeDomain = serde_json::from_str(r#"{"id":7,"later":"x"}"#).unwrap();
        let plain = EdgeDomain::publish(7, DomainSettings::default());
        assert_eq!(d, plain);
        assert_eq!(serde_json::to_string(&d).unwrap(), r#"{"id":7}"#);
        let d = EdgeDomain::publish(
            7,
            DomainSettings {
                case_insensitive: true,
                ..DomainSettings::default()
            },
        );
        let json = serde_json::to_string(&d).unwrap();
        assert_eq!(json, r#"{"id":7,"settings":{"case_insensitive":true}}"#);
        assert_eq!(serde_json::from_str::<EdgeDomain>(&json).unwrap(), d);
    }

    #[test]
    fn domain_records_carry_rendered_app_files_not_the_list() {
        let settings = DomainSettings {
            apps: serde_json::from_str(
                r#"{"ios": [{"team_id": "ABCDE12345", "bundle_id": "com.example.app"}]}"#,
            )
            .unwrap(),
            ..DomainSettings::default()
        };
        let d = EdgeDomain::publish(7, settings);
        assert!(d.settings.is_default());
        assert!(d.files.android.is_none());
        let json = serde_json::to_string(&d).unwrap();
        assert!(
            json.starts_with(r#"{"id":7,"files":["{\"applinks\""#),
            "{json}"
        );
        assert!(json.ends_with(r#"]}}",""]}"#), "{json}");
        assert!(!json.contains(r#""apps""#));
        assert_eq!(serde_json::from_str::<EdgeDomain>(&json).unwrap(), d);
    }
    #[test]
    fn records_lead_with_their_version() {
        let json = r#"{"id":1,"code":"a"}"#;
        let v = versioned(json, 42);
        assert_eq!(v, r#"{"rv":42,"id":1,"code":"a"}"#);
        assert_eq!(record_version(&v), 42);
        assert_eq!(versioned("{}", 7), r#"{"rv":7}"#);
        assert_eq!(record_version(&versioned("{}", 7)), 7);
        assert_eq!(versioned("[]", 7), "[]");
        // Records from before versions, and anything odd, are version 0.
        for old in [
            json,
            "",
            r#"{"rv":}"#,
            r#"{"rv":-1,"a":1}"#,
            r#"{"rv":12x}"#,
            r#"{"rv":99999999999999999999,"a":1}"#,
            r#"{ "rv":5}"#,
        ] {
            assert_eq!(record_version(old), 0, "{old}");
        }
        assert_eq!(
            record_version(&versioned(json, u64::MAX >> 1)),
            u64::MAX >> 1
        );
        // The version is an ignored field to the readers of the record.
        let domain = EdgeDomain::publish(3, DomainSettings::default());
        let text = versioned(&serde_json::to_string(&domain).unwrap(), 9);
        assert_eq!(serde_json::from_str::<EdgeDomain>(&text).unwrap(), domain);
    }

    #[test]
    fn invalidations_on_the_wire() {
        let b = InvalidationBatch {
            keys: vec![Invalidation("link:abc".into(), 5)],
        };
        let json = serde_json::to_string(&b).unwrap();
        assert_eq!(json, r#"{"keys":[["link:abc",5]]}"#);
        assert_eq!(serde_json::from_str::<InvalidationBatch>(&json).unwrap(), b);
        let log = InvalidationLog {
            epoch: 1,
            seq: 3,
            entries: b.keys,
            floor: None,
        };
        let json = serde_json::to_string(&log).unwrap();
        assert_eq!(json, r#"{"epoch":1,"seq":3,"entries":[["link:abc",5]]}"#);
        assert_eq!(serde_json::from_str::<InvalidationLog>(&json).unwrap(), log);
    }
}
