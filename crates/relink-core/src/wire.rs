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
            }],
        };
        let json = serde_json::to_string(&b).unwrap();
        assert_eq!(serde_json::from_str::<ClickBatch>(&json).unwrap(), b);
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
}
