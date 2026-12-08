//! Protected links and the preview page.
//!
//! A link can ask for a password, for consent, or both, before it
//! redirects ([`Protection`]). The visitor gets an interstitial page with a
//! form that posts back to the link's own path; once the origin accepts
//! it, it sets a grant cookie ([`Signer::grant`]) and sends the visitor
//! back to the same path, which now redirects as usual. Only the origin
//! holds the password hash, so only the origin takes the form. The edge is
//! sent the link with its [`Protection::tag`] in place of the hash
//! ([`Protection::published`]): enough to show the page and to check a
//! grant cookie, so a visitor who holds one is redirected at the edge.
//!
//! `/{code}+` is the link's preview page ([`crate::site::Target::Preview`]):
//! where the link goes, without going there, so a visitor can check a
//! short link before following it. A protected link's preview says it is
//! protected and never shows its destination.
//!
//! The pages run no script and load nothing: one inline style sheet and a
//! form whose action is the page's own URL ([`GATE_CSP`]).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::abtest::{HmacSha256, Signer, TAG_LEN};
use crate::hex;
use crate::model::{AbuseCategory, Link};
use crate::rules::{Decision, Settings, Visit, evaluate};
use crate::site::escape;
use hmac::Mac;

/// Shortest password a link may have.
pub const MIN_PASSWORD_LEN: usize = 4;

/// Longest password a link may have, in bytes.
pub const MAX_PASSWORD_LEN: usize = 256;

/// Longest consent text, in characters.
pub const MAX_CONSENT_CHARS: usize = 1000;

/// Wrong passwords a link accepts per [`ATTEMPT_WINDOW_SECS`] when its
/// owner sets no limit of their own.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 10;

/// Highest per-link attempt limit.
pub const MAX_MAX_ATTEMPTS: u32 = 1000;

/// The window attempt limits count in: one hour.
pub const ATTEMPT_WINDOW_SECS: u32 = 3600;

/// How long an accepted password lets a visitor through: 12 hours.
pub const PASSWORD_GRANT_SECS: u32 = 12 * 3600;

/// How long a consent lasts when the link has no password: 30 days.
pub const CONSENT_GRANT_SECS: u32 = 30 * 24 * 3600;

/// Longest grant cookie value: expiry digits, dot, hex tag.
const MAX_GRANT_LEN: usize = 12 + 1 + TAG_LEN * 2;

/// What a visitor must do before a link redirects. Serialised without the
/// password hash, which only the origin's own copy of a link carries: the
/// audit log and the API show `password: true` and nothing more.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Protection {
    /// Whether the link asks for a password.
    #[serde(default, skip_serializing_if = "is_false")]
    pub password: bool,
    /// Wrong passwords accepted per hour, with a password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_attempts: Option<u32>,
    /// Text the visitor must agree to before continuing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent: Option<String>,
    /// The password's argon2id hash in PHC form. Never serialised.
    #[serde(skip)]
    pub password_hash: Option<String>,
    /// [`Protection::tag`] in hex, on the copy the edge is sent
    /// ([`Protection::published`]) and nowhere else: the edge has no hash
    /// to compute it from. It names no password: the hash it digests
    /// carries the salt, which never leaves the origin.
    #[serde(default, rename = "tag", skip_serializing_if = "Option::is_none")]
    pub published_tag: Option<String>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl Protection {
    /// Whether the link asks for nothing.
    pub fn is_none(&self) -> bool {
        !self.password && self.consent.is_none()
    }

    /// Whether there is nothing to write out: what is read back is then
    /// the default, so a record round-trips whatever it held.
    pub fn is_empty(&self) -> bool {
        self.is_none() && self.max_attempts.is_none()
    }

    /// The copy the edge is sent: what the page shows and the tag grants
    /// are signed over, without the hash.
    pub fn published(&self) -> Protection {
        Protection {
            password_hash: None,
            published_tag: Some(hex::encode(&self.tag())),
            ..self.clone()
        }
    }

    /// The tag of the copy the edge was sent, if it is one.
    pub fn published_tag(&self) -> Option<[u8; TAG_LEN]> {
        let t = hex::decode(self.published_tag.as_deref()?)?;
        t.try_into().ok()
    }

    /// The attempt limit in force: the link's own or the default.
    pub fn attempt_limit(&self) -> u32 {
        self.max_attempts.unwrap_or(DEFAULT_MAX_ATTEMPTS)
    }

    /// How long a grant lasts.
    pub fn grant_secs(&self) -> u32 {
        if self.password {
            PASSWORD_GRANT_SECS
        } else {
            CONSENT_GRANT_SECS
        }
    }

    /// A digest of what the visitor agreed to: changing the password or
    /// the consent text changes it, and so revokes every grant. On the
    /// edge's copy, the one the origin published with it.
    pub fn tag(&self) -> [u8; TAG_LEN] {
        if self.password_hash.is_none()
            && let Some(t) = self.published_tag()
        {
            return t;
        }
        let mut h = Sha256::new();
        h.update(b"relink-protection\0");
        match &self.password_hash {
            Some(p) => {
                h.update([1]);
                h.update((p.len() as u32).to_be_bytes());
                h.update(p.as_bytes());
            }
            None => h.update([0]),
        }
        match &self.consent {
            Some(c) => {
                h.update([1]);
                h.update(c.as_bytes());
            }
            None => h.update([0]),
        }
        let d = h.finalize();
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(&d[..TAG_LEN]);
        out
    }
}

/// Why a password or consent text was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtectionError {
    PasswordLength,
    PasswordControl,
    ConsentEmpty,
    ConsentLength,
    ConsentControl,
    Attempts,
}

impl std::fmt::Display for ProtectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtectionError::PasswordLength => write!(
                f,
                "protection.password: must be {MIN_PASSWORD_LEN} to {MAX_PASSWORD_LEN} bytes"
            ),
            ProtectionError::PasswordControl => {
                write!(
                    f,
                    "protection.password: must not contain control characters"
                )
            }
            ProtectionError::ConsentEmpty => write!(
                f,
                "protection.consent: must not be empty (use null for no consent page)"
            ),
            ProtectionError::ConsentLength => write!(
                f,
                "protection.consent: must be at most {MAX_CONSENT_CHARS} characters"
            ),
            ProtectionError::ConsentControl => write!(
                f,
                "protection.consent: must not contain control characters other than newlines"
            ),
            ProtectionError::Attempts => write!(
                f,
                "protection.max_attempts: must be 1 to {MAX_MAX_ATTEMPTS}"
            ),
        }
    }
}

impl std::error::Error for ProtectionError {}

/// Checks a password a link is given.
pub fn check_password(p: &str) -> Result<(), ProtectionError> {
    if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&p.len()) {
        return Err(ProtectionError::PasswordLength);
    }
    if p.chars().any(char::is_control) {
        return Err(ProtectionError::PasswordControl);
    }
    Ok(())
}

/// Checks consent text and returns it with `\r\n` folded to `\n` and the
/// ends trimmed.
pub fn check_consent(c: &str) -> Result<String, ProtectionError> {
    let c = c.replace("\r\n", "\n");
    let c = c.trim();
    if c.is_empty() {
        return Err(ProtectionError::ConsentEmpty);
    }
    if c.chars().count() > MAX_CONSENT_CHARS {
        return Err(ProtectionError::ConsentLength);
    }
    if c.chars().any(|ch| ch.is_control() && ch != '\n') {
        return Err(ProtectionError::ConsentControl);
    }
    Ok(c.to_owned())
}

/// Checks an attempt limit.
pub fn check_attempts(n: u32) -> Result<u32, ProtectionError> {
    if (1..=MAX_MAX_ATTEMPTS).contains(&n) {
        Ok(n)
    } else {
        Err(ProtectionError::Attempts)
    }
}

/// The grant cookie's name for a link. `.` is not a code character, so it
/// never meets an A/B cookie (`rl_<code>`).
pub fn grant_cookie_name(code: &str) -> String {
    format!("rl.{code}")
}

impl Signer {
    fn grant_mac(&self, link_id: i64, tag: &[u8; TAG_LEN], expires: i64) -> HmacSha256 {
        let mut mac = self.hmac();
        mac.update(b"relink-gate\0");
        mac.update(&link_id.to_be_bytes());
        mac.update(tag);
        mac.update(&expires.to_be_bytes());
        mac
    }

    /// A grant cookie value: `<expiry, unix seconds>.<tag>`, the tag being
    /// the first 16 bytes of HMAC-SHA256 over the link ID, the
    /// protection's [`Protection::tag`] and the expiry.
    pub fn grant(&self, link_id: i64, protection: &Protection, expires: i64) -> String {
        let tag = self
            .grant_mac(link_id, &protection.tag(), expires)
            .finalize()
            .into_bytes();
        format!("{expires}.{}", hex::encode(&tag[..TAG_LEN]))
    }

    /// Whether `value` is an unexpired grant for this link as it is now
    /// protected. The tag comparison is constant time.
    pub fn verify_grant(
        &self,
        link_id: i64,
        protection: &Protection,
        value: &str,
        now_secs: i64,
    ) -> bool {
        if value.len() > MAX_GRANT_LEN {
            return false;
        }
        let Some((expires, tag)) = value.split_once('.') else {
            return false;
        };
        if expires.is_empty()
            || (expires.len() > 1 && expires.starts_with('0'))
            || !expires.bytes().all(|b| b.is_ascii_digit())
        {
            return false;
        }
        let Ok(expires) = expires.parse::<i64>() else {
            return false;
        };
        if expires <= now_secs {
            return false;
        }
        let Some(tag) = hex::decode(tag).filter(|t| t.len() == TAG_LEN) else {
            return false;
        };
        self.grant_mac(link_id, &protection.tag(), expires)
            .verify_truncated_left(&tag)
            .is_ok()
    }
}

/// The `Set-Cookie` value granting a visitor passage through a link's
/// protection until `expires` (unix seconds, `max_age` from now). On `/`,
/// so every path that names the link (`/abc`, `/campaign/abc`) sends it.
pub fn grant_cookie(code: &str, value: &str, max_age: u32, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "{}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}",
        grant_cookie_name(code)
    )
}

/// The `Content-Security-Policy` of the interstitial and preview pages: no
/// script, nothing loaded, forms only to the page's own origin, never
/// framed.
pub const GATE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; \
                            form-action 'self'; frame-ancestors 'none'";

/// What went wrong with the last submission, shown on the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    WrongPassword,
    /// The form was sent without the consent field.
    NoConsent,
    /// Too many wrong passwords; retry in this many seconds.
    Locked(u32),
}

impl Notice {
    fn text(self) -> String {
        match self {
            Notice::WrongPassword => "That password is not right. Try again.".into(),
            Notice::NoConsent => "Confirm below to continue.".into(),
            Notice::Locked(secs) => format!(
                "Too many wrong passwords for this link. Try again in {} minutes.",
                secs.div_ceil(60).max(1)
            ),
        }
    }

    /// The page's status code.
    pub fn status(self) -> u16 {
        match self {
            Notice::WrongPassword => 401,
            Notice::NoConsent => 400,
            Notice::Locked(_) => 429,
        }
    }
}

const STYLE: &str = "body{font:16px/1.5 system-ui,sans-serif;margin:0;background:#f6f6f4;\
color:#1d1d1b}main{max-width:28rem;margin:12vh auto;padding:2rem;background:#fff;\
border-radius:12px;box-shadow:0 1px 3px #0002}h1{font-size:1.25rem;margin:0 0 1rem}\
p{margin:0 0 1rem}.consent{white-space:pre-line}.notice{color:#a11;font-weight:600}\
.dest{word-break:break-all;font-family:ui-monospace,monospace;font-size:.9rem}\
label{display:block;margin:0 0 .25rem}input[type=password]{width:100%;box-sizing:border-box;\
padding:.5rem;font:inherit;margin:0 0 1rem}button,a.go{font:inherit;padding:.5rem 1rem;\
border:0;border-radius:6px;background:#1d1d1b;color:#fff;text-decoration:none;cursor:pointer}\
@media (prefers-color-scheme:dark){body{background:#151514;color:#eee}main{background:#222;\
box-shadow:none}button,a.go{background:#eee;color:#151514}.notice{color:#f88}}";

fn shell(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <meta name=\"robots\" content=\"noindex\"><title>{title}</title>\
         <style>{STYLE}</style></head><body><main>{body}</main></body></html>"
    )
}

/// The interstitial for a protected link: a password field when it has a
/// password, its consent text when it has one, and one button. The form
/// posts to the page's own URL (no `action`), so the query string and any
/// path prefix come back with it.
pub fn gate_page(protection: &Protection, notice: Option<Notice>) -> String {
    let mut body = String::with_capacity(1024);
    let title = if protection.password {
        "This link is protected"
    } else {
        "Before you continue"
    };
    body.push_str("<h1>");
    body.push_str(title);
    body.push_str("</h1>");
    if let Some(n) = notice {
        body.push_str("<p class=\"notice\" role=\"alert\">");
        body.push_str(&escape(&n.text()));
        body.push_str("</p>");
    }
    if let Some(c) = &protection.consent {
        body.push_str("<p class=\"consent\">");
        body.push_str(&escape(c));
        body.push_str("</p>");
    }
    let locked = matches!(notice, Some(Notice::Locked(_)));
    if !locked {
        body.push_str("<form method=\"post\">");
        if protection.password {
            body.push_str(
                "<label for=\"password\">Password</label>\
                 <input type=\"password\" id=\"password\" name=\"password\" required \
                 autocomplete=\"current-password\" autofocus>",
            );
        }
        if protection.consent.is_some() {
            body.push_str("<input type=\"hidden\" name=\"consent\" value=\"yes\">");
        }
        let button = if protection.consent.is_some() {
            "I agree, continue"
        } else {
            "Continue"
        };
        body.push_str("<button type=\"submit\">");
        body.push_str(button);
        body.push_str("</button></form>");
    }
    shell(title, &body)
}

/// HTTP status of the warning page for a link that was taken down: 410,
/// so crawlers and caches drop the short link, as for one that expired.
pub const TAKEDOWN_STATUS: u16 = 410;

/// The warning page every visit to a link that was taken down gets
/// ([`crate::rules::Decision::TakenDown`]), at the origin and at the edge
/// alike. It never names the destination: that is what was taken down.
pub fn takedown_page(reason: AbuseCategory) -> String {
    let why = match reason {
        AbuseCategory::Phishing => {
            "It was reported as a phishing page: a site made to look like one you trust, so \
             that you type in a password or payment details."
        }
        AbuseCategory::Malware => {
            "It was reported as leading to malicious software, or to a page that tries to \
             install it."
        }
        AbuseCategory::Spam => "It was reported as being sent in spam.",
        AbuseCategory::Other => "It was reported for breaking this service's rules.",
    };
    let mut body = String::with_capacity(768);
    body.push_str(
        "<h1>Warning: this link has been disabled</h1><p class=\"notice\" role=\"alert\">",
    );
    body.push_str(why);
    body.push_str(
        " This service reviewed the report and took the link down.</p><p>Its destination is \
         not shown. If a message asked you to open this link, do not enter any personal \
         details where it was going, and treat the message with suspicion.</p>",
    );
    shell("Link disabled", &body)
}

/// HTTP status of the probation page: 200, a page in its own right, not
/// an error and not a redirect.
pub const PROBATION_STATUS: u16 = 200;

/// The host a visitor would land on at `location`, as a browser would
/// read it: after the scheme and any `user:password@`, up to the port or
/// path. `https://bank.example@evil.example/` lands on `evil.example`, and
/// that is the name the probation page shows. `None` for anything but an
/// http or https URL, such as an app target's `intent:` URL.
pub fn landing_host(location: &str) -> Option<&str> {
    let (scheme, rest) = location.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or(rest);
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if host_port.starts_with('[') {
        // An IPv6 literal keeps its brackets; the port follows them.
        host_port.split_inclusive(']').next().unwrap_or(host_port)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    (!host.is_empty()).then_some(host)
}

/// The page a redirect from a workspace on probation is answered with,
/// at the origin and at the edge alike ([`Link::on_probation`]): where
/// the link goes, the host it lands on set apart, and a link to continue.
/// New workspaces are where throwaway phishing accounts come from; a
/// visitor who sees the real destination before going there is the
/// defence that works even before anyone has reported the link.
pub fn probation_page(location: &str) -> String {
    let mut body = String::with_capacity(1024);
    body.push_str("<h1>Check where this link goes</h1><p>This short link was made by a new account, so this service shows you its destination before sending you there.</p>");
    if let Some(host) = landing_host(location) {
        body.push_str("<p>It goes to the site <strong class=\"dest\">");
        body.push_str(&escape(host));
        body.push_str("</strong>:</p>");
    } else {
        body.push_str("<p>It goes to:</p>");
    }
    body.push_str("<p class=\"dest\">");
    body.push_str(&escape(location));
    body.push_str(
        "</p><p>Continue only if you expected to go there. Never enter a password or payment \
         details on a site whose name you do not recognise.</p><p><a class=\"go\" href=\"",
    );
    body.push_str(&escape(location));
    body.push_str("\" rel=\"noreferrer\">Continue</a></p>");
    shell("Check where this link goes", &body)
}

/// What a preview shows about where a link goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preview<'a> {
    /// Where this visit would be sent, and how many destinations the link
    /// splits visitors between.
    Goes {
        location: &'a str,
        destinations: usize,
    },
    /// The link is protected: nothing about its destination.
    Protected,
}

/// The preview page of the link at `path` (its own path, without the `+`,
/// as requested).
pub fn preview_page(path: &str, what: Preview<'_>) -> String {
    let mut body = String::with_capacity(1024);
    body.push_str("<h1>Link preview</h1><p>The short link <span class=\"dest\">/");
    body.push_str(&escape(path));
    body.push_str("</span> ");
    match what {
        Preview::Goes {
            location,
            destinations,
        } => {
            body.push_str("goes to</p><p class=\"dest\">");
            body.push_str(&escape(location));
            body.push_str("</p>");
            if destinations > 1 {
                body.push_str(&format!(
                    "<p>It splits visitors between {destinations} destinations; this is one \
                     of them.</p>"
                ));
            }
        }
        Preview::Protected => {
            body.push_str(
                "is protected. Its destination is shown only to visitors who pass its \
                 password or consent page.</p>",
            );
        }
    }
    body.push_str("<p><a class=\"go\" href=\"/");
    body.push_str(&escape(path));
    body.push_str("\">Continue</a></p>");
    shell("Link preview", &body)
}

/// The preview page for `link` at `path` (as requested, without the `+`),
/// or the decision that stops the link for this visitor: a disabled,
/// expired or geo-blocked link gets the page it would get anyway. The
/// visit is evaluated as a redirect would be, so a link with targeting
/// rules or app targets previews where this visitor would go; no A/B
/// cookie is set and no click is taken or counted.
pub fn preview<'a>(
    link: &'a Link,
    path: &str,
    visit: &Visit<'_>,
    settings: &Settings<'_>,
) -> Result<String, Decision<'a>> {
    match evaluate(link, visit, settings) {
        Decision::Redirect(_) if link.is_protected() => Ok(preview_page(path, Preview::Protected)),
        Decision::Redirect(r) => {
            // A rule, an app target or the fallback is one place, whatever
            // the split.
            let split = r.rule.is_none() && !r.app && !r.fallback;
            let destinations = if split { link.destinations.len() } else { 1 };
            Ok(preview_page(
                path,
                Preview::Goes {
                    location: r.location,
                    destinations,
                },
            ))
        }
        other => Err(other),
    }
}

/// Reads one field of an `application/x-www-form-urlencoded` body: the
/// first with that name, percent-decoded (invalid UTF-8 becomes U+FFFD).
/// `None` when it is missing.
pub fn form_field(body: &[u8], name: &str) -> Option<String> {
    url::form_urlencoded::parse(body)
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landing_hosts_are_read_as_a_browser_reads_them() {
        for (url, host) in [
            ("https://a.example.com/x?y#z", Some("a.example.com")),
            ("https://a.example.com", Some("a.example.com")),
            ("https://a.example.com:8443/", Some("a.example.com")),
            (
                "https://bank.example@evil.example/login",
                Some("evil.example"),
            ),
            ("https://u:p@w@evil.example:1/", Some("evil.example")),
            ("https://evil.example\\@bank.example/", Some("evil.example")),
            ("http://[2001:db8::1]:8080/", Some("[2001:db8::1]")),
            ("https://x.example?q=@b", Some("x.example")),
            ("HTTPS://A.example/", Some("A.example")),
            ("intent://scan/#Intent;scheme=zxing;end", None),
            ("itms-apps://apps.example/app", None),
            ("intent:#Intent;end", None),
            ("://x.example/", None),
            ("ht tp://x.example/", None),
            ("https:///path", None),
        ] {
            assert_eq!(landing_host(url), host, "{url}");
        }
    }

    #[test]
    fn probation_pages_show_the_destination_and_its_host_escaped() {
        let page = probation_page("https://bank.example@evil.example/a?b=1&c=\"<x>\"");
        assert!(page.starts_with("<!doctype html>"));
        assert!(page.contains("<title>Check where this link goes</title>"));
        assert!(page.contains("noindex"));
        assert!(page.contains("<strong class=\"dest\">evil.example</strong>"));
        let escaped = "https://bank.example@evil.example/a?b=1&amp;c=&quot;&lt;x&gt;&quot;";
        assert!(
            page.contains(&format!("<p class=\"dest\">{escaped}</p>")),
            "{page}"
        );
        assert!(page.contains(&format!(
            "href=\"{escaped}\" rel=\"noreferrer\">Continue</a>"
        )));
        assert!(!page.contains("<x>") && !page.contains("<script") && !page.contains("<form"));
        // No host to set apart: the URL alone.
        let page = probation_page("intent:#Intent;end");
        assert!(page.contains("<p>It goes to:</p><p class=\"dest\">intent:#Intent;end</p>"));
        assert_eq!(PROBATION_STATUS, 200);
    }

    #[test]
    fn takedown_pages_warn_for_each_reason_without_a_destination() {
        let pages: Vec<String> = AbuseCategory::ALL.into_iter().map(takedown_page).collect();
        for (page, reason) in pages.iter().zip(AbuseCategory::ALL) {
            assert!(page.starts_with("<!doctype html>"), "{reason:?}");
            assert!(page.contains("<title>Link disabled</title>"));
            assert!(page.contains("this link has been disabled"));
            assert!(page.contains("role=\"alert\""));
            assert!(page.contains("noindex"));
            // No script, form or link: the CSP forbids them anyway.
            assert!(!page.contains("<script") && !page.contains("<form") && !page.contains("href"));
        }
        for (i, a) in pages.iter().enumerate() {
            for b in &pages[i + 1..] {
                assert_ne!(a, b, "each reason says why");
            }
        }
        assert!(pages[0].contains("phishing"));
        assert!(pages[1].contains("malicious software"));
        assert!(pages[2].contains("spam"));
        assert_eq!(TAKEDOWN_STATUS, 410);
    }

    fn protected(password: Option<&str>, consent: Option<&str>) -> Protection {
        Protection {
            password: password.is_some(),
            max_attempts: password.map(|_| 5),
            consent: consent.map(str::to_owned),
            password_hash: password.map(|p| format!("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ${p}")),
            published_tag: None,
        }
    }

    #[test]
    fn the_published_copy_checks_grants_without_the_hash() {
        let signer = Signer::new([9; 32]);
        for p in [
            protected(Some("x"), None),
            protected(None, Some("Over 18?")),
            protected(Some("y"), Some("Agree?")),
        ] {
            let edge = p.published();
            assert!(edge.password_hash.is_none());
            assert_eq!(edge.published_tag(), Some(p.tag()));
            assert_eq!(
                (edge.password, edge.max_attempts, &edge.consent),
                (p.password, p.max_attempts, &p.consent)
            );
            // Through JSON, as KV holds it: the tag, never the hash.
            let json = serde_json::to_string(&edge).unwrap();
            assert!(!json.contains("argon2"), "{json}");
            assert!(json.contains(&format!("\"tag\":\"{}\"", hex::encode(&p.tag()))));
            let read: Protection = serde_json::from_str(&json).unwrap();
            assert_eq!(read, edge);
            // A grant the origin issues is accepted by the edge's copy, and
            // the other way round; an expired one by neither.
            let grant = signer.grant(7, &p, 1_000);
            assert!(signer.verify_grant(7, &read, &grant, 999));
            assert!(!signer.verify_grant(7, &read, &grant, 1_000));
            assert!(!signer.verify_grant(8, &read, &grant, 999));
            assert!(signer.verify_grant(7, &p, &signer.grant(7, &read, 1_000), 999));
            // A changed password or consent text revokes it at the edge too.
            let mut changed = p.clone();
            changed.consent = Some("Something else".into());
            assert!(!signer.verify_grant(7, &changed.published(), &grant, 999));
        }
        // The origin's own copy, with its hash, never takes a tag it is
        // handed: the hash decides.
        let mut p = protected(Some("x"), None);
        p.published_tag = Some(hex::encode(&[0; TAG_LEN]));
        assert_eq!(p.tag(), protected(Some("x"), None).tag());
        // A tag that is not 16 bytes of hex is no tag.
        for bad in ["", "zz", "00", &"0".repeat(TAG_LEN * 2 + 2)] {
            let edge = Protection {
                published_tag: Some(bad.to_owned()),
                ..protected(None, Some("c"))
            };
            assert_eq!(edge.published_tag(), None, "{bad}");
        }
    }

    #[test]
    fn protection_basics() {
        assert!(Protection::default().is_none());
        let p = protected(Some("x"), None);
        assert!(!p.is_none());
        assert_eq!(p.attempt_limit(), 5);
        assert_eq!(p.grant_secs(), PASSWORD_GRANT_SECS);
        let c = protected(None, Some("ok"));
        assert!(!c.is_none());
        assert_eq!(c.attempt_limit(), DEFAULT_MAX_ATTEMPTS);
        assert_eq!(c.grant_secs(), CONSENT_GRANT_SECS);
        // The tag follows the hash and the text.
        assert_ne!(p.tag(), protected(Some("y"), None).tag());
        assert_ne!(c.tag(), protected(None, Some("ok!")).tag());
        assert_ne!(p.tag(), protected(Some("x"), Some("ok")).tag());
        assert_eq!(p.tag(), protected(Some("x"), None).tag());
        assert_ne!(Protection::default().tag(), c.tag());
    }

    #[test]
    fn serialised_without_the_hash() {
        let p = protected(Some("secret"), Some("Adults only"));
        let json = serde_json::to_string(&p).unwrap();
        assert_eq!(
            json,
            r#"{"password":true,"max_attempts":5,"consent":"Adults only"}"#
        );
        let back: Protection = serde_json::from_str(&json).unwrap();
        assert!(back.password_hash.is_none());
        assert_eq!(serde_json::to_string(&Protection::default()).unwrap(), "{}");
        let odd: Protection = serde_json::from_str(r#"{"max_attempts":5}"#).unwrap();
        assert!(odd.is_none() && !odd.is_empty());
        assert!(Protection::default().is_empty());
    }

    #[test]
    fn checks() {
        assert!(check_password("1234").is_ok());
        assert_eq!(check_password("123"), Err(ProtectionError::PasswordLength));
        let long = "x".repeat(MAX_PASSWORD_LEN + 1);
        assert_eq!(check_password(&long), Err(ProtectionError::PasswordLength));
        assert!(check_password(&long[1..]).is_ok());
        assert_eq!(
            check_password("ab\ncd"),
            Err(ProtectionError::PasswordControl)
        );
        assert!(check_password("pässwörd 🙂").is_ok());

        assert_eq!(
            check_consent("  Over 18?\r\nYes  ").unwrap(),
            "Over 18?\nYes"
        );
        assert_eq!(check_consent(" \n "), Err(ProtectionError::ConsentEmpty));
        let long = "é".repeat(MAX_CONSENT_CHARS + 1);
        assert_eq!(check_consent(&long), Err(ProtectionError::ConsentLength));
        assert!(check_consent(&long[2..]).is_ok());
        assert_eq!(
            check_consent("a\u{7}b"),
            Err(ProtectionError::ConsentControl)
        );
        assert_eq!(check_consent("a\tb"), Err(ProtectionError::ConsentControl));

        assert_eq!(check_attempts(1), Ok(1));
        assert_eq!(check_attempts(MAX_MAX_ATTEMPTS), Ok(MAX_MAX_ATTEMPTS));
        assert_eq!(check_attempts(0), Err(ProtectionError::Attempts));
        assert_eq!(check_attempts(1001), Err(ProtectionError::Attempts));
        for e in [
            ProtectionError::PasswordLength,
            ProtectionError::PasswordControl,
            ProtectionError::ConsentEmpty,
            ProtectionError::ConsentLength,
            ProtectionError::ConsentControl,
            ProtectionError::Attempts,
        ] {
            assert!(e.to_string().starts_with("protection."), "{e}");
        }
    }

    #[test]
    fn grants() {
        let s = Signer::new([9; 32]);
        let p = protected(Some("secret"), None);
        let now = 1_800_000_000;
        let v = s.grant(42, &p, now + 60);
        assert!(s.verify_grant(42, &p, &v, now));
        assert!(s.verify_grant(42, &p, &v, now + 59));
        // Expired, another link, another password, another key.
        assert!(!s.verify_grant(42, &p, &v, now + 60));
        assert!(!s.verify_grant(43, &p, &v, now));
        assert!(!s.verify_grant(42, &protected(Some("other"), None), &v, now));
        assert!(!Signer::new([8; 32]).verify_grant(42, &p, &v, now));
        // A later expiry cannot be written in.
        let (_, tag) = v.split_once('.').unwrap();
        assert!(!s.verify_grant(42, &p, &format!("{}.{tag}", now + 999), now));
        for bad in [
            "",
            ".",
            "abc",
            "1800000060",
            "01800000060.00",
            "-1.00",
            "+1800000060.00",
            "1800000060.zz",
            "1800000060.00ff",
            "99999999999999999999.00",
        ] {
            assert!(!s.verify_grant(42, &p, bad, now), "{bad}");
        }
        assert!(!s.verify_grant(42, &p, &format!("{v}0"), now));
        assert!(!s.verify_grant(42, &p, &"9".repeat(100), now));
    }

    #[test]
    fn cookies() {
        assert_eq!(grant_cookie_name("abc"), "rl.abc");
        assert_eq!(
            grant_cookie("abc", "1.ff", 60, true),
            "rl.abc=1.ff; Path=/; Max-Age=60; HttpOnly; SameSite=Lax; Secure"
        );
        assert!(!grant_cookie("abc", "1.ff", 60, false).contains("Secure"));
    }

    #[test]
    fn pages_escape_and_offer_the_right_form() {
        let p = protected(Some("pw"), Some("<b>Adults</b> only\nreally"));
        let html = gate_page(&p, None);
        assert!(html.contains("type=\"password\""));
        assert!(html.contains("name=\"consent\""));
        assert!(html.contains("&lt;b&gt;Adults&lt;/b&gt; only\nreally"));
        assert!(!html.contains("<b>"));
        assert!(!html.contains("action="));
        assert!(!html.contains("<script"));

        let wrong = gate_page(&p, Some(Notice::WrongPassword));
        assert!(wrong.contains("not right"));
        let locked = gate_page(&p, Some(Notice::Locked(61)));
        assert!(locked.contains("2 minutes"));
        assert!(!locked.contains("<form"));
        assert!(gate_page(&p, Some(Notice::Locked(5))).contains("1 minutes"));
        assert!(gate_page(&p, Some(Notice::NoConsent)).contains("Confirm"));
        assert_eq!(Notice::WrongPassword.status(), 401);
        assert_eq!(Notice::NoConsent.status(), 400);
        assert_eq!(Notice::Locked(1).status(), 429);

        let consent = gate_page(&protected(None, Some("ok")), None);
        assert!(!consent.contains("type=\"password\""));
        assert!(consent.contains("I agree"));
        let pw = gate_page(&protected(Some("x"), None), None);
        assert!(!pw.contains("name=\"consent\""));
        assert!(pw.contains(">Continue<"));
    }

    #[test]
    fn previews() {
        let html = preview_page(
            "promo",
            Preview::Goes {
                location: "https://example.com/?a=1&b=\"2\"",
                destinations: 1,
            },
        );
        assert!(html.contains("https://example.com/?a=1&amp;b=&quot;2&quot;"));
        assert!(html.contains("href=\"/promo\""));
        assert!(!html.contains("splits"));
        let split = preview_page(
            "c/promo",
            Preview::Goes {
                location: "https://example.com/",
                destinations: 3,
            },
        );
        assert!(split.contains("3 destinations"));
        assert!(split.contains("href=\"/c/promo\""));
        let hidden = preview_page("promo", Preview::Protected);
        assert!(hidden.contains("is protected"));
        assert!(!hidden.contains("https://"));
    }

    #[test]
    fn previews_follow_the_redirect_decision() {
        let link: Link = serde_json::from_str(
            r#"{"id":7,"code":"abc","destinations":[{"url":"https://a.example.com/"},
                {"url":"https://b.example.com/"}],"destinations_version":1,
                "redirect_status":302,"enabled":true}"#,
        )
        .unwrap();
        let signer = Signer::new([1; 32]);
        let settings = Settings {
            signer: &signer,
            cookie_secure: true,
        };
        let visit = Visit::default();
        let html = preview(&link, "abc", &visit, &settings).unwrap();
        assert!(html.contains("2 destinations"));
        let mut one = link.clone();
        one.destinations.truncate(1);
        let html = preview(&one, "abc", &visit, &settings).unwrap();
        assert!(html.contains("https://a.example.com/") && !html.contains("splits"));
        let mut off = link.clone();
        off.enabled = false;
        assert_eq!(
            preview(&off, "abc", &visit, &settings),
            Err(Decision::NotFound)
        );
        let mut hidden = one.clone();
        hidden.protection = protected(None, Some("ok"));
        let html = preview(&hidden, "abc", &visit, &settings).unwrap();
        assert!(html.contains("is protected") && !html.contains("a.example.com"));
        // The fallback for an all-unhealthy split is one place.
        let mut sick = link.clone();
        sick.health_check = true;
        sick.unhealthy = vec![true, true];
        sick.fallback_url = Some("https://f.example.com/".into());
        let html = preview(&sick, "abc", &visit, &settings).unwrap();
        assert!(html.contains("https://f.example.com/") && !html.contains("splits"));
    }

    #[test]
    fn form_fields() {
        let body = b"password=p%C3%A4ss+word%26&consent=yes&password=second";
        assert_eq!(form_field(body, "password").as_deref(), Some("päss word&"));
        assert_eq!(form_field(body, "consent").as_deref(), Some("yes"));
        assert_eq!(form_field(body, "other"), None);
        assert_eq!(form_field(b"", "password"), None);
    }
}
