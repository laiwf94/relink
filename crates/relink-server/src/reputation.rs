//! Blocklist feeds and the destination check built on them (docs/DESIGN.md,
//! "Reputation feeds").
//!
//! The operator names feeds in `RELINK_REPUTATION_FEEDS`: plain-text lists
//! of URLs, host names, hosts-file lines or `||host^` filter rules, one per
//! line, which is the shape most public phishing and malware lists are
//! published in. A fetcher ([`ReputationWorker`]) claims due feeds with
//! `SKIP LOCKED`, downloads them with their validators, and replaces a
//! feed's entries in one transaction. Each entry is stored as the SHA-256
//! of a canonical expression: `host/` blocks a host and everything under
//! it, `host/path` one page or directory, the way the Safe Browsing
//! protocol writes them.
//!
//! Every instance keeps the first four bytes of every stored hash in a
//! sorted array ([`PrefixSet`], 4 bytes an entry). Checking a URL computes
//! its at most 30 expressions (host suffixes times path prefixes), looks
//! their prefixes up in memory, and only on a prefix match asks Postgres
//! for the full hashes, so a clean URL costs no query. A feed change bumps
//! the feed's generation and is announced on the change channel; instances
//! reload their prefix sets when the generations they hold are not the
//! ones in the table, which they also poll for in case a notification
//! was lost.
//!
//! Links are screened when they are created or changed (and when a change
//! is scheduled): a destination, fallback, rule or app store URL that
//! matches any feed is refused with `422 destination_blocked`, and so is
//! one whose redirect chain, followed five hops through this deployment's
//! links and other sites' redirects ([`crate::resolver::Walk`]), reaches a
//! URL that does.
//!
//! Stored links are screened again every day by a sweep the instances
//! share ([`Recheck`], docs/DESIGN.md, "Rechecking links"): a link whose
//! URLs or chains a feed has come to list since it was written is taken
//! down as a report on it would take it down.

use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use axum::http::header;
use relink_core::lookalike::{BrandList, Finding};
use relink_core::site::{self, Target};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use url::{Host, Url};

use crate::abuse::take_down_listed;
use crate::api::{ApiError, link_urls};
use crate::metrics::{DbOp, Metrics};
use crate::model::AbuseCategory;
use crate::resolver::{Chain, ChainScope, Hop, HopFetcher, Local, Via, Walk};
use crate::server::App;
use crate::store::{CHANGES_CHANNEL, Db, DbError, StoredLink, columns, link_key};
use crate::util::{secure_random, stopped};

/// The [`CHANGES_CHANNEL`] payload sent when a feed's entries change.
pub const REPUTATION_CHANGED: &str = "reputation";

/// Most feeds one deployment may configure.
pub const MAX_FEEDS: usize = 32;

/// Longest feed line read; longer ones are skipped.
pub const MAX_LINE: usize = 4096;

/// Longest URL checked or read from a feed.
const MAX_URL: usize = 4096;

/// Hashes sent to Postgres per statement while a feed is applied.
const INSERT_CHUNK: usize = 5_000;

/// Rows read per query while a prefix set is loaded.
const LOAD_PAGE: i64 = 65_536;

/// Bytes of the hash kept in memory.
const PREFIX_BYTES: usize = 4;

/// First wait after a failed fetch, doubled after each further failure up
/// to the feed's refresh interval.
const RETRY_BASE_S: f64 = 30.0;

// ---------------------------------------------------------------------------
// Configuration

/// One configured feed.
#[derive(Clone, PartialEq, Eq)]
pub struct FeedConfig {
    pub name: String,
    pub url: String,
}

impl std::fmt::Debug for FeedConfig {
    /// Without the URL's path and query, which may carry an access token.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let origin = Url::parse(&self.url)
            .map(|u| u.origin().ascii_serialization())
            .unwrap_or_default();
        f.debug_struct("FeedConfig")
            .field("name", &self.name)
            .field("url", &format!("{origin}/<redacted>"))
            .finish()
    }
}

/// Feed settings (`RELINK_REPUTATION_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReputationConfig {
    /// The feeds, when `RELINK_REPUTATION_FEEDS` is set: fetching instances
    /// make the stored list match it. `None` leaves the stored list alone.
    pub feeds: Option<Vec<FeedConfig>>,
    /// Fetch due feeds on this instance. Every instance checks links either
    /// way.
    pub fetch: bool,
    /// Time between two fetches of one feed.
    pub refresh: Duration,
    /// How often this instance looks for due feeds and changed entries.
    pub poll: Duration,
    /// Bound on one fetch, applying included.
    pub timeout: Duration,
    /// Largest feed body, in bytes.
    pub max_bytes: u64,
    /// Most distinct entries one feed may have.
    pub max_entries: u64,
    /// Brands whose lookalikes are flagged (`RELINK_LOOKALIKE_BRANDS`).
    pub brands: BrandList,
    /// Which redirect chains are followed when links are screened
    /// (`RELINK_CHAIN_FOLLOW`).
    pub chain: ChainFollow,
    /// Time one screening may spend asking other sites where they redirect
    /// (`RELINK_CHAIN_TIMEOUT_MS`).
    pub chain_timeout: Duration,
    /// The recheck of stored links (`RELINK_REPUTATION_RECHECK_*`).
    pub recheck: RecheckConfig,
}

/// How far redirect chains are followed when links are screened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ChainFollow {
    /// Not at all: only the link's own URLs are scored.
    Off,
    /// Through links on this deployment's own domains, which costs no
    /// request to anyone.
    Links,
    /// Through this deployment's links and other sites' redirects.
    #[default]
    All,
}

impl ChainFollow {
    pub fn parse(raw: &str) -> Option<ChainFollow> {
        match raw.trim() {
            "off" => Some(ChainFollow::Off),
            "links" => Some(ChainFollow::Links),
            "all" => Some(ChainFollow::All),
            _ => None,
        }
    }
}

/// Parses `RELINK_REPUTATION_FEEDS`: `name=url` pairs separated by commas
/// or whitespace (a comma inside a URL is written `%2C`). Names are 1 to 32
/// of `[a-z0-9_-]`, starting with a letter or digit; URLs are https, or
/// http on loopback for tests and local mirrors. `none` is no feeds.
pub fn parse_feeds(raw: &str) -> Result<Vec<FeedConfig>, String> {
    let mut feeds: Vec<FeedConfig> = Vec::new();
    if raw.trim() == "none" {
        return Ok(feeds);
    }
    for item in raw
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
    {
        let (name, url) = item
            .split_once('=')
            .ok_or_else(|| format!("RELINK_REPUTATION_FEEDS: {item:?} is not name=url"))?;
        if !valid_feed_name(name) {
            return Err(format!(
                "RELINK_REPUTATION_FEEDS: feed name {name:?} must be 1 to 32 of a-z, 0-9, _ and -, starting with a letter or digit"
            ));
        }
        if feeds.iter().any(|f| f.name == name) {
            return Err(format!(
                "RELINK_REPUTATION_FEEDS: feed {name} is named twice"
            ));
        }
        let parsed = Url::parse(url)
            .map_err(|_| format!("RELINK_REPUTATION_FEEDS: feed {name}'s URL is not valid"))?;
        if url.len() > 2048 || !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(format!(
                "RELINK_REPUTATION_FEEDS: feed {name}'s URL must be at most 2048 characters, without credentials"
            ));
        }
        if !allowed_feed_url(&parsed) {
            return Err(format!(
                "RELINK_REPUTATION_FEEDS: feed {name} must be fetched over https (or http on loopback)"
            ));
        }
        feeds.push(FeedConfig {
            name: name.to_owned(),
            url: parsed.to_string(),
        });
    }
    if feeds.len() > MAX_FEEDS {
        return Err(format!(
            "RELINK_REPUTATION_FEEDS: at most {MAX_FEEDS} feeds"
        ));
    }
    Ok(feeds)
}

fn valid_feed_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=32).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

/// https anywhere, http only on loopback: a feed decides which links are
/// refused, so it must not be open to anyone on the path.
fn allowed_feed_url(url: &Url) -> bool {
    match url.scheme() {
        "https" => url.host().is_some(),
        "http" => match url.host() {
            Some(Host::Domain(d)) => d == "localhost",
            Some(Host::Ipv4(a)) => a.is_loopback(),
            Some(Host::Ipv6(a)) => a.is_loopback(),
            None => false,
        },
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Canonical URLs and expressions

/// A URL reduced to what blocklists match on: the host without port or
/// final dot, and the path and query unescaped as far as they go, with dot
/// segments and repeated slashes removed, then escaped again the same way
/// every time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Canonical {
    /// Lower case, punycode; IPv6 in brackets.
    pub host: String,
    /// Whether the host is an IP address, which has no parent domains.
    pub ip: bool,
    /// Starts with `/`.
    pub path: String,
    pub query: Option<String>,
}

/// Canonicalises an http(s) URL. A missing scheme is taken as `http://`,
/// tabs and line breaks are removed and the fragment dropped. Returns
/// `None` for anything that is not an http(s) URL with a host.
pub fn canonicalize(input: &str) -> Option<Canonical> {
    let cleaned: String = input
        .trim()
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    if cleaned.is_empty() || cleaned.len() > MAX_URL {
        return None;
    }
    let cleaned = match cleaned.find('#') {
        Some(i) => &cleaned[..i],
        None => &cleaned[..],
    };
    let url = if has_scheme(cleaned) {
        Url::parse(cleaned).ok()?
    } else {
        Url::parse(&format!("http://{cleaned}")).ok()?
    };
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let (host, ip) = canonical_host(url.host()?, true)?;
    Some(Canonical {
        host,
        ip,
        path: canonical_path(url.path().as_bytes()),
        query: url.query().map(|q| escape(&unescape_fully(q.as_bytes()))),
    })
}

/// The host without empty labels (so without a final dot). Removing them
/// can make a name into an address (`8..8` is `8.8`, which is `8.0.0.8`),
/// so a name that changed is parsed once more.
fn canonical_host(host: Host<&str>, again: bool) -> Option<(String, bool)> {
    match host {
        Host::Domain(d) => {
            let labels: Vec<&str> = d.split('.').filter(|l| !l.is_empty()).collect();
            if labels.is_empty() {
                return None;
            }
            let joined = labels.join(".");
            if joined == d || !again {
                return Some((joined, false));
            }
            let url = Url::parse(&format!("http://{joined}/")).ok()?;
            canonical_host(url.host()?, false)
        }
        Host::Ipv4(a) => Some((a.to_string(), true)),
        Host::Ipv6(a) => Some((format!("[{a}]"), true)),
    }
}

/// Whether `s` starts with `scheme://`.
fn has_scheme(s: &str) -> bool {
    match s.find("://") {
        Some(i) if i > 0 => {
            let scheme = &s.as_bytes()[..i];
            scheme[0].is_ascii_alphabetic()
                && scheme
                    .iter()
                    .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
        }
        _ => false,
    }
}

/// Percent-decodes until nothing changes, so `%2541` and `%41` are both `A`.
fn unescape_fully(input: &[u8]) -> Vec<u8> {
    let mut cur = input.to_vec();
    // Each round removes at least two bytes, so this ends; the bound only
    // keeps a pathological input from taking quadratic time.
    for _ in 0..16 {
        let next = unescape(&cur);
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

fn unescape(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%'
            && i + 2 < input.len()
            && let (Some(h), Some(l)) = (hex_val(input[i + 1]), hex_val(input[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Escapes control characters, space, non-ASCII, `#` and `%`, in upper case.
fn escape(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input {
        if b <= 0x20 || b >= 0x7f || b == b'#' || b == b'%' {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 15) as usize] as char);
        } else {
            out.push(b as char);
        }
    }
    out
}

/// Unescapes a path, removes `.` and `..` segments and repeated slashes,
/// and escapes it again.
fn canonical_path(raw: &[u8]) -> String {
    let decoded = unescape_fully(raw);
    let mut segments: Vec<&[u8]> = Vec::new();
    for seg in decoded.split(|&c| c == b'/') {
        match seg {
            b"" | b"." => {}
            b".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }
    // A final slash stays, and so does the one a final `.` or `..` stands
    // for.
    let last = decoded.rsplit(|&c| c == b'/').next().unwrap_or(b"");
    let trailing = matches!(last, b"" | b"." | b"..");
    let mut out = Vec::with_capacity(decoded.len() + 1);
    out.push(b'/');
    for (i, s) in segments.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(s);
    }
    if trailing && !segments.is_empty() {
        out.push(b'/');
    }
    escape(&out)
}

/// The expressions a URL is looked up by: the exact host and up to four of
/// its parent domains (the last five labels down to two; never the
/// top-level domain alone), each with the path and query, the path alone,
/// and up to four directory prefixes from `/`. At most 30.
pub fn lookup_expressions(c: &Canonical) -> Vec<String> {
    let mut hosts = vec![c.host.clone()];
    if !c.ip {
        let labels: Vec<&str> = c.host.split('.').collect();
        let n = labels.len();
        if n > 2 {
            for i in n.saturating_sub(5).max(1)..=n - 2 {
                let h = labels[i..].join(".");
                if !hosts.contains(&h) {
                    hosts.push(h);
                }
            }
        }
    }
    let mut paths: Vec<String> = Vec::with_capacity(6);
    if let Some(q) = &c.query {
        paths.push(format!("{}?{q}", c.path));
    }
    paths.push(c.path.clone());
    let dirs: Vec<&str> = c.path[1..].split('/').collect();
    let mut prefix = String::from("/");
    // Four prefixes at most: `/` and the first three directories.
    for (i, dir) in dirs.iter().enumerate().take(4) {
        if !paths.contains(&prefix) {
            paths.push(prefix.clone());
        }
        // The last element is the file name (or empty after a final
        // slash), not a directory.
        if i + 1 == dirs.len() {
            break;
        }
        prefix.push_str(dir);
        prefix.push('/');
    }
    let mut out = Vec::with_capacity(hosts.len() * paths.len());
    for h in &hosts {
        for p in &paths {
            out.push(format!("{h}{p}"));
        }
    }
    out
}

/// The stored form of an expression.
pub fn expression_hash(expression: &str) -> [u8; 32] {
    Sha256::digest(expression.as_bytes()).into()
}

fn prefix_of(hash: &[u8]) -> u32 {
    u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]])
}

// ---------------------------------------------------------------------------
// Feed lines

/// What one feed line holds.
#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    /// Blank, a comment, or a hosts-file line for the machine itself.
    Blank,
    /// One expression or more.
    Entries(Vec<String>),
    /// Something this reader does not understand.
    Skipped,
}

/// Addresses hosts-file blocklists point names at.
const SINK_ADDRESSES: [&str; 5] = ["0.0.0.0", "127.0.0.1", "::", "::1", "::0"];

/// Names hosts files list for the machine itself, not as entries.
const LOCAL_NAMES: [&str; 7] = [
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "0.0.0.0",
];

/// Reads one feed line: `# comment` and `! comment`; a URL (with or
/// without its scheme) for that page and what is under it; a host name,
/// optionally `*.`-prefixed, for the host and its subdomains; a hosts-file
/// line (`0.0.0.0 host ...`); or a `||host^` filter rule. Text after ` #`
/// is a comment. Hosts must have two labels or more, or be IP addresses.
pub fn parse_line(raw: &[u8]) -> Line {
    let Ok(line) = std::str::from_utf8(raw) else {
        return Line::Skipped;
    };
    let line = line.trim_start_matches('\u{feff}').trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
        return Line::Blank;
    }
    let line = match line.find(" #").or_else(|| line.find("\t#")) {
        Some(i) => line[..i].trim_end(),
        None => line,
    };
    let tokens: Vec<&str> = line.split_ascii_whitespace().collect();
    if tokens.len() >= 2 && SINK_ADDRESSES.contains(&tokens[0]) {
        let names: Vec<&str> = tokens[1..]
            .iter()
            .copied()
            .filter(|t| !LOCAL_NAMES.contains(&t.to_ascii_lowercase().as_str()))
            .collect();
        if names.is_empty() {
            return Line::Blank;
        }
        let entries: Option<Vec<String>> = names.iter().map(|n| host_expression(n)).collect();
        return entries.map_or(Line::Skipped, Line::Entries);
    }
    if tokens.len() != 1 {
        return Line::Skipped;
    }
    let token = tokens[0];
    let entry = if let Some(rule) = token.strip_prefix("||") {
        // `||host^`, optionally with `$options`; anything with a path or a
        // wildcard is a pattern this reader does not apply.
        match rule.split_once('^') {
            Some((host, rest)) if rest.is_empty() || rest.starts_with('$') => host_expression(host),
            _ => None,
        }
    } else if has_scheme(token) || token.contains('/') {
        url_expression(token)
    } else {
        host_expression(token.strip_prefix("*.").unwrap_or(token))
    };
    entry.map_or(Line::Skipped, |e| Line::Entries(vec![e]))
}

/// `host/` for a host name or address.
fn host_expression(token: &str) -> Option<String> {
    if token.is_empty()
        || token
            .bytes()
            .any(|b| matches!(b, b'/' | b'@' | b'?' | b'#' | b'*' | b'\\'))
    {
        return None;
    }
    let c = canonicalize(&format!("http://{token}/"))?;
    real_host(&c).then(|| format!("{}/", c.host))
}

/// `host/path` (and `?query`) for a URL.
fn url_expression(token: &str) -> Option<String> {
    let c = canonicalize(token)?;
    if !real_host(&c) {
        return None;
    }
    Some(match &c.query {
        Some(q) => format!("{}{}?{q}", c.host, c.path),
        None => format!("{}{}", c.host, c.path),
    })
}

/// An address, or a name with at least two labels: a lone label would be
/// a top-level domain or a local name.
fn real_host(c: &Canonical) -> bool {
    c.ip || c.host.contains('.')
}

/// Splits a streamed body into lines, without holding more than one line.
#[derive(Default)]
struct LineSplitter {
    buf: Vec<u8>,
    too_long: bool,
}

impl LineSplitter {
    /// Calls `f` with every line finished in `chunk`; `None` for a line
    /// longer than [`MAX_LINE`].
    fn push(&mut self, mut chunk: &[u8], f: &mut impl FnMut(Option<&[u8]>)) {
        while let Some(i) = chunk.iter().position(|&b| b == b'\n') {
            let part = &chunk[..i];
            if self.too_long || self.buf.len() + part.len() > MAX_LINE {
                f(None);
            } else if self.buf.is_empty() {
                f(Some(part));
            } else {
                self.buf.extend_from_slice(part);
                f(Some(&self.buf));
            }
            self.buf.clear();
            self.too_long = false;
            chunk = &chunk[i + 1..];
        }
        if !self.too_long {
            if self.buf.len() + chunk.len() > MAX_LINE {
                self.too_long = true;
                self.buf.clear();
            } else {
                self.buf.extend_from_slice(chunk);
            }
        }
    }

    /// The last line, when the body does not end with a line break.
    fn finish(&mut self, f: &mut impl FnMut(Option<&[u8]>)) {
        if self.too_long {
            f(None);
        } else if !self.buf.is_empty() {
            f(Some(&self.buf));
        }
        self.buf.clear();
        self.too_long = false;
    }
}

/// Turns a streamed feed body into entry hashes, a digest of the body and
/// counts.
#[derive(Default)]
pub struct FeedParser {
    lines: LineSplitter,
    body: Sha256,
    /// Hashes not yet taken by [`FeedParser::take`].
    pending: Vec<[u8; 32]>,
    /// Expressions read, duplicates included.
    pub entries: u64,
    /// Lines not understood.
    pub skipped: u64,
}

impl FeedParser {
    pub fn push(&mut self, chunk: &[u8]) {
        self.body.update(chunk);
        let (pending, entries, skipped) = (&mut self.pending, &mut self.entries, &mut self.skipped);
        self.lines
            .push(chunk, &mut |l| read_line(l, pending, entries, skipped));
    }

    pub fn finish(&mut self) {
        let (pending, entries, skipped) = (&mut self.pending, &mut self.entries, &mut self.skipped);
        self.lines
            .finish(&mut |l| read_line(l, pending, entries, skipped));
    }

    /// Hashes read so far.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Takes the hashes read so far.
    pub fn take(&mut self) -> Vec<[u8; 32]> {
        std::mem::take(&mut self.pending)
    }

    /// SHA-256 of every byte pushed.
    pub fn digest(&self) -> [u8; 32] {
        self.body.clone().finalize().into()
    }
}

fn read_line(
    line: Option<&[u8]>,
    pending: &mut Vec<[u8; 32]>,
    entries: &mut u64,
    skipped: &mut u64,
) {
    let Some(line) = line else {
        *skipped += 1;
        return;
    };
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    match parse_line(line) {
        Line::Blank => {}
        Line::Skipped => *skipped += 1,
        Line::Entries(es) => {
            for e in es {
                *entries += 1;
                pending.push(expression_hash(&e));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The in-memory prefix set

/// The first four bytes of every stored hash, sorted and deduplicated.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrefixSet {
    prefixes: Box<[u32]>,
}

impl PrefixSet {
    pub fn new(mut prefixes: Vec<u32>) -> PrefixSet {
        prefixes.sort_unstable();
        prefixes.dedup();
        PrefixSet {
            prefixes: prefixes.into_boxed_slice(),
        }
    }

    pub fn contains(&self, prefix: u32) -> bool {
        self.prefixes.binary_search(&prefix).is_ok()
    }

    pub fn len(&self) -> usize {
        self.prefixes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }

    /// Bytes the prefixes take.
    pub fn memory(&self) -> usize {
        self.prefixes.len() * std::mem::size_of::<u32>()
    }
}

/// A URL matched by a feed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub feed: String,
    /// The expression of the URL that the feed lists.
    pub expression: String,
}

/// What every instance holds: the prefix set, and the feed generations it
/// was loaded at.
#[derive(Default)]
pub struct Reputation {
    set: RwLock<Arc<PrefixSet>>,
    fingerprint: Mutex<Option<String>>,
    /// Poked when a feed changed, so the prefix set is reloaded without
    /// waiting for the next poll.
    pub wake: Notify,
}

impl Reputation {
    /// The prefix set in use.
    pub fn prefixes(&self) -> Arc<PrefixSet> {
        self.set.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Replaces the prefix set (tests and benchmarks; the worker loads it
    /// from the database).
    pub fn install(&self, set: PrefixSet) {
        *self.set.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(set);
    }

    /// The expressions of `url` whose prefixes are in the set, with their
    /// hashes. Empty for a URL no feed can list, without a query.
    pub fn candidates(&self, url: &str) -> Vec<(String, [u8; 32])> {
        let set = self.prefixes();
        if set.is_empty() {
            return Vec::new();
        }
        let Some(c) = canonicalize(url) else {
            return Vec::new();
        };
        lookup_expressions(&c)
            .into_iter()
            .filter_map(|e| {
                let h = expression_hash(&e);
                set.contains(prefix_of(&h)).then_some((e, h))
            })
            .collect()
    }

    /// Whether any feed lists `url`: the most specific listed expression,
    /// and the first feed (by name) that lists it.
    pub async fn check(&self, db: &Db, url: &str) -> Result<Option<Hit>, DbError> {
        let candidates = self.candidates(url);
        if candidates.is_empty() {
            return Ok(None);
        }
        let hashes: Vec<Vec<u8>> = candidates.iter().map(|(_, h)| h.to_vec()).collect();
        let rows = db
            .timed(
                sqlx::query(
                    "SELECT hash, feed FROM reputation_hashes WHERE hash = ANY($1) ORDER BY feed",
                )
                .bind(&hashes)
                .fetch_all(db.pool()),
            )
            .await?;
        let mut found: Vec<(Vec<u8>, String)> = Vec::with_capacity(rows.len());
        for row in rows {
            found.push((row.try_get("hash")?, row.try_get("feed")?));
        }
        Ok(candidates.into_iter().find_map(|(expression, h)| {
            found
                .iter()
                .find(|(fh, _)| fh.as_slice() == h)
                .map(|(_, feed)| Hit {
                    feed: feed.clone(),
                    expression,
                })
        }))
    }

    /// Reloads the prefix set if any feed's entries changed since it was
    /// loaded. Returns whether it did.
    pub async fn reload(&self, db: &Db) -> Result<bool, DbError> {
        let fp = feed_fingerprint(db).await?;
        if self
            .fingerprint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_deref()
            == Some(fp.as_str())
        {
            return Ok(false);
        }
        // Read after the fingerprint: a change while this loads moves the
        // fingerprint past the one kept, and the next poll loads again.
        let set = load_prefixes(db).await?;
        self.install(set);
        *self.fingerprint.lock().unwrap_or_else(|e| e.into_inner()) = Some(fp);
        Ok(true)
    }
}

/// Every feed's generation, which moves whenever its entries change (and
/// when a feed is added or removed).
async fn feed_fingerprint(db: &Db) -> Result<String, DbError> {
    db.timed(
        sqlx::query_scalar(
            "SELECT coalesce(string_agg(name || ':' || generation, ',' ORDER BY name), '')
             FROM reputation_feeds",
        )
        .fetch_one(db.pool()),
    )
    .await
}

/// Reads every stored hash in pages, in hash order, keeping its prefix.
async fn load_prefixes(db: &Db) -> Result<PrefixSet, DbError> {
    let mut prefixes = Vec::new();
    let mut after: Vec<u8> = Vec::new();
    loop {
        let page: Vec<Vec<u8>> = db
            .timed(
                sqlx::query_scalar(
                    "SELECT hash FROM reputation_hashes WHERE hash > $1 ORDER BY hash LIMIT $2",
                )
                .bind(&after)
                .bind(LOAD_PAGE)
                .fetch_all(db.pool()),
            )
            .await?;
        let full = page.len() as i64 == LOAD_PAGE;
        for h in &page {
            if h.len() >= PREFIX_BYTES {
                prefixes.push(prefix_of(h));
            }
        }
        match page.into_iter().next_back() {
            Some(last) if full => after = last,
            _ => break,
        }
    }
    Ok(PrefixSet::new(prefixes))
}

// ---------------------------------------------------------------------------
// Screening links

/// Refuses the request if any of `urls` (a field name and its URL), or any
/// URL their redirect chains lead to, is on a feed. Each URL is checked
/// once, and the link's own URLs before any chain is followed. Every URL is
/// also scored for lookalikes: the ones flagged are returned, so that the
/// link, once it is written, is held for review ([`crate::abuse::hold`]).
pub(crate) async fn screen(app: &App, urls: &[(String, &str)]) -> Result<Flags, ApiError> {
    let mut flags = Flags::default();
    match find_listed(app, urls, Purpose::Write, &mut flags).await {
        Ok(None) => Ok(flags),
        Ok(Some(l)) => Err(blocked(&l.field, l.hop.as_ref(), &l.hit)),
        Err(e) => {
            app.metrics.db_error(DbOp::Reputation);
            Err(e.into())
        }
    }
}

/// The most URLs of one screening held for review: as many as one
/// screening visits.
pub(crate) const MAX_FLAGS: usize = 32;

/// A URL that looks like a protected brand, found when a link was screened:
/// one of its own URLs, or one its redirect chains lead to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Flag {
    /// The field whose URL, or whose chain, it is.
    pub field: String,
    /// The URL scored.
    pub url: String,
    /// Hops from the field's own URL: 0 for that URL.
    pub hop: u8,
    pub finding: Finding,
}

/// The URLs one screening flagged, each once, at most [`MAX_FLAGS`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Flags(Vec<Flag>);

impl Flags {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Flag> {
        self.0.iter()
    }

    /// Adds `flag` unless its URL is already flagged or the list is full.
    fn push(&mut self, flag: Flag) {
        if self.0.len() < MAX_FLAGS && !self.0.iter().any(|f| f.url == flag.url) {
            self.0.push(flag);
        }
    }
}

/// Why URLs are screened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Purpose {
    /// A link is being written: a listed URL refuses the write, and hosts
    /// are scored for lookalikes.
    Write,
    /// A stored link is rechecked ([`Recheck`]): a listed URL takes it
    /// down. Hosts were scored when the link was written.
    Recheck,
}

/// A URL a feed lists, among a link's URLs or the URLs their chains reach.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Listed {
    /// The field whose URL, or whose chain, it is.
    pub field: String,
    /// The hop of the chain, when it is not the field's own URL.
    pub hop: Option<Hop>,
    pub hit: Hit,
}

impl Listed {
    /// In words, for a moderation case's note.
    fn describe(&self, url: &str) -> String {
        match &self.hop {
            None => format!(
                "{} {url} is on the {} blocklist (as {})",
                self.field, self.hit.feed, self.hit.expression
            ),
            Some(hop) => format!(
                "{} {url} leads, {} hop{} on, to {}, on the {} blocklist (as {})",
                self.field,
                hop.depth,
                if hop.depth == 1 { "" } else { "s" },
                hop.url,
                self.hit.feed,
                self.hit.expression
            ),
        }
    }
}

/// The first of `urls`, or of the URLs their redirect chains lead to, that
/// a feed lists. The link's own URLs are checked before any chain is
/// followed, and each depth of the chains before the next is asked for.
async fn find_listed(
    app: &App,
    urls: &[(String, &str)],
    purpose: Purpose,
    flags: &mut Flags,
) -> Result<Option<Listed>, DbError> {
    let mut starts: Vec<&str> = Vec::with_capacity(urls.len());
    for (field, url) in urls {
        if starts.contains(url) {
            continue;
        }
        starts.push(url);
        if let Some(hit) = check_hop(app, field, url, 0, purpose, flags).await? {
            return Ok(Some(Listed {
                field: field.clone(),
                hop: None,
                hit,
            }));
        }
    }
    let follow = app.cfg.reputation.chain;
    if follow == ChainFollow::Off || starts.is_empty() {
        return Ok(None);
    }
    let locate = |u: &Url| locate(app, u);
    let scope = ChainScope {
        locate: &locate,
        fetcher: match follow {
            ChainFollow::All => app.hops.as_ref().map(|h| h as &dyn HopFetcher),
            _ => None,
        },
        deadline: Instant::now() + app.cfg.reputation.chain_timeout,
    };
    // Each depth is scored before the next is asked for, so a chain stops
    // at its first listed URL and that URL is never requested.
    let mut walk = Walk::new(&starts);
    let result = loop {
        if !walk.step(&app.resolver, &scope).await {
            break Ok(None);
        }
        let chain = walk.chain();
        match check_level(app, urls, chain, walk.level(), purpose, flags).await {
            Ok(None) => {}
            found => break found,
        }
    };
    let chain = walk.chain();
    app.metrics.chain_unresolved.add(chain.unresolved as u64);
    app.metrics.chain_cut.add(chain.cut as u64);
    result
}

/// Scores and checks the hops `level` of `chain`, counting them.
async fn check_level(
    app: &App,
    urls: &[(String, &str)],
    chain: &Chain,
    level: std::ops::Range<usize>,
    purpose: Purpose,
    flags: &mut Flags,
) -> Result<Option<Listed>, DbError> {
    for i in level {
        let hop = &chain.hops[i];
        match hop.via {
            Via::Link => app.metrics.chain_link_hops.inc(),
            _ => app.metrics.chain_redirect_hops.inc(),
        }
        let start = &chain.start_of(i).url;
        let field = urls
            .iter()
            .find(|(_, u)| u == start)
            .map_or("url", |(f, _)| f.as_str());
        if let Some(hit) = check_hop(app, field, &hop.url, hop.depth, purpose, flags).await? {
            return Ok(Some(Listed {
                field: field.to_owned(),
                hop: Some(hop.clone()),
                hit,
            }));
        }
    }
    Ok(None)
}

/// Looks one URL of a chain up in the feeds and, when a link is written,
/// scores it for lookalikes, adding it to `flags` if it is one.
async fn check_hop(
    app: &App,
    field: &str,
    url: &str,
    hop: u8,
    purpose: Purpose,
    flags: &mut Flags,
) -> Result<Option<Hit>, DbError> {
    app.metrics.reputation_checks.inc();
    if purpose == Purpose::Write
        && let Some(flag) = flag_lookalike(app, field, url, hop)
    {
        flags.push(flag);
    }
    let hit = app.reputation.check(&app.db, url).await?;
    if let (Some(hit), Purpose::Write) = (&hit, purpose) {
        app.metrics.reputation_blocked.inc();
        tracing::info!(field, hop, feed = %hit.feed, expression = %hit.expression,
            "destination refused: on a blocklist");
    }
    Ok(hit)
}

/// The refusal for a URL on a feed: the field's own URL, or a `hop` its
/// chain leads to.
fn blocked(field: &str, hop: Option<&Hop>, hit: &Hit) -> ApiError {
    let message = match hop {
        None => format!(
            "{field} is on the {} blocklist (as {})",
            hit.feed, hit.expression
        ),
        Some(hop) => format!(
            "{field} leads, {} hop{} on, to a URL on the {} blocklist (as {})",
            hop.depth,
            if hop.depth == 1 { "" } else { "s" },
            hit.feed,
            hit.expression
        ),
    };
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "destination_blocked",
        message,
    )
}

/// Whether `url` is on one of this deployment's domains, and the link it
/// names there, the way a redirect would route it: the default domain by
/// the host of `RELINK_PUBLIC_BASE_URL`, custom domains by the verified
/// ones loaded on this instance.
pub(crate) fn locate(app: &App, url: &Url) -> Local {
    let Some(host) = url.host_str() else {
        return Local::Foreign;
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let path = url.path().strip_prefix('/').unwrap_or_default();
    let key = if host == app.cfg.default_host {
        match site::target(path, None) {
            Target::Code(code) | Target::Preview(code) if !code.contains('/') => {
                link_key(None, &code)
            }
            _ => return Local::Ours,
        }
    } else if let Some(domain) = app.domains.get(&host) {
        match site::target(path, Some(&domain.settings)) {
            Target::Code(code) | Target::Preview(code) => link_key(Some(domain.id), &code),
            _ => return Local::Ours,
        }
    } else {
        return Local::Foreign;
    };
    Local::Link(key)
}

/// Scores the host of `url` against the configured brands and counts and
/// logs a lookalike (relink_core::lookalike). The link is still written,
/// and held for review: a flagged host is evidence, not proof of abuse.
fn flag_lookalike(app: &App, field: &str, url: &str, hop: u8) -> Option<Flag> {
    let brands = &app.cfg.reputation.brands;
    let parsed = Url::parse(url).ok()?;
    let host = parsed.host_str().unwrap_or_default();
    let finding = brands.assess(host).filter(|f| f.flagged())?;
    app.metrics.lookalike_flagged.inc();
    tracing::info!(
        field,
        hop,
        host = %host,
        label = %finding.label,
        brand = finding.brand.as_deref().unwrap_or(""),
        signal = finding.signal.as_str(),
        score = finding.score,
        "destination looks like a protected brand"
    );
    Some(Flag {
        field: field.to_owned(),
        url: url.to_owned(),
        hop,
        finding,
    })
}

// ---------------------------------------------------------------------------
// Fetching feeds

/// A feed claimed for one fetch.
#[derive(Clone, Debug)]
struct Claimed {
    name: String,
    url: String,
    etag: Option<String>,
    last_modified: Option<String>,
}

/// How a fetch ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Refresh {
    /// 304: nothing to read.
    NotModified,
    /// The same body as last time, or the same entries.
    Unchanged { entries: u64 },
    /// New entries were applied.
    Changed {
        entries: u64,
        added: u64,
        removed: u64,
    },
}

/// Keeps the stored feed list in step with the configuration, fetches due
/// feeds when this instance fetches, and reloads the prefix set when the
/// entries changed. Runs on every instance.
pub struct ReputationWorker {
    db: Db,
    cfg: ReputationConfig,
    reputation: Arc<Reputation>,
    metrics: Arc<Metrics>,
    client: reqwest::Client,
    synced: bool,
}

impl ReputationWorker {
    pub fn new(
        db: Db,
        cfg: ReputationConfig,
        reputation: Arc<Reputation>,
        metrics: Arc<Metrics>,
    ) -> Result<ReputationWorker, reqwest::Error> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 5 {
                    attempt.error("more than 5 redirects")
                } else if allowed_feed_url(attempt.url()) {
                    attempt.follow()
                } else {
                    attempt.error("redirected away from https")
                }
            }))
            .connect_timeout(cfg.timeout)
            .user_agent("relink-reputation/1.0")
            .build()?;
        Ok(ReputationWorker {
            db,
            cfg,
            reputation,
            metrics,
            client,
            synced: false,
        })
    }

    pub async fn run(mut self, mut stop: watch::Receiver<bool>) {
        let reputation = self.reputation.clone();
        loop {
            tokio::select! {
                _ = self.round() => {}
                _ = stopped(&mut stop) => return,
            }
            tokio::select! {
                _ = tokio::time::sleep(self.cfg.poll) => {}
                _ = reputation.wake.notified() => {}
                _ = stopped(&mut stop) => return,
            }
        }
    }

    /// One round: the feed list, every due feed, then the prefix set.
    pub async fn round(&mut self) {
        if self.cfg.fetch {
            if !self.synced {
                match self.sync_feeds().await {
                    Ok(()) => self.synced = true,
                    Err(e) => {
                        self.metrics.db_error(DbOp::Reputation);
                        tracing::warn!(error = %e, "could not store the configured blocklist feeds");
                    }
                }
            }
            // Each feed at most once a round, so a feed due again at once
            // (a refresh shorter than its fetch) cannot starve the reload.
            for _ in 0..MAX_FEEDS {
                match self.claim().await {
                    Ok(Some(feed)) => self.refresh(feed).await,
                    Ok(None) => break,
                    Err(e) => {
                        self.metrics.db_error(DbOp::Reputation);
                        tracing::warn!(error = %e, "could not claim a blocklist feed");
                        break;
                    }
                }
            }
        }
        match self.reputation.reload(&self.db).await {
            Ok(true) => {
                let set = self.reputation.prefixes();
                tracing::info!(
                    prefixes = set.len(),
                    bytes = set.memory(),
                    "blocklist loaded"
                );
            }
            Ok(false) => {}
            Err(e) => {
                self.metrics.db_error(DbOp::Reputation);
                tracing::warn!(error = %e, "could not load the blocklist");
            }
        }
    }

    /// Makes the stored feeds the configured ones: new feeds are due at
    /// once, a feed whose URL changed starts over, removed feeds go with
    /// their entries.
    async fn sync_feeds(&self) -> Result<(), DbError> {
        let Some(feeds) = &self.cfg.feeds else {
            return Ok(());
        };
        let names: Vec<&str> = feeds.iter().map(|f| f.name.as_str()).collect();
        let urls: Vec<&str> = feeds.iter().map(|f| f.url.as_str()).collect();
        let refresh = self.cfg.refresh.as_secs().clamp(1, 604_800) as i32;
        let db = &self.db;
        let mut tx = db.timed(db.begin()).await?;
        let removed = db
            .timed(
                sqlx::query("DELETE FROM reputation_feeds WHERE name <> ALL($1)")
                    .bind(&names)
                    .execute(&mut *tx),
            )
            .await?
            .rows_affected();
        db.timed(
            sqlx::query(
                "INSERT INTO reputation_feeds (name, url, refresh_s)
                 SELECT n, u, $3 FROM unnest($1::text[], $2::text[]) AS f (n, u)
                 ON CONFLICT (name) DO UPDATE SET
                   refresh_s = EXCLUDED.refresh_s,
                   etag = CASE WHEN reputation_feeds.url = EXCLUDED.url
                               THEN reputation_feeds.etag END,
                   last_modified = CASE WHEN reputation_feeds.url = EXCLUDED.url
                                        THEN reputation_feeds.last_modified END,
                   body_sha256 = CASE WHEN reputation_feeds.url = EXCLUDED.url
                                      THEN reputation_feeds.body_sha256 END,
                   next_fetch_at = CASE WHEN reputation_feeds.url = EXCLUDED.url
                                        THEN least(reputation_feeds.next_fetch_at,
                                                   now() + make_interval(secs => EXCLUDED.refresh_s))
                                        ELSE now() END,
                   url = EXCLUDED.url",
            )
            .bind(&names)
            .bind(&urls)
            .bind(refresh)
            .execute(&mut *tx),
        )
        .await?;
        if removed > 0 {
            notify_changed(db, &mut tx).await?;
        }
        db.timed(tx.commit()).await?;
        if removed > 0 {
            tracing::info!(
                feeds = removed,
                "blocklist feeds no longer configured were removed"
            );
        }
        Ok(())
    }

    /// Claims the feed due longest, keeping other fetchers off it for
    /// longer than a fetch can take.
    async fn claim(&self) -> Result<Option<Claimed>, DbError> {
        let lease = (self.cfg.timeout + Duration::from_secs(60)).as_secs_f64();
        let row = self
            .db
            .timed(
                sqlx::query(
                    "UPDATE reputation_feeds f SET next_fetch_at = now() + make_interval(secs => $1)
                     WHERE f.name = (SELECT name FROM reputation_feeds
                                     WHERE next_fetch_at <= now()
                                     ORDER BY next_fetch_at LIMIT 1
                                     FOR UPDATE SKIP LOCKED)
                     RETURNING name, url, etag, last_modified",
                )
                .bind(lease)
                .fetch_optional(self.db.pool()),
            )
            .await?;
        row.map(|r| {
            Ok(Claimed {
                name: r.try_get("name")?,
                url: r.try_get("url")?,
                etag: r.try_get("etag")?,
                last_modified: r.try_get("last_modified")?,
            })
        })
        .transpose()
        .map_err(|e: sqlx::Error| DbError::from(e))
    }

    /// Fetches and applies one feed, and records how it went.
    async fn refresh(&self, feed: Claimed) {
        let outcome = match tokio::time::timeout(self.cfg.timeout, self.fetch(&feed)).await {
            Ok(r) => r,
            Err(_) => Err(format!(
                "did not finish within {} ms",
                self.cfg.timeout.as_millis()
            )),
        };
        match outcome {
            Ok(Refresh::NotModified) | Ok(Refresh::Unchanged { .. }) => {
                self.metrics.reputation_unchanged.inc();
                tracing::debug!(feed = %feed.name, "blocklist feed unchanged");
            }
            Ok(Refresh::Changed {
                entries,
                added,
                removed,
            }) => {
                self.metrics.reputation_updates.inc();
                tracing::info!(feed = %feed.name, entries, added, removed, "blocklist feed updated");
            }
            Err(reason) => {
                self.metrics.reputation_failures.inc();
                tracing::warn!(feed = %feed.name, error = %reason, "blocklist feed fetch failed; keeping its entries");
                if let Err(e) = self.record_failure(&feed.name, &reason).await {
                    self.metrics.db_error(DbOp::Reputation);
                    tracing::warn!(error = %e, "could not record a blocklist feed failure");
                }
            }
        }
    }

    async fn record_failure(&self, name: &str, reason: &str) -> Result<(), DbError> {
        let reason: String = reason.chars().take(300).collect();
        self.db
            .timed(
                sqlx::query(
                    "UPDATE reputation_feeds SET
                       failures = failures + 1,
                       last_error = $2,
                       next_fetch_at = now() + make_interval(secs =>
                         least(refresh_s::double precision, $3 * power(2, least(failures, 12))))
                     WHERE name = $1",
                )
                .bind(name)
                .bind(&reason)
                .bind(RETRY_BASE_S)
                .execute(self.db.pool()),
            )
            .await
            .map(|_| ())
    }

    /// Downloads a feed and, if its entries changed, replaces them. The
    /// whole body is read inside one transaction, into a temporary table,
    /// so nothing changes unless all of it was read.
    async fn fetch(&self, feed: &Claimed) -> Result<Refresh, String> {
        let mut req = self.client.get(&feed.url);
        if let Some(e) = &feed.etag {
            req = req.header(header::IF_NONE_MATCH, e);
        }
        if let Some(m) = &feed.last_modified {
            req = req.header(header::IF_MODIFIED_SINCE, m);
        }
        let mut resp = req.send().await.map_err(describe)?;
        let header_text = |name: header::HeaderName, max: usize| {
            resp.headers()
                .get(&name)
                .and_then(|v| v.to_str().ok())
                .filter(|v| v.len() <= max)
                .map(str::to_owned)
        };
        // As long as the table keeps; a longer one is not sent back.
        let etag = header_text(header::ETAG, 512);
        let last_modified = header_text(header::LAST_MODIFIED, 128);
        let db = &self.db;
        if resp.status() == StatusCode::NOT_MODIFIED {
            db.timed(
                sqlx::query(
                    "UPDATE reputation_feeds SET
                       etag = coalesce($2, etag), last_modified = coalesce($3, last_modified),
                       fetched_at = now(), failures = 0, last_error = NULL,
                       next_fetch_at = now() + make_interval(secs => refresh_s)
                     WHERE name = $1",
                )
                .bind(&feed.name)
                .bind(&etag)
                .bind(&last_modified)
                .execute(db.pool()),
            )
            .await
            .map_err(|e| e.to_string())?;
            return Ok(Refresh::NotModified);
        }
        if !resp.status().is_success() {
            return Err(format!("answered {}", resp.status().as_u16()));
        }
        if resp
            .content_length()
            .is_some_and(|n| n > self.cfg.max_bytes)
        {
            return Err(format!("is larger than {} bytes", self.cfg.max_bytes));
        }

        let sql_err = |e: sqlx::Error| DbError::from(e).to_string();
        let mut tx = db.begin().await.map_err(sql_err)?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SET LOCAL statement_timeout = {}",
            self.cfg.timeout.as_millis()
        )))
        .execute(&mut *tx)
        .await
        .map_err(sql_err)?;
        // Locked for the whole fetch; it also tells a feed removed since
        // the claim.
        let Some(row) = sqlx::query(
            "SELECT entries, body_sha256 FROM reputation_feeds WHERE name = $1 FOR UPDATE",
        )
        .bind(&feed.name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(sql_err)?
        else {
            return Err("was removed while it was fetched".into());
        };
        let previous: i32 = row.try_get("entries").map_err(sql_err)?;
        let previous_body: Option<Vec<u8>> = row.try_get("body_sha256").map_err(sql_err)?;
        sqlx::query(
            "CREATE TEMPORARY TABLE reputation_incoming (hash bytea PRIMARY KEY) ON COMMIT DROP",
        )
        .execute(&mut *tx)
        .await
        .map_err(sql_err)?;

        let mut parser = FeedParser::default();
        let mut bytes: u64 = 0;
        let mut distinct: u64 = 0;
        let max_entries = self.cfg.max_entries;
        let mut flush = async |parser: &mut FeedParser,
                               tx: &mut sqlx::Transaction<'_, sqlx::Postgres>|
               -> Result<(), String> {
            let hashes: Vec<Vec<u8>> = parser.take().iter().map(|h| h.to_vec()).collect();
            if hashes.is_empty() {
                return Ok(());
            }
            distinct += sqlx::query(
                "INSERT INTO reputation_incoming (hash) SELECT unnest($1::bytea[])
                 ON CONFLICT DO NOTHING",
            )
            .bind(&hashes)
            .execute(&mut **tx)
            .await
            .map_err(sql_err)?
            .rows_affected();
            if distinct > max_entries {
                return Err(format!("has more than {max_entries} entries"));
            }
            Ok(())
        };
        while let Some(chunk) = resp.chunk().await.map_err(describe)? {
            bytes += chunk.len() as u64;
            if bytes > self.cfg.max_bytes {
                return Err(format!("is larger than {} bytes", self.cfg.max_bytes));
            }
            parser.push(&chunk);
            if parser.pending() >= INSERT_CHUNK {
                flush(&mut parser, &mut tx).await?;
            }
        }
        parser.finish();
        flush(&mut parser, &mut tx).await?;
        let body = parser.digest();
        let skipped = i32::try_from(parser.skipped).unwrap_or(i32::MAX);
        let entries = i32::try_from(distinct).unwrap_or(i32::MAX);

        let same_body = previous_body.as_deref() == Some(&body[..]);
        if distinct == 0 && previous > 0 && !same_body {
            // A feed that suddenly lists nothing is far more often broken
            // than cleared; its old entries stay until it lists some again.
            return Err(format!(
                "has no entries ({} lines not understood); keeping the {previous} it had",
                parser.skipped
            ));
        }
        let (added, removed) = if same_body {
            (0, 0)
        } else {
            let removed = sqlx::query(
                "DELETE FROM reputation_hashes h WHERE h.feed = $1
                 AND NOT EXISTS (SELECT 1 FROM reputation_incoming i WHERE i.hash = h.hash)",
            )
            .bind(&feed.name)
            .execute(&mut *tx)
            .await
            .map_err(sql_err)?
            .rows_affected();
            let added = sqlx::query(
                "INSERT INTO reputation_hashes (hash, feed)
                 SELECT hash, $1 FROM reputation_incoming ON CONFLICT DO NOTHING",
            )
            .bind(&feed.name)
            .execute(&mut *tx)
            .await
            .map_err(sql_err)?
            .rows_affected();
            (added, removed)
        };
        let changed = added > 0 || removed > 0;
        sqlx::query(
            "UPDATE reputation_feeds SET
               etag = $2, last_modified = $3, body_sha256 = $4,
               entries = CASE WHEN $7 THEN entries ELSE $5 END,
               skipped = CASE WHEN $7 THEN skipped ELSE $6 END,
               fetched_at = now(), failures = 0, last_error = NULL,
               next_fetch_at = now() + make_interval(secs => refresh_s),
               generation = generation + CASE WHEN $8 THEN 1 ELSE 0 END,
               changed_at = CASE WHEN $8 THEN now() ELSE changed_at END
             WHERE name = $1",
        )
        .bind(&feed.name)
        .bind(&etag)
        .bind(&last_modified)
        .bind(&body[..])
        .bind(entries)
        .bind(skipped)
        .bind(same_body)
        .bind(changed)
        .execute(&mut *tx)
        .await
        .map_err(sql_err)?;
        if changed {
            notify_changed(db, &mut tx)
                .await
                .map_err(|e| e.to_string())?;
        }
        tx.commit().await.map_err(sql_err)?;
        Ok(if changed {
            Refresh::Changed {
                entries: distinct,
                added,
                removed,
            }
        } else {
            Refresh::Unchanged {
                entries: if same_body { previous as u64 } else { distinct },
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Rechecking stored links

/// The recheck sweep's settings (`RELINK_REPUTATION_RECHECK_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecheckConfig {
    /// From the start of one sweep to the start of the next; `None` when
    /// this instance takes no part (`RELINK_REPUTATION_RECHECK_S=0`).
    pub interval: Option<Duration>,
    /// Links handed out to an instance at a time.
    pub batch: u32,
    /// Links of a batch screened at once.
    pub concurrency: u32,
    /// Why a link is taken down when its case has no reports to say.
    pub reason: AbuseCategory,
}

impl Default for RecheckConfig {
    fn default() -> RecheckConfig {
        RecheckConfig {
            interval: Some(Duration::from_secs(86_400)),
            batch: 200,
            concurrency: 4,
            reason: AbuseCategory::Phishing,
        }
    }
}

impl RecheckConfig {
    /// How long an instance holds a batch: long enough for every link of it
    /// to walk its chains until `chain_timeout` and a few queries more, at
    /// `concurrency` links at once, and a minute to spare.
    pub fn lease(&self, chain_timeout: Duration) -> Duration {
        let rounds = self.batch.div_ceil(self.concurrency.max(1));
        (chain_timeout + Duration::from_secs(5)) * rounds + Duration::from_secs(60)
    }
}

/// What a claim on the sweep found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    /// Links `first..=last` to recheck, held under `token`.
    Batch { first: i64, last: i64, token: i64 },
    /// The sweep in progress ended: every batch of it is done.
    Finished { links: i64, taken_down: i64 },
    /// Nothing to do here: no sweep is due, or every batch left is held by
    /// another instance.
    Idle,
}

/// What one [`Recheck::round`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// Rechecked a batch of `links`, taking `taken_down` of them down.
    Batch { links: u64, taken_down: u64 },
    /// Ended the sweep.
    Finished,
    /// Found nothing to do, or failed; the worker waits for its poll.
    Idle,
}

/// Re-screens every stored link against the feeds once per interval,
/// shared by every instance that takes part: a link whose URLs, or the
/// URLs its redirect chains reach, a feed now lists is taken down as a
/// report on it would take it down ([`crate::abuse::take_down_listed`]).
pub struct Recheck {
    app: Arc<App>,
    cfg: RecheckConfig,
    lease: Duration,
}

impl Recheck {
    /// `None` when this instance takes no part.
    pub fn new(app: Arc<App>) -> Option<Recheck> {
        let cfg = app.cfg.reputation.recheck;
        cfg.interval?;
        let lease = cfg.lease(app.cfg.reputation.chain_timeout);
        Some(Recheck { app, cfg, lease })
    }

    /// Rounds until `stop`: at once after a batch, otherwise after the
    /// reputation poll.
    pub async fn run(self, mut stop: watch::Receiver<bool>) {
        loop {
            let progress = tokio::select! {
                p = self.round() => p,
                _ = stopped(&mut stop) => return,
            };
            if matches!(progress, Progress::Batch { .. }) {
                continue;
            }
            tokio::select! {
                _ = tokio::time::sleep(self.app.cfg.reputation.poll) => {}
                _ = stopped(&mut stop) => return,
            }
        }
    }

    /// Claims a batch and rechecks it, or ends or begins a sweep. Nothing
    /// is claimed while no feed lists anything: no link could fail.
    pub async fn round(&self) -> Progress {
        let app = &self.app;
        if app.reputation.prefixes().is_empty() {
            return Progress::Idle;
        }
        let claim = match self.claim().await {
            Ok(c) => c,
            Err(e) => {
                app.metrics.db_error(DbOp::Reputation);
                tracing::warn!(error = %e, "could not claim links to recheck");
                return Progress::Idle;
            }
        };
        let (first, last, token) = match claim {
            Claim::Idle => return Progress::Idle,
            Claim::Finished { links, taken_down } => {
                app.metrics.reputation_recheck_sweeps.inc();
                tracing::info!(
                    links,
                    taken_down,
                    "blocklist recheck of every link finished"
                );
                return Progress::Finished;
            }
            Claim::Batch { first, last, token } => (first, last, token),
        };
        // Within the lease, with time left to record the batch done; one
        // that overruns it is taken up again once the lease runs out.
        let budget = self.lease.saturating_sub(Duration::from_secs(30));
        let outcome = match tokio::time::timeout(budget, self.batch(first, last)).await {
            Ok(r) => r,
            Err(_) => {
                tracing::warn!(
                    first,
                    last,
                    "a blocklist recheck batch did not finish within its lease"
                );
                return Progress::Idle;
            }
        };
        match outcome {
            Ok((links, taken_down)) => {
                if let Err(e) = self.complete(first, token, links, taken_down).await {
                    app.metrics.db_error(DbOp::Reputation);
                    tracing::warn!(error = %e, first, last,
                        "could not record a blocklist recheck batch done; it will be rechecked");
                }
                Progress::Batch { links, taken_down }
            }
            Err(e) => {
                app.metrics.db_error(DbOp::Reputation);
                tracing::warn!(error = %e, first, last,
                    "a blocklist recheck batch failed; it will be retried");
                if let Err(e) = self.release(first, token).await {
                    tracing::warn!(error = %e, first, "could not release a blocklist recheck batch");
                }
                Progress::Idle
            }
        }
    }

    /// Under the lock of the sweep's row: a batch whose holder's lease ran
    /// out, else the next links of the sweep in progress, beginning a sweep
    /// if one is due, else the end of the sweep when no batch is left.
    pub async fn claim(&self) -> Result<Claim, DbError> {
        let db = &self.app.db;
        let interval = self.cfg.interval.unwrap_or_default().as_secs_f64();
        let lease = self.lease.as_secs_f64();
        let batch = i64::from(self.cfg.batch);
        let mut bytes = [0u8; 8];
        secure_random(&mut bytes);
        let token = i64::from_le_bytes(bytes);
        db.timed(async {
            let mut tx = db.begin().await?;
            let row = sqlx::query(
                "SELECT active, next_id, \
                        coalesce(started_at <= now() - make_interval(secs => $1), true) AS due \
                   FROM reputation_sweep FOR UPDATE",
            )
            .bind(interval)
            .fetch_one(&mut *tx)
            .await?;
            let active: bool = row.try_get("active")?;
            let mut next_id: i64 = row.try_get("next_id")?;
            if active {
                let lapsed = sqlx::query(
                    "UPDATE reputation_sweep_batches \
                        SET lease_until = now() + make_interval(secs => $1), token = $2 \
                      WHERE first_id = (SELECT first_id FROM reputation_sweep_batches \
                                         WHERE lease_until <= now() ORDER BY first_id LIMIT 1) \
                  RETURNING first_id, last_id",
                )
                .bind(lease)
                .bind(token)
                .fetch_optional(&mut *tx)
                .await?;
                if let Some(r) = lapsed {
                    let claim = Claim::Batch {
                        first: r.try_get("first_id")?,
                        last: r.try_get("last_id")?,
                        token,
                    };
                    tx.commit().await?;
                    return Ok(claim);
                }
            } else if row.try_get("due")? {
                sqlx::query(
                    "UPDATE reputation_sweep SET active = true, started_at = now(), next_id = 0, \
                            links = 0, taken_down = 0",
                )
                .execute(&mut *tx)
                .await?;
                next_id = 0;
            } else {
                return Ok(Claim::Idle);
            }
            let last: Option<i64> = sqlx::query_scalar(
                "SELECT max(id) FROM (SELECT id FROM links WHERE id > $1 ORDER BY id LIMIT $2) s",
            )
            .bind(next_id)
            .bind(batch)
            .fetch_one(&mut *tx)
            .await?;
            let claim = if let Some(last) = last {
                sqlx::query(
                    "INSERT INTO reputation_sweep_batches (first_id, last_id, lease_until, token) \
                     VALUES ($1, $2, now() + make_interval(secs => $3), $4)",
                )
                .bind(next_id + 1)
                .bind(last)
                .bind(lease)
                .bind(token)
                .execute(&mut *tx)
                .await?;
                sqlx::query("UPDATE reputation_sweep SET next_id = $1")
                    .bind(last)
                    .execute(&mut *tx)
                    .await?;
                Claim::Batch {
                    first: next_id + 1,
                    last,
                    token,
                }
            } else {
                let ended = sqlx::query(
                    "UPDATE reputation_sweep SET active = false, finished_at = now() \
                      WHERE NOT EXISTS (SELECT 1 FROM reputation_sweep_batches) \
                  RETURNING links, taken_down",
                )
                .fetch_optional(&mut *tx)
                .await?;
                match ended {
                    Some(r) => Claim::Finished {
                        links: r.try_get("links")?,
                        taken_down: r.try_get("taken_down")?,
                    },
                    None => Claim::Idle,
                }
            };
            tx.commit().await?;
            Ok(claim)
        })
        .await
    }

    /// Rechecks the links `first..=last` that are not down, `concurrency`
    /// at a time. A link a moderator restored and nobody changed since is
    /// left alone: the moderator overruled the feeds for it. Returns how
    /// many it rechecked and took down.
    async fn batch(&self, first: i64, last: i64) -> Result<(u64, u64), DbError> {
        let db = &self.app.db;
        let rows = db
            .timed(
                sqlx::query(concat!(
                    "SELECT ",
                    columns!(),
                    " FROM links WHERE id BETWEEN $1 AND $2 AND takedown_reason IS NULL \
                       AND NOT EXISTS (SELECT 1 FROM moderation_cases c \
                                        WHERE c.link_id = links.id AND c.status = 'restored' \
                                          AND c.decided_at >= links.updated_at) \
                     ORDER BY id"
                ))
                .bind(first)
                .bind(last)
                .fetch_all(db.pool()),
            )
            .await?;
        let mut links = Vec::with_capacity(rows.len());
        for row in &rows {
            match db.row_to_link(row) {
                Ok(link) => links.push(link),
                Err(e) => tracing::warn!(error = %e, "a stored link could not be read to recheck"),
            }
        }
        let n = links.len() as u64;
        let concurrency = self.cfg.concurrency.max(1) as usize;
        let mut running: JoinSet<Result<bool, DbError>> = JoinSet::new();
        let mut taken_down = 0;
        let mut failed: Option<DbError> = None;
        let mut pending = links.into_iter();
        loop {
            while running.len() < concurrency {
                let Some(link) = pending.next() else { break };
                running.spawn(recheck(self.app.clone(), self.cfg.reason, link));
            }
            let Some(done) = running.join_next().await else {
                break;
            };
            match done {
                Ok(Ok(down)) => taken_down += u64::from(down),
                Ok(Err(e)) => {
                    // The rest of the batch waits for the retry.
                    failed.get_or_insert(e);
                    pending = Vec::new().into_iter();
                }
                Err(e) => {
                    tracing::error!(error = %e, "a blocklist recheck task failed");
                    failed.get_or_insert(DbError::Other(e.to_string()));
                    pending = Vec::new().into_iter();
                }
            }
        }
        match failed {
            Some(e) => Err(e),
            None => Ok((n, taken_down)),
        }
    }
    /// Records batch `first` done, if this instance still holds it, and
    /// counts it in the sweep.
    async fn complete(
        &self,
        first: i64,
        token: i64,
        links: u64,
        taken_down: u64,
    ) -> Result<(), DbError> {
        let db = &self.app.db;
        db.timed(
            sqlx::query(
                "WITH done AS (DELETE FROM reputation_sweep_batches \
                                WHERE first_id = $1 AND token = $2 RETURNING 1) \
                 UPDATE reputation_sweep SET links = links + $3, taken_down = taken_down + $4 \
                  WHERE EXISTS (SELECT 1 FROM done)",
            )
            .bind(first)
            .bind(token)
            .bind(links as i64)
            .bind(taken_down as i64)
            .execute(db.pool()),
        )
        .await
        .map(|_| ())
    }

    /// Hands batch `first` back at once, for any instance to retry.
    async fn release(&self, first: i64, token: i64) -> Result<(), DbError> {
        let db = &self.app.db;
        db.timed(
            sqlx::query(
                "UPDATE reputation_sweep_batches SET lease_until = now() \
                  WHERE first_id = $1 AND token = $2",
            )
            .bind(first)
            .bind(token)
            .execute(db.pool()),
        )
        .await
        .map(|_| ())
    }
}

/// Re-screens one stored link, and takes it down if a feed lists one of
/// its URLs or a URL its chains reach. Returns whether it did.
async fn recheck(app: Arc<App>, reason: AbuseCategory, link: StoredLink) -> Result<bool, DbError> {
    let app = &*app;
    let link = &link;
    app.metrics.reputation_rechecked.inc();
    let urls = link_urls(
        Some(&link.destinations),
        link.fallback_url.as_deref(),
        Some(&link.rules),
        link.app.as_ref(),
    );
    let Some(listed) = find_listed(app, &urls, Purpose::Recheck, &mut Flags::default()).await?
    else {
        return Ok(false);
    };
    let url = urls
        .iter()
        .find(|(f, _)| *f == listed.field)
        .map_or("", |(_, u)| *u);
    let by = format!("blocklist:{}", listed.hit.feed);
    let note = format!("Recheck: {}", listed.describe(url));
    let Some(case) = take_down_listed(&app.db, link.id, &by, note, reason).await? else {
        return Ok(false);
    };
    app.metrics.takedowns.inc();
    app.metrics.takedowns_automatic.inc();
    app.metrics.reputation_recheck_takedowns.inc();
    tracing::info!(case, link = link.id, field = %listed.field,
            hop = listed.hop.as_ref().map_or(0, |h| h.depth), feed = %listed.hit.feed,
            expression = %listed.hit.expression, "link taken down: rechecked and on a blocklist");
    Ok(true)
}

async fn notify_changed(
    db: &Db,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<(), DbError> {
    db.timed(
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(CHANGES_CHANNEL)
            .bind(REPUTATION_CHANGED)
            .execute(&mut **tx),
    )
    .await
    .map(|_| ())
}

/// A client error without the URL, which may carry a feed's access token.
fn describe(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut msg = e.to_string();
    let mut source = std::error::Error::source(&e);
    while let Some(s) = source {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        source = s.source();
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flag(url: &str, score: u8) -> Flag {
        Flag {
            field: "url".into(),
            url: url.into(),
            hop: 0,
            finding: Finding {
                score,
                signal: relink_core::lookalike::Signal::Homograph,
                brand: Some("paypal".into()),
                label: "paypa1".into(),
            },
        }
    }

    #[test]
    fn flags_keep_each_url_once_and_at_most_a_screening_s_worth() {
        let mut flags = Flags::default();
        assert!(flags.is_empty());
        flags.push(flag("https://paypa1.com/", 90));
        // The same URL reached again, say by another field's chain.
        flags.push(flag("https://paypa1.com/", 80));
        flags.push(flag("https://paypa1.com/other", 90));
        let urls: Vec<_> = flags
            .iter()
            .map(|f| (f.url.as_str(), f.finding.score))
            .collect();
        assert_eq!(
            urls,
            [
                ("https://paypa1.com/", 90),
                ("https://paypa1.com/other", 90)
            ]
        );
        for i in 0..100 {
            flags.push(flag(&format!("https://paypa1.com/{i}"), 90));
        }
        assert_eq!(flags.iter().count(), MAX_FLAGS);
    }

    fn canon(s: &str) -> String {
        let c = canonicalize(s).unwrap_or_else(|| panic!("{s} did not canonicalise"));
        match c.query {
            Some(q) => format!("{}{}?{q}", c.host, c.path),
            None => format!("{}{}", c.host, c.path),
        }
    }

    #[test]
    fn canonicalises_like_the_safe_browsing_examples() {
        // The canonicalisation examples of the Safe Browsing v4 protocol
        // that apply to http(s) URLs, written as host + path (+ query); the
        // scheme and port are not part of an expression.
        let cases = [
            ("http://host/%25%32%35", "host/%25"),
            ("http://host/%25%32%35%25%32%35", "host/%25%25"),
            ("http://host/%2525252525252525", "host/%25"),
            ("http://host/asdf%25%32%35asd", "host/asdf%25asd"),
            ("http://host/%%%25%32%35asd%%", "host/%25%25%25asd%25%25"),
            ("http://www.google.com/", "www.google.com/"),
            (
                "http://%31%36%38%2e%31%38%38%2e%39%39%2e%32%36/%2E%73%65%63%75%72%65/%77%77%77%2E%65%62%61%79%2E%63%6F%6D/",
                "168.188.99.26/.secure/www.ebay.com/",
            ),
            (
                "http://195.127.0.11/uploads/%20%20%20%20/.verify/.eBaysecure=updateuserdataxplimnbqmn-xplmvalidateinfoswqpcmlx=hgplmcx/",
                "195.127.0.11/uploads/%20%20%20%20/.verify/.eBaysecure=updateuserdataxplimnbqmn-xplmvalidateinfoswqpcmlx=hgplmcx/",
            ),
            ("http://3279880203/blah", "195.127.0.11/blah"),
            ("http://www.google.com/blah/..", "www.google.com/"),
            ("www.google.com/", "www.google.com/"),
            ("www.google.com", "www.google.com/"),
            ("http://www.evil.com/blah#frag", "www.evil.com/blah"),
            ("http://www.GOOgle.com/", "www.google.com/"),
            ("http://www.google.com.../", "www.google.com/"),
            (
                "http://www.google.com/foo\tbar\rbaz\n2",
                "www.google.com/foobarbaz2",
            ),
            ("http://www.google.com/q?", "www.google.com/q?"),
            ("http://www.google.com/q?r?", "www.google.com/q?r?"),
            ("http://www.google.com/q?r?s", "www.google.com/q?r?s"),
            ("http://evil.com/foo#bar#baz", "evil.com/foo"),
            ("http://evil.com/foo;", "evil.com/foo;"),
            ("http://evil.com/foo?bar;", "evil.com/foo?bar;"),
            ("http://notrailingslash.com", "notrailingslash.com/"),
            ("http://www.gotaport.com:1234/", "www.gotaport.com/"),
            ("  http://www.google.com/  ", "www.google.com/"),
            ("http:// leadingspace.com/", "%20leadingspace.com/"),
            ("http://%20leadingspace.com/", "%20leadingspace.com/"),
            ("%20leadingspace.com/", "%20leadingspace.com/"),
            ("https://www.securesite.com/", "www.securesite.com/"),
            ("http://host.com/ab%23cd", "host.com/ab%23cd"),
            (
                "http://host.com//twoslashes?more//slashes",
                "host.com/twoslashes?more//slashes",
            ),
        ];
        for (input, want) in cases {
            if want.starts_with("%20") {
                // A space in a host is not a valid WHATWG host; such URLs
                // are refused, which no destination can be anyway.
                assert_eq!(canonicalize(input), None, "{input}");
                continue;
            }
            assert_eq!(canon(input), want, "{input}");
        }
    }

    #[test]
    fn paths_lose_dot_segments_and_repeated_slashes() {
        assert_eq!(canon("http://a.b/x/./y/../z"), "a.b/x/z");
        assert_eq!(canon("http://a.b/x/%2e%2e/y"), "a.b/y");
        assert_eq!(canon("http://a.b/x%2F..%2Fy"), "a.b/y");
        assert_eq!(canon("http://a.b/x/."), "a.b/x/");
        assert_eq!(canon("http://a.b//"), "a.b/");
        assert_eq!(canon("http://a.b/x//y///"), "a.b/x/y/");
        assert_eq!(canon("http://a.b/caf%C3%A9"), "a.b/caf%C3%A9");
        assert_eq!(canon("http://a.b/café"), "a.b/caf%C3%A9");
        assert_eq!(canon("http://a.b/%7e"), "a.b/~");
        assert_eq!(
            canon("http://xn--bcher-kva.example/"),
            "xn--bcher-kva.example/"
        );
        assert_eq!(canon("http://Bücher.example/"), "xn--bcher-kva.example/");
        assert_eq!(canon("http://[::1]:8080/x"), "[::1]/x");
        assert_eq!(canon("http://0x7f.1/"), "127.0.0.1/");
        // Found by fuzzing: without its empty label this host is an address.
        assert_eq!(canon("http://8.8.../"), "8.0.0.8/");
        assert_eq!(canon("http://a..b.example./"), "a.b.example/");
        // The example in docs/DESIGN.md.
        assert_eq!(
            canon("http://EVIL.example:8080/a/../%2561"),
            "evil.example/a"
        );
        assert_eq!(canon("evil.example/%61"), "evil.example/a");
        assert!(canonicalize("ftp://a.b/").is_none());
        assert!(canonicalize("javascript:alert(1)").is_none());
        assert!(canonicalize("").is_none());
        assert!(canonicalize(&format!("http://a.b/{}", "x".repeat(MAX_URL))).is_none());
        assert!(!has_scheme("://a"));
        assert!(!has_scheme("1http://a"));
        assert!(has_scheme("svn+ssh://a"));
    }

    #[test]
    fn unescape_leaves_broken_escapes_alone() {
        assert_eq!(unescape(b"%"), b"%");
        assert_eq!(unescape(b"%4"), b"%4");
        assert_eq!(unescape(b"%zz%41"), b"%zzA");
        assert_eq!(unescape(b"a%41"), b"aA");
        assert_eq!(escape(b"a b#%\x7f\x00"), "a%20b%23%25%7F%00");
    }

    #[test]
    fn lookup_expressions_follow_the_safe_browsing_rules() {
        let exprs = |u: &str| lookup_expressions(&canonicalize(u).unwrap());
        assert_eq!(
            exprs("http://a.b.c/1/2.html?param=1"),
            [
                "a.b.c/1/2.html?param=1",
                "a.b.c/1/2.html",
                "a.b.c/",
                "a.b.c/1/",
                "b.c/1/2.html?param=1",
                "b.c/1/2.html",
                "b.c/",
                "b.c/1/",
            ]
        );
        assert_eq!(
            exprs("http://a.b.c.d.e.f.g/1.html"),
            [
                "a.b.c.d.e.f.g/1.html",
                "a.b.c.d.e.f.g/",
                "c.d.e.f.g/1.html",
                "c.d.e.f.g/",
                "d.e.f.g/1.html",
                "d.e.f.g/",
                "e.f.g/1.html",
                "e.f.g/",
                "f.g/1.html",
                "f.g/",
            ]
        );
        assert_eq!(exprs("http://1.2.3.4/1/"), ["1.2.3.4/1/", "1.2.3.4/"]);
        assert_eq!(exprs("http://a.b/"), ["a.b/"]);
        // Four directory prefixes at most, from the root.
        assert_eq!(
            exprs("http://a.b/1/2/3/4/5/6.html"),
            [
                "a.b/1/2/3/4/5/6.html",
                "a.b/",
                "a.b/1/",
                "a.b/1/2/",
                "a.b/1/2/3/",
            ]
        );
        // The longest a URL can have: five hosts and six paths.
        assert_eq!(exprs("http://a.b.c.d.e.f/1/2/3/4.html?q").len(), 30);
    }

    #[test]
    fn feed_lines_of_every_common_shape() {
        let one = |l: &str| match parse_line(l.as_bytes()) {
            Line::Entries(e) => e,
            other => panic!("{l}: {other:?}"),
        };
        assert_eq!(one("evil.example"), ["evil.example/"]);
        assert_eq!(one("*.Evil.Example."), ["evil.example/"]);
        assert_eq!(
            one("http://evil.example/login.php?x=1#y"),
            ["evil.example/login.php?x=1"]
        );
        assert_eq!(one("evil.example/phish/"), ["evil.example/phish/"]);
        assert_eq!(one("https://203.0.113.9:8443/a"), ["203.0.113.9/a"]);
        assert_eq!(
            one("0.0.0.0 ads.example tracker.example # comment"),
            ["ads.example/", "tracker.example/"]
        );
        assert_eq!(one("127.0.0.1\tmal.example"), ["mal.example/"]);
        assert_eq!(one("||bad.example^"), ["bad.example/"]);
        assert_eq!(one("||bad.example^$third-party"), ["bad.example/"]);
        assert_eq!(one("\u{feff}first.example"), ["first.example/"]);
        assert_eq!(one("evil.example # why"), ["evil.example/"]);
        assert_eq!(one("xn--bcher-kva.example"), ["xn--bcher-kva.example/"]);
        for blank in [
            "",
            "   ",
            "# comment",
            "! adblock comment",
            "127.0.0.1 localhost",
            "::1 ip6-localhost ip6-loopback",
            "0.0.0.0 0.0.0.0",
        ] {
            assert_eq!(parse_line(blank.as_bytes()), Line::Blank, "{blank:?}");
        }
        for skipped in [
            "com",
            "localhost",
            "two words",
            "||bad.example/path^",
            "||bad.example",
            "/ads/*",
            "user@evil.example",
            "ftp://evil.example/",
            "0.0.0.0 ads.example bad/host",
            "0.0.0.0 tld",
        ] {
            assert_eq!(parse_line(skipped.as_bytes()), Line::Skipped, "{skipped:?}");
        }
        assert_eq!(parse_line(b"\xff\xfe"), Line::Skipped);
    }

    #[test]
    fn a_feed_entry_matches_what_it_should() {
        // Every feed entry's expression is one of the lookup expressions of
        // the URLs it is meant to block, and of no others here.
        let listed = |entry: &str, url: &str| {
            let Line::Entries(e) = parse_line(entry.as_bytes()) else {
                panic!("{entry}");
            };
            let exprs = lookup_expressions(&canonicalize(url).unwrap());
            e.iter().any(|x| exprs.contains(x))
        };
        assert!(listed(
            "evil.example",
            "https://evil.example/anything?at=all"
        ));
        assert!(listed("evil.example", "https://www.evil.example/x"));
        assert!(listed("evil.example", "http://a.b.c.evil.example/"));
        assert!(!listed("evil.example", "https://notevil.example/"));
        assert!(!listed("evil.example", "https://evil.example.org/"));
        assert!(listed(
            "http://site.example/phish/",
            "https://site.example/phish/login.html"
        ));
        assert!(!listed(
            "http://site.example/phish/",
            "https://site.example/blog/"
        ));
        assert!(listed(
            "http://site.example/a.php?id=1",
            "https://site.example/a.php?id=1"
        ));
        assert!(!listed(
            "http://site.example/a.php?id=1",
            "https://site.example/a.php?id=2"
        ));
        assert!(listed(
            "http://site.example/a.php",
            "https://site.example/a.php?id=2"
        ));
        assert!(listed(
            "http://site.example/%7Euser/",
            "https://site.example/~user/page"
        ));
        assert!(listed("203.0.113.9", "http://203.0.113.9/x"));
        assert!(listed("203.0.113.9", "http://3405803785/x"));
    }

    #[test]
    fn the_splitter_finds_lines_across_chunks() {
        let mut got: Vec<Option<Vec<u8>>> = Vec::new();
        let mut s = LineSplitter::default();
        let mut f = |l: Option<&[u8]>| got.push(l.map(<[u8]>::to_vec));
        s.push(b"one\ntw", &mut f);
        s.push(b"o\n\nthr", &mut f);
        s.push(b"ee", &mut f);
        s.finish(&mut f);
        let long = vec![b'x'; MAX_LINE + 1];
        s.push(&long[..10], &mut f);
        s.push(&long[10..], &mut f);
        s.push(b"y\nok\n", &mut f);
        s.push(&long, &mut f);
        s.finish(&mut f);
        let mut exact = vec![b'z'; MAX_LINE];
        s.push(&exact, &mut f);
        s.push(b"\n", &mut f);
        exact.push(b'\n');
        s.push(&exact, &mut f);
        s.finish(&mut f);
        let mut want: Vec<Option<Vec<u8>>> = vec![
            Some(b"one".to_vec()),
            Some(b"two".to_vec()),
            Some(Vec::new()),
            Some(b"three".to_vec()),
            None,
            Some(b"ok".to_vec()),
            None,
        ];
        want.push(Some(vec![b'z'; MAX_LINE]));
        want.push(Some(vec![b'z'; MAX_LINE]));
        assert_eq!(got, want);
    }

    #[test]
    fn the_parser_hashes_entries_and_the_body() {
        let body = b"# a feed\r\nevil.example\r\nhttp://x.example/p\r\nnot a line\r\nevil.example";
        let mut whole = FeedParser::default();
        whole.push(body);
        whole.finish();
        let mut split = FeedParser::default();
        for b in body.chunks(3) {
            split.push(b);
        }
        split.finish();
        assert_eq!(whole.entries, 3);
        assert_eq!(whole.skipped, 1);
        assert_eq!(whole.digest(), <[u8; 32]>::from(Sha256::digest(body)));
        assert_eq!(whole.digest(), split.digest());
        assert_eq!(whole.pending(), 3);
        let hashes = whole.take();
        assert_eq!(hashes, split.take());
        assert_eq!(hashes[0], expression_hash("evil.example/"));
        assert_eq!(hashes[1], expression_hash("x.example/p"));
        assert_eq!(whole.pending(), 0);
        let mut long = FeedParser::default();
        long.push(&vec![b'a'; MAX_LINE + 1]);
        long.finish();
        assert_eq!((long.entries, long.skipped), (0, 1));
    }

    #[test]
    fn prefix_sets_sort_dedupe_and_find() {
        let set = PrefixSet::new(vec![9, 3, 3, 7, u32::MAX, 0]);
        assert_eq!(set.len(), 5);
        assert_eq!(set.memory(), 20);
        for p in [0, 3, 7, 9, u32::MAX] {
            assert!(set.contains(p));
        }
        for p in [1, 4, 8, 10, u32::MAX - 1] {
            assert!(!set.contains(p));
        }
        assert!(PrefixSet::default().is_empty());
        assert_eq!(prefix_of(&[1, 2, 3, 4, 5]), 0x0102_0304);
    }

    #[test]
    fn candidates_need_a_prefix_in_the_set() {
        let rep = Reputation::default();
        assert!(rep.candidates("https://evil.example/x").is_empty());
        let h = expression_hash("evil.example/");
        rep.install(PrefixSet::new(vec![prefix_of(&h)]));
        assert_eq!(
            rep.candidates("https://www.evil.example/x?y"),
            vec![("evil.example/".to_owned(), h)]
        );
        assert!(rep.candidates("https://good.example/").is_empty());
        assert!(rep.candidates("not a url at all").is_empty());
    }

    #[test]
    fn feed_lists_are_validated() {
        assert_eq!(parse_feeds("").unwrap(), vec![]);
        assert_eq!(parse_feeds(" none ").unwrap(), vec![]);
        assert_eq!(
            parse_feeds(
                " a=https://f.example/list.txt,b-2=http://127.0.0.1:9/x  c_3=http://localhost/y\n"
            )
            .unwrap(),
            vec![
                FeedConfig {
                    name: "a".into(),
                    url: "https://f.example/list.txt".into()
                },
                FeedConfig {
                    name: "b-2".into(),
                    url: "http://127.0.0.1:9/x".into()
                },
                FeedConfig {
                    name: "c_3".into(),
                    url: "http://localhost/y".into()
                },
            ]
        );
        assert!(parse_feeds("a=http://[::1]:9/").is_ok());
        for bad in [
            "a",
            "A=https://f.example/",
            "-a=https://f.example/",
            "=https://f.example/",
            &format!("{}=https://f.example/", "a".repeat(33)),
            "a=https://f.example/,a=https://g.example/",
            "a=not a url",
            "a=http://f.example/",
            "a=http://10.0.0.1/",
            "a=ftp://f.example/",
            "a=https://user:pw@f.example/",
            &format!("a=https://f.example/{}", "x".repeat(2048)),
        ] {
            assert!(parse_feeds(bad).is_err(), "{bad}");
        }
        let many: Vec<String> = (0..=MAX_FEEDS)
            .map(|i| format!("f{i}=https://f.example/{i}"))
            .collect();
        assert!(parse_feeds(&many.join(",")).is_err());
        assert!(parse_feeds(&many[..MAX_FEEDS].join(",")).is_ok());
    }
}
