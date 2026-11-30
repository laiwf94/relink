//! Blocklist feeds: reading a feed body line by line, canonicalising URLs
//! and the expressions a URL is looked up by. Feeds come from third
//! parties, so none of it may panic; a body must read the same however it
//! is split into chunks; an entry starts with a host that reads back
//! unchanged; and a URL never has more than 30 expressions,
//! all distinct, the exact one first.
#![no_main]

use libfuzzer_sys::fuzz_target;
use relink_server::reputation::{
    FeedParser, Line, canonicalize, expression_hash, lookup_expressions, parse_line,
};

fuzz_target!(|data: &[u8]| {
    let mut whole = FeedParser::default();
    whole.push(data);
    whole.finish();
    let split_at = data.first().map_or(0, |&b| b as usize % (data.len() + 1));
    let mut split = FeedParser::default();
    split.push(&data[..split_at]);
    split.push(&data[split_at..]);
    split.finish();
    assert_eq!(whole.digest(), split.digest());
    assert_eq!((whole.entries, whole.skipped), (split.entries, split.skipped));
    let hashes = whole.take();
    assert_eq!(hashes, split.take());
    assert_eq!(hashes.len() as u64, whole.entries);

    if let Line::Entries(entries) = parse_line(data) {
        assert!(!entries.is_empty());
        for e in &entries {
            // An entry is a canonical host, then the path (and query): no
            // scheme, port or credentials, never a fragment.
            let (host, _) = e.split_once('/').expect("an entry has a path");
            assert!(!host.is_empty() && !e.contains('#'), "{e:?}");
            let again = canonicalize(&format!("http://{host}/")).expect("the host reads again");
            assert_eq!(again.host, host, "{e:?}");
            let _ = expression_hash(e);
        }
    }

    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(c) = canonicalize(s) {
        assert!(c.path.starts_with('/'));
        assert!(!c.host.is_empty() && !c.host.ends_with('.'));
        assert!(!c.host.starts_with('.') && !c.host.contains(".."));
        let exprs = lookup_expressions(&c);
        assert!(!exprs.is_empty() && exprs.len() <= 30, "{}", exprs.len());
        let exact = match &c.query {
            Some(q) => format!("{}{}?{q}", c.host, c.path),
            None => format!("{}{}", c.host, c.path),
        };
        assert_eq!(exprs[0], exact);
        for (i, e) in exprs.iter().enumerate() {
            assert!(!exprs[..i].contains(e), "{e:?} twice");
        }
    }
});
