//! Lookalike scoring: skeletons, edit distances, brand lists and host
//! scores. Hosts come from anyone who writes a link and brand lists from
//! the operator, so none of it may panic; a skeleton of a skeleton is the
//! same skeleton; the bounded edit distance is symmetric and never over
//! its bound; and a brand's own domains are never scored against it.
#![no_main]

use libfuzzer_sys::fuzz_target;
use relink_core::lookalike::{BrandList, MAX_BRAND_DOMAINS, edit_distance, skeleton};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let skel = skeleton(s);
    assert_eq!(skeleton(&skel), skel, "{s:?}");

    let (a, b) = s.split_at(
        s.char_indices()
            .nth(s.chars().count() / 2)
            .map_or(0, |(i, _)| i),
    );
    let (a, b): (Vec<char>, Vec<char>) =
        (a.chars().take(64).collect(), b.chars().take(64).collect());
    for max in 0..3 {
        let d = edit_distance(&a, &b, max);
        assert_eq!(d, edit_distance(&b, &a, max), "{a:?} {b:?} {max}");
        assert!(d.is_none_or(|d| d <= max));
        assert_eq!(edit_distance(&a, &a, max), Some(0));
    }

    if let Ok(list) = BrandList::parse(s) {
        assert!(list.len() <= MAX_BRAND_DOMAINS);
    }

    let brands = BrandList::parse("paypal.com, example-bank.co.uk").unwrap();
    if let Some(f) = brands.assess(s) {
        assert!((1..=100).contains(&f.score));
        assert!(!f.label.is_empty());
        let host = s.strip_suffix('.').unwrap_or(s).to_lowercase();
        let under = |d: &str| host == d || host.ends_with(&format!(".{d}"));
        match f.brand.as_deref() {
            Some("paypal") => assert!(!under("paypal.com"), "{s:?}"),
            Some("example-bank") => assert!(!under("example-bank.co.uk"), "{s:?}"),
            Some(other) => panic!("unknown brand {other:?}"),
            None => assert_eq!(f.signal.as_str(), "mixed_script"),
        }
    }
});
