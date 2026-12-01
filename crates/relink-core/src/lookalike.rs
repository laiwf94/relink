//! Lookalike domains: hosts written to pass for a brand the operator
//! protects (docs/DESIGN.md, "Lookalike domains").
//!
//! The operator lists the domains its brands own (`paypal.com`,
//! `paypal.me`, `example-bank.com`); a brand's name is the first label of
//! its domains. A host is compared with every brand it does not belong to,
//! label by label, after both are reduced to a *skeleton*: lower case, each
//! character that is drawn like a Latin letter (Cyrillic `а`, Greek `ο`,
//! accented `é`, dotless `ı`, fullwidth `ａ`) replaced by that letter,
//! invisible characters and combining marks dropped, `0` read as `o`, `1`
//! as `l`, `rn` as `m` and `vv` as `w`. This is the skeleton of Unicode
//! TR39 restricted to the characters that pass for ASCII, which is what a
//! lookalike of an ASCII brand is made of.
//!
//! A host is scored from 0 to 100 by its most suspicious label:
//!
//! | Signal | Example for `paypal.com` | Score |
//! |---|---|---|
//! | Homograph: same skeleton, other characters, non-ASCII | `pаypal.com` (Cyrillic `а`) | 95 |
//! | Homograph, ASCII only | `paypa1.com`, `rnicrosoft.com` | 90 |
//! | The brand's name on a domain it does not own | `paypal.co`, `paypal.evil.example` | 80, 70 in a subdomain |
//! | One edit away (insert, delete, change or swap) | `paypall.com`, `pyapal.com` | 75 |
//! | Two edits away, for names of nine characters or more | `mikrosoftt.com` | 60 |
//! | The name as a hyphenated part, or inside a longer label | `paypal-login.example` | 65, 60 |
//! | Latin mixed with Cyrillic, Greek or Armenian in one label | `gооgle-docs.example` | 55 |
//!
//! [`FLAG`] is the score from which a host is suspicious. Nothing here does
//! I/O, so the origin and the edge score a host the same way.

/// Score from which a host is treated as a lookalike.
pub const FLAG: u8 = 50;

/// Most brand domains one deployment may list.
pub const MAX_BRAND_DOMAINS: usize = 256;

/// Shortest brand name, in skeleton characters. Shorter names (`ups`,
/// `hp`) are inside too many honest words to compare.
pub const MIN_NAME: usize = 3;

/// Shortest brand name compared by edit distance; at four letters, one
/// edit reaches too many ordinary words.
const MIN_TYPO: usize = 5;

/// Shortest brand name allowing two edits.
const MIN_TYPO2: usize = 9;

/// Shortest brand name looked for inside a longer label without a hyphen.
const MIN_INSIDE: usize = 6;

/// What made a host suspicious.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// A label with the brand's skeleton but other characters.
    Homograph,
    /// The brand's name as written, on a domain the brand does not own.
    Name,
    /// A label this many edits away from the brand's skeleton.
    Typo(u8),
    /// The brand's skeleton as a hyphen-separated part of a label, or
    /// inside a longer one.
    Embedded,
    /// Latin letters mixed with Cyrillic, Greek or Armenian in one label.
    MixedScript,
}

impl Signal {
    /// A stable name for logs and metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            Signal::Homograph => "homograph",
            Signal::Name => "name",
            Signal::Typo(_) => "typo",
            Signal::Embedded => "embedded",
            Signal::MixedScript => "mixed_script",
        }
    }
}

/// The most suspicious thing found in a host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// 1 to 100; [`FLAG`] and above is suspicious.
    pub score: u8,
    pub signal: Signal,
    /// The brand's name, unless the signal is [`Signal::MixedScript`].
    pub brand: Option<String>,
    /// The label that matched, in Unicode.
    pub label: String,
}

impl Finding {
    pub fn flagged(&self) -> bool {
        self.score >= FLAG
    }
}

/// One brand: its name and the domains it owns.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Brand {
    /// The first label of its domains, in Unicode.
    name: String,
    skeleton: String,
    chars: Vec<char>,
    /// ASCII (punycode) domains, lower case.
    domains: Vec<String>,
}

impl Brand {
    /// Whether `host` (ASCII, lower case) is one of the brand's domains or
    /// under one.
    fn owns(&self, host: &str) -> bool {
        self.domains.iter().any(|d| {
            host.strip_suffix(d.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        })
    }
}

/// The brands an operator protects, from `RELINK_LOOKALIKE_BRANDS`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BrandList {
    brands: Vec<Brand>,
}

impl BrandList {
    /// Reads domains separated by commas or white space. Each is a domain
    /// name of two labels or more (Unicode or punycode, any case, final dot
    /// allowed) whose first label's skeleton has at least [`MIN_NAME`]
    /// characters. Domains whose first labels are the same name are one
    /// brand. An empty list protects nothing.
    pub fn parse(raw: &str) -> Result<BrandList, String> {
        let mut list = BrandList::default();
        let mut count = 0;
        for entry in raw.split(|c: char| c == ',' || c.is_whitespace()) {
            if entry.is_empty() {
                continue;
            }
            count += 1;
            if count > MAX_BRAND_DOMAINS {
                return Err(format!("at most {MAX_BRAND_DOMAINS} brand domains"));
            }
            let trimmed = entry.strip_suffix('.').unwrap_or(entry);
            let ascii = idna::domain_to_ascii(trimmed)
                .ok()
                .filter(|a| crate::host::is_valid_hostname(a))
                .ok_or_else(|| format!("{entry:?} is not a domain name"))?;
            let unicode = to_unicode(&ascii);
            let name = unicode.split('.').next().unwrap_or_default().to_owned();
            let skel = skeleton(&name);
            let chars: Vec<char> = skel.chars().collect();
            if chars.len() < MIN_NAME {
                return Err(format!(
                    "{entry:?}: a brand name needs {MIN_NAME} letters or more"
                ));
            }
            match list.brands.iter_mut().find(|b| b.name == name) {
                Some(b) => {
                    if !b.domains.contains(&ascii) {
                        b.domains.push(ascii);
                    }
                }
                None => list.brands.push(Brand {
                    name,
                    skeleton: skel,
                    chars,
                    domains: vec![ascii],
                }),
            }
        }
        Ok(list)
    }

    pub fn is_empty(&self) -> bool {
        self.brands.is_empty()
    }

    /// Number of brands (not domains).
    pub fn len(&self) -> usize {
        self.brands.len()
    }

    /// Scores `host`, a host name as a URL parser gives it (punycode or
    /// Unicode, any case, final dot allowed). `None` when nothing in it is
    /// suspicious at all; otherwise its highest-scoring finding, the first
    /// brand in the configured order on a tie. IP addresses and single
    /// labels are never lookalikes.
    pub fn assess(&self, host: &str) -> Option<Finding> {
        let host = host.strip_suffix('.').unwrap_or(host);
        if host.len() > crate::host::MAX_HOSTNAME || host.starts_with('[') {
            return None;
        }
        let ascii = idna::domain_to_ascii(host).ok()?;
        if ascii.parse::<std::net::Ipv4Addr>().is_ok() {
            return None;
        }
        let unicode = to_unicode(&ascii);
        let labels: Vec<&str> = unicode.split('.').collect();
        if labels.len() < 2 {
            return None;
        }
        // The last label is the top-level domain, which says nothing of who
        // the host claims to be.
        let named = &labels[..labels.len() - 1];
        let registered = named.len() - 1;
        let mut best: Option<Finding> = None;
        let mut offer = |f: Finding| {
            if best.as_ref().is_none_or(|b| f.score > b.score) {
                best = Some(f);
            }
        };
        let skeletons: Vec<(String, Vec<char>)> = named
            .iter()
            .map(|l| {
                let s = skeleton(l);
                let c = s.chars().collect();
                (s, c)
            })
            .collect();
        for label in named {
            if mixed_script(label) {
                offer(Finding {
                    score: 55,
                    signal: Signal::MixedScript,
                    brand: None,
                    label: (*label).to_owned(),
                });
            }
        }
        for brand in &self.brands {
            if brand.owns(&ascii) {
                continue;
            }
            for (i, (label, (skel, chars))) in named.iter().zip(&skeletons).enumerate() {
                if let Some((score, signal)) = compare(label, skel, chars, brand, i == registered) {
                    offer(Finding {
                        score,
                        signal,
                        brand: Some(brand.name.clone()),
                        label: (*label).to_owned(),
                    });
                }
            }
        }
        best
    }
}

/// How `label`, whose skeleton is `skel` (`chars` as characters),
/// resembles `brand`, if at all. `registered` is whether the label is the
/// one left of the top-level domain.
fn compare(
    label: &str,
    skel: &str,
    chars: &[char],
    brand: &Brand,
    registered: bool,
) -> Option<(u8, Signal)> {
    if label == brand.name {
        return Some((if registered { 80 } else { 70 }, Signal::Name));
    }
    if skel == brand.skeleton {
        return Some((if label.is_ascii() { 90 } else { 95 }, Signal::Homograph));
    }
    let mut best = None;
    if skel.split('-').any(|part| part == brand.skeleton) {
        best = Some((65, Signal::Embedded));
    } else if brand.chars.len() >= MIN_INSIDE && skel.contains(&brand.skeleton) {
        best = Some((60, Signal::Embedded));
    }
    let max = match brand.chars.len() {
        n if n >= MIN_TYPO2 => 2,
        n if n >= MIN_TYPO => 1,
        _ => return best,
    };
    let typo = match edit_distance(chars, &brand.chars, max) {
        Some(1) => Some((75, Signal::Typo(1))),
        Some(d) if d > 0 => Some((60, Signal::Typo(d as u8))),
        _ => None,
    };
    match (best, typo) {
        (Some(e), Some(t)) if t.0 > e.0 => Some(t),
        (Some(e), _) => Some(e),
        (None, t) => t,
    }
}

/// `ascii` with its punycode labels decoded; a label that does not decode
/// stays as it is.
fn to_unicode(ascii: &str) -> String {
    idna::domain_to_unicode(ascii).0
}

/// Characters drawn like a Latin letter or two, after lower-casing, sorted
/// by code point. Chosen from TR39's confusables in the Latin, Greek,
/// Cyrillic and Armenian blocks whose prototype is ASCII, plus the
/// precomposed accented Latin letters.
#[rustfmt::skip]
const CONFUSABLES: &[(char, &str)] = &[
    ('\u{df}', "ss"), ('\u{e0}', "a"), ('\u{e1}', "a"), ('\u{e2}', "a"), ('\u{e3}', "a"),
    ('\u{e4}', "a"), ('\u{e5}', "a"), ('\u{e6}', "ae"), ('\u{e7}', "c"), ('\u{e8}', "e"),
    ('\u{e9}', "e"), ('\u{ea}', "e"), ('\u{eb}', "e"), ('\u{ec}', "i"), ('\u{ed}', "i"),
    ('\u{ee}', "i"), ('\u{ef}', "i"), ('\u{f1}', "n"), ('\u{f2}', "o"), ('\u{f3}', "o"),
    ('\u{f4}', "o"), ('\u{f5}', "o"), ('\u{f6}', "o"), ('\u{f8}', "o"), ('\u{f9}', "u"),
    ('\u{fa}', "u"), ('\u{fb}', "u"), ('\u{fc}', "u"), ('\u{fd}', "y"), ('\u{ff}', "y"),
    ('\u{101}', "a"), ('\u{103}', "a"), ('\u{105}', "a"), ('\u{107}', "c"), ('\u{109}', "c"),
    ('\u{10b}', "c"), ('\u{10d}', "c"), ('\u{10f}', "d"), ('\u{111}', "d"), ('\u{113}', "e"),
    ('\u{115}', "e"), ('\u{117}', "e"), ('\u{119}', "e"), ('\u{11b}', "e"), ('\u{11d}', "g"),
    ('\u{11f}', "g"), ('\u{121}', "g"), ('\u{123}', "g"), ('\u{125}', "h"), ('\u{127}', "h"),
    ('\u{129}', "i"), ('\u{12b}', "i"), ('\u{12d}', "i"), ('\u{12f}', "i"), ('\u{131}', "i"),
    ('\u{135}', "j"), ('\u{137}', "k"), ('\u{138}', "k"), ('\u{13a}', "l"), ('\u{13c}', "l"),
    ('\u{13e}', "l"), ('\u{140}', "l"), ('\u{142}', "l"), ('\u{144}', "n"), ('\u{146}', "n"),
    ('\u{148}', "n"), ('\u{14d}', "o"), ('\u{14f}', "o"), ('\u{151}', "o"), ('\u{153}', "oe"),
    ('\u{155}', "r"), ('\u{157}', "r"), ('\u{159}', "r"), ('\u{15b}', "s"), ('\u{15d}', "s"),
    ('\u{15f}', "s"), ('\u{161}', "s"), ('\u{163}', "t"), ('\u{165}', "t"), ('\u{167}', "t"),
    ('\u{169}', "u"), ('\u{16b}', "u"), ('\u{16d}', "u"), ('\u{16f}', "u"), ('\u{171}', "u"),
    ('\u{173}', "u"), ('\u{175}', "w"), ('\u{177}', "y"), ('\u{17a}', "z"), ('\u{17c}', "z"),
    ('\u{17e}', "z"), ('\u{17f}', "f"), ('\u{180}', "b"), ('\u{183}', "b"), ('\u{188}', "c"),
    ('\u{18c}', "d"), ('\u{192}', "f"), ('\u{199}', "k"), ('\u{19a}', "l"), ('\u{1a5}', "p"),
    ('\u{1ab}', "t"), ('\u{1ad}', "t"), ('\u{1b0}', "u"), ('\u{1b4}', "y"), ('\u{1b6}', "z"),
    ('\u{1ce}', "a"), ('\u{1d0}', "i"), ('\u{1d2}', "o"), ('\u{1d4}', "u"), ('\u{1e7}', "g"),
    ('\u{1e9}', "k"), ('\u{1f0}', "j"), ('\u{1f5}', "g"), ('\u{1f9}', "n"), ('\u{219}', "s"),
    ('\u{21b}', "t"), ('\u{251}', "a"), ('\u{253}', "b"), ('\u{256}', "d"), ('\u{257}', "d"),
    ('\u{25b}', "e"), ('\u{260}', "g"), ('\u{261}', "g"), ('\u{266}', "h"), ('\u{268}', "i"),
    ('\u{269}', "i"), ('\u{26a}', "i"), ('\u{26b}', "l"), ('\u{26d}', "l"), ('\u{271}', "m"),
    ('\u{272}', "n"), ('\u{273}', "n"), ('\u{274}', "n"), ('\u{27c}', "r"), ('\u{27d}', "r"),
    ('\u{280}', "r"), ('\u{282}', "s"), ('\u{288}', "t"), ('\u{28b}', "u"), ('\u{28f}', "y"),
    ('\u{290}', "z"), ('\u{291}', "z"), ('\u{29d}', "j"), ('\u{2a0}', "q"), ('\u{3ac}', "a"),
    ('\u{3af}', "i"), ('\u{3b1}', "a"), ('\u{3b2}', "b"), ('\u{3b3}', "y"), ('\u{3b5}', "e"),
    ('\u{3b7}', "n"), ('\u{3b9}', "i"), ('\u{3ba}', "k"), ('\u{3bd}', "v"), ('\u{3bf}', "o"),
    ('\u{3c1}', "p"), ('\u{3c4}', "t"), ('\u{3c5}', "u"), ('\u{3c7}', "x"), ('\u{3c9}', "w"),
    ('\u{3ca}', "i"), ('\u{3cb}', "u"), ('\u{3cc}', "o"), ('\u{3cd}', "u"), ('\u{3ce}', "w"),
    ('\u{3f2}', "c"), ('\u{3f3}', "j"), ('\u{430}', "a"), ('\u{433}', "r"), ('\u{435}', "e"),
    ('\u{43a}', "k"), ('\u{43e}', "o"), ('\u{440}', "p"), ('\u{441}', "c"), ('\u{443}', "y"),
    ('\u{445}', "x"), ('\u{44c}', "b"), ('\u{450}', "e"), ('\u{451}', "e"), ('\u{455}', "s"),
    ('\u{456}', "i"), ('\u{457}', "i"), ('\u{458}', "j"), ('\u{45b}', "h"), ('\u{45e}', "y"),
    ('\u{461}', "w"), ('\u{475}', "v"), ('\u{49b}', "k"), ('\u{4ab}', "c"), ('\u{4af}', "y"),
    ('\u{4b1}', "y"), ('\u{4b3}', "x"), ('\u{4bb}', "h"), ('\u{4bd}', "e"), ('\u{4cf}', "l"),
    ('\u{4d1}', "a"), ('\u{4d3}', "a"), ('\u{4d7}', "e"), ('\u{4e7}', "o"), ('\u{4e9}', "o"),
    ('\u{4ef}', "y"), ('\u{4f1}', "y"), ('\u{4f3}', "y"), ('\u{501}', "d"), ('\u{51b}', "q"),
    ('\u{51d}', "w"), ('\u{566}', "q"), ('\u{570}', "h"), ('\u{578}', "n"), ('\u{57c}', "n"),
    ('\u{57d}', "u"), ('\u{581}', "g"), ('\u{585}', "o"), ('\u{1e03}', "b"), ('\u{1e0b}', "d"),
    ('\u{1e0d}', "d"), ('\u{1e1f}', "f"), ('\u{1e23}', "h"), ('\u{1e25}', "h"), ('\u{1e37}', "l"),
    ('\u{1e41}', "m"), ('\u{1e43}', "m"), ('\u{1e45}', "n"), ('\u{1e47}', "n"), ('\u{1e57}', "p"),
    ('\u{1e59}', "r"), ('\u{1e5b}', "r"), ('\u{1e61}', "s"), ('\u{1e63}', "s"), ('\u{1e6b}', "t"),
    ('\u{1e6d}', "t"), ('\u{1e7d}', "v"), ('\u{1e7f}', "v"), ('\u{1e81}', "w"), ('\u{1e83}', "w"),
    ('\u{1e85}', "w"), ('\u{1e87}', "w"), ('\u{1e89}', "w"), ('\u{1e8b}', "x"), ('\u{1e8d}', "x"),
    ('\u{1e8f}', "y"), ('\u{1e91}', "z"), ('\u{1e93}', "z"), ('\u{1ea1}', "a"), ('\u{1ea3}', "a"),
    ('\u{1eb9}', "e"), ('\u{1ebb}', "e"), ('\u{1ebd}', "e"), ('\u{1ec9}', "i"), ('\u{1ecb}', "i"),
    ('\u{1ecd}', "o"), ('\u{1ecf}', "o"), ('\u{1ee5}', "u"), ('\u{1ee7}', "u"), ('\u{1ef3}', "y"),
    ('\u{1ef5}', "y"), ('\u{1ef7}', "y"), ('\u{1ef9}', "y"),
];

/// The TR39-style skeleton of `s` restricted to lookalikes of ASCII: lower
/// case, confusables replaced, combining marks and invisible characters
/// dropped, fullwidth forms narrowed, `0` read as `o`, `1` as `l`, then
/// `rn` as `m` and `vv` as `w`. Applying it twice changes nothing.
pub fn skeleton(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars().flat_map(char::to_lowercase) {
        match c {
            '0' => out.push('o'),
            '1' => out.push('l'),
            // Combining diacritical marks, and characters that draw
            // nothing: soft hyphen, zero-width space and joiners, word
            // joiner, byte order mark.
            '\u{300}'..='\u{36f}'
            | '\u{ad}'
            | '\u{200b}'..='\u{200d}'
            | '\u{2060}'
            | '\u{feff}' => {}
            // Fullwidth ASCII.
            '\u{ff01}'..='\u{ff5e}' => {
                let narrow = char::from_u32(c as u32 - 0xfee0).unwrap_or(c);
                match narrow.to_ascii_lowercase() {
                    '0' => out.push('o'),
                    '1' => out.push('l'),
                    n => out.push(n),
                }
            }
            c if c.is_ascii() => out.push(c),
            c => match CONFUSABLES.binary_search_by(|(k, _)| k.cmp(&c)) {
                Ok(i) => out.push_str(CONFUSABLES[i].1),
                Err(_) => out.push(c),
            },
        }
    }
    if out.contains("rn") || out.contains("vv") {
        out = out.replace("rn", "m").replace("vv", "w");
    }
    out
}

/// The scripts a mixed label is made of.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Script {
    Latin,
    Greek,
    Cyrillic,
    Armenian,
}

fn script(c: char) -> Option<Script> {
    match c {
        'a'..='z' | 'A'..='Z' | '\u{c0}'..='\u{2af}' | '\u{1e00}'..='\u{1eff}' => {
            if matches!(c, '\u{d7}' | '\u{f7}') {
                None
            } else {
                Some(Script::Latin)
            }
        }
        '\u{370}'..='\u{3ff}' | '\u{1f00}'..='\u{1fff}' => Some(Script::Greek),
        '\u{400}'..='\u{52f}'
        | '\u{1c80}'..='\u{1c8f}'
        | '\u{2de0}'..='\u{2dff}'
        | '\u{a640}'..='\u{a69f}' => Some(Script::Cyrillic),
        '\u{530}'..='\u{58f}' => Some(Script::Armenian),
        _ => None,
    }
}

/// Whether `label` has letters from two of Latin, Greek, Cyrillic and
/// Armenian, which no honest name needs (TR39's "highly restrictive"
/// level forbids every such pair). Latin with Han, kana or Hangul, as
/// Japanese and Korean names are written, is not mixed here.
pub fn mixed_script(label: &str) -> bool {
    let mut first = None;
    for s in label.chars().filter_map(script) {
        match first {
            None => first = Some(s),
            Some(f) if f != s => return true,
            Some(_) => {}
        }
    }
    false
}

/// The optimal string alignment distance between `a` and `b` (insertions,
/// deletions, substitutions and swaps of two neighbours), or `None` when it
/// is more than `max`. Costs `O(len(a) * len(b))` time, two rows of
/// memory, and stops early once every cell of a row is over `max`.
pub fn edit_distance(a: &[char], b: &[char], max: usize) -> Option<usize> {
    if a.len().abs_diff(b.len()) > max {
        return None;
    }
    let width = b.len() + 1;
    let mut before: Vec<usize> = vec![0; width];
    let mut prev: Vec<usize> = (0..width).collect();
    let mut row: Vec<usize> = vec![0; width];
    for i in 1..=a.len() {
        row[0] = i;
        let mut least = row[0];
        for j in 1..width {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut d = (prev[j] + 1).min(row[j - 1] + 1).min(prev[j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d = d.min(before[j - 2] + 1);
            }
            row[j] = d;
            least = least.min(d);
        }
        if least > max {
            return None;
        }
        std::mem::swap(&mut before, &mut prev);
        std::mem::swap(&mut prev, &mut row);
    }
    Some(prev[b.len()]).filter(|&d| d <= max)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn brands() -> BrandList {
        BrandList::parse("paypal.com, paypal.me microsoft.com,example-bank.co.uk Bücher.de.")
            .unwrap()
    }

    fn score(host: &str) -> Option<(u8, Signal, Option<&'static str>)> {
        let names = ["paypal", "microsoft", "example-bank", "bücher"];
        brands().assess(host).map(|f| {
            let brand = f.brand.map(|b| *names.iter().find(|n| **n == b).unwrap());
            (f.score, f.signal, brand)
        })
    }

    #[test]
    fn the_table_is_sorted_lower_case_and_maps_to_ascii() {
        for w in CONFUSABLES.windows(2) {
            assert!(w[0].0 < w[1].0, "{:?} before {:?}", w[0].0, w[1].0);
        }
        for (c, to) in CONFUSABLES {
            assert!(!c.is_ascii());
            assert_eq!(c.to_lowercase().collect::<String>(), c.to_string(), "{c:?}");
            assert!(
                !to.is_empty() && to.bytes().all(|b| b.is_ascii_lowercase()),
                "{c:?}"
            );
            assert!(
                script(*c).is_some(),
                "{c:?} is in no script this module knows"
            );
        }
    }

    #[test]
    fn skeletons() {
        for (input, want) in [
            ("paypal", "paypal"),
            ("PayPal", "paypal"),
            ("p\u{430}yp\u{430}l", "paypal"), // Cyrillic а
            ("\u{440}\u{430}\u{443}\u{440}\u{430}\u{4cf}", "paypal"), // all Cyrillic
            ("p\u{3b1}yp\u{3b1}l", "paypal"), // Greek α
            ("p\u{e1}yp\u{e0}l", "paypal"),   // accents
            ("pa\u{301}ypal", "paypal"),      // a combining accent
            ("pay\u{200b}pal", "paypal"),     // a zero-width space
            ("\u{ff30}\u{ff41}\u{ff59}pal", "paypal"), // fullwidth
            ("paypa1", "paypal"),
            ("g00gle", "google"),
            ("rnicrosoft", "microsoft"),
            ("\u{ff52}nicrosoft", "microsoft"),
            ("vvikipedia", "wikipedia"),
            ("stra\u{df}e", "strasse"),
            ("\u{130}stanbul", "istanbul"), // İ lower-cases to i and a dot
            ("\u{4c0}ogin", "login"),       // the palochka, upper case
            (
                "\u{4e8}\u{4e9}",
                "\u{4e8}\u{4e9}"
                    .to_lowercase()
                    .replace('\u{4e9}', "o")
                    .as_str(),
            ),
            ("東京", "東京"),
            ("a-b", "a-b"),
        ] {
            assert_eq!(skeleton(input), want, "{input:?}");
            assert_eq!(skeleton(want), skeleton(input), "{input:?} twice");
        }
    }

    #[test]
    fn mixed_scripts() {
        assert!(mixed_script("p\u{430}ypal"));
        assert!(mixed_script("\u{3b1}\u{430}"));
        assert!(mixed_script("\u{585}k"));
        assert!(!mixed_script("paypal"));
        assert!(!mixed_script("\u{440}\u{430}\u{443}"));
        assert!(!mixed_script("caf\u{e9}-2"));
        assert!(!mixed_script("tokyo東京"));
        assert!(!mixed_script("\u{d7}x"));
        assert!(!mixed_script(""));
    }

    /// The textbook table, for comparison.
    fn osa(a: &[char], b: &[char]) -> usize {
        let mut d = vec![vec![0; b.len() + 1]; a.len() + 1];
        for (i, row) in d.iter_mut().enumerate() {
            row[0] = i;
        }
        for (j, cell) in d[0].iter_mut().enumerate() {
            *cell = j;
        }
        for i in 1..=a.len() {
            for j in 1..=b.len() {
                let cost = usize::from(a[i - 1] != b[j - 1]);
                d[i][j] = (d[i - 1][j] + 1)
                    .min(d[i][j - 1] + 1)
                    .min(d[i - 1][j - 1] + cost);
                if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                    d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
                }
            }
        }
        d[a.len()][b.len()]
    }

    #[test]
    fn edit_distance_matches_the_full_table_on_every_short_string() {
        let mut words: Vec<Vec<char>> = vec![vec![]];
        let mut last = vec![vec![]];
        for _ in 0..4 {
            last = last
                .iter()
                .flat_map(|w: &Vec<char>| {
                    ['a', 'b', 'c'].map(|c| {
                        let mut w = w.clone();
                        w.push(c);
                        w
                    })
                })
                .collect();
            words.extend(last.iter().cloned());
        }
        assert_eq!(words.len(), 121);
        for a in &words {
            for b in &words {
                let full = osa(a, b);
                for max in 0..=3 {
                    let want = Some(full).filter(|&d| d <= max);
                    assert_eq!(edit_distance(a, b, max), want, "{a:?} {b:?} {max}");
                }
            }
        }
        let c = |s: &str| s.chars().collect::<Vec<_>>();
        assert_eq!(edit_distance(&c("paypal"), &c("pyapal"), 1), Some(1));
        assert_eq!(edit_distance(&c("ca"), &c("abc"), 3), Some(3));
        assert_eq!(edit_distance(&c("paypal"), &c("p"), 4), None);
    }

    #[test]
    fn brand_lists() {
        let b = brands();
        assert_eq!(b.len(), 4);
        assert!(!b.is_empty());
        assert_eq!(b.brands[0].domains, ["paypal.com", "paypal.me"]);
        assert_eq!(b.brands[3].name, "bücher");
        assert_eq!(b.brands[3].domains, ["xn--bcher-kva.de"]);
        assert_eq!(b.brands[3].skeleton, "bucher");
        // Repeats are one domain.
        let again = BrandList::parse("paypal.com,PAYPAL.COM,paypal.com.").unwrap();
        assert_eq!(again.brands[0].domains, ["paypal.com"]);
        assert!(BrandList::parse("").unwrap().is_empty());
        assert!(BrandList::parse(" , ").unwrap().is_empty());

        for bad in [
            "paypal",
            "hp.com",
            "u1.com",
            "-x.com",
            "a..b",
            "1.2.3.4",
            "pay pal.com/x",
            "x.123",
        ] {
            assert!(BrandList::parse(bad).is_err(), "{bad:?}");
        }
        let many = (0..MAX_BRAND_DOMAINS + 1)
            .map(|i| format!("brand{i}.example"))
            .collect::<Vec<_>>();
        assert!(BrandList::parse(&many[..MAX_BRAND_DOMAINS].join(",")).is_ok());
        let err = BrandList::parse(&many.join(",")).unwrap_err();
        assert!(err.contains("256"), "{err}");
        assert!(
            BrandList::parse("hp.com")
                .unwrap_err()
                .contains("3 letters")
        );
    }

    #[test]
    fn hosts_are_scored_by_their_most_suspicious_label() {
        use Signal::*;
        for (host, want) in [
            // The brands' own domains, and hosts under them.
            ("paypal.com", None),
            ("www.paypal.me", None),
            ("PayPal.COM.", None),
            ("example-bank.co.uk", None),
            ("xn--bcher-kva.de", None),
            ("bücher.de", None),
            // Nothing like any brand.
            ("example.org", None),
            ("docs.rs", None),
            ("1.2.3.4", None),
            ("[::1]", None),
            ("localhost", None),
            ("", None),
            // Homographs.
            ("p\u{430}ypal.com", Some((95, Homograph, Some("paypal")))),
            ("xn--pypal-4ve.com", Some((95, Homograph, Some("paypal")))),
            ("paypa1.com", Some((90, Homograph, Some("paypal")))),
            ("rnicrosoft.com", Some((90, Homograph, Some("microsoft")))),
            (
                "login.rnicrosoft.net",
                Some((90, Homograph, Some("microsoft"))),
            ),
            ("bucher.de", Some((90, Homograph, Some("bücher")))),
            // The name on someone else's domain.
            ("paypal.co", Some((80, Name, Some("paypal")))),
            ("paypal.com.evil.example", Some((70, Name, Some("paypal")))),
            ("paypal.evil.example", Some((70, Name, Some("paypal")))),
            ("example-bank.com", Some((80, Name, Some("example-bank")))),
            // Typos.
            ("paypall.com", Some((75, Typo(1), Some("paypal")))),
            ("pyapal.com", Some((75, Typo(1), Some("paypal")))),
            ("paypa.com", Some((75, Typo(1), Some("paypal")))),
            ("rnicrosft.com", Some((75, Typo(1), Some("microsoft")))),
            ("mikrosoftt.com", Some((60, Typo(2), Some("microsoft")))),
            (
                "example-bnak.com",
                Some((75, Typo(1), Some("example-bank"))),
            ),
            // The name as part of a label.
            ("paypal-login.example", Some((65, Embedded, Some("paypal")))),
            (
                "secure-paypa1-verify.example",
                Some((65, Embedded, Some("paypal"))),
            ),
            (
                "mypaypalaccount.example",
                Some((60, Embedded, Some("paypal"))),
            ),
            // A mixed label with no brand in it.
            (
                "g\u{43e}\u{43e}gle-docs.example",
                Some((55, MixedScript, None)),
            ),
            // The highest score wins.
            (
                "paypal.p\u{430}ypal.com",
                Some((95, Homograph, Some("paypal"))),
            ),
        ] {
            assert_eq!(score(host), want, "{host:?}");
        }
    }

    #[test]
    fn short_names_need_more_than_one_edit_to_be_typos() {
        let b = BrandList::parse("acme.com,stripe.com").unwrap();
        // Four letters: no edit distance, so neither `acne` nor `came`.
        assert_eq!(b.assess("acne.com"), None);
        assert_eq!(b.assess("came.org"), None);
        // Hyphenated or exact, short names still count.
        assert_eq!(b.assess("acme-support.example").unwrap().score, 65);
        assert_eq!(b.assess("acme.net").unwrap().signal, Signal::Name);
        // Too short to search inside a longer label.
        assert_eq!(b.assess("acmetools.example"), None);
        assert_eq!(b.assess("stripes.com").unwrap().signal, Signal::Typo(1));
        // A label differing in two places from a six-letter name is not a
        // typo of it.
        assert_eq!(b.assess("strobe.com"), None);
    }

    #[test]
    fn findings_carry_the_label_and_whether_they_are_flagged() {
        let f = brands().assess("www.p\u{430}ypal.com").unwrap();
        assert_eq!(f.label, "p\u{430}ypal");
        assert_eq!(f.brand.as_deref(), Some("paypal"));
        assert!(f.flagged());
        assert_eq!(f.signal.as_str(), "homograph");
        let m = BrandList::default()
            .assess("g\u{43e}\u{43e}gle.example")
            .unwrap();
        assert!(m.flagged());
        assert_eq!(m.signal.as_str(), "mixed_script");
        for (s, name) in [
            (Signal::Name, "name"),
            (Signal::Typo(2), "typo"),
            (Signal::Embedded, "embedded"),
        ] {
            assert_eq!(s.as_str(), name);
        }
        let empty = BrandList::default();
        assert_eq!(empty.assess("paypa1.com"), None);
        assert!(empty.is_empty());
        let long = format!("{}.com", "a".repeat(260));
        assert_eq!(brands().assess(&long), None);
    }
}
