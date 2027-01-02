//! Simulations of the sequential test in src/experiments.rs: A/A tests
//! read at every publication keep the false-positive rate under 5%, where
//! a fixed-horizon z-test read the same way does not, and real differences
//! are still found. No database: the test is arithmetic on counts.

use relink_core::bandit::{Arm, Bandit};
use relink_server::experiments::{ALPHA, Sequential};

/// SplitMix64, seeded per run so every run is reproducible.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// How visitors are assigned to destinations.
#[derive(Clone, Copy)]
enum Split {
    /// Uniformly at random.
    Even,
    /// By the bandit, from arms republished at every look, as the origin
    /// does.
    Bandit,
}

/// One simulated experiment: `visitors` new visitors over destinations
/// converting at `rates`, assigned by `split`, with a look every `every`
/// visitors. Returns the look at which the sequential test first called
/// the destinations different, if it did, and whether a two-sided
/// fixed-horizon z-test of the first two destinations at the same level
/// was ever significant at a look.
fn run(seed: u64, rates: &[f64], split: Split, visitors: u64, every: u64) -> (Option<u64>, bool) {
    let mut rng = Rng(seed);
    let mut arms = vec![Arm::default(); rates.len()];
    let mut published = Bandit::new(rates.len());
    let mut test = Sequential::new(1, rates.len());
    let mut sequential = None;
    let mut peeked = false;
    for n in 1..=visitors {
        let i = match split {
            Split::Even => (rng.next() % rates.len() as u64) as usize,
            Split::Bandit => published.choose(|_| true, rng.next()).unwrap(),
        };
        arms[i].visitors += 1;
        if rng.unit() < rates[i] {
            arms[i].conversions += 1;
        }
        if n % every == 0 {
            let verdict = test.observe(1, &arms);
            if verdict.significant && sequential.is_none() {
                sequential = Some(n);
            }
            peeked |= z_test_significant(arms[0], arms[1]);
            published = Bandit { arms: arms.clone() };
        }
    }
    (sequential, peeked)
}

/// A two-sided pooled z-test of two proportions at [`ALPHA`]: the test
/// that is right when read once at a size chosen in advance.
fn z_test_significant(a: Arm, b: Arm) -> bool {
    let (na, nb) = (a.visitors as f64, b.visitors as f64);
    if na == 0.0 || nb == 0.0 {
        return false;
    }
    let (pa, pb) = (a.conversions as f64 / na, b.conversions as f64 / nb);
    let pooled = (a.conversions + b.conversions) as f64 / (na + nb);
    let se = (pooled * (1.0 - pooled) * (1.0 / na + 1.0 / nb)).sqrt();
    se > 0.0 && ((pa - pb) / se).abs() > 1.959_964
}

struct Summary {
    /// Share of runs the sequential test called significant.
    sequential: f64,
    /// Share of runs a z-test read at every look called significant.
    peeked: f64,
    /// Median visitors to the first significant look, among those runs.
    median_stop: Option<u64>,
}

fn simulate(runs: u64, rates: &[f64], split: Split, visitors: u64, every: u64) -> Summary {
    let mut stops = Vec::new();
    let mut peeked = 0;
    for seed in 0..runs {
        let (stop, p) = run(0x5eed_0000 + seed * 7_919, rates, split, visitors, every);
        stops.extend(stop);
        peeked += u64::from(p);
    }
    let sequential = stops.len() as f64 / runs as f64;
    stops.sort_unstable();
    Summary {
        sequential,
        peeked: peeked as f64 / runs as f64,
        median_stop: stops.get(stops.len() / 2).copied(),
    }
}

/// The week's bar: 1,000 A/A tests, each read after every 100 of its
/// 10,000 visitors, call a difference in fewer than 5% of runs. Reading a
/// fixed-horizon test that often calls one in far more.
#[test]
fn a_thousand_a_a_tests_keep_false_positives_under_five_percent() {
    let s = simulate(1_000, &[0.05, 0.05], Split::Even, 10_000, 100);
    eprintln!(
        "A/A 5% vs 5%, even split: sequential {:.1}%, z-test read at every look {:.1}%",
        100.0 * s.sequential,
        100.0 * s.peeked
    );
    assert!(s.sequential < ALPHA, "false-positive rate {}", s.sequential);
    assert!(
        s.peeked > 2.0 * ALPHA,
        "peeking at a z-test should inflate its error: {}",
        s.peeked
    );
}

/// The guarantee holds whatever assigns the visitors, as long as it looks
/// only at the past: here the bandit, over three identical destinations at
/// a higher rate, and a low rate where the counts stay small.
#[test]
fn a_a_tests_under_the_bandit_and_at_other_rates_stay_under_five_percent() {
    for (rates, split, label) in [
        (&[0.2, 0.2, 0.2][..], Split::Bandit, "bandit 20% x3"),
        (&[0.01, 0.01][..], Split::Even, "even 1% x2"),
    ] {
        let s = simulate(1_000, rates, split, 5_000, 100);
        eprintln!("A/A {label}: sequential {:.1}%", 100.0 * s.sequential);
        assert!(s.sequential < ALPHA, "{label}: {}", s.sequential);
    }
}

/// A real difference is found, and without waiting for a horizon: 5%
/// against 7.5% is called in nearly every run well inside 10,000 visitors
/// with an even split. The bandit trades that away: it sends the control
/// little more than its 2.5% floor once it has a favourite, so the same
/// difference is proved in far fewer runs while most visitors already go
/// to the better destination. Optimising and proving are different goals.
#[test]
fn real_differences_are_found() {
    for (rates, split, at_least, label) in [
        (
            &[0.05, 0.075][..],
            Split::Even,
            0.95,
            "5% vs 7.5%, even split",
        ),
        (&[0.05, 0.075][..], Split::Bandit, 0.1, "5% vs 7.5%, bandit"),
        (
            &[0.10, 0.20][..],
            Split::Even,
            0.99,
            "10% vs 20%, even split",
        ),
    ] {
        let s = simulate(200, rates, split, 10_000, 100);
        eprintln!(
            "{label}: found in {:.1}% of runs, median at {:?} visitors",
            100.0 * s.sequential,
            s.median_stop
        );
        assert!(s.sequential >= at_least, "{label}: {}", s.sequential);
    }
}
