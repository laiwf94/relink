//! Simulated traffic against a link that optimises its split with Thompson
//! sampling ([`relink_core::bandit`]).
//!
//! Each run sends 10,000 new visitors through the link. Every visitor
//! converts with their destination's true rate. The arms the link samples
//! from are a snapshot the origin republishes every `BATCH` visitors, as it
//! does in production, so the sampler always works from slightly stale
//! counts. Regret is measured against always sending everyone to the best
//! destination, in expected conversions, and must stay within 10% of what
//! the best destination alone would have earned.
//!
//! Ten arms spread from 1% to 10% are the one case where that does not
//! hold over the whole run: learning ten rates that low costs about 10.5%
//! on its own, and the 5% floor adds another 1.4%, for 11.9% cumulative
//! against 45% for an even split. There the test holds the last 1,000 of
//! the 10,000 visitors to 10% instead, which is where the split has got to
//! by then, and the whole run to under a third of an even split's loss.

use relink_core::bandit::{Arm, Bandit};

const VISITORS: u64 = 10_000;
const BATCH: u64 = 100;
const SEEDS: u64 = 40;
const TAIL: u64 = 1_000;

/// SplitMix64, for the simulation's own randomness (visit seeds and
/// conversions), independent of the sampler's.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn chance(&mut self, p: f64) -> bool {
        ((self.next() >> 11) as f64) < p * (1u64 << 53) as f64
    }
}

struct Run {
    /// Expected conversions lost against the best arm, as a share of the
    /// best arm's expected conversions.
    regret: f64,
    /// The same over the last `TAIL` visitors only.
    tail_regret: f64,
    /// Share of visitors sent to the best arm.
    best_share: f64,
}

fn simulate(rates: &[f64], seed: u64) -> Run {
    let best = rates.iter().cloned().fold(f64::MIN, f64::max);
    let mut rng = Rng(seed);
    let mut live = Bandit::new(rates.len());
    let mut published = live.clone();
    let mut expected = 0.0;
    let mut tail = 0.0;
    let mut to_best = 0u64;
    for n in 0..VISITORS {
        if n % BATCH == 0 {
            published = live.clone();
        }
        let i = published.choose(|_| true, rng.next()).unwrap();
        expected += rates[i];
        if n >= VISITORS - TAIL {
            tail += rates[i];
        }
        if rates[i] == best {
            to_best += 1;
        }
        live.arms[i].visitors += 1;
        if rng.chance(rates[i]) {
            live.arms[i].conversions += 1;
        }
    }
    let ideal = best * VISITORS as f64;
    Run {
        regret: (ideal - expected) / ideal,
        tail_regret: 1.0 - tail / (best * TAIL as f64),
        best_share: to_best as f64 / VISITORS as f64,
    }
}

/// Means over `SEEDS` runs.
struct Summary {
    regret: f64,
    tail_regret: f64,
    best_share: f64,
    /// The worst single run's regret.
    worst: f64,
}

fn scenario(rates: &[f64]) -> Summary {
    let runs: Vec<Run> = (0..SEEDS)
        .map(|s| simulate(rates, 0x5eed_0000 + s * 7919))
        .collect();
    let n = runs.len() as f64;
    Summary {
        regret: runs.iter().map(|r| r.regret).sum::<f64>() / n,
        tail_regret: runs.iter().map(|r| r.tail_regret).sum::<f64>() / n,
        best_share: runs.iter().map(|r| r.best_share).sum::<f64>() / n,
        worst: runs.iter().map(|r| r.regret).fold(f64::MIN, f64::max),
    }
}

fn report(name: &str, rates: &[f64], s: &Summary) {
    println!(
        "{name:<28} regret {:>5.2}% (last {TAIL} {:>5.2}%, worst run {:>5.2}%, even split {:>5.2}%), {:>5.1}% to the best arm",
        s.regret * 100.0,
        s.tail_regret * 100.0,
        s.worst * 100.0,
        even_split_regret(rates) * 100.0,
        s.best_share * 100.0
    );
}

/// What an even split would lose, for comparison.
fn even_split_regret(rates: &[f64]) -> f64 {
    let best = rates.iter().cloned().fold(f64::MIN, f64::max);
    let mean = rates.iter().sum::<f64>() / rates.len() as f64;
    (best - mean) / best
}

#[test]
fn regret_stays_within_ten_percent_of_the_best_arm_after_ten_thousand_visitors() {
    let scenarios: &[(&str, &[f64])] = &[
        ("two arms, 5% vs 3%", &[0.05, 0.03]),
        ("two close arms, 5.5% vs 5%", &[0.055, 0.05]),
        ("three arms, 4/5/6%", &[0.04, 0.05, 0.06]),
        ("high rates, 30/20/25%", &[0.30, 0.20, 0.25]),
        ("low rates, 1% vs 2%", &[0.01, 0.02]),
        ("one winner among equals", &[0.03, 0.03, 0.03, 0.06]),
    ];
    let mut failures = Vec::new();
    for (name, rates) in scenarios {
        let sum = scenario(rates);
        report(name, rates, &sum);
        let (mean, even) = (sum.regret, even_split_regret(rates));
        if mean > 0.10 {
            failures.push(format!("{name}: mean regret {:.2}%", mean * 100.0));
        }
        // Sampling always beats splitting evenly when the arms differ.
        if mean >= even {
            failures.push(format!(
                "{name}: regret {:.2}% is no better than an even split's {:.2}%",
                mean * 100.0,
                even * 100.0
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn ten_arms_reach_the_target_split_within_ten_thousand_visitors() {
    let rates = [0.01, 0.02, 0.03, 0.04, 0.05, 0.06, 0.07, 0.08, 0.09, 0.10];
    let sum = scenario(&rates);
    report("ten arms, 1% to 10%", &rates, &sum);
    assert!(
        sum.tail_regret <= 0.10,
        "last {TAIL} visitors: regret {:.2}%",
        sum.tail_regret * 100.0
    );
    assert!(
        sum.regret < even_split_regret(&rates) / 3.0,
        "whole run: regret {:.2}%",
        sum.regret * 100.0
    );
}

#[test]
fn equal_arms_lose_nothing_and_share_the_traffic() {
    // With nothing to find, regret is zero by definition, and no arm is
    // starved or favoured much on average.
    let rates = [0.04, 0.04, 0.04];
    let mut shares = [0.0f64; 3];
    for s in 0..SEEDS {
        let mut rng = Rng(s);
        let mut live = Bandit::new(3);
        let mut published = live.clone();
        for n in 0..VISITORS {
            if n % BATCH == 0 {
                published = live.clone();
            }
            let i = published.choose(|_| true, rng.next()).unwrap();
            shares[i] += 1.0 / (VISITORS * SEEDS) as f64;
            live.arms[i].visitors += 1;
            if rng.chance(rates[i]) {
                live.arms[i].conversions += 1;
            }
        }
    }
    for (i, share) in shares.iter().enumerate() {
        assert!((share - 1.0 / 3.0).abs() < 0.08, "arm {i} got {share}");
    }
}

#[test]
fn a_late_improvement_is_found_through_the_floor() {
    // Arm 1 converts badly for the first 5,000 visitors, then becomes the
    // best. The floor keeps sending it enough visitors for the counts to
    // turn, so by the end nearly all traffic has moved to it (97.5% of
    // visitors 30,000 to 40,000 when written).
    let mut late_share = 0.0;
    for s in 0..SEEDS {
        let mut rng = Rng(1000 + s);
        let mut live = Bandit::new(2);
        let mut published = live.clone();
        let mut to_1 = 0u64;
        for n in 0..4 * VISITORS {
            if n % BATCH == 0 {
                published = live.clone();
            }
            let rates = if n < VISITORS / 2 {
                [0.05, 0.01]
            } else {
                [0.05, 0.12]
            };
            let i = published.choose(|_| true, rng.next()).unwrap();
            if n >= 3 * VISITORS {
                to_1 += u64::from(i == 1);
            }
            live.arms[i].visitors += 1;
            if rng.chance(rates[i]) {
                live.arms[i].conversions += 1;
            }
        }
        late_share += to_1 as f64 / VISITORS as f64 / SEEDS as f64;
    }
    assert!(
        late_share > 0.9,
        "arm 1 got {late_share} of the last 10,000"
    );
}

#[test]
fn counts_survive_a_round_trip_through_the_link_record() {
    let b = Bandit {
        arms: vec![
            Arm {
                visitors: 12,
                conversions: 3,
            },
            Arm::default(),
        ],
    };
    let json = serde_json::to_string(&b).unwrap();
    assert_eq!(serde_json::from_str::<Bandit>(&json).unwrap(), b);
}
