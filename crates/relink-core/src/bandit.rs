//! Thompson sampling over a link's destinations: the split that moves
//! traffic towards whichever destination converts best.
//!
//! Each destination is an arm with a Beta posterior on its conversion
//! rate, `Beta(1 + conversions, 1 + visitors - conversions)`: a uniform
//! prior updated by what the origin has counted so far. A new visitor is
//! sent to the arm whose sampled rate is highest, so an arm gets traffic in
//! proportion to the chance that it is the best one. An arm that is clearly
//! worse still gets some: [`FLOOR_PERMILLE`] of all new visitors are spread
//! evenly over the usable arms whatever the posteriors say, so a
//! destination that starts badly, or whose rate changes later, is never
//! starved of the visitors that would show it.
//!
//! The counts come from the origin, which republishes the link as they
//! change, so the origin and the edge choose from the same snapshot.
//! Between two publications the posteriors stand still; the simulation in
//! the tests updates them in batches for that reason.
//!
//! A visitor who was already assigned keeps their destination through the
//! signed A/B cookie ([`crate::abtest`]), exactly as with a fixed split:
//! [`crate::rules::evaluate`] only asks this module about visitors without
//! a valid cookie. Stickiness keeps one person's later conversion on the
//! arm that earned it.
//!
//! Sampling needs no I/O and no random number source beyond the 64 bits a
//! [`crate::rules::Visit`] carries: they seed a SplitMix64 stream, and the
//! Beta draws come from two Gamma draws each (Marsaglia and Tsang's method,
//! with normals from Marsaglia's polar method). The same visit on the origin
//! and at the edge picks the same arm.

use serde::{Deserialize, Serialize};

/// Share of new visitors, in thousandths, spread evenly over the usable
/// arms whatever the posteriors say: 5%.
pub const FLOOR_PERMILLE: u64 = 50;

/// What the origin has counted for one destination since its last change.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Arm {
    /// New visitors assigned to the destination.
    pub visitors: u64,
    /// Those of them who converted at least once.
    pub conversions: u64,
}

impl Arm {
    /// The posterior's parameters: a uniform prior plus the counts.
    /// Conversions past the visitor count (possible while two counters
    /// catch up with each other) count as every visitor converting.
    pub fn posterior(&self) -> (f64, f64) {
        let c = self.conversions.min(self.visitors);
        (1.0 + c as f64, 1.0 + (self.visitors - c) as f64)
    }

    /// The posterior mean, `(1 + conversions) / (2 + visitors)`.
    pub fn mean(&self) -> f64 {
        let (a, b) = self.posterior();
        a / (a + b)
    }
}

/// A link's split when it optimises for conversions: one [`Arm`] per
/// destination, in the destinations' order. A link whose destinations
/// changed gets fresh, empty arms from the origin.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bandit {
    pub arms: Vec<Arm>,
}

impl Bandit {
    /// Empty arms for `n` destinations.
    pub fn new(n: usize) -> Bandit {
        Bandit {
            arms: vec![Arm::default(); n],
        }
    }

    /// Picks an arm for a new visitor, skipping those where `usable` is
    /// false. `random` seeds every draw. Returns `None` when no arm is
    /// usable.
    pub fn choose(&self, usable: impl Fn(usize) -> bool, random: u64) -> Option<usize> {
        let mut rng = SplitMix64(random);
        let count = (0..self.arms.len()).filter(|&i| usable(i)).count() as u64;
        if count == 0 {
            return None;
        }
        // The floor: a uniform pick among the usable arms. One draw decides
        // whether to explore and, if so, which arm.
        let r = rng.below(1000 * count);
        if r < FLOOR_PERMILLE * count {
            let nth = (r / FLOOR_PERMILLE) as usize;
            return (0..self.arms.len()).filter(|&i| usable(i)).nth(nth);
        }
        let mut best: Option<(usize, f64)> = None;
        for (i, arm) in self.arms.iter().enumerate() {
            if !usable(i) {
                continue;
            }
            let (a, b) = arm.posterior();
            let x = beta(&mut rng, a, b);
            if best.is_none_or(|(_, y)| x > y) {
                best = Some((i, x));
            }
        }
        best.map(|(i, _)| i)
    }

    /// The share of new visitors each arm would get, estimated from `draws`
    /// calls to [`Bandit::choose`] seeded from `seed`: what a report shows
    /// as the current split. Unusable arms get 0.
    pub fn allocation(&self, usable: impl Fn(usize) -> bool, draws: u32, seed: u64) -> Vec<f64> {
        let mut hits = vec![0u32; self.arms.len()];
        let mut seeds = SplitMix64(seed);
        for _ in 0..draws {
            if let Some(i) = self.choose(&usable, seeds.next_u64()) {
                hits[i] += 1;
            }
        }
        hits.iter()
            .map(|&h| f64::from(h) / f64::from(draws.max(1)))
            .collect()
    }
}

/// SplitMix64 (Steele, Lea and Flood): small, fast, and good enough to
/// drive a few dozen draws per visit from one seed.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform in `[0, n)` by multiply-shift (Lemire).
    fn below(&mut self, n: u64) -> u64 {
        ((u128::from(self.next_u64()) * u128::from(n)) >> 64) as u64
    }

    /// Uniform in the open interval `(0, 1)`.
    fn unit(&mut self) -> f64 {
        unit(self.next_u64())
    }

    /// Standard normal, Marsaglia's polar method (one of the pair is
    /// dropped: keeping it would make draws depend on call history).
    fn normal(&mut self) -> f64 {
        loop {
            let u = 2.0 * self.unit() - 1.0;
            let v = 2.0 * self.unit() - 1.0;
            let s = u * u + v * v;
            if s < 1.0 && s > 0.0 {
                return u * (-2.0 * s.ln() / s).sqrt();
            }
        }
    }
}

/// Maps 64 random bits to the open interval `(0, 1)`: the top 52 bits,
/// offset by half a step so neither end occurs. With 53 bits the largest
/// value plus a half would need 54 bits of mantissa and round to 1.
fn unit(bits: u64) -> f64 {
    ((bits >> 12) as f64 + 0.5) * (1.0 / (1u64 << 52) as f64)
}

/// Gamma(`shape`, 1) for `shape >= 1`, Marsaglia and Tsang (2000). Every
/// posterior parameter is at least 1, so the boost for smaller shapes is
/// not needed.
fn gamma(rng: &mut SplitMix64, shape: f64) -> f64 {
    debug_assert!(shape >= 1.0);
    let d = shape - 1.0 / 3.0;
    let c = 1.0 / (9.0 * d).sqrt();
    loop {
        let x = rng.normal();
        let v = 1.0 + c * x;
        if v <= 0.0 {
            continue;
        }
        let v = v * v * v;
        let u = rng.unit();
        let x2 = x * x;
        // The squeeze accepts about 98% of draws without a logarithm.
        if u < 1.0 - 0.0331 * x2 * x2 || u.ln() < 0.5 * x2 + d * (1.0 - v + v.ln()) {
            return d * v;
        }
    }
}

/// Beta(`a`, `b`) as `X / (X + Y)` with `X ~ Gamma(a)` and `Y ~ Gamma(b)`.
fn beta(rng: &mut SplitMix64, a: f64, b: f64) -> f64 {
    let x = gamma(rng, a);
    let y = gamma(rng, b);
    x / (x + y)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arms(counts: &[(u64, u64)]) -> Bandit {
        Bandit {
            arms: counts
                .iter()
                .map(|&(visitors, conversions)| Arm {
                    visitors,
                    conversions,
                })
                .collect(),
        }
    }

    fn mean_var(xs: &[f64]) -> (f64, f64) {
        let n = xs.len() as f64;
        let m = xs.iter().sum::<f64>() / n;
        (m, xs.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / n)
    }

    #[test]
    fn posterior_is_the_uniform_prior_plus_counts() {
        assert_eq!(Arm::default().posterior(), (1.0, 1.0));
        let arm = Arm {
            visitors: 100,
            conversions: 7,
        };
        assert_eq!(arm.posterior(), (8.0, 94.0));
        assert!((arm.mean() - 8.0 / 102.0).abs() < 1e-12);
        // More conversions than visitors: everyone converted.
        let over = Arm {
            visitors: 3,
            conversions: 5,
        };
        assert_eq!(over.posterior(), (4.0, 1.0));
    }

    #[test]
    fn unit_draws_stay_inside_the_open_interval() {
        let mut r = SplitMix64(0);
        for _ in 0..100_000 {
            let u = r.unit();
            assert!(u > 0.0 && u < 1.0);
        }
        // The extremes of the grid.
        assert!(unit(0) > 0.0);
        assert!(unit(u64::MAX) < 1.0);
    }

    #[test]
    fn normal_and_gamma_have_the_right_moments() {
        let mut r = SplitMix64(1);
        let n: Vec<f64> = (0..200_000).map(|_| r.normal()).collect();
        let (m, v) = mean_var(&n);
        assert!(m.abs() < 0.01, "normal mean {m}");
        assert!((v - 1.0).abs() < 0.02, "normal variance {v}");
        // Gamma(k) has mean k and variance k, from shape 1 to a count the
        // size of a busy link's.
        for k in [1.0, 2.5, 30.0, 1e6] {
            let g: Vec<f64> = (0..100_000).map(|_| gamma(&mut r, k)).collect();
            let (m, v) = mean_var(&g);
            assert!(
                (m - k).abs() < 0.02 * k.max(1.0).sqrt() * 3.0,
                "gamma({k}) mean {m}"
            );
            assert!((v / k - 1.0).abs() < 0.05, "gamma({k}) variance {v}");
        }
    }

    #[test]
    fn beta_draws_match_the_posterior() {
        let mut r = SplitMix64(2);
        for (a, b) in [(1.0, 1.0), (8.0, 94.0), (501.0, 9501.0)] {
            let xs: Vec<f64> = (0..100_000).map(|_| beta(&mut r, a, b)).collect();
            assert!(xs.iter().all(|&x| x > 0.0 && x < 1.0));
            let (m, v) = mean_var(&xs);
            let em = a / (a + b);
            let ev = a * b / ((a + b) * (a + b) * (a + b + 1.0));
            assert!(
                (m - em).abs() < 4.0 * (ev / 1e5).sqrt(),
                "beta({a},{b}) mean {m}"
            );
            assert!((v / ev - 1.0).abs() < 0.05, "beta({a},{b}) variance {v}");
        }
    }

    #[test]
    fn choice_is_a_function_of_the_seed() {
        let b = arms(&[(100, 5), (100, 6), (100, 4)]);
        for seed in [0, 1, u64::MAX, 0xdead_beef] {
            assert_eq!(b.choose(|_| true, seed), b.choose(|_| true, seed));
        }
        let picks: std::collections::HashSet<_> =
            (0..200).map(|s| b.choose(|_| true, s).unwrap()).collect();
        assert_eq!(picks.len(), 3, "close arms all get traffic");
    }

    #[test]
    fn nothing_usable_is_none_and_unusable_arms_get_nothing() {
        let b = arms(&[(10, 9), (10, 1)]);
        assert_eq!(b.choose(|_| false, 7), None);
        assert_eq!(Bandit::default().choose(|_| true, 7), None);
        for s in 0..2000 {
            assert_eq!(b.choose(|i| i == 1, s), Some(1));
        }
        let a = b.allocation(|i| i == 1, 1000, 3);
        assert_eq!(a, vec![0.0, 1.0]);
        assert_eq!(Bandit::new(2).allocation(|_| false, 0, 3), vec![0.0, 0.0]);
    }

    #[test]
    fn the_floor_keeps_a_clearly_worse_arm_alive() {
        // Arm 0 is certain to be better: only the floor sends anyone to
        // the others, 5% split three ways.
        let b = arms(&[
            (100_000, 50_000),
            (100_000, 10),
            (100_000, 10),
            (100_000, 10),
        ]);
        let a = b.allocation(|_| true, 200_000, 11);
        let floor = FLOOR_PERMILLE as f64 / 1000.0 / 4.0;
        for (i, &share) in a.iter().enumerate().skip(1) {
            assert!((share - floor).abs() < 0.002, "arm {i} got {share}");
        }
        assert!(
            (a[0] - (1.0 - 3.0 * floor)).abs() < 0.003,
            "best got {}",
            a[0]
        );
        // With one arm out, the floor is split over the two left.
        let a = b.allocation(|i| i != 2, 200_000, 12);
        assert_eq!(a[2], 0.0);
        let floor = FLOOR_PERMILLE as f64 / 1000.0 / 3.0;
        assert!((a[1] - floor).abs() < 0.002 && (a[3] - floor).abs() < 0.002);
    }

    #[test]
    fn with_no_data_the_split_is_even() {
        let a = Bandit::new(3).allocation(|_| true, 90_000, 5);
        for share in a {
            assert!((share - 1.0 / 3.0).abs() < 0.01, "{share}");
        }
    }

    #[test]
    fn traffic_follows_the_chance_of_being_best() {
        // 60/1000 against 40/1000: arm 0 is best with probability ~0.98.
        let b = arms(&[(1000, 60), (1000, 40)]);
        let a = b.allocation(|_| true, 100_000, 9);
        assert!(a[0] > 0.93 && a[0] < 0.99, "{a:?}");
    }

    #[test]
    fn serialises_as_counts() {
        let b = arms(&[(3, 1), (0, 0)]);
        let json = serde_json::to_string(&b).unwrap();
        assert_eq!(
            json,
            r#"{"arms":[{"visitors":3,"conversions":1},{"visitors":0,"conversions":0}]}"#
        );
        assert_eq!(serde_json::from_str::<Bandit>(&json).unwrap(), b);
    }
}
