//! Sequential testing of a split: always-valid p-values that may be read
//! after every publication without inflating the false-positive rate
//! (docs/DESIGN.md, "Sequential testing").
//!
//! A fixed-horizon test promises its error rate only when it is read once,
//! at a sample size chosen in advance. An experiment's report is read
//! whenever someone looks, and stopping as soon as it says "significant"
//! makes a 5% test wrong far more often than 5% of the time (38% in the
//! simulation in tests/experiments.rs). The mixture sequential probability
//! ratio test (mSPRT; Robbins 1970, in the form of Johari, Pekelis and
//! Walsh 2017) avoids that:
//!
//! - **The statistic.** Each destination is compared with the control,
//!   destination 0, on the difference of their conversion rates
//!   `θ̂ = r₁ − r₀`, whose variance under "no difference" is
//!   `V = p̂(1 − p̂)(1/v₀ + 1/v₁)` with `p̂` the two destinations' pooled
//!   rate. The likelihood ratio of `θ̂ ~ N(θ, V)` against `θ = 0`, mixed
//!   over a prior `θ ~ N(0, τ²)`, is
//!   `Λ = √(V / (V + τ²)) · exp(θ̂² τ² / (2V(V + τ²)))`.
//! - **Why it is always valid.** Under the null the mixture likelihood
//!   ratio is a non-negative martingale with mean 1, so by Ville's
//!   inequality it reaches `1/α` with probability at most `α`, however
//!   often it is read and whatever rule assigns visitors, as long as the
//!   rule only looks at the past (a fixed split, the bandit, or a ramp).
//!   The always-valid p-value is `min(1, 1 / max Λ)` over every look so
//!   far, and it only falls. The normal model of `θ̂` is an approximation
//!   at small counts; the simulations hold the false-positive rate under
//!   5% from the first look, at 100 visitors.
//! - **The prior.** `τ = 0.2 p̂`: lifts of about 20% of the rate are what
//!   the mixture expects. Smaller lifts are still found, later; the
//!   constant was chosen by simulation (docs/DESIGN.md).
//! - **Several destinations.** With more than two, each comparison's
//!   p-value is multiplied by the number of comparisons (Bonferroni), and
//!   the split's p-value is the smallest of them, so that together they
//!   keep the 5% too.
//!
//! The counts are the bandit's [`Arm`]s: new visitors per destination and
//! those whose click converted, since the destinations last changed. A
//! [`Sequential`] keeps the largest evidence seen under one destinations
//! version and starts again under a new one.

use relink_core::bandit::Arm;
use serde::{Deserialize, Serialize};

/// The significance level a report calls significant at.
pub const ALPHA: f64 = 0.05;

/// The mixing prior's standard deviation as a share of the pooled rate.
pub const RELATIVE_TAU: f64 = 0.2;

/// `(conversions, visitors)` with conversions capped at the visitors, as
/// the bandit's posterior caps them.
fn counts(arm: &Arm) -> (f64, f64) {
    (
        arm.conversions.min(arm.visitors) as f64,
        arm.visitors as f64,
    )
}

/// `ln Λ` of `treatment` against `control`: the evidence that their
/// conversion rates differ. 0 while either has no visitors or neither has
/// converted (or both always did): there is nothing to compare yet.
/// Negative when the rates are close: the mixture pays for expecting a
/// difference.
pub fn log_likelihood_ratio(control: Arm, treatment: Arm) -> f64 {
    let (c0, v0) = counts(&control);
    let (c1, v1) = counts(&treatment);
    if v0 == 0.0 || v1 == 0.0 {
        return 0.0;
    }
    let pooled = (c0 + c1) / (v0 + v1);
    let v = pooled * (1.0 - pooled) * (1.0 / v0 + 1.0 / v1);
    if v <= 0.0 {
        return 0.0;
    }
    let tau2 = (RELATIVE_TAU * pooled).powi(2);
    let theta = c1 / v1 - c0 / v0;
    0.5 * (v / (v + tau2)).ln() + theta * theta * tau2 / (2.0 * v * (v + tau2))
}

/// The always-valid p-value for the largest `ln Λ` seen: `min(1, 1 / Λ)`.
pub fn p_value(max_log_lr: f64) -> f64 {
    (-max_log_lr).exp().min(1.0)
}

/// The running test of one split: the largest evidence seen at any look
/// under destinations version `version`, for each destination against the
/// first. Stored as it is, so that a restart does not forget
/// what has been seen.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Sequential {
    /// The destinations version the looks were taken under.
    pub version: i32,
    /// Looks taken under it.
    pub looks: u64,
    /// For each destination, the largest `ln Λ` of it against destination
    /// 0 at any look, never below 0; the first entry is always 0.
    pub max_pairwise: Vec<f64>,
}

/// One destination in a [`Verdict`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ArmVerdict {
    /// The observed conversion rate, 0 without visitors.
    pub rate: f64,
    /// The rate relative to destination 0's, `rate / control − 1`; `None`
    /// for destination 0 and while the control has not converted.
    pub lift: Option<f64>,
    /// Always-valid p-value against destination 0, multiplied by the
    /// number of comparisons when there are several; 1 for destination 0.
    pub p_value: f64,
    /// `p_value` is at most [`ALPHA`].
    pub significant: bool,
}

/// What a look says.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    /// Always-valid p-value that the destinations do not all convert
    /// alike: the smallest of the destinations' own.
    pub p_value: f64,
    /// `p_value` is at most [`ALPHA`].
    pub significant: bool,
    /// One per destination, in order.
    pub arms: Vec<ArmVerdict>,
}

impl Sequential {
    /// A test with no looks, under destinations version `version`, of `n`
    /// destinations.
    pub fn new(version: i32, n: usize) -> Sequential {
        Sequential {
            version,
            looks: 0,
            max_pairwise: vec![0.0; n],
        }
    }

    /// Takes a look at `arms`, counted under destinations version
    /// `version`, and says what the test now concludes. Counts from a
    /// different version, or of a different number of destinations, start
    /// the test again: the evidence gathered about other destinations says
    /// nothing about these.
    pub fn observe(&mut self, version: i32, arms: &[Arm]) -> Verdict {
        if version != self.version || arms.len() != self.max_pairwise.len() {
            *self = Sequential::new(version, arms.len());
        }
        self.looks += 1;
        for (i, best) in self.max_pairwise.iter_mut().enumerate().skip(1) {
            *best = best.max(log_likelihood_ratio(arms[0], arms[i]));
        }
        self.verdict(arms)
    }

    /// The conclusion so far, with rates and lifts from `arms`.
    pub fn verdict(&self, arms: &[Arm]) -> Verdict {
        let rate = |arm: &Arm| {
            let (c, v) = counts(arm);
            if v > 0.0 { c / v } else { 0.0 }
        };
        let control = arms.first().map(rate).unwrap_or(0.0);
        let comparisons = arms.len().saturating_sub(1).max(1) as f64;
        let arms: Vec<ArmVerdict> = arms
            .iter()
            .enumerate()
            .map(|(i, arm)| {
                let r = rate(arm);
                let best = self.max_pairwise.get(i).copied().unwrap_or(0.0);
                let p = if i == 0 {
                    1.0
                } else {
                    (p_value(best) * comparisons).min(1.0)
                };
                ArmVerdict {
                    rate: r,
                    lift: (i > 0 && control > 0.0).then_some(r / control - 1.0),
                    p_value: p,
                    significant: p <= ALPHA,
                }
            })
            .collect();
        let p = arms.iter().skip(1).map(|a| a.p_value).fold(1.0, f64::min);
        Verdict {
            p_value: p,
            significant: p <= ALPHA,
            arms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arm(visitors: u64, conversions: u64) -> Arm {
        Arm {
            visitors,
            conversions,
        }
    }

    #[test]
    fn the_statistic_is_the_normal_mixture_likelihood_ratio() {
        // 1,000 visitors each, 50 and 80 conversions: pooled 6.5%.
        let (p, theta) = (0.065f64, 0.03f64);
        let v = p * (1.0 - p) * 0.002;
        let tau2 = (0.2 * p).powi(2);
        let want = 0.5 * (v / (v + tau2)).ln() + theta * theta * tau2 / (2.0 * v * (v + tau2));
        let got = log_likelihood_ratio(arm(1_000, 50), arm(1_000, 80));
        assert!((got - want).abs() < 1e-12, "{got} {want}");
        // Symmetric in the direction of the difference.
        let back = log_likelihood_ratio(arm(1_000, 80), arm(1_000, 50));
        assert!((got - back).abs() < 1e-12);
    }

    #[test]
    fn no_evidence_without_counts_or_a_difference() {
        assert_eq!(log_likelihood_ratio(arm(0, 0), arm(10, 1)), 0.0);
        assert_eq!(log_likelihood_ratio(arm(10, 1), arm(0, 0)), 0.0);
        assert_eq!(log_likelihood_ratio(arm(100, 0), arm(100, 0)), 0.0);
        assert_eq!(log_likelihood_ratio(arm(100, 100), arm(100, 100)), 0.0);
        // Identical rates cost the mixture its expectation of a lift.
        assert!(log_likelihood_ratio(arm(1_000, 50), arm(1_000, 50)) < 0.0);
        assert_eq!(
            p_value(log_likelihood_ratio(arm(500, 25), arm(500, 25))),
            1.0
        );
    }

    #[test]
    fn a_clear_difference_is_significant_and_a_small_sample_is_not() {
        let strong = log_likelihood_ratio(arm(5_000, 250), arm(5_000, 400));
        assert!(p_value(strong) < 1e-6, "{}", p_value(strong));
        let weak = log_likelihood_ratio(arm(100, 5), arm(100, 8));
        assert!(p_value(weak) > ALPHA, "{}", p_value(weak));
    }

    #[test]
    fn conversions_past_the_visitors_are_capped() {
        assert_eq!(
            log_likelihood_ratio(arm(10, 30), arm(10, 2)),
            log_likelihood_ratio(arm(10, 10), arm(10, 2))
        );
    }

    #[test]
    fn the_p_value_only_falls_and_a_new_version_starts_again() {
        let mut test = Sequential::new(1, 2);
        let early = test.observe(1, &[arm(5_000, 250), arm(5_000, 400)]);
        assert!(early.significant);
        // The gap closes later; the evidence already seen stands.
        let later = test.observe(1, &[arm(20_000, 1_000), arm(20_000, 1_010)]);
        assert_eq!(later.p_value, early.p_value);
        assert!(later.significant);
        assert_eq!(test.looks, 2);
        // New destinations: nothing seen yet.
        let fresh = test.observe(2, &[arm(20_000, 1_000), arm(20_000, 1_010)]);
        assert_eq!(test.looks, 1);
        assert_eq!(fresh.p_value, 1.0);
        assert!(!fresh.significant);
        // So does a different number of destinations.
        let three = test.observe(2, &[arm(10, 1), arm(10, 1), arm(10, 1)]);
        assert_eq!(three.arms.len(), 3);
        assert_eq!(test.max_pairwise.len(), 3);
    }

    #[test]
    fn each_destination_is_compared_with_the_first_with_bonferroni() {
        let arms = [arm(8_000, 400), arm(8_000, 410), arm(8_000, 600)];
        let mut test = Sequential::new(3, 3);
        let v = test.observe(3, &arms);
        assert_eq!(v.arms[0].p_value, 1.0);
        assert!(!v.arms[0].significant);
        assert_eq!(v.arms[0].lift, None);
        assert!(!v.arms[1].significant);
        assert!(v.arms[2].significant);
        assert!((v.arms[2].rate - 0.075).abs() < 1e-12);
        assert!((v.arms[2].lift.unwrap() - 0.5).abs() < 1e-12);
        // The split's p-value is the smallest adjusted one.
        assert!(v.significant);
        assert_eq!(v.p_value, v.arms[2].p_value);
        // Adjusted p-values are twice the raw ones, capped at 1.
        let raw = p_value(log_likelihood_ratio(arms[0], arms[2]));
        assert_eq!(v.arms[2].p_value, (2.0 * raw).min(1.0));
        // Two destinations: one comparison, nothing to adjust.
        let mut two = Sequential::new(0, 2);
        let v = two.observe(0, &[arms[0], arms[2]]);
        assert_eq!(v.arms[1].p_value, raw);
        assert_eq!(v.p_value, raw);
    }

    #[test]
    fn no_lift_while_the_control_has_not_converted_and_no_verdict_alone() {
        let v = Sequential::new(0, 2).verdict(&[arm(0, 0), arm(10, 1)]);
        assert_eq!(v.arms[0].rate, 0.0);
        assert_eq!(v.arms[1].lift, None);
        assert_eq!(v.p_value, 1.0);
        let mut one = Sequential::new(0, 1);
        let v = one.observe(0, &[arm(100, 10)]);
        assert_eq!(v.p_value, 1.0);
        assert!(!v.significant);
    }

    #[test]
    fn the_state_round_trips_through_json() {
        let mut test = Sequential::new(4, 2);
        test.observe(4, &[arm(300, 30), arm(300, 12)]);
        assert!(test.max_pairwise[1] > 0.0);
        let json = serde_json::to_string(&test).unwrap();
        assert_eq!(serde_json::from_str::<Sequential>(&json).unwrap(), test);
    }
}
