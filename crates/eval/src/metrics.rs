//! Deterministic primitives for held-out evaluation.

use serde::{Deserialize, Serialize};

/// Seedable SplitMix64 generator for reproducible sampling.
#[derive(Debug, Clone)]
pub struct SplitMix64(u64);

impl SplitMix64 {
    /// Construct a generator with the given seed.
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// Generate the next 64-bit value.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d049bb133111eb);
        value ^ (value >> 31)
    }

    /// Draw a uniformly distributed index in `0..upper`, or `None` if empty.
    pub fn index(&mut self, upper: usize) -> Option<usize> {
        if upper == 0 {
            return None;
        }
        let upper = upper as u64;
        let limit = upper.wrapping_neg() % upper;
        loop {
            let value = self.next_u64();
            if value >= limit {
                return Some((value % upper) as usize);
            }
        }
    }
}

/// A two-sided numerical interval.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Interval {
    /// Lower endpoint.
    pub lower: f64,
    /// Upper endpoint.
    pub upper: f64,
}

/// Wilson score interval for a binomial proportion at 95% confidence.
pub fn wilson_95(successes: usize, total: usize) -> Option<Interval> {
    if total == 0 || successes > total {
        return None;
    }
    let n = total as f64;
    let p = successes as f64 / n;
    let z = 1.959_963_984_540_054_f64;
    let z2 = z * z;
    let denominator = 1.0 + z2 / n;
    let center = (p + z2 / (2.0 * n)) / denominator;
    let radius = z * (p * (1.0 - p) / n + z2 / (4.0 * n * n)).sqrt() / denominator;
    Some(Interval {
        lower: (center - radius).max(0.0),
        upper: (center + radius).min(1.0),
    })
}

/// Counts and means in one equal-width reliability bin.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ReliabilityBin {
    /// Bin lower endpoint, inclusive.
    pub lower: f64,
    /// Bin upper endpoint, inclusive only for the last bin.
    pub upper: f64,
    /// Number of observations.
    pub count: usize,
    /// Average predicted probability.
    pub mean_probability: Option<f64>,
    /// Observed positive fraction.
    pub observed_fraction: Option<f64>,
}

/// Calibration statistics on probabilities and binary labels.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Calibration {
    /// Expected calibration error, weighted by bin counts.
    pub ece: f64,
    /// Maximum absolute bin calibration error.
    pub mce: f64,
    /// Mean squared probability error.
    pub brier: f64,
    /// Ten equal-width reliability bins.
    pub bins: Vec<ReliabilityBin>,
}

/// Compute calibration statistics, rejecting empty or invalid observations.
pub fn calibration(observations: &[(f64, bool)]) -> Option<Calibration> {
    if observations.is_empty()
        || observations
            .iter()
            .any(|(p, _)| !p.is_finite() || !(0.0..=1.0).contains(p))
    {
        return None;
    }
    let mut counts = [0usize; 10];
    let mut sums = [0.0; 10];
    let mut positives = [0usize; 10];
    let mut brier = 0.0;
    for &(probability, label) in observations {
        let index = ((probability * 10.0) as usize).min(9);
        counts[index] += 1;
        sums[index] += probability;
        positives[index] += usize::from(label);
        brier += (probability - f64::from(u8::from(label))).powi(2);
    }
    let mut ece = 0.0;
    let mut mce: f64 = 0.0;
    let bins = (0..10)
        .map(|index| {
            let count = counts[index];
            let mean = (count > 0).then(|| sums[index] / count as f64);
            let fraction = (count > 0).then(|| positives[index] as f64 / count as f64);
            if let (Some(mean), Some(fraction)) = (mean, fraction) {
                let error = (mean - fraction).abs();
                ece += error * count as f64 / observations.len() as f64;
                mce = mce.max(error);
            }
            ReliabilityBin {
                lower: index as f64 / 10.0,
                upper: (index + 1) as f64 / 10.0,
                count,
                mean_probability: mean,
                observed_fraction: fraction,
            }
        })
        .collect();
    Some(Calibration {
        ece,
        mce,
        brier: brier / observations.len() as f64,
        bins,
    })
}

/// Area under ROC and average precision, with tied scores handled as groups.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Discrimination {
    /// AUROC, absent if either class is missing.
    pub auroc: Option<f64>,
    /// Average precision, absent if no positive labels exist.
    pub average_precision: Option<f64>,
}

/// Compute rank-based discrimination metrics without depending on input order.
pub fn discrimination(observations: &[(f64, bool)]) -> Option<Discrimination> {
    if observations.iter().any(|(score, _)| !score.is_finite()) {
        return None;
    }
    let mut sorted = observations.to_vec();
    sorted.sort_by(|a, b| b.0.total_cmp(&a.0));
    let positive = sorted.iter().filter(|(_, label)| *label).count();
    let negative = sorted.len() - positive;
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut concordant = 0.0;
    let mut ap = 0.0;
    let mut i = 0;
    while i < sorted.len() {
        let mut end = i + 1;
        while end < sorted.len() && sorted[end].0 == sorted[i].0 {
            end += 1;
        }
        let group_positive = sorted[i..end].iter().filter(|(_, label)| *label).count();
        let group_negative = end - i - group_positive;
        concordant += group_negative as f64 * (tp as f64 + group_positive as f64 / 2.0);
        tp += group_positive;
        fp += group_negative;
        if positive > 0 {
            ap += group_positive as f64 / positive as f64 * tp as f64 / (tp + fp) as f64;
        }
        i = end;
    }
    Some(Discrimination {
        auroc: (positive > 0 && negative > 0).then(|| concordant / (positive * negative) as f64),
        average_precision: (positive > 0).then_some(ap),
    })
}

/// Threshold selected on calibration data.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Threshold {
    /// Escalate only forced observations.
    Infinity,
    /// Escalate scores greater than or equal to this value.
    Score(f64),
}

/// Choose the largest calibration threshold achieving a target recall.
///
/// Each observation is `(score, positive, forced)`. Returns `None` if there
/// are no positives, the target is invalid, or any score is non-finite.
pub fn select_threshold(observations: &[(f64, bool, bool)], target: f64) -> Option<Threshold> {
    if !target.is_finite()
        || !(0.0..=1.0).contains(&target)
        || observations.iter().any(|(score, _, _)| !score.is_finite())
    {
        return None;
    }
    let positive = observations.iter().filter(|(_, label, _)| *label).count();
    if positive == 0 {
        return None;
    }
    let meets = |threshold: Option<f64>| {
        let covered = observations
            .iter()
            .filter(|(score, label, forced)| {
                *label && (*forced || threshold.is_some_and(|t| *score >= t))
            })
            .count();
        covered as f64 / positive as f64 >= target
    };
    if meets(None) {
        return Some(Threshold::Infinity);
    }
    let mut candidates: Vec<f64> = observations.iter().map(|(score, _, _)| *score).collect();
    candidates.sort_by(|a, b| b.total_cmp(a));
    candidates
        .into_iter()
        .find(|score| meets(Some(*score)))
        .map(Threshold::Score)
}

/// Bootstrap summary for a paired metric difference.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PairedBootstrap {
    /// Difference on the original groups.
    pub difference: f64,
    /// Two-sided 95% percentile interval.
    pub interval: Interval,
    /// Fraction of valid replicates whose difference is non-positive.
    pub probability_nonpositive: f64,
    /// Number of valid replicates contributing to the result.
    pub valid_resamples: usize,
}

fn quantile(sorted: &[f64], fraction: f64) -> f64 {
    let index = fraction * (sorted.len() - 1) as f64;
    let lower = index.floor() as usize;
    let upper = index.ceil() as usize;
    sorted[lower] + (sorted[upper] - sorted[lower]) * (index - lower as f64)
}

/// Cluster bootstrap a paired statistic using the same sampled groups for both arms.
///
/// `statistic` returns `(model, comparator)` for the supplied groups; differences
/// are model minus comparator. Undefined or non-finite replicates are excluded.
pub fn paired_bootstrap<T>(
    groups: &[T],
    resamples: usize,
    seed: u64,
    statistic: impl Fn(&[&T]) -> Option<(f64, f64)>,
) -> Option<PairedBootstrap> {
    if groups.is_empty() || resamples == 0 {
        return None;
    }
    let original: Vec<&T> = groups.iter().collect();
    let (model, comparator) = statistic(&original)?;
    let difference = model - comparator;
    if !difference.is_finite() {
        return None;
    }
    let mut rng = SplitMix64::new(seed);
    let mut differences = Vec::with_capacity(resamples);
    for _ in 0..resamples {
        let sample: Vec<&T> = (0..groups.len())
            .map(|_| &groups[rng.index(groups.len()).expect("groups are nonempty")])
            .collect();
        if let Some((model, comparator)) = statistic(&sample) {
            let delta = model - comparator;
            if delta.is_finite() {
                differences.push(delta);
            }
        }
    }
    if differences.is_empty() {
        return None;
    }
    differences.sort_by(f64::total_cmp);
    Some(PairedBootstrap {
        difference,
        interval: Interval {
            lower: quantile(&differences, 0.025),
            upper: quantile(&differences, 0.975),
        },
        probability_nonpositive: differences.iter().filter(|&&delta| delta <= 0.0).count() as f64
            / differences.len() as f64,
        valid_resamples: differences.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix_sequence_is_stable() {
        let mut rng = SplitMix64::new(0);
        assert_eq!(rng.next_u64(), 0xe220a8397b1dcdaf);
        assert_eq!(rng.next_u64(), 0x6e789e6aa1b965f4);
        assert_eq!(rng.index(0), None);
    }

    #[test]
    fn wilson_matches_known_interval() {
        let interval = wilson_95(5, 10).unwrap();
        assert!((interval.lower - 0.236593).abs() < 0.000001);
        assert!((interval.upper - 0.763407).abs() < 0.000001);
        assert_eq!(wilson_95(0, 0), None);
    }

    #[test]
    fn calibration_matches_hand_computation() {
        let result = calibration(&[(0.1, false), (0.2, true), (0.9, true)]).unwrap();
        assert!((result.ece - 1.0 / 3.0).abs() < 1e-12);
        assert!((result.mce - 0.8).abs() < 1e-12);
        assert!((result.brier - 0.22).abs() < 1e-12);
        assert!(calibration(&[(f64::NAN, false)]).is_none());
    }

    #[test]
    fn rank_metrics_handle_ties() {
        let result =
            discrimination(&[(0.9, true), (0.8, false), (0.8, true), (0.1, false)]).unwrap();
        assert_eq!(result.auroc, Some(0.875));
        assert!((result.average_precision.unwrap() - (1.0 + 2.0 / 3.0) / 2.0).abs() < 1e-12);
    }

    #[test]
    fn threshold_selection_honours_forced_escalations() {
        let items = [
            (0.9, true, false),
            (0.6, true, false),
            (0.2, true, true),
            (0.8, false, false),
        ];
        assert_eq!(select_threshold(&items, 1.0), Some(Threshold::Score(0.6)));
        assert_eq!(select_threshold(&items, 0.3), Some(Threshold::Infinity));
        assert_eq!(select_threshold(&[(0.2, false, true)], 1.0), None);
    }

    #[test]
    fn paired_bootstrap_is_seeded_and_paired() {
        let groups = [(1.0, 0.0), (0.0, 1.0), (1.0, 0.0)];
        let statistic = |sample: &[&(f64, f64)]| {
            let n = sample.len() as f64;
            Some((
                sample.iter().map(|g| g.0).sum::<f64>() / n,
                sample.iter().map(|g| g.1).sum::<f64>() / n,
            ))
        };
        let first = paired_bootstrap(&groups, 1000, 42, statistic).unwrap();
        assert_eq!(
            first,
            paired_bootstrap(&groups, 1000, 42, statistic).unwrap()
        );
        assert!((first.difference - 1.0 / 3.0).abs() < 1e-12);
        assert_eq!(first.valid_resamples, 1000);
        assert!(first.interval.lower <= first.difference);
        assert!(first.interval.upper >= first.difference);
    }
}
