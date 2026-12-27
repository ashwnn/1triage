//! Deterministic calibration-vs-test distribution drift diagnostics.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Categorical distribution shift between calibration and test splits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CategoricalDrift {
    /// Total variation distance in `[0, 1]`.
    pub tvd: f64,
    /// Jensen-Shannon divergence (base 2) in `[0, 1]`.
    pub jsd: f64,
    /// Fraction of test items whose category did not appear in calibration.
    pub unseen_test_fraction: f64,
    /// Number of distinct categories seen in calibration.
    pub calibration_categories: usize,
    /// Number of distinct categories seen in test.
    pub test_categories: usize,
    /// Categories present in test but absent from calibration.
    pub unseen_categories: Vec<String>,
}

/// Binary prevalence shift between calibration and test splits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrevalenceDrift {
    /// Positive rate in calibration.
    pub calibration_rate: f64,
    /// Positive rate in test.
    pub test_rate: f64,
    /// `test_rate - calibration_rate`.
    pub delta: f64,
    /// Two-proportion z-score (`None` if pooled variance is zero).
    pub z_score: Option<f64>,
}

/// Continuous score distribution shift between calibration and test splits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoreDrift {
    /// Number of calibration scores.
    pub n_calibration: usize,
    /// Number of test scores.
    pub n_test: usize,
    /// Two-sample Kolmogorov-Smirnov statistic in `[0, 1]`.
    pub ks: f64,
    /// Population Stability Index across 10 equal-width `[0, 1]` bins.
    pub psi: f64,
    /// 1-Wasserstein (Earth Mover's) distance between empirical CDFs.
    pub wasserstein_1: f64,
    /// `mean(test) - mean(calibration)`.
    pub mean_shift: f64,
}

/// Compute categorical TVD, JSD (base 2), and unseen-in-calibration rate.
pub fn categorical_drift(
    cal: &BTreeMap<String, usize>,
    test: &BTreeMap<String, usize>,
) -> Option<CategoricalDrift> {
    let cal_total: usize = cal.values().sum();
    let test_total: usize = test.values().sum();
    if cal_total == 0 || test_total == 0 {
        return None;
    }
    let keys: BTreeSet<&String> = cal.keys().chain(test.keys()).collect();
    let mut tvd = 0.0;
    let mut jsd = 0.0;
    let mut unseen_count = 0usize;
    let mut unseen_categories = Vec::new();
    for key in keys {
        let c = cal.get(key).copied().unwrap_or(0);
        let t = test.get(key).copied().unwrap_or(0);
        if c == 0 && t > 0 {
            unseen_count += t;
            unseen_categories.push(key.clone());
        }
        let p = c as f64 / cal_total as f64;
        let q = t as f64 / test_total as f64;
        tvd += (p - q).abs();
        let m = 0.5 * (p + q);
        if p > 0.0 && m > 0.0 {
            jsd += 0.5 * p * (p / m).log2();
        }
        if q > 0.0 && m > 0.0 {
            jsd += 0.5 * q * (q / m).log2();
        }
    }
    Some(CategoricalDrift {
        tvd: 0.5 * tvd,
        jsd: jsd.clamp(0.0, 1.0),
        unseen_test_fraction: unseen_count as f64 / test_total as f64,
        calibration_categories: cal.len(),
        test_categories: test.len(),
        unseen_categories,
    })
}

/// Compute binary prevalence shift and two-proportion z-score.
pub fn prevalence_drift(
    cal_pos: usize,
    cal_total: usize,
    test_pos: usize,
    test_total: usize,
) -> Option<PrevalenceDrift> {
    if cal_total == 0 || test_total == 0 || cal_pos > cal_total || test_pos > test_total {
        return None;
    }
    let p1 = cal_pos as f64 / cal_total as f64;
    let p2 = test_pos as f64 / test_total as f64;
    let pooled = (cal_pos + test_pos) as f64 / (cal_total + test_total) as f64;
    let se = (pooled * (1.0 - pooled) * (1.0 / cal_total as f64 + 1.0 / test_total as f64)).sqrt();
    let z_score = (se > 0.0).then_some((p2 - p1) / se);
    Some(PrevalenceDrift {
        calibration_rate: p1,
        test_rate: p2,
        delta: p2 - p1,
        z_score,
    })
}

/// Exact two-sample Kolmogorov-Smirnov statistic `sup_x |F_a(x) - F_b(x)|`.
pub fn ks_statistic(a: &[f64], b: &[f64]) -> Option<f64> {
    if a.is_empty()
        || b.is_empty()
        || a.iter().any(|x| !x.is_finite())
        || b.iter().any(|x| !x.is_finite())
    {
        return None;
    }
    let mut sa = a.to_vec();
    let mut sb = b.to_vec();
    sa.sort_by(f64::total_cmp);
    sb.sort_by(f64::total_cmp);
    let na = sa.len() as f64;
    let nb = sb.len() as f64;
    let (mut i, mut j) = (0usize, 0usize);
    let mut max_diff = 0.0_f64;
    while i < sa.len() || j < sb.len() {
        let next = match (sa.get(i), sb.get(j)) {
            (Some(&va), Some(&vb)) => va.min(vb),
            (Some(&va), None) => va,
            (None, Some(&vb)) => vb,
            (None, None) => break,
        };
        while i < sa.len() && sa[i] <= next {
            i += 1;
        }
        while j < sb.len() && sb[j] <= next {
            j += 1;
        }
        let diff = (i as f64 / na - j as f64 / nb).abs();
        if diff > max_diff {
            max_diff = diff;
        }
    }
    Some(max_diff)
}

/// Exact 1-Wasserstein distance `integral |F_a(x) - F_b(x)| dx` between two 1D samples.
pub fn wasserstein_1(a: &[f64], b: &[f64]) -> Option<f64> {
    if a.is_empty()
        || b.is_empty()
        || a.iter().any(|x| !x.is_finite())
        || b.iter().any(|x| !x.is_finite())
    {
        return None;
    }
    let mut sa = a.to_vec();
    let mut sb = b.to_vec();
    sa.sort_by(f64::total_cmp);
    sb.sort_by(f64::total_cmp);
    let mut grid = Vec::with_capacity(sa.len() + sb.len());
    grid.extend_from_slice(&sa);
    grid.extend_from_slice(&sb);
    grid.sort_by(f64::total_cmp);
    grid.dedup_by(|x, y| *x == *y);
    let na = sa.len() as f64;
    let nb = sb.len() as f64;
    let (mut i, mut j) = (0usize, 0usize);
    let mut area = 0.0;
    for pair in grid.windows(2) {
        let x = pair[0];
        let width = pair[1] - x;
        while i < sa.len() && sa[i] <= x {
            i += 1;
        }
        while j < sb.len() && sb[j] <= x {
            j += 1;
        }
        area += (i as f64 / na - j as f64 / nb).abs() * width;
    }
    Some(area)
}

/// Population Stability Index across `bins` equal-width `[0, 1]` bins with `1e-6` floor.
pub fn psi(expected: &[f64], actual: &[f64], bins: usize) -> Option<f64> {
    if expected.is_empty()
        || actual.is_empty()
        || bins == 0
        || expected.iter().any(|x| !x.is_finite())
        || actual.iter().any(|x| !x.is_finite())
    {
        return None;
    }
    let mut ec = vec![0usize; bins];
    let mut ac = vec![0usize; bins];
    let bucket = |v: f64| -> usize {
        let clamped = v.clamp(0.0, 1.0);
        ((clamped * bins as f64) as usize).min(bins - 1)
    };
    for &v in expected {
        ec[bucket(v)] += 1;
    }
    for &v in actual {
        ac[bucket(v)] += 1;
    }
    let eps = 1e-6_f64;
    let ne = expected.len() as f64;
    let na = actual.len() as f64;
    let mut total = 0.0;
    for b in 0..bins {
        let p = (ec[b] as f64 / ne).max(eps);
        let q = (ac[b] as f64 / na).max(eps);
        total += (q - p) * (q / p).ln();
    }
    Some(total)
}

/// Combined continuous score-distribution drift summary.
pub fn score_drift(cal: &[f64], test: &[f64]) -> Option<ScoreDrift> {
    let ks = ks_statistic(cal, test)?;
    let psi_val = psi(cal, test, 10)?;
    let w1 = wasserstein_1(cal, test)?;
    let cal_mean = cal.iter().sum::<f64>() / cal.len() as f64;
    let test_mean = test.iter().sum::<f64>() / test.len() as f64;
    Some(ScoreDrift {
        n_calibration: cal.len(),
        n_test: test.len(),
        ks,
        psi: psi_val,
        wasserstein_1: w1,
        mean_shift: test_mean - cal_mean,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_distributions_have_zero_drift() {
        let a = [0.1, 0.2, 0.5, 0.8, 0.9];
        let d = score_drift(&a, &a).unwrap();
        assert!(d.ks.abs() < 1e-12);
        assert!(d.psi.abs() < 1e-12);
        assert!(d.wasserstein_1.abs() < 1e-12);
        assert!(d.mean_shift.abs() < 1e-12);
    }

    #[test]
    fn disjoint_distributions_have_unit_ks_and_exact_wasserstein() {
        let a = [0.0, 0.0];
        let b = [1.0, 1.0];
        assert!((ks_statistic(&a, &b).unwrap() - 1.0).abs() < 1e-12);
        assert!((wasserstein_1(&a, &b).unwrap() - 1.0).abs() < 1e-12);
    }

    #[test]
    fn categorical_drift_tracks_unseen_rules() {
        let cal = BTreeMap::from([("r1".into(), 6), ("r2".into(), 4)]);
        let test = BTreeMap::from([("r1".into(), 5), ("r3".into(), 5)]);
        let d = categorical_drift(&cal, &test).unwrap();
        assert!((d.tvd - 0.5).abs() < 1e-12);
        assert!((d.unseen_test_fraction - 0.5).abs() < 1e-12);
        assert_eq!(d.unseen_categories, vec!["r3".to_string()]);
    }

    #[test]
    fn prevalence_drift_computes_delta_and_z() {
        let d = prevalence_drift(50, 100, 70, 100).unwrap();
        assert!((d.delta - 0.2).abs() < 1e-12);
        assert!(d.z_score.unwrap() > 2.5);
    }
}
