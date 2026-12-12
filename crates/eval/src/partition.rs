//! Leak-resistant calibration/test splits and deterministic case grouping.

use crate::metrics::SplitMix64;
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;

/// An alert's grouping, label, and optional event time.
#[derive(Debug, Clone)]
pub struct SplitUnit {
    /// Unique alert identifier.
    pub alert_id: String,
    /// Explicit group, if any.
    pub group: Option<String>,
    /// Digest of model-visible alert-only content.
    pub content_hash: String,
    /// Review-required ground truth.
    pub positive: bool,
    /// Label time or alert time, when known.
    pub time: Option<DateTime<Utc>>,
    /// Label-provided `calibration` or `test` assignment.
    pub split: Option<String>,
}

/// Partitioning strategy.
#[derive(Debug, Clone, Copy)]
pub enum Split {
    /// Use label-provided assignments without guessing missing values.
    Predefined,
    /// Deterministic shuffle within group-level positive/negative strata.
    GroupStratified {
        /// Fraction of groups in each stratum used for calibration.
        calibration_fraction: f64,
        /// SplitMix64 seed.
        seed: u64,
    },
    /// Order groups by earliest timestamp and split by alert count.
    Temporal {
        /// Desired fraction of alerts used for calibration.
        calibration_fraction: f64,
    },
}

fn root(parents: &mut [usize], mut i: usize) -> usize {
    while parents[i] != i {
        parents[i] = parents[parents[i]];
        i = parents[i];
    }
    i
}

fn unite(parents: &mut [usize], a: usize, b: usize) {
    let a = root(parents, a);
    let b = root(parents, b);
    if a != b {
        let (first, last) = (a.min(b), a.max(b));
        parents[last] = first;
    }
}

pub(crate) fn group_components(units: &[SplitUnit]) -> Option<Vec<Vec<usize>>> {
    let mut order: Vec<usize> = (0..units.len()).collect();
    order.sort_by(|&a, &b| units[a].alert_id.cmp(&units[b].alert_id));
    if order
        .windows(2)
        .any(|pair| units[pair[0]].alert_id == units[pair[1]].alert_id)
    {
        return None;
    }
    let mut parents: Vec<usize> = (0..units.len()).collect();
    let mut groups = BTreeMap::new();
    let mut contents = BTreeMap::new();
    for &i in &order {
        if let Some(group) = &units[i].group {
            if let Some(&prior) = groups.get(group) {
                unite(&mut parents, i, prior);
            } else {
                groups.insert(group, i);
            }
        }
        if let Some(&prior) = contents.get(&units[i].content_hash) {
            unite(&mut parents, i, prior);
        } else {
            contents.insert(&units[i].content_hash, i);
        }
    }
    let mut components: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &i in &order {
        components.entry(root(&mut parents, i)).or_default().push(i);
    }
    let mut components: Vec<Vec<usize>> = components.into_values().collect();
    components.sort_by(|a, b| units[a[0]].alert_id.cmp(&units[b[0]].alert_id));
    Some(components)
}

/// Assign `true` to calibration and `false` to test, preserving linked groups.
///
/// Units sharing a group or content hash are transitively linked, so even
/// inconsistent explicit groups cannot place identical content across splits.
/// Returns `None` for an invalid fraction or duplicate alert identifier.
pub fn split(units: &[SplitUnit], strategy: Split) -> Option<BTreeMap<String, bool>> {
    let fraction = match strategy {
        Split::GroupStratified {
            calibration_fraction,
            ..
        }
        | Split::Temporal {
            calibration_fraction,
        } => Some(calibration_fraction),
        Split::Predefined => None,
    };
    if fraction.is_some_and(|fraction| !fraction.is_finite() || !(0.0..=1.0).contains(&fraction)) {
        return None;
    }
    let components = group_components(units)?;
    let mut selected = vec![false; components.len()];
    match strategy {
        Split::Predefined => {
            for (index, component) in components.iter().enumerate() {
                selected[index] = !component
                    .iter()
                    .any(|&i| units[i].split.as_deref() == Some("test"));
            }
        }
        Split::GroupStratified { seed, .. } => {
            let mut rng = SplitMix64::new(seed);
            for positive in [false, true] {
                let mut stratum: Vec<usize> = components
                    .iter()
                    .enumerate()
                    .filter(|(_, members)| members.iter().any(|&i| units[i].positive) == positive)
                    .map(|(i, _)| i)
                    .collect();
                for i in (1..stratum.len()).rev() {
                    let j = rng.index(i + 1)?;
                    stratum.swap(i, j);
                }
                let count = (fraction.unwrap_or(0.0) * stratum.len() as f64).floor() as usize;
                for &i in stratum.iter().take(count) {
                    selected[i] = true;
                }
            }
        }
        Split::Temporal { .. } => {
            let mut indices: Vec<usize> = (0..components.len()).collect();
            indices.sort_by_key(|&i| {
                (
                    components[i]
                        .iter()
                        .filter_map(|&j| units[j].time)
                        .min()
                        .is_none(),
                    components[i].iter().filter_map(|&j| units[j].time).min(),
                    units[components[i][0]].alert_id.as_str(),
                )
            });
            let cutoff = (fraction.unwrap_or(0.0) * units.len() as f64).floor() as usize;
            let mut count = 0;
            for i in indices {
                if count >= cutoff {
                    break;
                }
                selected[i] = true;
                count += components[i].len();
            }
        }
    }
    let mut result = BTreeMap::new();
    for (component, &calibration) in components.iter().zip(&selected) {
        for &i in component {
            if matches!(strategy, Split::Predefined)
                && !matches!(units[i].split.as_deref(), Some("calibration" | "test"))
            {
                continue;
            }
            result.insert(units[i].alert_id.clone(), calibration);
        }
    }
    Some(result)
}

/// An alert and its pre-deduplication escalation decision.
#[derive(Debug, Clone)]
pub struct CaseUnit {
    /// Unique alert identifier.
    pub alert_id: String,
    /// Time-independent correlation key.
    pub correlation_key: String,
    /// Event time, if known.
    pub time: Option<DateTime<Utc>>,
    /// Alert-level pre-dedupe decision.
    pub escalate: bool,
}

/// A deduplicated investigation case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    /// Members in timestamp order.
    pub alert_ids: Vec<String>,
    /// Escalated if any member requires escalation.
    pub escalate: bool,
}

/// Form cases within one split; missing timestamps always form singletons.
pub fn deduplicate(units: &[CaseUnit], window_secs: u64) -> Vec<Case> {
    let mut ordered: Vec<&CaseUnit> = units.iter().collect();
    ordered.sort_by(|a, b| {
        a.correlation_key
            .cmp(&b.correlation_key)
            .then_with(|| a.time.is_none().cmp(&b.time.is_none()))
            .then_with(|| a.time.cmp(&b.time))
            .then_with(|| a.alert_id.cmp(&b.alert_id))
    });
    let mut cases: Vec<Case> = Vec::new();
    let mut current: Option<(&str, DateTime<Utc>, usize)> = None;
    for unit in ordered {
        let matched = match (current, unit.time) {
            (Some((key, first, index)), Some(time))
                if key == unit.correlation_key
                    && time
                        .signed_duration_since(first)
                        .to_std()
                        .is_ok_and(|elapsed| {
                            elapsed <= std::time::Duration::from_secs(window_secs)
                        }) =>
            {
                Some(index)
            }
            _ => None,
        };
        if let Some(index) = matched {
            cases[index].alert_ids.push(unit.alert_id.clone());
            cases[index].escalate |= unit.escalate;
        } else {
            let index = cases.len();
            cases.push(Case {
                alert_ids: vec![unit.alert_id.clone()],
                escalate: unit.escalate,
            });
            current = unit
                .time
                .map(|time| (unit.correlation_key.as_str(), time, index));
        }
    }
    cases
}

/// Smoothed rule-history rates fit exclusively on the supplied calibration units.
pub fn rule_history<'a>(
    rows: impl IntoIterator<Item = (Option<&'a str>, bool)>,
) -> BTreeMap<String, f64> {
    let mut counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for (rule, positive) in rows {
        if let Some(rule) = rule {
            let entry = counts.entry(rule.to_owned()).or_default();
            entry.0 += usize::from(positive);
            entry.1 += 1;
        }
    }
    counts
        .into_iter()
        .map(|(rule, (positive, total))| (rule, (positive + 1) as f64 / (total + 2) as f64))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn unit(id: &str, group: Option<&str>, hash: &str, positive: bool, second: i64) -> SplitUnit {
        SplitUnit {
            alert_id: id.into(),
            group: group.map(str::to_owned),
            content_hash: hash.into(),
            positive,
            time: Some(Utc.timestamp_opt(second, 0).unwrap()),
            split: None,
        }
    }

    #[test]
    fn splits_keep_transitively_duplicate_content_together() {
        let units = vec![
            unit("a", Some("g1"), "same", true, 10),
            unit("b", Some("g2"), "same", false, 20),
            unit("c", Some("g2"), "other", false, 30),
            unit("d", None, "last", true, 40),
        ];
        for strategy in [
            Split::GroupStratified {
                calibration_fraction: 0.5,
                seed: 1,
            },
            Split::Temporal {
                calibration_fraction: 0.5,
            },
        ] {
            let result = split(&units, strategy).unwrap();
            assert_eq!(result["a"], result["b"]);
            assert_eq!(result["b"], result["c"]);
            let mut reversed = units.clone();
            reversed.reverse();
            assert_eq!(result, split(&reversed, strategy).unwrap());
        }
        let temporal = split(
            &units,
            Split::Temporal {
                calibration_fraction: 0.5,
            },
        )
        .unwrap();
        assert!(temporal["a"]);
        assert!(!temporal["d"]);
    }

    #[test]
    fn predefined_excludes_unknown_and_moves_conflicting_components_to_test() {
        let mut units = vec![
            unit("a", Some("g1"), "h1", true, 10),
            unit("bridge", Some("g1"), "h2", false, 20),
            unit("c", Some("g2"), "h2", false, 30),
            unit("d", None, "h3", true, 40),
        ];
        units[0].split = Some("calibration".into());
        units[1].split = Some("invalid".into());
        units[2].split = Some("test".into());
        units[3].split = Some("calibration".into());
        let result = split(&units, Split::Predefined).unwrap();
        assert!(!result["a"]);
        assert!(!result["c"]);
        assert!(result["d"]);
        assert!(!result.contains_key("bridge"));
    }

    #[test]
    fn any_case_member_can_escalate_and_window_is_relative_to_first() {
        let make = |id: &str, second: Option<i64>, escalate| CaseUnit {
            alert_id: id.into(),
            correlation_key: "x".into(),
            time: second.map(|t| Utc.timestamp_opt(t, 0).unwrap()),
            escalate,
        };
        let cases = deduplicate(
            &[
                make("c", Some(20), true),
                make("a", Some(0), false),
                make("b", Some(10), true),
                make("d", None, true),
            ],
            15,
        );
        assert_eq!(cases.len(), 3);
        assert_eq!(cases[0].alert_ids, ["a", "b"]);
        assert!(cases[0].escalate);
        assert!(cases[1].escalate);
        assert!(cases[2].escalate);
    }

    #[test]
    fn rule_history_uses_only_supplied_calibration_rows() {
        let calibration = [(Some("r"), true), (Some("r"), false)];
        let learned = rule_history(calibration);
        assert_eq!(learned["r"], 0.5);
        for _test_label in [false, true] {
            assert_eq!(rule_history(calibration), learned);
        }
    }
}
