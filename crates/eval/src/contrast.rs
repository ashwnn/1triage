//! Context-use comparisons between labelled contrast pairs.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// One labelled member of a contrast group with scores by analysis arm.
#[derive(Debug, Clone)]
pub struct ContrastMember {
    /// Alert identifier.
    pub alert_id: String,
    /// Contrast group identifier.
    pub group: String,
    /// Whether the member requires review.
    pub positive: bool,
    /// Available finite scores keyed by arm name.
    pub scores: BTreeMap<String, f64>,
}

/// The two scores contributing to an arm's contrast accuracy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContrastPair {
    /// Contrast group identifier.
    pub group: String,
    /// Positive alert identifier.
    pub positive_id: String,
    /// Negative alert identifier.
    pub negative_id: String,
    /// Positive alert score.
    pub positive_score: f64,
    /// Negative alert score.
    pub negative_score: f64,
}

/// Contrast ordering accuracy for one arm.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContrastAccuracy {
    /// Number of scored pairs.
    pub count: usize,
    /// Correct order fraction, with ties counting as half.
    pub accuracy: Option<f64>,
    /// Per-pair scores in group order.
    pub pairs: Vec<ContrastPair>,
    /// Valid labelled pairs without both finite scores.
    pub unscored: usize,
}

/// Compute pair ordering across all provided members, regardless of split.
///
/// Only groups of exactly two members, one positive and one negative, qualify.
pub fn contrast_pairs(
    members: &[ContrastMember],
    arms: &[&str],
) -> BTreeMap<String, ContrastAccuracy> {
    let mut grouped: BTreeMap<&str, Vec<&ContrastMember>> = BTreeMap::new();
    for member in members {
        grouped.entry(&member.group).or_default().push(member);
    }
    let mut result = BTreeMap::new();
    for arm in arms {
        let mut pairs = Vec::new();
        let mut unscored = 0;
        let mut correct = 0.0;
        for (group, members) in &grouped {
            if members.len() != 2 || members[0].positive == members[1].positive {
                continue;
            }
            let (positive, negative) = if members[0].positive {
                (members[0], members[1])
            } else {
                (members[1], members[0])
            };
            let scores = positive.scores.get(*arm).zip(negative.scores.get(*arm));
            let Some((&positive_score, &negative_score)) =
                scores.filter(|(a, b)| a.is_finite() && b.is_finite())
            else {
                unscored += 1;
                continue;
            };
            correct += if positive_score > negative_score {
                1.0
            } else if positive_score == negative_score {
                0.5
            } else {
                0.0
            };
            pairs.push(ContrastPair {
                group: (*group).into(),
                positive_id: positive.alert_id.clone(),
                negative_id: negative.alert_id.clone(),
                positive_score,
                negative_score,
            });
        }
        result.insert(
            (*arm).into(),
            ContrastAccuracy {
                count: pairs.len(),
                accuracy: (!pairs.is_empty()).then_some(correct / pairs.len() as f64),
                pairs,
                unscored,
            },
        );
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contrast_order_is_split_independent_and_ties_count_half() {
        let make = |id: &str, group: &str, positive: bool, score: f64| ContrastMember {
            alert_id: id.into(),
            group: group.into(),
            positive,
            scores: [("model".into(), score)].into_iter().collect(),
        };
        let members = vec![
            make("a", "one", true, 0.8),
            make("b", "one", false, 0.1),
            make("c", "two", true, 0.5),
            make("d", "two", false, 0.5),
            make("e", "invalid", true, 0.1),
            make("f", "invalid", true, 0.9),
        ];
        let result = contrast_pairs(&members, &["model", "pipeline"]);
        assert_eq!(result["model"].count, 2);
        assert_eq!(result["model"].accuracy, Some(0.75));
        assert_eq!(result["pipeline"].unscored, 2);
        assert_eq!(result["pipeline"].accuracy, None);
    }
}
