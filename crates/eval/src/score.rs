//! Pre-registered decision-model scoring.

use std::collections::BTreeMap;
use triage_core::Answer;

fn probability(answers: &BTreeMap<String, Answer>, key: &str) -> Option<f64> {
    answers.get(key).and_then(Answer::probability).filter(valid)
}

fn valid(value: &f64) -> bool {
    value.is_finite() && (0.0..=1.0).contains(value)
}

/// The three pre-registered model-score components.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScoreComponents {
    /// Probability the alert is malicious.
    pub is_malicious: Option<f64>,
    /// Probability the alert needs human review.
    pub needs_human: Option<f64>,
    /// One minus the sum of benign-authorized and false-positive probabilities.
    pub verdict_attention: Option<f64>,
}

/// Extract comparable components from raw, pre-guard provider answers.
pub fn score_components(answers: &BTreeMap<String, Answer>) -> ScoreComponents {
    let verdict_attention = answers.get("verdict").and_then(|answer| {
        let benign = answer
            .option_probability("benign_authorized")
            .filter(valid)?;
        let false_positive = answer.option_probability("false_positive").filter(valid)?;
        let attention = 1.0 - benign - false_positive;
        valid(&attention).then_some(attention)
    });
    ScoreComponents {
        is_malicious: probability(answers, "is_malicious"),
        needs_human: probability(answers, "needs_human"),
        verdict_attention,
    }
}

/// Maximum available component, or `None` when the alert must fail open.
pub fn primary_score(answers: &BTreeMap<String, Answer>) -> Option<f64> {
    let components = score_components(answers);
    [
        components.is_malicious,
        components.needs_human,
        components.verdict_attention,
    ]
    .into_iter()
    .flatten()
    .max_by(f64::total_cmp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primary_score_ignores_missing_and_invalid_components() {
        let mut answers = BTreeMap::new();
        assert_eq!(primary_score(&answers), None);
        answers.insert("is_malicious".into(), Answer::noul(0.2));
        answers.insert("needs_human".into(), Answer::noul(0.7));
        answers.insert(
            "verdict".into(),
            Answer::choice(
                "malicious",
                [
                    ("benign_authorized".into(), 0.1),
                    ("false_positive".into(), 0.1),
                ]
                .into_iter()
                .collect(),
                None,
            ),
        );
        assert!((primary_score(&answers).unwrap() - 0.8).abs() < 1e-12);
        answers.insert(
            "verdict".into(),
            Answer::choice("malicious", BTreeMap::new(), None),
        );
        assert_eq!(primary_score(&answers), Some(0.7));
        answers.insert("needs_human".into(), Answer::noul(f64::NAN));
        assert_eq!(primary_score(&answers), Some(0.2));
    }
}
