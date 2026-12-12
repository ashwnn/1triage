//! Deterministic policy-expression evaluation over structured facts.

use crate::record::FactLite;
use std::collections::BTreeMap;
use triage_core::{Expression, Fact, PolicyContext, PolicyError};

/// Effect of a matching fact rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactEffect {
    /// Force escalation.
    Escalate,
    /// Set the deterministic score to zero.
    Suppress,
}

/// One compiled fact rule.
#[derive(Debug, Clone)]
pub struct FactRule {
    expression: Expression,
    effect: FactEffect,
}

impl FactRule {
    /// Parse a rule expression and associate an effect.
    pub fn new(expression: &str, effect: FactEffect) -> Result<Self, PolicyError> {
        Ok(Self {
            expression: Expression::parse(expression)?,
            effect,
        })
    }
}

/// Return the first matching rule effect, treating missing paths/errors as no match.
pub fn first_match(rules: &[FactRule], facts: &[FactLite]) -> Option<FactEffect> {
    let typed: Vec<Fact> = facts
        .iter()
        .map(|fact| Fact::new(&fact.source, &fact.entity, &fact.key, fact.value.clone()))
        .collect();
    let answers = BTreeMap::new();
    let context = PolicyContext::new(&answers, &typed);
    rules.iter().find_map(|rule| {
        rule.expression
            .evaluate(&context)
            .ok()
            .filter(|result| result.value && result.missing_paths.is_empty())
            .map(|_| rule.effect)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn first_rule_wins_and_missing_paths_never_match() {
        let rules = [
            FactRule::new("not missing.key", FactEffect::Suppress).unwrap(),
            FactRule::new("intel.score >= 75", FactEffect::Escalate).unwrap(),
            FactRule::new("intel.score >= 50", FactEffect::Suppress).unwrap(),
        ];
        let facts = [FactLite {
            source: "intel".into(),
            entity: "x".into(),
            key: "score".into(),
            value: json!(90),
        }];
        assert_eq!(first_match(&rules, &facts), Some(FactEffect::Escalate));
        assert_eq!(first_match(&rules, &[]), None);
    }
}
