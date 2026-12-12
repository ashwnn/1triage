//! Deterministic policy-expression evaluation over structured facts.

use crate::record::FactLite;
use serde::Deserialize;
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
    /// Name of the configured rule.
    pub name: String,
    expression: Expression,
    effect: FactEffect,
}

impl FactRule {
    /// Parse a rule expression and associate an effect.
    pub fn new(expression: &str, effect: FactEffect) -> Result<Self, PolicyError> {
        Ok(Self {
            name: expression.to_string(),
            expression: Expression::parse(&qualify_numeric_sources(expression))?,
            effect,
        })
    }
}

fn qualify_numeric_sources(expression: &str) -> String {
    let chars: Vec<char> = expression.chars().collect();
    let mut output = String::new();
    let mut index = 0;
    let mut quote = None;
    while index < chars.len() {
        let c = chars[index];
        if let Some(active) = quote {
            output.push(c);
            if c == '\\' && index + 1 < chars.len() {
                index += 1;
                output.push(chars[index]);
            } else if c == active {
                quote = None;
            }
        } else if c == '"' || c == '\'' {
            quote = Some(c);
            output.push(c);
        } else if c.is_ascii_digit()
            && (index == 0
                || !(chars[index - 1].is_ascii_alphanumeric()
                    || matches!(chars[index - 1], '_' | '-' | '.')))
        {
            let mut end = index;
            while end < chars.len()
                && (chars[end].is_ascii_alphanumeric() || matches!(chars[end], '_' | '-'))
            {
                end += 1;
            }
            if chars.get(end) == Some(&'.')
                && chars
                    .get(end + 1)
                    .is_some_and(|next| next.is_ascii_alphabetic() || *next == '_')
            {
                output.push_str("facts.");
            }
            output.push(c);
        } else {
            output.push(c);
        }
        index += 1;
    }
    output
}

#[derive(Deserialize)]
struct RuleFile {
    schema: String,
    rules: Vec<RuleEntry>,
}

#[derive(Deserialize)]
struct RuleEntry {
    name: String,
    when: String,
    effect: String,
}

/// Parse and validate a versioned deterministic fact-rule YAML document.
pub fn load_fact_rules(yaml: &str) -> Result<Vec<FactRule>, String> {
    let file: RuleFile = serde_yaml::from_str(yaml).map_err(|error| error.to_string())?;
    if file.schema != "1triage.fact-rules/v1" {
        return Err(format!("unsupported fact-rules schema: {}", file.schema));
    }
    let mut names = std::collections::BTreeSet::new();
    file.rules
        .into_iter()
        .map(|rule| {
            if rule.name.trim().is_empty() || !names.insert(rule.name.clone()) {
                return Err(format!("empty or duplicate fact-rule name: {}", rule.name));
            }
            let effect = match rule.effect.as_str() {
                "escalate" => FactEffect::Escalate,
                "suppress" => FactEffect::Suppress,
                other => return Err(format!("invalid fact-rule effect: {other}")),
            };
            Ok(FactRule {
                name: rule.name,
                expression: Expression::parse(&qualify_numeric_sources(&rule.when))
                    .map_err(|error| error.to_string())?,
                effect,
            })
        })
        .collect()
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

    #[test]
    fn loads_versioned_rules_and_rejects_invalid_documents() {
        let rules = load_fact_rules(include_str!(
            "../../../eval/baselines/deterministic-fact-rules.yaml"
        ))
        .unwrap();
        assert_eq!(rules[0].name, "high-confidence-abusive-ip");
        assert!(load_fact_rules("schema: wrong\nrules: []").is_err());
        assert!(load_fact_rules("schema: 1triage.fact-rules/v1\nrules:\n - name: bad\n   when: x == true\n   effect: delete").is_err());
        let facts = [FactLite {
            source: "1triage".into(),
            entity: "x".into(),
            key: "prior_fp_30d".into(),
            value: json!(12),
        }];
        assert_eq!(first_match(&rules, &facts), Some(FactEffect::Suppress));
        assert_eq!(
            qualify_numeric_sources(r#"source.key == "1triage.x" and 1triage.key >= 1.5"#),
            r#"source.key == "1triage.x" and facts.1triage.key >= 1.5"#
        );
    }
}
