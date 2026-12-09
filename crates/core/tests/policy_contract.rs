use chrono::{TimeZone, Utc};
use serde_json::json;
use std::collections::BTreeMap;
use triage_core::{Answer, Expression, Fact, PolicyAction, PolicyContext, PolicySet};

fn answers(
    malicious: f64,
    false_positive: f64,
    confidence: f64,
    severity: f64,
    needs_human: f64,
) -> BTreeMap<String, Answer> {
    let mut probabilities = BTreeMap::new();
    probabilities.insert("malicious".to_string(), 1.0 - false_positive);
    probabilities.insert("false_positive".to_string(), false_positive);
    probabilities.insert("cannot_tell".to_string(), 0.0);

    let mut answers = BTreeMap::new();
    answers.insert("is_malicious".to_string(), Answer::noul(malicious));
    answers.insert(
        "verdict".to_string(),
        Answer::choice(
            if false_positive > 0.5 {
                "false_positive"
            } else {
                "malicious"
            },
            probabilities,
            Some(confidence),
        ),
    );
    answers.insert(
        "severity".to_string(),
        Answer::score(severity, None, BTreeMap::new(), Some(0.8)),
    );
    answers.insert("needs_human".to_string(), Answer::noul(needs_human));
    answers
}

fn plan_policy() -> &'static str {
    r#"
shadow_mode: false
policies:
  - name: drop-obvious-fp
    when: verdict.false_positive >= 0.95 and severity.score < 1.0
    action: drop
  - name: escalate
    when: is_malicious >= 0.70 or severity.score >= 3.0 or needs_human >= 0.60
    action: escalate
    sink: grok-soc-bot
  - name: uncertain
    when: verdict.confidence < 0.50
    action: escalate
  - default: annotate
"#
}

#[test]
fn plan_style_policy_supports_default_entry_and_drop_rule() {
    let set = PolicySet::from_yaml(plan_policy()).unwrap();
    let result = set
        .evaluate(&answers(0.01, 0.97, 0.99, 0.4, 0.01), &[])
        .unwrap();
    assert_eq!(result.action, PolicyAction::Drop);
    assert_eq!(result.policy_name, "drop-obvious-fp");
    assert!(
        result.reason.contains("drop-obvious-fp")
            || result.reason.contains("verdict.false_positive")
    );
    assert_eq!(
        result.explanation.expression.as_deref(),
        Some("verdict.false_positive >= 0.95 and severity.score < 1.0")
    );
    assert!(result
        .explanation
        .inputs
        .contains_key("verdict.false_positive"));
}

#[test]
fn plan_style_policy_escalates_malicious_uncertain_and_annotates_default() {
    let set = PolicySet::from_yaml(plan_policy()).unwrap();

    let malicious = set
        .evaluate(&answers(0.91, 0.01, 0.90, 2.0, 0.01), &[])
        .unwrap();
    assert_eq!(malicious.action, PolicyAction::Escalate);
    assert_eq!(malicious.policy_name, "escalate");
    assert_eq!(malicious.sink.as_deref(), Some("grok-soc-bot"));

    let uncertain = set
        .evaluate(&answers(0.10, 0.10, 0.40, 2.0, 0.01), &[])
        .unwrap();
    assert_eq!(uncertain.action, PolicyAction::Escalate);
    assert_eq!(uncertain.policy_name, "uncertain");

    let default = set
        .evaluate(&answers(0.10, 0.10, 0.90, 2.0, 0.01), &[])
        .unwrap();
    assert_eq!(default.action, PolicyAction::Annotate);
    assert_eq!(default.policy_name, "default");
    assert!(default.explanation.default);
}

#[test]
fn prompt_injection_can_be_ordered_before_drop() {
    let yaml = r#"
shadow_mode: false
policies:
  - name: prompt-injection-review
    when: is_prompt_injection >= 0.80
    action: escalate
    sink: grok-soc-bot
  - name: drop-obvious-fp
    when: verdict.false_positive >= 0.95 and severity.score < 1.0
    action: drop
  - default: annotate
"#;
    let set = PolicySet::from_yaml(yaml).unwrap();
    let mut input = answers(0.0, 0.99, 0.99, 0.2, 0.0);
    input.insert("is_prompt_injection".to_string(), Answer::noul(0.93));
    let outcome = set.evaluate(&input, &[]).unwrap();
    assert_eq!(outcome.action, PolicyAction::Escalate);
    assert_eq!(outcome.policy_name, "prompt-injection-review");
}

#[test]
fn fact_paths_are_available_and_multivalue_facts_are_deterministic() {
    let yaml = r#"
shadow_mode: false
policies:
  - name: crown-jewel-kev
    when: intel.kev == true and asset.criticality == "crown_jewel"
    action: escalate
  - default: annotate
"#;
    let set = PolicySet::from_yaml(yaml).unwrap();
    let at = Utc.timestamp_opt(1_767_000_000, 0).unwrap();
    let true_fact = Fact {
        source: "intel".into(),
        entity: "cve:CVE-2026-1".into(),
        key: "kev".into(),
        value: json!(true),
        confidence: Some(0.9),
        observed_at: at,
    };
    let false_fact = Fact {
        source: "intel".into(),
        entity: "cve:CVE-2026-2".into(),
        key: "kev".into(),
        value: json!(false),
        confidence: Some(0.9),
        observed_at: at,
    };
    let asset = Fact {
        source: "asset".into(),
        entity: "host:ws-01".into(),
        key: "criticality".into(),
        value: json!("crown_jewel"),
        confidence: Some(1.0),
        observed_at: at,
    };

    for facts in [
        vec![true_fact.clone(), false_fact.clone(), asset.clone()],
        vec![asset.clone(), false_fact.clone(), true_fact.clone()],
    ] {
        let outcome = set.evaluate(&BTreeMap::new(), &facts).unwrap();
        assert_eq!(outcome.action, PolicyAction::Escalate);
    }
}

#[test]
fn expression_supports_precedence_parentheses_literals_and_string_ordering() {
    let empty_answers = BTreeMap::new();
    let context = PolicyContext::new(&empty_answers, &[]);
    let expression = Expression::parse("true or false and false").unwrap();
    assert!(expression.evaluate(&context).unwrap().value);

    let parentheses = Expression::parse("(true or false) and not false").unwrap();
    assert!(parentheses.evaluate(&context).unwrap().value);

    let strings = Expression::parse("\"b\" > \"a\" and 'x' != 'y'").unwrap();
    assert!(strings.evaluate(&context).unwrap().value);

    assert!(Expression::parse("1 < 2 < 3").is_err());
    assert!(Expression::parse("asset.criticality == \"crown_jewel\" and").is_err());
}

#[test]
fn missing_paths_do_not_match_or_abort_policy_evaluation() {
    let yaml = r#"
shadow_mode: false
policies:
  - name: needs-kev
    when: intel.kev == true
    action: drop
  - default: annotate
"#;
    let set = PolicySet::from_yaml(yaml).unwrap();
    let outcome = set.evaluate(&BTreeMap::new(), &[]).unwrap();
    assert_eq!(outcome.action, PolicyAction::Annotate);
    assert_eq!(outcome.policy_name, "default");
}

#[test]
fn duplicate_policy_names_and_invalid_expressions_are_rejected_at_load_time() {
    let duplicate = r#"
shadow_mode: false
policies:
  - name: same
    when: true
    action: annotate
  - name: same
    when: false
    action: drop
  - default: annotate
"#;
    assert!(PolicySet::from_yaml(duplicate).is_err());

    let invalid = r#"
shadow_mode: false
policies:
  - name: bad
    when: is_malicious >=
    action: annotate
  - default: annotate
"#;
    assert!(PolicySet::from_yaml(invalid).is_err());
}

#[test]
fn shadow_mode_still_reports_requested_action_and_explanation() {
    let yaml = r#"
shadow_mode: true
policies:
  - name: escalate
    when: is_malicious >= 0.7
    action: escalate
  - default: annotate
"#;
    let set = PolicySet::from_yaml(yaml).unwrap();
    let mut input = BTreeMap::new();
    input.insert("is_malicious".to_string(), Answer::noul(0.9));
    let outcome = set.evaluate(&input, &[]).unwrap();
    assert_eq!(outcome.action, PolicyAction::Annotate);
    assert_eq!(outcome.requested_action, PolicyAction::Escalate);
    assert!(outcome.shadowed);
    assert_eq!(outcome.explanation.inputs["is_malicious"], json!(0.9));
}

#[test]
fn explicit_namespaces_and_fail_open_type_errors_are_deterministic() {
    let mut answers = BTreeMap::new();
    answers.insert("intel".to_string(), Answer::noul(0.0));
    let fact = Fact::new("intel", "cve:x", "kev", json!(true));
    let context = PolicyContext::new(&answers, std::slice::from_ref(&fact));
    assert!(
        Expression::parse("facts.intel.kev == true")
            .unwrap()
            .evaluate(&context)
            .unwrap()
            .value
    );

    let yaml = r#"
shadow_mode: false
policies:
  - name: bad-string-truthiness
    when: asset.criticality
    action: drop
  - default: annotate
"#;
    let set = PolicySet::from_yaml(yaml).unwrap();
    let asset = Fact::new("asset", "host:1", "criticality", json!("crown_jewel"));
    let outcome = set.evaluate(&BTreeMap::new(), &[asset]).unwrap();
    assert_eq!(outcome.action, PolicyAction::Escalate);
    assert_eq!(outcome.policy_name, "fail-open");
    assert!(!outcome.explanation.errors.is_empty());
}
