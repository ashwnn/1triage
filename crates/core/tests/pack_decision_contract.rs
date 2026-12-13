use serde_json::json;
use std::collections::BTreeMap;
use triage_core::{Answer, DecisionRequest, DecisionResponse, ModelInfo, QuestionPack, Usage};

fn valid_pack_yaml() -> &'static str {
    r#"
id: soc-triage
version: v1
description: test pack
questions:
  - name: is_malicious
    type: noul
    prompt: Is this malicious?
  - name: verdict
    type: choice
    prompt: What is the verdict?
    options: [malicious, suspicious, benign_authorized, false_positive, cannot_tell]
  - name: severity
    type: score
    prompt: How severe is it?
    scale: [Informational, Low, Medium, High, Critical]
"#
}

#[test]
fn versioned_yaml_pack_validates_and_exposes_stable_hash() {
    let pack = QuestionPack::from_yaml(valid_pack_yaml()).unwrap();
    assert_eq!(pack.id, "soc-triage");
    assert_eq!(pack.version, "v1");
    assert_eq!(pack.questions.len(), 3);
    let hash = pack.hash().unwrap();
    assert_eq!(hash.len(), 64);
    assert_eq!(hash, pack.hash().unwrap());

    let reference = pack.pack_ref().unwrap();
    assert_eq!(reference.name, "soc-triage");
    assert_eq!(reference.version, "v1");
    assert_eq!(reference.hash, hash);
}

#[test]
fn pack_name_alias_is_accepted_without_breaking_id() {
    let yaml = valid_pack_yaml().replace("id: soc-triage", "name: soc-triage");
    let pack = QuestionPack::from_yaml(&yaml).unwrap();
    assert_eq!(pack.id, "soc-triage");
}

#[test]
fn pack_validation_rejects_duplicate_names_empty_options_and_missing_abstain() {
    let duplicate = valid_pack_yaml().replace(
        "name: severity\n    type: score",
        "name: verdict\n    type: score",
    );
    assert!(QuestionPack::from_yaml(&duplicate).is_err());

    let empty_options = valid_pack_yaml().replace(
        "options: [malicious, suspicious, benign_authorized, false_positive, cannot_tell]",
        "options: []",
    );
    assert!(QuestionPack::from_yaml(&empty_options).is_err());

    let no_abstain = valid_pack_yaml().replace(", cannot_tell]", "]");
    let err = QuestionPack::from_yaml(&no_abstain)
        .unwrap_err()
        .to_string();
    assert!(err.contains("abstain"), "unexpected error: {err}");
}

#[test]
fn pack_validation_rejects_invalid_scales() {
    let too_short = valid_pack_yaml().replace(
        "scale: [Informational, Low, Medium, High, Critical]",
        "scale: [Only]",
    );
    assert!(QuestionPack::from_yaml(&too_short).is_err());

    let duplicate_level = valid_pack_yaml().replace(
        "scale: [Informational, Low, Medium, High, Critical]",
        "scale: [Low, Low, High]",
    );
    assert!(QuestionPack::from_yaml(&duplicate_level).is_err());

    let empty_level = valid_pack_yaml().replace(
        "scale: [Informational, Low, Medium, High, Critical]",
        "scale: [Low, '', High]",
    );
    assert!(QuestionPack::from_yaml(&empty_level).is_err());
}

#[test]
fn decision_request_and_response_round_trip_with_probabilities() {
    let pack = QuestionPack::from_yaml(valid_pack_yaml()).unwrap();
    let request = DecisionRequest::from_pack(json!({"schema":"1triage.state/v1"}), &pack);
    assert_eq!(request.questions.len(), 3);

    let mut choice_probabilities = BTreeMap::new();
    choice_probabilities.insert("malicious".to_string(), 0.91);
    choice_probabilities.insert("false_positive".to_string(), 0.02);
    choice_probabilities.insert("cannot_tell".to_string(), 0.07);

    let mut answers = BTreeMap::new();
    answers.insert("is_malicious".to_string(), Answer::noul(0.91));
    answers.insert(
        "verdict".to_string(),
        Answer::choice("malicious", choice_probabilities, Some(0.84)),
    );
    answers.insert(
        "severity".to_string(),
        Answer::score(3.4, Some("High".to_string()), BTreeMap::new(), Some(0.77)),
    );

    let response = DecisionResponse {
        answers,
        model: ModelInfo {
            provider: "openrouter".into(),
            model: "security-decision".into(),
            version: Some("2026-01".into()),
        },
        usage: Usage {
            input_tokens: 700,
            output_tokens: 20,
            cost: Some(0.0002),
            ..Usage::default()
        },
    };

    let encoded = serde_json::to_string(&response).unwrap();
    let decoded: DecisionResponse = serde_json::from_str(&encoded).unwrap();
    let verdict = decoded.answers.get("verdict").unwrap();
    assert_eq!(verdict.choice_key(), Some("malicious"));
    assert_eq!(verdict.confidence(), Some(0.84));
    assert_eq!(verdict.option_probability("false_positive"), Some(0.02));
    assert_eq!(decoded.answers["is_malicious"].probability(), Some(0.91));
    assert_eq!(decoded.answers["severity"].score_value(), Some(3.4));
    assert_eq!(
        decoded.model.qualified_name(),
        "openrouter/security-decision@2026-01"
    );
    assert_eq!(decoded.usage.total_tokens(), 720);
}

#[test]
fn answer_validation_rejects_non_finite_or_out_of_range_probabilities() {
    assert!(Answer::noul(0.5).validate().is_ok());
    assert!(Answer::noul(f64::NAN).validate().is_err());
    assert!(Answer::noul(1.1).validate().is_err());

    let mut probabilities = BTreeMap::new();
    probabilities.insert("a".to_string(), 0.4);
    let answer = Answer::choice("a", probabilities, Some(0.9));
    assert!(answer.validate().is_ok());
}
