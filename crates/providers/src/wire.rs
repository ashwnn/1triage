//! Wire-format translation shared by the adapters.
//!
//! Three wire dialects exist in the wild:
//!
//! - **SystemOne** (OpenRouter `POST /api/alpha/decisions`, Microsoft Foundry
//!   `/providers/microsoft/v1/systemone`): `state` plus a `questions` object
//!   keyed by name. Questions carry `instructions` and `criteria` — an object
//!   mapping option keys to descriptions for `choice`, an ordered array of
//!   scale labels for `score`, optional `true`/`false` descriptions for
//!   `noul`. Answers are keyed by question name; a noul carries its value in
//!   the `noul` field; score answers carry index-keyed `probabilities` and a
//!   `legend`.
//! - **Azure OpenAI** (`/openai/v1/decisions`): `input` plus a `questions`
//!   *array* of `predicate`/`choice`/`score` objects, answers returned as an
//!   ordered array.
//! - **Canonical**: 1triage's internal [`DecisionRequest`] serialized
//!   verbatim, for self-hosted endpoints implementing the internal contract.
//!
//! Parsing is strict-but-tolerant: required discriminant and value fields
//! must exist and be well-typed, but optional fields may be absent, unknown
//! fields are ignored, and minor schema variance (probabilities as a map or
//! as an array of `{value, probability}` entries, usage with OpenAI-style
//! `prompt_tokens`) is accepted.

use crate::error::ProviderError;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use triage_core::{Answer, DecisionRequest, QuestionKind, QuestionSpec, Usage};

/// Answers plus the provider-reported model id and usage.
pub type ParsedEnvelope = (BTreeMap<String, Answer>, Option<String>, Usage);

/// Canonical envelope additionally carries a model version.
pub type ParsedCanonicalEnvelope = (
    BTreeMap<String, Answer>,
    Option<String>,
    Option<String>,
    Usage,
);

/// Tolerance for floating-point probabilities slightly outside `[0, 1]`.
const PROBABILITY_EPSILON: f64 = 1e-6;

// ---------------------------------------------------------------------------
// SystemOne request building
// ---------------------------------------------------------------------------

/// Build the SystemOne wire shape for one question.
///
/// Canonical questions carry no per-option descriptions, so `choice` criteria
/// map each option key to itself verbatim and `noul` omits criteria. This is
/// deliberate: inventing natural-language descriptions would change model
/// behavior in ways the pack author cannot audit.
pub fn systemone_question(spec: &QuestionSpec) -> Value {
    match &spec.kind {
        QuestionKind::Noul => json!({
            "type": "noul",
            "instructions": spec.prompt,
        }),
        QuestionKind::Choice { options } => {
            let criteria: Map<String, Value> = options
                .iter()
                .map(|option| (option.clone(), Value::String(option.clone())))
                .collect();
            json!({
                "type": "choice",
                "instructions": spec.prompt,
                "criteria": Value::Object(criteria),
            })
        }
        QuestionKind::Score { scale } => json!({
            "type": "score",
            "instructions": spec.prompt,
            "criteria": scale,
        }),
    }
}

/// Build a complete SystemOne request body (`model`, `state`, `questions`).
pub fn systemone_body(model: &str, request: &DecisionRequest) -> Value {
    let questions: Map<String, Value> = request
        .questions
        .iter()
        .map(|(name, spec)| (name.clone(), systemone_question(spec)))
        .collect();
    json!({
        "model": model,
        "state": request.state,
        "questions": Value::Object(questions),
    })
}

// ---------------------------------------------------------------------------
// Canonical request building
// ---------------------------------------------------------------------------

/// Build a canonical request body: the internal [`DecisionRequest`] contract
/// verbatim plus a `model` field, since a self-hosted server may host several
/// models.
pub fn canonical_body(model: &str, request: &DecisionRequest) -> Value {
    let mut body = serde_json::to_value(request).unwrap_or_else(|_| json!({}));
    if let Value::Object(ref mut map) = body {
        // `model` first for readability of captured wire logs; key order in
        // serde_json maps is insertion-ordered only with preserve_order, so
        // this is cosmetic at best and never semantic.
        map.insert("model".to_string(), Value::String(model.to_string()));
    }
    body
}

// ---------------------------------------------------------------------------
// Azure OpenAI request building
// ---------------------------------------------------------------------------

/// Build one Azure OpenAI `/openai/v1/decisions` question object.
///
/// Canonical `noul` maps to azure `predicate`. Like the SystemOne mapping,
/// option and level descriptions are the keys verbatim.
pub fn azure_question(name: &str, spec: &QuestionSpec) -> Value {
    match &spec.kind {
        QuestionKind::Noul => json!({
            "type": "predicate",
            "name": name,
            "instructions": spec.prompt,
        }),
        QuestionKind::Choice { options } => {
            let choices: Vec<Value> = options
                .iter()
                .map(|option| json!({"value": option, "description": option}))
                .collect();
            json!({
                "type": "choice",
                "name": name,
                "instructions": spec.prompt,
                "choices": choices,
            })
        }
        QuestionKind::Score { scale } => {
            let levels: Vec<Value> = scale
                .iter()
                .map(|label| json!({"label": label, "description": label}))
                .collect();
            json!({
                "type": "score",
                "name": name,
                "instructions": spec.prompt,
                "levels": levels,
            })
        }
    }
}

/// Build a complete Azure OpenAI decisions request body.
///
/// `input` is documented as a text string or user-message array. The
/// canonical state is JSON, so non-string states are serialized to compact
/// JSON text; string states pass through verbatim.
pub fn azure_body(model: &str, request: &DecisionRequest) -> Value {
    let input = match &request.state {
        Value::String(text) => Value::String(text.clone()),
        other => Value::String(serde_json::to_string(other).unwrap_or_default()),
    };
    let questions: Vec<Value> = request
        .questions
        .iter()
        .map(|(name, spec)| azure_question(name, spec))
        .collect();
    json!({
        "model": model,
        "input": input,
        "questions": questions,
    })
}

// ---------------------------------------------------------------------------
// Tolerant answer parsing
// ---------------------------------------------------------------------------

fn schema(endpoint: &str, message: impl Into<String>) -> ProviderError {
    ProviderError::Schema {
        endpoint: endpoint.to_string(),
        message: message.into(),
    }
}

/// Validate and clamp a probability, tolerating tiny floating-point overrun.
pub fn clamp_probability(value: f64, endpoint: &str, context: &str) -> Result<f64, ProviderError> {
    if !value.is_finite() {
        return Err(schema(
            endpoint,
            format!("{context} is not a finite number"),
        ));
    }
    if value < -PROBABILITY_EPSILON || value > 1.0 + PROBABILITY_EPSILON {
        return Err(schema(
            endpoint,
            format!("{context} probability {value} outside [0, 1]"),
        ));
    }
    Ok(value.clamp(0.0, 1.0))
}

fn optional_confidence(
    map: &Map<String, Value>,
    endpoint: &str,
    context: &str,
) -> Result<Option<f64>, ProviderError> {
    match map.get("confidence") {
        Some(Value::Number(number)) => number
            .as_f64()
            .map(|value| clamp_probability(value, endpoint, context))
            .transpose(),
        Some(_) => Err(schema(
            endpoint,
            format!("{context} confidence is not a number"),
        )),
        None => Ok(None),
    }
}

fn max_probability(probabilities: &BTreeMap<String, f64>) -> Option<f64> {
    probabilities
        .values()
        .copied()
        .reduce(f64::max)
        .filter(|value| value.is_finite())
}

fn ordinal_argmax(probabilities: &BTreeMap<String, f64>) -> Option<usize> {
    let mut best: Option<(usize, f64)> = None;
    for (key, probability) in probabilities {
        let Ok(index) = key.parse::<usize>() else {
            continue;
        };
        let replace = match best {
            None => true,
            Some((best_index, best_probability)) => {
                *probability > best_probability
                    || (*probability == best_probability && index < best_index)
            }
        };
        if replace {
            best = Some((index, *probability));
        }
    }
    best.map(|(index, _)| index)
}

/// Parse a probabilities container accepting two shapes:
///
/// - object map: `{"malicious": 0.8, ...}` or `{"0": 0.1, ...}`
/// - array of entries: `[{"value": "malicious", "probability": 0.8}, ...]`
///   where `value` may be a string or a number (score ordinals)
pub fn parse_probabilities(
    value: &Value,
    endpoint: &str,
    context: &str,
) -> Result<BTreeMap<String, f64>, ProviderError> {
    let mut out = BTreeMap::new();
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                let probability = item.as_f64().ok_or_else(|| {
                    schema(
                        endpoint,
                        format!("{context} probability for {key} is not a number"),
                    )
                })?;
                out.insert(
                    key.clone(),
                    clamp_probability(probability, endpoint, &format!("{context}.{key}"))?,
                );
            }
        }
        Value::Array(entries) => {
            for entry in entries {
                let object = entry
                    .as_object()
                    .ok_or_else(|| schema(endpoint, format!("{context} entry is not an object")))?;
                let key = match object.get("value") {
                    Some(Value::String(text)) => text.clone(),
                    Some(Value::Number(number)) => number.to_string(),
                    _ => {
                        return Err(schema(
                            endpoint,
                            format!("{context} entry is missing a string/number value"),
                        ))
                    }
                };
                let probability = object
                    .get("probability")
                    .and_then(Value::as_f64)
                    .ok_or_else(|| {
                        schema(
                            endpoint,
                            format!("{context} entry {key} missing probability"),
                        )
                    })?;
                out.insert(
                    key.clone(),
                    clamp_probability(probability, endpoint, &format!("{context}.{key}"))?,
                );
            }
        }
        _ => {
            return Err(schema(
                endpoint,
                format!("{context} probabilities must be an object or array"),
            ))
        }
    }
    Ok(out)
}

/// Parse one answer object tolerantly across the canonical, SystemOne, and
/// Azure OpenAI dialects.
///
/// Strict parts: the `type` discriminant must be present and known, the main
/// value field must exist, probabilities must be numbers inside `[0, 1]`, and
/// a winning choice must be one of the requested options when the question
/// spec is available. Tolerant parts: optional `confidence`/`probabilities`/
/// `legend`/`label` may be missing, unknown fields are ignored, noul values
/// are read from `noul` *or* `probability`, and probabilities accept map or
/// array shapes.
pub fn parse_answer(
    name: &str,
    value: &Value,
    spec: Option<&QuestionSpec>,
    endpoint: &str,
) -> Result<Answer, ProviderError> {
    let context = format!("answer {name}");
    let object = value
        .as_object()
        .ok_or_else(|| schema(endpoint, format!("{context} is not an object")))?;
    let answer_type = object
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| schema(endpoint, format!("{context} is missing a type field")))?;

    match answer_type {
        "noul" | "predicate" => {
            // SystemOne uses `noul`, canonical uses `probability`, Azure
            // predicates use `probability`. Accept either; exact field takes
            // precedence when both are present.
            let raw = match (object.get("noul"), object.get("probability")) {
                (Some(Value::Number(number)), _) => number.as_f64(),
                (None, Some(Value::Number(number))) => number.as_f64(),
                (None, None) => {
                    return Err(schema(
                        endpoint,
                        format!("{context} noul answer has no noul/probability value"),
                    ))
                }
                _ => {
                    return Err(schema(
                        endpoint,
                        format!("{context} noul value is not a number"),
                    ))
                }
            };
            let raw = raw.ok_or_else(|| {
                schema(
                    endpoint,
                    format!("{context} noul value is not a finite number"),
                )
            })?;
            let probability = clamp_probability(raw, endpoint, &context)?;
            let confidence = optional_confidence(object, endpoint, &context)?;
            Ok(Answer::Noul {
                probability,
                confidence,
            })
        }
        "choice" => {
            let choice = object
                .get("choice")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    schema(
                        endpoint,
                        format!("{context} choice answer has no choice string"),
                    )
                })?
                .to_string();
            if let Some(QuestionSpec {
                kind: QuestionKind::Choice { options },
                ..
            }) = spec
            {
                if !options.iter().any(|option| option == &choice) {
                    return Err(schema(
                        endpoint,
                        format!(
                            "{context} winning choice {choice:?} is not one of the requested options"
                        ),
                    ));
                }
            }
            let probabilities = match object.get("probabilities") {
                Some(value) => parse_probabilities(value, endpoint, &context)?,
                None => BTreeMap::new(),
            };
            let reported_confidence = optional_confidence(object, endpoint, &context)?;
            // SystemOne reports distribution spread, while 1triage policy and
            // logprob providers use the selected option's probability. Prefer
            // the distribution at the adapter boundary so identical answers
            // have identical uncertainty semantics across serving paths.
            let confidence = probabilities.get(&choice).copied().or(reported_confidence);
            Ok(Answer::Choice {
                choice,
                probabilities,
                confidence,
            })
        }
        "score" => {
            let raw_score = object.get("score").and_then(Value::as_f64).ok_or_else(|| {
                schema(
                    endpoint,
                    format!("{context} score answer has no numeric score"),
                )
            })?;
            if !raw_score.is_finite() {
                return Err(schema(endpoint, format!("{context} score is not finite")));
            }
            let probabilities = match object.get("probabilities") {
                Some(value) => parse_probabilities(value, endpoint, &context)?,
                None => BTreeMap::new(),
            };
            // Pack contract: the label is the argmax ordinal, not the rounded
            // probability-weighted mean. Numeric ordinal distributions are
            // authoritative; explicit labels and legends are fallbacks for
            // endpoints that omit distributions.
            let explicit_label = object
                .get("label")
                .and_then(Value::as_str)
                .map(str::to_string);
            let argmax_index = ordinal_argmax(&probabilities);
            let argmax_label = argmax_index.and_then(|index| {
                if let Some(QuestionSpec {
                    kind: QuestionKind::Score { scale },
                    ..
                }) = spec
                {
                    if let Some(label) = scale.get(index) {
                        return Some(label.clone());
                    }
                }
                legend_index_label(object.get("legend"), index)
            });
            let label = argmax_label
                .or(explicit_label)
                .or_else(|| argmax_index.map(|index| index.to_string()))
                .or_else(|| legend_label(object.get("legend"), raw_score));
            let reported_confidence = optional_confidence(object, endpoint, &context)?;
            let confidence = max_probability(&probabilities).or(reported_confidence);
            Ok(Answer::Score {
                score: raw_score,
                label,
                probabilities,
                confidence,
            })
        }
        "refusal" => {
            let reason = object
                .get("reason")
                .and_then(Value::as_str)
                .map(str::to_string);
            Ok(Answer::Refusal { reason })
        }
        other => Err(schema(
            endpoint,
            format!("{context} has unexpected answer type {other:?}"),
        )),
    }
}

fn legend_index_label(legend: Option<&Value>, index: usize) -> Option<String> {
    match legend? {
        Value::Object(map) => map
            .get(&index.to_string())
            .and_then(Value::as_str)
            .map(str::to_string),
        Value::Array(entries) => entries
            .get(index)
            .and_then(Value::as_str)
            .map(str::to_string),
        _ => None,
    }
}

fn legend_label(legend: Option<&Value>, score: f64) -> Option<String> {
    let rounded = score.round();
    if rounded != rounded.trunc() || rounded < 0.0 || rounded.abs() >= 1e15 {
        return None;
    }
    legend_index_label(legend, rounded as usize)
}

// ---------------------------------------------------------------------------
// Usage and envelope parsing
// ---------------------------------------------------------------------------

/// Parse usage tolerantly across dialects: `input_tokens`/`output_tokens` in
/// decision APIs, `prompt_tokens`/`completion_tokens` in OpenAI chat-style
/// responses, optional `cost`.
pub fn parse_usage(value: Option<&Value>) -> Usage {
    let mut usage = Usage::default();
    let Some(value) = value else { return usage };
    let Some(map) = value.as_object() else {
        return usage;
    };
    usage.input_tokens = map
        .get("input_tokens")
        .or_else(|| map.get("prompt_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    usage.output_tokens = map
        .get("output_tokens")
        .or_else(|| map.get("completion_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    usage.cost = map.get("cost").and_then(Value::as_f64);
    usage.cost_complete = usage.cost.is_some();
    if !usage.cost_complete {
        usage.unpriced_tokens = usage.total_tokens();
    }
    usage
}

/// Parse the SystemOne-style response envelope: an `answers` object keyed by
/// question name. Returns answers plus the provider-reported model id and
/// usage. Every requested question must have an answer; a missing key is a
/// schema error, matching the documented contract.
pub fn parse_systemone_response(
    body: &Value,
    request: &DecisionRequest,
    endpoint: &str,
) -> Result<ParsedEnvelope, ProviderError> {
    let answers_value = body
        .get("answers")
        .and_then(Value::as_object)
        .ok_or_else(|| schema(endpoint, "response has no answers object"))?;
    let mut answers = BTreeMap::new();
    for (name, spec) in &request.questions {
        let raw = answers_value.get(name).ok_or_else(|| {
            schema(
                endpoint,
                format!("response is missing an answer for question {name}"),
            )
        })?;
        answers.insert(name.clone(), parse_answer(name, raw, Some(spec), endpoint)?);
    }
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .map(str::to_string);
    let usage = parse_usage(body.get("usage"));
    Ok((answers, model, usage))
}

/// Parse the Azure OpenAI response envelope: an ordered `answers` array whose
/// entries carry `name`. Tolerates minor variance:
///
/// - `answers` as an object keyed by question name instead of an array;
/// - missing `name` on array entries (positional fallback in request order);
/// - usage with `prompt_tokens`/`completion_tokens`.
pub fn parse_azure_response(
    body: &Value,
    request: &DecisionRequest,
    endpoint: &str,
) -> Result<ParsedEnvelope, ProviderError> {
    let answers_value = body
        .get("answers")
        .ok_or_else(|| schema(endpoint, "response has no answers field"))?;
    let question_order: Vec<(&String, &QuestionSpec)> = request.questions.iter().collect();
    let mut answers = BTreeMap::new();
    match answers_value {
        Value::Array(entries) => {
            let mut by_name: BTreeMap<&str, &Value> = BTreeMap::new();
            let mut positional: Vec<&Value> = Vec::new();
            for entry in entries {
                positional.push(entry);
                if let Some(name) = entry.get("name").and_then(Value::as_str) {
                    by_name.insert(name, entry);
                }
            }
            for (index, (name, spec)) in question_order.iter().enumerate() {
                let raw = by_name
                    .get(name.as_str())
                    .copied()
                    .or_else(|| positional.get(index).copied())
                    .ok_or_else(|| {
                        schema(
                            endpoint,
                            format!("response is missing an answer for question {name}"),
                        )
                    })?;
                answers.insert(
                    (*name).clone(),
                    parse_answer(name, raw, Some(spec), endpoint)?,
                );
            }
        }
        Value::Object(map) => {
            for (name, spec) in &request.questions {
                let raw = map.get(name).ok_or_else(|| {
                    schema(
                        endpoint,
                        format!("response is missing an answer for question {name}"),
                    )
                })?;
                answers.insert(name.clone(), parse_answer(name, raw, Some(spec), endpoint)?);
            }
        }
        _ => return Err(schema(endpoint, "answers must be an array or object")),
    }
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .map(str::to_string);
    let usage = parse_usage(body.get("usage"));
    Ok((answers, model, usage))
}

/// Parse a canonical/local response envelope: `answers` keyed by question
/// name in the canonical answer encoding (which the tolerant parser reads),
/// `model` as a string plus `model_version`/`version`, and `usage`.
pub fn parse_canonical_response(
    body: &Value,
    request: &DecisionRequest,
    endpoint: &str,
) -> Result<ParsedCanonicalEnvelope, ProviderError> {
    let (answers, model, usage) = parse_systemone_response(body, request, endpoint)?;
    let version = body
        .get("model_version")
        .or_else(|| body.get("version"))
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok((answers, model, version, usage))
}
