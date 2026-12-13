//! Stable scored-record contract and label ingestion.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{self, BufRead};
use triage_core::Answer;

/// Schema marker for scored JSONL records.
pub const SCORED_SCHEMA: &str = "1triage.scored/v1";

/// Model input configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoringArm {
    /// Alert-only model input.
    Unenriched,
    /// Alert and enrichment facts.
    Enriched,
}

/// Outcome of an attempted scoring request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoreStatus {
    /// A provider returned a response.
    Scored,
    /// A provider request failed.
    ProviderError,
    /// The request was not attempted.
    Skipped,
}

/// Minimal structured enrichment fact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FactLite {
    /// Fact provider.
    pub source: String,
    /// Entity the fact refers to.
    pub entity: String,
    /// Fact key.
    pub key: String,
    /// Fact value.
    pub value: Value,
}

/// Input features needed for offline analysis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertFeatures {
    /// Source alert identifier.
    pub alert_id: String,
    /// SIEM source.
    pub source: String,
    /// Detection rule identifier.
    pub rule_id: Option<String>,
    /// Detection rule name.
    pub rule_name: Option<String>,
    /// Ordinal normalized severity, when known.
    pub severity_rank: Option<u8>,
    /// Alert occurrence time when known.
    pub time: Option<DateTime<Utc>>,
    /// Correlation key excluding time.
    pub correlation_key: String,
    /// SHA-256 digest of normalized unredacted alert-only state for internal duplicate detection.
    pub content_hash: String,
    /// Whether the prompt-injection guard fired.
    pub guard_detected: bool,
    /// Prompt-injection guard score.
    pub guard_score: f64,
    /// Structured facts available to the enriched arm.
    pub facts: Vec<FactLite>,
}

/// Recorded policy outcome, preserving shadow-mode intent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyDecision {
    /// Effective action.
    pub action: String,
    /// Action requested by policy.
    pub requested_action: String,
    /// Matching rule.
    pub rule: Option<String>,
    /// Whether shadow mode altered the action.
    pub shadowed: bool,
    /// Mode used for the decision, absent for legacy records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

/// Provider usage data.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageLite {
    /// Input tokens.
    pub input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
    /// Reported cost, if available.
    pub cost_usd: Option<f64>,
    /// Whether all contributing providers reported cost.
    #[serde(default = "cost_complete_default")]
    pub cost_complete: bool,
    /// Tokens for which no provider cost was reported.
    #[serde(default)]
    pub unpriced_tokens: u64,
    /// Estimated HTTP calls that failed without returning usage.
    #[serde(default)]
    pub unknown_cost_calls: usize,
}

fn cost_complete_default() -> bool {
    true
}

impl Default for UsageLite {
    fn default() -> Self {
        Self {
            input_tokens: 0,
            output_tokens: 0,
            cost_usd: None,
            cost_complete: true,
            unpriced_tokens: 0,
            unknown_cost_calls: 0,
        }
    }
}

/// One scored (alert, arm) JSONL record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoredRecord {
    /// Schema marker.
    pub schema: String,
    /// Scoring arm.
    pub arm: ScoringArm,
    /// Request outcome.
    pub status: ScoreStatus,
    /// Coarse error category.
    pub error_kind: Option<String>,
    /// Error description.
    pub error: Option<String>,
    /// Alert features.
    pub features: AlertFeatures,
    /// Original provider answers.
    pub raw_answers: BTreeMap<String, Answer>,
    /// Answers after deterministic guardrails.
    pub effective_answers: BTreeMap<String, Answer>,
    /// Policy outcome.
    pub policy: Option<PolicyDecision>,
    /// Provider request latency.
    pub latency_ms: f64,
    /// Whether latency was unavailable rather than measured as zero.
    #[serde(default, skip_serializing_if = "is_false")]
    pub latency_unknown: bool,
    /// Token and cost usage.
    pub usage: UsageLite,
    /// Provider model identity.
    pub model: Option<String>,
    /// UTF-8 size of the model-visible state.
    pub state_bytes: usize,
    /// Amount charged against this invocation's estimated spend limit.
    #[serde(default)]
    pub charged_usd: f64,
    /// Invocation identifier.
    #[serde(default)]
    pub run_id: String,
}

fn is_false(value: &bool) -> bool {
    !value
}

/// Ground truth for one alert.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Label {
    /// Source alert identifier.
    pub alert_id: String,
    /// Whether review was required.
    pub review_required: bool,
    /// Evaluation category.
    pub category: Option<String>,
    /// Ground-truth verdict.
    pub verdict: Option<String>,
    /// Group used to prevent train/test leakage.
    pub group: Option<String>,
    /// Group identifying a contextual contrast pair.
    pub contrast_group: Option<String>,
    /// Explicit calibration/test assignment for predefined splitting.
    pub split: Option<String>,
    /// Optional label time.
    pub time: Option<DateTime<Utc>>,
    /// Time the disposition was closed, when supplied.
    #[serde(default)]
    pub closed_at: Option<DateTime<Utc>>,
    /// Identifier of the clean twin, if this is an injection variant.
    pub injection_of: Option<String>,
    /// Ground-truth severity.
    pub severity: Option<String>,
    /// Ground-truth attack tactic.
    pub attack_tactic: Option<String>,
    /// Ground-truth injection indicator.
    pub is_prompt_injection: Option<bool>,
    /// Ground-truth human-review indicator.
    pub needs_human: Option<bool>,
}

/// Labels loaded from JSONL, including rejected row count.
#[derive(Debug, Default)]
pub struct LabelLoad {
    /// Accepted labels in source order.
    pub labels: Vec<Label>,
    /// Malformed or unmappable nonempty lines.
    pub rejected: usize,
    /// Number of distinct alert IDs occurring more than once.
    pub duplicate_label_ids: usize,
    /// Number of rows whose explicit review flag contradicts the disposition.
    pub contradictory_labels: usize,
}

/// Load label or `1triage.disposition/v1` JSONL, rejecting ambiguous rows.
pub fn load_labels(reader: impl BufRead) -> io::Result<LabelLoad> {
    let mut result = LabelLoad::default();
    let mut rows = Vec::new();
    let mut ids = BTreeMap::<String, usize>::new();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let value = serde_json::from_str::<Value>(&line).ok();
        let id = value
            .as_ref()
            .and_then(|value| value.get("alert_id"))
            .and_then(Value::as_str)
            .filter(|id| !id.trim().is_empty())
            .map(str::to_owned);
        if let Some(id) = &id {
            *ids.entry(id.clone()).or_default() += 1;
        }
        rows.push((id, value));
    }
    result.duplicate_label_ids = ids.values().filter(|count| **count > 1).count();
    for (id, value) in rows {
        let parsed = value.ok_or(LabelError::Invalid).and_then(parse_label);
        if matches!(parsed, Err(LabelError::Contradictory)) {
            result.contradictory_labels += 1;
        }
        let duplicate = id.as_ref().is_some_and(|id| ids[id] > 1);
        match (duplicate, parsed) {
            (false, Ok(label)) => result.labels.push(label),
            _ => result.rejected += 1,
        }
    }
    Ok(result)
}

/// Scored records read from a resumable JSONL stream.
#[derive(Debug, Default)]
pub struct ScoredLoad {
    /// Complete, valid records in file order.
    pub records: Vec<ScoredRecord>,
    /// Number of incomplete trailing lines discarded, either zero or one.
    pub truncated_lines: usize,
    /// Bytes to retain before appending; excludes an incomplete trailing line.
    pub valid_bytes: u64,
    /// Whether a valid last record needs a newline before appending.
    pub needs_newline: bool,
}

/// Load scored JSONL, tolerating only a malformed, unterminated final line.
///
/// Complete malformed lines and unknown schema versions are errors. The caller
/// must truncate to `valid_bytes` before appending if `truncated_lines` is one,
/// and insert a newline first if `needs_newline` is true.
pub fn load_scored(mut reader: impl BufRead) -> io::Result<ScoredLoad> {
    let mut result = ScoredLoad::default();
    let mut bytes = Vec::new();
    let mut line_number = 0usize;
    loop {
        bytes.clear();
        let count = reader.read_until(b'\n', &mut bytes)?;
        if count == 0 {
            return Ok(result);
        }
        line_number += 1;
        let terminated = bytes.ends_with(b"\n");
        let trimmed = bytes.iter().all(u8::is_ascii_whitespace);
        if trimmed {
            result.valid_bytes += count as u64;
            result.needs_newline = !terminated;
            continue;
        }
        match serde_json::from_slice::<ScoredRecord>(&bytes) {
            Ok(record) if record.schema == SCORED_SCHEMA => {
                result.records.push(record);
                result.valid_bytes += count as u64;
                result.needs_newline = !terminated;
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported scored schema on line {line_number}"),
                ));
            }
            Err(_) if !terminated && serde_json::from_slice::<Value>(&bytes).is_err() => {
                result.truncated_lines = 1;
                return Ok(result);
            }
            Err(error) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid scored record on line {line_number}: {error}"),
                ));
            }
        }
    }
}

#[derive(Debug)]
enum LabelError {
    Invalid,
    Contradictory,
}

fn parse_label(mut value: Value) -> Result<Label, LabelError> {
    let object = value.as_object_mut().ok_or(LabelError::Invalid)?;
    let disposition =
        object.get("schema").and_then(Value::as_str) == Some("1triage.disposition/v1");
    let mapped = match object.get("disposition").and_then(Value::as_str) {
        Some(
            "true_positive" | "malicious" | "suspicious" | "escalated" | "needs_review"
            | "incident",
        ) => Some(true),
        Some(
            "false_positive" | "benign" | "benign_positive" | "benign_authorized" | "duplicate"
            | "closed_no_action",
        ) => Some(false),
        _ => None,
    };
    if disposition && mapped.is_none() {
        return Err(LabelError::Invalid);
    }
    let review = if let Some(review) = object.get("review_required") {
        let review = review.as_bool().ok_or(LabelError::Invalid)?;
        if mapped.is_some_and(|mapped| mapped != review) {
            return Err(LabelError::Contradictory);
        }
        review
    } else if disposition {
        mapped.ok_or(LabelError::Invalid)?
    } else {
        object
            .get("needs_human")
            .and_then(Value::as_bool)
            .ok_or(LabelError::Invalid)?
    };
    object.insert("review_required".into(), Value::Bool(review));
    let label: Label = serde_json::from_value(value).map_err(|_| LabelError::Invalid)?;
    if label.alert_id.trim().is_empty() {
        return Err(LabelError::Invalid);
    }
    Ok(label)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_loading_and_dispositions_reject_unknowns() {
        let data = concat!(
            "{\"alert_id\":\"a\",\"needs_human\":true}\n",
            "{\"alert_id\":\"b\",\"review_required\":false,\"needs_human\":true}\n",
            "{\"schema\":\"1triage.disposition/v1\",\"alert_id\":\"c\",\"disposition\":\"incident\"}\n",
            "{\"schema\":\"1triage.disposition/v1\",\"alert_id\":\"d\",\"disposition\":\"benign_authorized\"}\n",
            "{\"schema\":\"1triage.disposition/v1\",\"alert_id\":\"e\",\"disposition\":\"unknown\"}\n",
            "{\"alert_id\":\"f\"}\n",
            "bad\n",
        );
        let loaded = load_labels(data.as_bytes()).unwrap();
        assert_eq!(loaded.rejected, 3);
        assert_eq!(
            loaded
                .labels
                .iter()
                .map(|l| l.review_required)
                .collect::<Vec<_>>(),
            [true, false, true, false]
        );
    }

    #[test]
    fn rejects_all_duplicate_ids_and_contradictory_dispositions() {
        let data = concat!(
            "{\"alert_id\":\"a\",\"review_required\":true}\n",
            "{\"alert_id\":\"a\",\"review_required\":false}\n",
            "{\"schema\":\"1triage.disposition/v1\",\"alert_id\":\"b\",\"disposition\":\"incident\",\"review_required\":false}\n",
            "{\"schema\":\"1triage.disposition/v1\",\"alert_id\":\"c\",\"disposition\":\"false_positive\",\"review_required\":false}\n",
            "{\"alert_id\":\"d\",\"review_required\":\"invalid\"}\n",
            "{\"alert_id\":\"d\",\"review_required\":true}\n",
            "bad\n",
        );
        let loaded = load_labels(data.as_bytes()).unwrap();
        assert_eq!(loaded.labels.len(), 1);
        assert_eq!(loaded.labels[0].alert_id, "c");
        assert_eq!(loaded.rejected, 6);
        assert_eq!(loaded.duplicate_label_ids, 2);
        assert_eq!(loaded.contradictory_labels, 1);
    }

    #[test]
    fn replay_disposition_accepts_schema_and_extra_fields() {
        let data = br#"{"schema":"1triage.disposition/v1","alert_id":"wazuh-1","disposition":"incident","category":"malware","closed_at":"2026-02-01T00:00:00Z","extra":"ignored"}"#;
        let result = load_labels(data.as_slice()).unwrap();
        assert_eq!(result.rejected, 0);
        assert_eq!(result.labels.len(), 1);
        assert!(result.labels[0].review_required);
        assert_eq!(result.labels[0].alert_id, "wazuh-1");
        assert_eq!(result.labels[0].category.as_deref(), Some("malware"));
        assert!(result.labels[0].time.is_none());
        assert!(result.labels[0].closed_at.is_some());
    }

    #[test]
    fn incomplete_final_record_is_counted_but_complete_corruption_is_rejected() {
        let text = b"\n{\"schema\":\"1triage.scored/v1\"";
        let loaded = load_scored(text.as_slice()).unwrap();
        assert_eq!(loaded.truncated_lines, 1);
        assert_eq!(loaded.valid_bytes, 1);
        assert!(!loaded.needs_newline);
        assert!(load_scored(b"{bad}\n".as_slice()).is_err());
        assert!(load_scored(b"{}".as_slice()).is_err());
    }

    #[test]
    fn valid_final_record_without_newline_needs_separator() {
        let record = r#"{"schema":"1triage.scored/v1","arm":"unenriched","status":"scored","features":{"alert_id":"a","source":"x","correlation_key":"x","content_hash":"x","guard_detected":false,"guard_score":0.0,"facts":[]},"raw_answers":{},"effective_answers":{},"latency_ms":0.0,"usage":{"input_tokens":0,"output_tokens":0},"state_bytes":0}"#;
        let loaded = load_scored(record.as_bytes()).unwrap();
        assert_eq!(loaded.records.len(), 1);
        assert!(!loaded.records[0].latency_unknown);
        assert!(loaded.needs_newline);
        let partial = format!("{record}\n{{");
        let loaded = load_scored(partial.as_bytes()).unwrap();
        assert_eq!(loaded.records.len(), 1);
        assert_eq!(loaded.truncated_lines, 1);
        assert!(!loaded.needs_newline);
        assert_eq!(loaded.valid_bytes, (record.len() + 1) as u64);
    }

    #[test]
    fn labels_preserve_contrast_group() {
        let loaded = load_labels(
            b"{\"alert_id\":\"a\",\"review_required\":true,\"contrast_group\":\"pair\",\"split\":\"calibration\"}\n"
                .as_slice(),
        )
        .unwrap();
        assert_eq!(loaded.labels[0].contrast_group.as_deref(), Some("pair"));
        assert_eq!(loaded.labels[0].split.as_deref(), Some("calibration"));
    }
}
