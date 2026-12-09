use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use triage_core::{Entity, Fact};

/// Fact key used when a provider intentionally produced no usable enrichment.
pub const MISSING_ENRICHMENT_KEY: &str = "missing_enrichment";
/// Fact key used when a provider lookup failed.
pub const ENRICHMENT_ERROR_KEY: &str = "enrichment_error";
/// Maximum length of an individual string inside a normalized fact value.
pub const MAX_FACT_STRING_CHARS: usize = 512;
/// Maximum number of array/object members retained in a normalized fact value.
pub const MAX_FACT_COLLECTION_ITEMS: usize = 32;
/// Neutral confidence used when a provider does not supply one.
pub const DEFAULT_FACT_CONFIDENCE: f64 = 0.5;

/// Normalize a provider fact for compact model state and deterministic output.
///
/// The source/entity are preserved when present because adapters such as
/// own-history may return more specific provenance. Empty fields are filled
/// from the invoking adapter/entity. Large strings and collections are bounded.
pub(crate) fn normalize_facts(
    provider_name: &str,
    entity: &Entity,
    facts: Vec<Fact>,
) -> Vec<Fact> {
    facts
        .into_iter()
        .map(|mut fact| {
            if fact.source.trim().is_empty() {
                fact.source = provider_name.to_string();
            }
            if fact.entity.trim().is_empty() {
                fact.entity = entity.value.clone();
            }
            fact.value = truncate_fact_value(&fact.value);
            fact.confidence = Some(match fact.confidence {
                Some(value) if value.is_finite() => value.clamp(0.0, 1.0),
                _ => DEFAULT_FACT_CONFIDENCE,
            });
            fact
        })
        .collect()
}

/// Recursively bound strings and collections in a fact value.
pub fn truncate_fact_value(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(truncate_chars(text, MAX_FACT_STRING_CHARS)),
        Value::Array(items) => {
            let mut out: Vec<Value> = items
                .iter()
                .take(MAX_FACT_COLLECTION_ITEMS)
                .map(truncate_fact_value)
                .collect();
            if items.len() > MAX_FACT_COLLECTION_ITEMS {
                out.push(Value::String(format!(
                    "…[{} items truncated]",
                    items.len() - MAX_FACT_COLLECTION_ITEMS
                )));
            }
            Value::Array(out)
        }
        Value::Object(object) => {
            let mut keys: Vec<&String> = object.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for key in keys.iter().take(MAX_FACT_COLLECTION_ITEMS) {
                if let Some(item) = object.get(*key) {
                    out.insert((*key).clone(), truncate_fact_value(item));
                }
            }
            if keys.len() > MAX_FACT_COLLECTION_ITEMS {
                out.insert(
                    "_truncated".to_string(),
                    Value::Number((keys.len() - MAX_FACT_COLLECTION_ITEMS).into()),
                );
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Unicode-safe deterministic string truncation.
pub fn truncate_chars(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    let mut output: String = input
        .chars()
        .take(max_chars.saturating_sub(20))
        .collect();
    output.push_str("…[truncated]");
    output
}

pub(crate) fn missing_fact(
    provider: &str,
    entity: &Entity,
    reason: &str,
    detail: impl AsRef<str>,
    observed_at: DateTime<Utc>,
) -> Fact {
    let mut fact = Fact::new(
        provider,
        entity.value.clone(),
        MISSING_ENRICHMENT_KEY,
        json!({
            "entity_type": entity.kind.as_str(),
            "provider": provider,
            "reason": reason,
            "detail": truncate_chars(detail.as_ref(), 256),
        }),
    );
    fact.confidence = Some(1.0);
    fact.observed_at = observed_at;
    fact
}

pub(crate) fn error_fact(
    provider: &str,
    entity: &Entity,
    error_kind: &str,
    detail: impl AsRef<str>,
) -> Fact {
    let mut fact = Fact::new(
        provider,
        entity.value.clone(),
        ENRICHMENT_ERROR_KEY,
        json!({
            "entity_type": entity.kind.as_str(),
            "provider": provider,
            "error_kind": error_kind,
            "detail": truncate_chars(detail.as_ref(), 256),
        }),
    );
    fact.confidence = Some(1.0);
    fact
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncation_bounds_strings_arrays_and_objects() {
        let long = "x".repeat(600);
        let array = Value::Array((0..40).map(|i| json!(i)).collect());
        let object = json!({"s": long, "a": array});
        let truncated = truncate_fact_value(&object);
        assert!(truncated["s"].as_str().unwrap().len() < 540);
        assert_eq!(truncated["a"].as_array().unwrap().len(), 33);
    }
}
