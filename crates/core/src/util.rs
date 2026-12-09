use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// Errors shared across core helpers.
#[derive(Debug, Error)]
pub enum CoreError {
    /// JSON serialization failed.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Serialize a JSON value in a canonical deterministic form.
///
/// Object keys are sorted lexicographically at every depth, arrays retain
/// their significant order, and no insignificant whitespace is emitted. This
/// function does not depend on serde_json's optional `preserve_order` feature.
pub fn canonical_json_value(value: &Value) -> String {
    let mut output = String::new();
    write_canonical_value(value, &mut output);
    output
}

fn write_canonical_value(value: &Value, output: &mut String) {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(value) => output.push_str(if *value { "true" } else { "false" }),
        Value::Number(number) => output.push_str(&number.to_string()),
        Value::String(text) => output
            .push_str(&serde_json::to_string(text).expect("serializing a JSON string cannot fail")),
        Value::Array(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_canonical_value(item, output);
            }
            output.push(']');
        }
        Value::Object(map) => {
            output.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                output.push_str(
                    &serde_json::to_string(key).expect("serializing a JSON key cannot fail"),
                );
                output.push(':');
                if let Some(item) = map.get(key) {
                    write_canonical_value(item, output);
                }
            }
            output.push('}');
        }
    }
}

/// Serialize a serializable value as canonical deterministic JSON.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<String, CoreError> {
    let value = serde_json::to_value(value)?;
    Ok(canonical_json_value(&value))
}

/// SHA-256 hex digest of bytes.
pub fn sha256_hex(bytes: impl AsRef<[u8]>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes.as_ref());
    hex::encode(hasher.finalize())
}

/// SHA-256 hex digest of a value's canonical JSON representation.
pub fn stable_hash<T: Serialize>(value: &T) -> Result<String, CoreError> {
    Ok(sha256_hex(canonical_json(value)?))
}

/// Generate a unique prefixed identifier.
///
/// The prefix is restricted to ASCII alphanumerics, `_`, and `-` so IDs are
/// safe to use in URLs, filenames, and SIEM fields. The suffix is a random
/// UUIDv4; callers that need ordering should store timestamps separately.
pub fn new_id(prefix: &str) -> String {
    let mut cleaned: String = prefix
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
        .collect();
    if cleaned.is_empty() {
        cleaned.push_str("id");
    }
    format!("{}_{}", cleaned, Uuid::new_v4().simple())
}

/// Current UTC time. Centralized so tests and callers have one obvious time source.
pub fn utc_now() -> DateTime<Utc> {
    Utc::now()
}

/// Epoch-aligned fixed-window bucket for a timestamp.
///
/// `window_seconds` is clamped to at least one second. Euclidean division is
/// used so pre-epoch timestamps still align deterministically.
pub fn time_bucket_epoch(timestamp: DateTime<Utc>, window_seconds: u64) -> i64 {
    timestamp
        .timestamp()
        .div_euclid(window_seconds.max(1) as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_sorts_nested_keys() {
        let value = json!({"z": 1, "a": {"z": 2, "a": 3}, "arr": [{"b": 1, "a": 2}]});
        assert_eq!(
            canonical_json_value(&value),
            r#"{"a":{"a":3,"z":2},"arr":[{"a":2,"b":1}],"z":1}"#
        );
    }

    #[test]
    fn stable_hash_is_repeatable() {
        let value = json!({"b": 1, "a": true});
        assert_eq!(stable_hash(&value).unwrap(), stable_hash(&value).unwrap());
    }
}
