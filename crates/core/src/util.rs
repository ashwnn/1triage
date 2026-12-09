use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Errors shared across core helpers.
#[derive(Debug, Error)]
pub enum CoreError {
    /// JSON serialization failed.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Serialize a value with serde_json's deterministic map ordering.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<String, CoreError> {
    serde_json::to_string(value).map_err(CoreError::from)
}

/// SHA-256 hex digest of a value's canonical JSON representation.
pub fn stable_hash<T: Serialize>(value: &T) -> Result<String, CoreError> {
    let encoded = canonical_json(value)?;
    let mut hasher = Sha256::new();
    hasher.update(encoded.as_bytes());
    Ok(hex::encode(hasher.finalize()))
}
