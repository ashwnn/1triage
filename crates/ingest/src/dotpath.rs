//! Safe dot-path resolution against JSON documents.
//!
//! This is deliberately a small, safe subset of path expression languages.
//! Supported syntax:
//!
//! - `a.b.c` — nested object keys, split on `.`
//! - `a.0.b` — numeric segments index into arrays (or numeric object keys)
//! - `@` — the whole document (must be the entire expression)
//!
//! Resolution is greedy on literal keys: at each object, the longest prefix of
//! the remaining path that exists as a literal key wins. This makes flattened
//! documents with dotted keys (for example Elasticsearch ECS/alert documents
//! with literal keys like `kibana.alert.rule.name`) resolvable without any
//! escaping syntax. If both a literal dotted key and a nested path could match,
//! the literal key is chosen deterministically.
//!
//! There are no wildcards, projections, recursive descent, filters, functions,
//! or arithmetic. A mapping can therefore never execute or compute over
//! attacker-controlled data; it can only copy existing values by reference.
//! This is intentionally *not* JMESPath. If richer mapping is ever required,
//! adopt a maintained JMESPath crate (e.g. `jmespath`/`rnespath` once
//! maintenance status is confirmed) rather than extending this mini-language.

use serde_json::Value;
use thiserror::Error;

/// Maximum total length of a dot-path expression.
const MAX_PATH_LEN: usize = 512;
/// Maximum number of `.`-separated segments.
const MAX_SEGMENTS: usize = 64;

/// Errors parsing a dot-path expression.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DotPathError {
    /// The expression was empty or whitespace-only.
    #[error("dot-path is empty")]
    Empty,
    /// The expression had empty segments, a stray `@`, or leading/trailing dots.
    #[error("dot-path is malformed: {0}")]
    Malformed(String),
    /// The expression exceeded the safety length limits.
    #[error("dot-path exceeds length limits")]
    TooLong,
}

/// A parsed dot-path expression.
///
/// The path is kept as the original string because keys may themselves contain
/// dots (flattened documents); splitting decisions are made at resolution time
/// against the actual document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DotPath {
    expr: String,
}

impl DotPath {
    /// Parse and validate a dot-path expression.
    pub fn parse(expr: &str) -> Result<Self, DotPathError> {
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            return Err(DotPathError::Empty);
        }
        if trimmed.len() > MAX_PATH_LEN || trimmed.split('.').count() > MAX_SEGMENTS {
            return Err(DotPathError::TooLong);
        }
        if trimmed == "@" {
            return Ok(Self {
                expr: trimmed.to_string(),
            });
        }
        if trimmed.contains('@') {
            return Err(DotPathError::Malformed(
                "`@` must be the entire expression".to_string(),
            ));
        }
        if trimmed.starts_with('.') || trimmed.ends_with('.') || trimmed.contains("..") {
            return Err(DotPathError::Malformed(trimmed.to_string()));
        }
        Ok(Self {
            expr: trimmed.to_string(),
        })
    }

    /// Resolve the path against a JSON document.
    pub fn resolve<'a>(&self, value: &'a Value) -> Option<&'a Value> {
        if self.expr == "@" {
            return Some(value);
        }
        resolve_in(value, &self.expr)
    }

    /// The original expression text.
    pub fn expression(&self) -> &str {
        &self.expr
    }
}

/// Convenience helper: parse and resolve in one call. Returns `None` for
/// malformed expressions as well as missing values; use [`DotPath::parse`] to
/// distinguish configuration errors at startup.
pub fn resolve_path<'a>(value: &'a Value, expr: &str) -> Option<&'a Value> {
    DotPath::parse(expr).ok().and_then(|p| p.resolve(value))
}

fn resolve_in<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return Some(value);
    }
    match value {
        Value::Object(map) => {
            // Greedy longest-prefix match: try the whole remaining path as a
            // literal key first, then progressively shorter prefixes split at
            // dot boundaries from right to left.
            if let Some(hit) = map.get(path) {
                return Some(hit);
            }
            for (pos, _) in path.match_indices('.').rev() {
                let (prefix, remainder) = (&path[..pos], &path[pos + 1..]);
                if remainder.is_empty() {
                    continue;
                }
                if let Some(hit) = map.get(prefix) {
                    // Deterministic backtracking: the first successful
                    // resolution in longest-prefix-first order wins.
                    if let Some(resolved) = resolve_in(hit, remainder) {
                        return Some(resolved);
                    }
                }
            }
            None
        }
        Value::Array(items) => {
            let (head, remainder) = match path.split_once('.') {
                Some((head, rest)) => (head, rest),
                None => (path, ""),
            };
            let index: usize = head.parse().ok()?;
            let hit = items.get(index)?;
            resolve_in(hit, remainder)
        }
        _ => None,
    }
}
