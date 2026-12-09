use hmac::{Hmac, Mac};
use regex::Regex;
use sha2::Sha256;
use std::collections::HashMap;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// Errors configuring redaction.
#[derive(Debug, Error)]
pub enum RedactionError {
    /// Invalid regex.
    #[error("invalid redaction regex: {0}")]
    Regex(#[from] regex::Error),
}

/// Deterministic regex and entity redactor applied before data leaves 1triage.
#[derive(Debug, Clone)]
pub struct Redactor {
    patterns: Vec<Regex>,
    token_key: Option<Vec<u8>>,
    forward: HashMap<String, String>,
    reverse: HashMap<String, String>,
}

impl Default for Redactor {
    fn default() -> Self {
        Self::new()
    }
}

impl Redactor {
    /// Empty redactor.
    pub fn new() -> Self {
        Self {
            patterns: Vec::new(),
            token_key: None,
            forward: HashMap::new(),
            reverse: HashMap::new(),
        }
    }

    /// Build a redactor from regex strings. Each match is replaced.
    pub fn with_regexes<I, S>(patterns: I) -> Result<Self, RedactionError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut compiled = Vec::new();
        for pattern in patterns {
            compiled.push(Regex::new(pattern.as_ref())?);
        }
        Ok(Self {
            patterns: compiled,
            token_key: None,
            forward: HashMap::new(),
            reverse: HashMap::new(),
        })
    }

    /// Enable deterministic reversible tokenization in this process using a secret key.
    pub fn with_tokenization_key(mut self, key: impl AsRef<[u8]>) -> Self {
        self.token_key = Some(key.as_ref().to_vec());
        self
    }

    /// Redact regex matches in a string.
    pub fn redact_str(&self, input: &str) -> String {
        let mut output = input.to_string();
        for (idx, pattern) in self.patterns.iter().enumerate() {
            let replacement = format!("[REDACTED:{idx}]");
            output = pattern
                .replace_all(&output, replacement.as_str())
                .to_string();
        }
        output
    }

    /// Tokenize an entity value deterministically and record the local reversible mapping.
    pub fn tokenize(&mut self, kind: &str, value: &str) -> String {
        if let Some(existing) = self.forward.get(value) {
            return existing.clone();
        }
        let token = if let Some(key) = &self.token_key {
            let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(kind.as_bytes());
            mac.update(b":");
            mac.update(value.as_bytes());
            format!(
                "tok_{}_{}",
                kind,
                hex::encode(mac.finalize().into_bytes())[..16].to_string()
            )
        } else {
            format!("tok_{}_{}", kind, self.forward.len() + 1)
        };
        self.forward.insert(value.to_string(), token.clone());
        self.reverse.insert(token.clone(), value.to_string());
        token
    }

    /// Reverse a process-local token when reversible tokenization is enabled.
    pub fn detokenize(&self, token: &str) -> Option<&str> {
        self.reverse.get(token).map(String::as_str)
    }
}
