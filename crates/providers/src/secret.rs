use serde::{Deserialize, Serialize};
use std::fmt;

/// A credential value whose `Debug` and `Display` output is always redacted.
///
/// Secrets enter configuration as plain strings but are wrapped at the first
/// opportunity so accidental logging cannot leak them. The inner value is
/// only exposed through the explicit [`SecretString::expose`] method at the
/// point of use (setting an HTTP header).
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    /// Wrap a secret value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Access the secret for the single purpose of authenticating a request.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether the secret is empty or whitespace-only, which configuration
    /// validation treats as unconfigured.
    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_and_display_never_leak() {
        let secret = SecretString::new("sk-live-key-123");
        assert!(!format!("{secret:?}").contains("sk-live-key-123"));
        assert!(!format!("{secret}").contains("sk-live-key-123"));
        assert_eq!(secret.expose(), "sk-live-key-123");
    }
}
