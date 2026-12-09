use thiserror::Error;

/// Errors returned by decision provider adapters.
///
/// Variants deliberately distinguish failure classes so routing and
/// observability can react appropriately. No variant ever carries credential
/// material: HTTP body excerpts are truncated and request headers are never
/// included in error text.
#[derive(Debug, Clone, Error)]
pub enum ProviderError {
    /// Network-level failure: DNS, TCP, TLS, connection reset, body streaming.
    #[error("transport error contacting {endpoint}: {message}")]
    Transport {
        /// Endpoint path or URL without credentials.
        endpoint: String,
        /// Sanitized error message.
        message: String,
    },

    /// The provider returned a non-success HTTP status.
    #[error("provider at {endpoint} returned HTTP {status}: {body_excerpt}")]
    HttpStatus {
        /// Endpoint path or URL without credentials.
        endpoint: String,
        /// Numeric status code.
        status: u16,
        /// Truncated response body excerpt (never headers, max ~512 bytes).
        body_excerpt: String,
    },

    /// The response body did not match the expected wire schema.
    #[error("schema error from {endpoint}: {message}")]
    Schema {
        /// Endpoint or adapter producing the error.
        endpoint: String,
        /// What was missing, malformed, or unexpected.
        message: String,
    },

    /// A question pack or request requires capability the provider lacks.
    #[error("capability error: {0}")]
    Capability(String),

    /// The configured timeout elapsed before the response completed.
    #[error("timeout after {timeout_ms}ms contacting {endpoint}")]
    Timeout {
        /// Endpoint path or URL without credentials.
        endpoint: String,
        /// Configured timeout in milliseconds.
        timeout_ms: u64,
    },

    /// The adapter is missing required credentials.
    ///
    /// The message names the environment variable or config key that should
    /// hold the secret; it never includes a secret value.
    #[error("unconfigured credentials: {0}")]
    UnconfiguredCredentials(String),

    /// The provider cannot honestly answer the request at all.
    ///
    /// Used by emulation adapters (for example `logprob`) when the endpoint
    /// cannot supply the data required to compute even uncalibrated
    /// probabilities, rather than fabricating numbers.
    #[error("unsupported: {0}")]
    Unsupported(String),

    /// A request or response failed local validation before/after the wire.
    #[error("invalid configuration: {0}")]
    Configuration(String),

    /// Every member of a fallback chain or ensemble failed.
    ///
    /// Distinct from any single-provider failure: the message summarizes each
    /// member's error category so operators see the whole chain in one line.
    /// Individual member errors are also recorded in routing metadata when a
    /// decision does succeed through a degraded path.
    #[error("routing exhausted: {0}")]
    RoutingExhausted(String),
}

impl ProviderError {
    /// Short stable category string for metrics and routing metadata.
    pub fn category(&self) -> &'static str {
        match self {
            Self::Transport { .. } => "transport",
            Self::HttpStatus { .. } => "http_status",
            Self::Schema { .. } => "schema",
            Self::Capability(_) => "capability",
            Self::Timeout { .. } => "timeout",
            Self::UnconfiguredCredentials(_) => "unconfigured_credentials",
            Self::Unsupported(_) => "unsupported",
            Self::Configuration(_) => "configuration",
            Self::RoutingExhausted(_) => "routing_exhausted",
        }
    }
}

/// Truncate a response body for inclusion in error messages.
///
/// Bodies cannot contain request headers, but they may echo request content;
/// excerpts are therefore hard-truncated. Newlines are collapsed so errors
/// remain single-line log friendly.
pub fn body_excerpt(body: &str, max_len: usize) -> String {
    let collapsed: String = body.chars().take(max_len).collect();
    let collapsed = collapsed.replace(['\n', '\r'], " ");
    if body.len() > max_len {
        format!("{collapsed}…[truncated]")
    } else {
        collapsed
    }
}
