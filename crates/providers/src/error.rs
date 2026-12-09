use thiserror::Error;

/// Errors returned by decision provider adapters.
///
/// Variants deliberately distinguish failure classes so routing and
/// observability can react appropriately. No variant ever carries credential
/// material: HTTP body excerpts are truncated and request headers are never
/// included in error text.
#[derive(Debug, Error)]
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
}

impl ProviderError {
    /// Whether this failure is a candidate for fallback-chain escalation.
    ///
    /// Capability and configuration errors are deterministic local problems:
    /// retrying them against the next provider in a chain rarely helps and
    /// usually indicates a startup validation gap. Everything else
    /// (transport, HTTP status, schema, timeout, unsupported) is treated as a
    /// provider failure eligible for fallback.
    pub fn is_fallback_eligible(&self) -> bool {
        !matches!(
            self,
            Self::Capability(_) | Self::Configuration(_) | Self::UnconfiguredCredentials(_)
        )
    }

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
    let collapsed = collapsed.replace('\n', " ").replace('\r', " ");
    if body.len() > max_len {
        format!("{collapsed}…[truncated]")
    } else {
        collapsed
    }
}
