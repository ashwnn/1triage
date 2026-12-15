use thiserror::Error;

/// Errors produced by enrichment adapters.
///
/// The engine intentionally converts these errors into structured facts instead
/// of failing an entire enrichment batch.
#[derive(Debug, Error)]
pub enum EnrichError {
    /// Invalid or incomplete adapter configuration.
    #[error("configuration error: {0}")]
    Config(String),
    /// Filesystem or local data loading failure.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON decoding/encoding failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// HTTP transport failure.
    #[error("http transport error: {0}")]
    Http(#[from] reqwest::Error),
    /// A provider returned a non-success HTTP status.
    #[error("http status {status}")]
    HttpStatus {
        /// Numeric HTTP status.
        status: u16,
    },
    /// URL parsing failure.
    #[error("url error: {0}")]
    Url(#[from] url::ParseError),
    /// MaxMind DB opening or decoding failure.
    #[error("maxminddb error: {0}")]
    MaxMindDb(#[from] maxminddb::MaxMindDBError),
    /// Provider response did not match the minimal typed schema.
    #[error("invalid provider response: {0}")]
    InvalidResponse(String),
    /// Provider-specific failure.
    #[error("provider error: {0}")]
    Provider(String),
    /// Own-history hook failure.
    #[error("history provider error: {0}")]
    History(String),
}

impl EnrichError {
    pub(crate) fn public_detail(&self) -> String {
        match self {
            Self::HttpStatus { status } => format!("http_status_{status}"),
            Self::Http(_) => "http_transport".into(),
            Self::Json(_) | Self::InvalidResponse(_) => "invalid_response".into(),
            _ => "adapter_failure".into(),
        }
    }
    /// Construct a provider-specific error.
    pub fn provider(message: impl Into<String>) -> Self {
        Self::Provider(message.into())
    }

    /// Construct a configuration error.
    pub fn config(message: impl Into<String>) -> Self {
        Self::Config(message.into())
    }

    /// Construct an invalid-response error.
    pub fn invalid_response(message: impl Into<String>) -> Self {
        Self::InvalidResponse(message.into())
    }

    /// Construct an own-history hook error.
    pub fn history(message: impl Into<String>) -> Self {
        Self::History(message.into())
    }
}

/// Convenient adapter result alias.
pub type Result<T> = std::result::Result<T, EnrichError>;
