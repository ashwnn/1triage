use crate::http::{
    bearer_header, build_client, send_json_once, sensitive_values_from_payload, validate_http_url,
    validate_secret_not_empty,
};
use crate::rate_limit::{rate_limit_error, TokenBucket};
use crate::types::{
    DeliveryContext, Receipt, SecretString, Sink, SinkError, DEFAULT_MAX_PAYLOAD_BYTES,
};
use async_trait::async_trait;
use reqwest::header::{self, HeaderValue};
use reqwest::Client;
use serde_json::Value;
use std::fmt;
use std::time::Duration;
use url::Url;

/// Default timeout for a Grok routine webhook POST.
pub const DEFAULT_GROK_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for a Grok routine webhook sink.
///
/// The webhook URL and key are treated as sensitive. `Debug` output redacts
/// them, and sink errors never include the authorization header.
pub struct GrokConfig {
    /// Stable sink name.
    pub name: String,
    /// Routine webhook URL.
    pub webhook_url: String,
    /// Routine webhook bearer key.
    pub key: SecretString,
    /// Per-request timeout. No retries happen inside the sink.
    pub timeout: Duration,
    /// Hard serialized JSON payload cap.
    pub max_payload_bytes: usize,
    /// Sink-local token bucket. Defaults to 150/hour.
    pub rate_limiter: TokenBucket,
}

impl fmt::Debug for GrokConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrokConfig")
            .field("name", &self.name)
            .field("webhook_url", &"<redacted>")
            .field("key", &self.key)
            .field("timeout", &self.timeout)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .field("rate_limiter", &self.rate_limiter)
            .finish()
    }
}

impl GrokConfig {
    /// Construct configuration with production defaults.
    pub fn new(webhook_url: impl Into<String>, key: impl Into<String>) -> Self {
        Self {
            name: "grok".into(),
            webhook_url: webhook_url.into(),
            key: SecretString::new(key.into()),
            timeout: DEFAULT_GROK_TIMEOUT,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            rate_limiter: TokenBucket::default(),
        }
    }

    /// Override the stable sink name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Override the per-request timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Override the serialized payload cap.
    pub fn with_max_payload_bytes(mut self, max_payload_bytes: usize) -> Self {
        self.max_payload_bytes = max_payload_bytes;
        self
    }

    /// Override the sink-local rate limiter.
    pub fn with_rate_limiter(mut self, rate_limiter: TokenBucket) -> Self {
        self.rate_limiter = rate_limiter;
        self
    }
}

/// Sink for Grok Bot routine webhooks.
///
/// One `deliver` call performs one POST. There is intentionally no retry loop:
/// the durable outbox owns retry/backoff policy. Only HTTP 2xx produces a
/// receipt. Non-2xx responses are classified and carry a bounded response body
/// snippet for diagnostics.
pub struct GrokSink {
    name: String,
    url: Url,
    key: SecretString,
    authorization: HeaderValue,
    client: Client,
    timeout: Duration,
    max_payload_bytes: usize,
    rate_limiter: TokenBucket,
}

impl fmt::Debug for GrokSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrokSink")
            .field("name", &self.name)
            .field("url", &"<redacted>")
            .field("key", &self.key)
            .field("authorization", &"<redacted>")
            .field("timeout", &self.timeout)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .field("rate_limiter", &self.rate_limiter)
            .finish()
    }
}

impl GrokSink {
    /// Construct a sink with default configuration.
    pub fn new(webhook_url: impl Into<String>, key: impl Into<String>) -> Result<Self, SinkError> {
        Self::with_config(GrokConfig::new(webhook_url, key))
    }

    /// Construct a sink from explicit configuration.
    pub fn with_config(config: GrokConfig) -> Result<Self, SinkError> {
        if config.name.trim().is_empty() {
            return Err(SinkError::InvalidConfig(
                "sink name must not be empty".into(),
            ));
        }
        validate_secret_not_empty(&config.key, "grok webhook key")?;
        let url = validate_http_url(&config.webhook_url)?;
        let authorization = bearer_header(&config.key)?;
        let client = build_client(config.timeout)?;
        Ok(Self {
            name: config.name,
            url,
            key: config.key,
            authorization,
            client,
            timeout: config.timeout,
            max_payload_bytes: config.max_payload_bytes,
            rate_limiter: config.rate_limiter,
        })
    }

    /// Inspect the sink-local rate limiter without consuming a token.
    pub fn rate_limiter(&self) -> &TokenBucket {
        &self.rate_limiter
    }
}

#[async_trait]
impl Sink for GrokSink {
    fn name(&self) -> &str {
        &self.name
    }

    async fn deliver(
        &self,
        payload: Value,
        context: DeliveryContext,
    ) -> Result<Receipt, SinkError> {
        let payload_sensitive_values = sensitive_values_from_payload(&payload);
        let body = serde_json::to_vec(&payload)?;
        if body.len() > self.max_payload_bytes {
            return Err(SinkError::PayloadTooLarge {
                size: body.len(),
                max: self.max_payload_bytes,
            });
        }

        self.rate_limiter.try_acquire().map_err(rate_limit_error)?;

        let payload_bytes = body.len();
        let request = self
            .client
            .post(self.url.clone())
            .header(header::AUTHORIZATION, self.authorization.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .body(body);
        let mut sensitive = vec![self.key.expose()];
        sensitive.extend(payload_sensitive_values.iter().map(String::as_str));
        send_json_once(
            request,
            &self.name,
            &context,
            payload_bytes,
            self.timeout,
            &sensitive,
        )
        .await
    }
}
