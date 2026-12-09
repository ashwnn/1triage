use crate::http::{
    apply_custom_headers, bearer_header, build_client, delivery_header_value, parse_custom_headers,
    send_json_once, sensitive_values_from_payload, validate_http_url, validate_secret_not_empty,
};
use crate::rate_limit::{rate_limit_error, TokenBucket};
use crate::types::{
    DeliveryContext, Receipt, SecretString, Sink, SinkError, DEFAULT_MAX_PAYLOAD_BYTES,
};
use async_trait::async_trait;
use chrono::Utc;
use hmac::{Hmac, Mac};
use reqwest::header::{self, HeaderName, HeaderValue};
use reqwest::Client;
use serde_json::Value;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;
use url::Url;

type HmacSha256 = Hmac<Sha256>;

/// Header carrying the unix timestamp used in the HMAC signing string.
pub const TIMESTAMP_HEADER: &str = "x-1triage-timestamp";
/// Header carrying the hex HMAC-SHA256 signature, prefixed with `sha256=`.
pub const SIGNATURE_HEADER: &str = "x-1triage-signature";
/// Header carrying the stable idempotency key reused across retries.
pub const IDEMPOTENCY_KEY_HEADER: &str = "x-1triage-idempotency-key";
/// Header carrying the outbox logical delivery id.
pub const DELIVERY_ID_HEADER: &str = "x-1triage-delivery-id";

/// Default timeout for a generic webhook POST.
pub const DEFAULT_WEBHOOK_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for the signed generic webhook sink.
///
/// `bearer_token` is optional, but `hmac_secret` is required before sink
/// construction: receiver verification should not depend only on bearer-token
/// secrecy. Custom header values may themselves be credentials, so `Debug`
/// redacts every custom value.
pub struct GenericWebhookConfig {
    /// Stable sink name.
    pub name: String,
    /// Webhook endpoint URL.
    pub url: String,
    /// Optional bearer authorization token.
    pub bearer_token: Option<SecretString>,
    /// Required HMAC-SHA256 shared secret.
    pub hmac_secret: Option<SecretString>,
    /// Additional static headers. Security headers set by the sink take
    /// precedence if names overlap.
    pub custom_headers: BTreeMap<String, String>,
    /// Per-request timeout. No retries happen inside the sink.
    pub timeout: Duration,
    /// Hard serialized JSON payload cap.
    pub max_payload_bytes: usize,
    /// Sink-local token bucket. Defaults to 150/hour.
    pub rate_limiter: TokenBucket,
}

impl fmt::Debug for GenericWebhookConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let custom_names = self.custom_headers.keys().collect::<Vec<_>>();
        f.debug_struct("GenericWebhookConfig")
            .field("name", &self.name)
            .field("url", &"<redacted>")
            .field("bearer_token", &self.bearer_token)
            .field("hmac_secret", &self.hmac_secret)
            .field("custom_header_names", &custom_names)
            .field("timeout", &self.timeout)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .field("rate_limiter", &self.rate_limiter)
            .finish()
    }
}

impl GenericWebhookConfig {
    /// Construct configuration with production defaults. Add an HMAC secret
    /// with [`GenericWebhookConfig::with_hmac_secret`] before construction.
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            name: "generic_webhook".into(),
            url: url.into(),
            bearer_token: None,
            hmac_secret: None,
            custom_headers: BTreeMap::new(),
            timeout: DEFAULT_WEBHOOK_TIMEOUT,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            rate_limiter: TokenBucket::default(),
        }
    }

    /// Override the stable sink name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Set optional bearer authorization.
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(SecretString::new(token.into()));
        self
    }

    /// Set the required HMAC-SHA256 shared secret.
    pub fn with_hmac_secret(mut self, secret: impl Into<String>) -> Self {
        self.hmac_secret = Some(SecretString::new(secret.into()));
        self
    }

    /// Add a custom static header. Values are redacted in `Debug`.
    pub fn with_custom_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.custom_headers.insert(name.into(), value.into());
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

/// Generic signed JSON webhook sink.
///
/// Signing scheme:
///
/// 1. timestamp is the current unix time in seconds;
/// 2. signing bytes are `<timestamp>.<raw-json-body>`;
/// 3. the header is `x-1triage-signature: sha256=<lowercase-hex-hmac>`.
///
/// The exact raw serialized body bytes are signed before transmission. The
/// computed signature is never stored in a receipt or error.
pub struct GenericWebhookSink {
    name: String,
    url: Url,
    bearer: Option<HeaderValue>,
    hmac_secret: SecretString,
    custom_headers: Vec<(HeaderName, HeaderValue)>,
    sensitive_values: Vec<SecretString>,
    client: Client,
    timeout: Duration,
    max_payload_bytes: usize,
    rate_limiter: TokenBucket,
}

impl fmt::Debug for GenericWebhookSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let custom_names = self
            .custom_headers
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>();
        f.debug_struct("GenericWebhookSink")
            .field("name", &self.name)
            .field("url", &"<redacted>")
            .field("bearer", &self.bearer.as_ref().map(|_| "<redacted>"))
            .field("hmac_secret", &self.hmac_secret)
            .field("custom_header_names", &custom_names)
            .field("timeout", &self.timeout)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .field("rate_limiter", &self.rate_limiter)
            .finish()
    }
}

impl GenericWebhookSink {
    /// Construct a sink from explicit configuration.
    pub fn with_config(config: GenericWebhookConfig) -> Result<Self, SinkError> {
        if config.name.trim().is_empty() {
            return Err(SinkError::InvalidConfig(
                "sink name must not be empty".into(),
            ));
        }
        let hmac_secret = config.hmac_secret.ok_or_else(|| {
            SinkError::InvalidConfig("generic webhook requires an HMAC secret".into())
        })?;
        validate_secret_not_empty(&hmac_secret, "generic webhook HMAC secret")?;
        if let Some(token) = &config.bearer_token {
            validate_secret_not_empty(token, "generic webhook bearer token")?;
        }
        let mut sensitive_values = vec![hmac_secret.clone()];
        if let Some(token) = &config.bearer_token {
            sensitive_values.push(token.clone());
        }
        sensitive_values.extend(
            config
                .custom_headers
                .values()
                .map(|value| SecretString::new(value.clone())),
        );
        let url = validate_http_url(&config.url)?;
        let bearer = config
            .bearer_token
            .as_ref()
            .map(bearer_header)
            .transpose()?;
        let custom_headers = parse_custom_headers(&config.custom_headers)?;
        let client = build_client(config.timeout)?;
        Ok(Self {
            name: config.name,
            url,
            bearer,
            hmac_secret,
            custom_headers,
            sensitive_values,
            client,
            timeout: config.timeout,
            max_payload_bytes: config.max_payload_bytes,
            rate_limiter: config.rate_limiter,
        })
    }

    /// Convenience constructor for a signed sink with production defaults.
    pub fn new_signed(
        url: impl Into<String>,
        hmac_secret: impl Into<String>,
    ) -> Result<Self, SinkError> {
        Self::with_config(GenericWebhookConfig::new(url).with_hmac_secret(hmac_secret))
    }

    /// Inspect the sink-local rate limiter without consuming a token.
    pub fn rate_limiter(&self) -> &TokenBucket {
        &self.rate_limiter
    }
}

#[async_trait]
impl Sink for GenericWebhookSink {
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

        let timestamp = Utc::now().timestamp().to_string();
        let mut mac = HmacSha256::new_from_slice(self.hmac_secret.expose().as_bytes())
            .expect("HMAC accepts keys of any length");
        mac.update(timestamp.as_bytes());
        mac.update(b".");
        mac.update(&body);
        let signature_hex = hex::encode(mac.finalize().into_bytes());
        let signature = format!("sha256={signature_hex}");
        let mut signature_value = HeaderValue::from_str(&signature)
            .expect("hex HMAC signature is always a valid header value");
        signature_value.set_sensitive(true);
        let idempotency_value = delivery_header_value(&context.idempotency_key, "idempotency_key")?;
        let delivery_value = delivery_header_value(&context.delivery_id, "delivery_id")?;

        let mut request = self.client.post(self.url.clone());
        request = apply_custom_headers(request, &self.custom_headers);
        if let Some(bearer) = &self.bearer {
            request = request.header(header::AUTHORIZATION, bearer.clone());
        }
        let payload_bytes = body.len();
        request = request
            .header(TIMESTAMP_HEADER, timestamp)
            .header(SIGNATURE_HEADER, signature_value)
            .header(IDEMPOTENCY_KEY_HEADER, idempotency_value)
            .header(DELIVERY_ID_HEADER, delivery_value)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body);

        let mut sensitive = self
            .sensitive_values
            .iter()
            .map(SecretString::expose)
            .collect::<Vec<_>>();
        sensitive.push(signature.as_str());
        sensitive.push(signature_hex.as_str());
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
