use crate::types::{DeliveryContext, ErrorClass, Receipt, SecretString, SinkError};
use chrono::{DateTime, Utc};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{redirect::Policy, Client, RequestBuilder, Response};
use std::collections::BTreeMap;
use std::time::Duration;
use url::Url;

pub(crate) const BODY_SNIPPET_CHARS: usize = 512;
const MAX_RESPONSE_BODY_BYTES: usize = 4 * 1024;

pub(crate) fn validate_http_url(raw: &str) -> Result<Url, SinkError> {
    let url = Url::parse(raw)
        .map_err(|error| SinkError::InvalidConfig(format!("invalid webhook URL: {error}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(SinkError::InvalidConfig(
            "webhook URL must use http or https".into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(SinkError::InvalidConfig(
            "credentials must not be embedded in webhook URLs".into(),
        ));
    }
    Ok(url)
}

pub(crate) fn build_client(timeout: Duration) -> Result<Client, SinkError> {
    Client::builder()
        .use_rustls_tls()
        .timeout(timeout)
        .redirect(Policy::none())
        .build()
        .map_err(|error| SinkError::InvalidConfig(format!("HTTP client setup failed: {error}")))
}

pub(crate) fn validate_secret_not_empty(
    secret: &SecretString,
    field: &str,
) -> Result<(), SinkError> {
    if secret.expose().is_empty() {
        return Err(SinkError::InvalidConfig(format!(
            "{field} must not be empty"
        )));
    }
    Ok(())
}

pub(crate) fn parse_custom_headers(
    headers: &BTreeMap<String, String>,
) -> Result<Vec<(HeaderName, HeaderValue)>, SinkError> {
    let mut parsed = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        if is_reserved_header(name) {
            return Err(SinkError::InvalidConfig(format!(
                "custom header `{name}` is reserved for sink security semantics"
            )));
        }
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
            SinkError::InvalidConfig(format!("invalid custom header name `{name}`"))
        })?;
        let mut value = HeaderValue::from_str(value).map_err(|_| {
            SinkError::InvalidConfig(format!("invalid custom header value for `{name}`"))
        })?;
        // Custom webhook headers frequently carry API keys. Mark them sensitive
        // so reqwest's own debug output redacts them too.
        value.set_sensitive(true);
        parsed.push((name, value));
    }
    Ok(parsed)
}

fn is_reserved_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "authorization"
            | "proxy-authorization"
            | "host"
            | "content-length"
            | "content-type"
            | "transfer-encoding"
            | "connection"
            | "x-1triage-signature"
            | "x-1triage-timestamp"
            | "x-1triage-idempotency-key"
            | "x-1triage-delivery-id"
    )
}

pub(crate) fn apply_custom_headers(
    mut request: RequestBuilder,
    headers: &[(HeaderName, HeaderValue)],
) -> RequestBuilder {
    for (name, value) in headers {
        request = request.header(name.clone(), value.clone());
    }
    request
}

pub(crate) fn bearer_header(secret: &SecretString) -> Result<HeaderValue, SinkError> {
    let mut value =
        HeaderValue::from_str(&format!("Bearer {}", secret.expose())).map_err(|_| {
            SinkError::InvalidConfig(
                "bearer token contains characters invalid in HTTP headers".into(),
            )
        })?;
    value.set_sensitive(true);
    Ok(value)
}

pub(crate) fn delivery_header_value(value: &str, field: &str) -> Result<HeaderValue, SinkError> {
    HeaderValue::from_str(value).map_err(|_| {
        SinkError::InvalidDelivery(format!(
            "{field} contains characters invalid in HTTP headers"
        ))
    })
}

/// Extract secret-shaped string values from an outbound payload so they can be
/// scrubbed if a remote endpoint echoes the payload back in its response.
///
/// This is intentionally conservative and heuristic. It exists primarily for
/// 1triage-owned values such as `callback_token`; alert content remains the
/// responsibility of the upstream redactor.
pub(crate) fn sensitive_values_from_payload(payload: &serde_json::Value) -> Vec<String> {
    let mut output = Vec::new();
    collect_sensitive_payload_values(payload, None, &mut output);
    output.sort();
    output.dedup();
    output
}

fn collect_sensitive_payload_values(
    value: &serde_json::Value,
    key: Option<&str>,
    output: &mut Vec<String>,
) {
    if let (Some(key), serde_json::Value::String(text)) = (key, value) {
        // Bounded only to avoid pathological memory duplication; ordinary
        // callback tokens, bearer tokens, API keys, and signatures are far
        // below this limit.
        if is_secret_shaped_key(key) && text.len() <= 4096 {
            output.push(text.clone());
        }
    }
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                collect_sensitive_payload_values(item, None, output);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, item) in map {
                collect_sensitive_payload_values(item, Some(key), output);
            }
        }
        _ => {}
    }
}

fn is_secret_shaped_key(key: &str) -> bool {
    let normalized = key.to_ascii_lowercase().replace('-', "_");
    normalized.ends_with("_token")
        || normalized == "token"
        || normalized == "api_key"
        || normalized == "secret"
        || normalized == "password"
        || normalized == "private_key"
        || normalized == "signature"
        || normalized.ends_with("_secret")
}

/// Send one already-serialized JSON request and convert the HTTP result into
/// the crate's receipt/error model.
///
/// At most 4 KiB of the response body is retained. `sensitive_values` are
/// scrubbed from that snippet before it is placed in a receipt or error. The
/// scrub list should include bearer tokens, webhook keys, HMAC secrets,
/// signatures, and custom credential header values.
pub(crate) async fn send_json_once(
    request: RequestBuilder,
    sink_name: &str,
    context: &DeliveryContext,
    payload_bytes: usize,
    timeout: Duration,
    sensitive_values: &[&str],
) -> Result<Receipt, SinkError> {
    let mut response = request.send().await.map_err(|error| {
        if error.is_timeout() {
            SinkError::Timeout { timeout }
        } else {
            SinkError::Transport
        }
    })?;

    let status = response.status();
    let retry_after = parse_retry_after(response.headers());
    let body = read_bounded_response_body(&mut response).await;
    let snippet = body_snippet(&body, BODY_SNIPPET_CHARS, sensitive_values);

    if status.is_success() {
        return Ok(Receipt::accepted(
            sink_name,
            context,
            Some(status.as_u16()),
            Some(snippet),
            payload_bytes,
        ));
    }

    Err(SinkError::RemoteStatus {
        status: status.as_u16(),
        class: classify_status(status.as_u16()),
        body_snippet: Some(snippet),
        retry_after,
        payload_bytes,
    })
}

/// Classification shared by HTTP sinks. Only 2xx is acceptance; this function
/// is used solely after that check has failed.
pub(crate) fn classify_status(status: u16) -> ErrorClass {
    match status {
        429 => ErrorClass::RateLimited,
        408 | 425 | 500..=599 => ErrorClass::RetryableRemote,
        400..=499 => ErrorClass::PermanentRemote,
        // Redirects are not followed for webhook POSTs. Treat a terminal 3xx
        // as permanent because the endpoint configuration must be fixed.
        _ => ErrorClass::PermanentRemote,
    }
}

async fn read_bounded_response_body(response: &mut Response) -> Vec<u8> {
    let mut collected = Vec::new();
    while collected.len() < MAX_RESPONSE_BODY_BYTES {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = MAX_RESPONSE_BODY_BYTES - collected.len();
                let take = remaining.min(chunk.len());
                collected.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    break;
                }
            }
            // The response status has already been received and is the
            // acceptance signal. A truncated/failed body read must not turn a
            // definitive 2xx into a retryable transport error merely because
            // the diagnostic snippet is incomplete.
            Ok(None) | Err(_) => break,
        }
    }
    collected
}

fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    let value = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?;
    let value = value.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let date = DateTime::parse_from_rfc2822(value).ok()?;
    let delta = date.with_timezone(&Utc) - Utc::now();
    delta.to_std().ok()
}

fn body_snippet(body: &[u8], max_chars: usize, sensitive_values: &[&str]) -> String {
    let mut text = String::from_utf8_lossy(body).into_owned();
    let mut sensitive = sensitive_values
        .iter()
        .copied()
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    // Redact longer values first so a complete `sha256=<hex>` signature is
    // removed before its hex substring is considered.
    sensitive.sort_by_key(|value| std::cmp::Reverse(value.len()));
    sensitive.dedup();
    for value in sensitive {
        text = text.replace(value, "[redacted]");
    }
    text.chars()
        .filter(|character| !character.is_control() || matches!(character, '\n' | '\r' | '\t'))
        .take(max_chars)
        .collect()
}
