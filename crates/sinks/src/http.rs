use crate::types::{DeliveryContext, ErrorClass, Receipt, SinkError};
use chrono::{DateTime, Utc};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{redirect::Policy, Client, RequestBuilder};
use std::collections::BTreeMap;
use std::time::Duration;
use url::Url;

pub(crate) const BODY_SNIPPET_CHARS: usize = 512;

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

pub(crate) fn parse_custom_headers(
    headers: &BTreeMap<String, String>,
) -> Result<Vec<(HeaderName, HeaderValue)>, SinkError> {
    let mut parsed = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
            SinkError::InvalidConfig(format!("invalid custom header name `{name}`"))
        })?;
        let value = HeaderValue::from_str(value).map_err(|_| {
            SinkError::InvalidConfig(format!("invalid custom header value for `{name}`"))
        })?;
        parsed.push((name, value));
    }
    Ok(parsed)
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

pub(crate) fn bearer_header(secret: &crate::types::SecretString) -> Result<HeaderValue, SinkError> {
    HeaderValue::from_str(&format!("Bearer {}", secret.expose())).map_err(|_| {
        SinkError::InvalidConfig("bearer token contains characters invalid in HTTP headers".into())
    })
}

pub(crate) async fn send_json_once(
    request: RequestBuilder,
    sink_name: &str,
    context: &DeliveryContext,
    payload_bytes: usize,
    timeout: Duration,
) -> Result<Receipt, SinkError> {
    let response = request.send().await.map_err(|error| {
        if error.is_timeout() {
            SinkError::Timeout { timeout }
        } else {
            SinkError::Transport
        }
    })?;

    let status = response.status();
    let retry_after = parse_retry_after(response.headers());
    let body = response.bytes().await.map_err(|error| {
        if error.is_timeout() {
            SinkError::Timeout { timeout }
        } else {
            SinkError::Transport
        }
    })?;
    let snippet = body_snippet(&body, BODY_SNIPPET_CHARS);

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
        408 | 409 | 425 | 500..=599 => ErrorClass::RetryableRemote,
        400..=499 => ErrorClass::PermanentRemote,
        // Redirects are not followed for webhook POSTs. Treat a terminal 3xx
        // as permanent because the endpoint configuration must be fixed.
        _ => ErrorClass::PermanentRemote,
    }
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

fn body_snippet(body: &[u8], max_chars: usize) -> String {
    let text = String::from_utf8_lossy(body);
    text.chars()
        .filter(|character| !character.is_control() || matches!(character, '\n' | '\r' | '\t'))
        .take(max_chars)
        .collect()
}
