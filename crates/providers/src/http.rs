//! Shared HTTP plumbing for remote adapters.
//!
//! One [`reqwest::Client`] per provider instance, a single configured timeout
//! per call, and error mapping that never includes credentials. There are no
//! retries here by design: retry policy belongs to routing and outbox layers.

use crate::error::{body_excerpt, ProviderError};
use std::time::Duration;

/// Build a client with the adapter's configured timeout.
pub fn build_client(timeout: Duration) -> Result<reqwest::Client, ProviderError> {
    reqwest::Client::builder()
        .timeout(timeout)
        .build()
        .map_err(|err| ProviderError::Configuration(format!("failed to build http client: {err}")))
}

/// Join a base URL and an absolute path without double slashes.
///
/// The path always replaces any path component of the base: provider config
/// documents endpoints as resource roots, and trailing path segments in the
/// base are almost always a configuration mistake we should not silently
/// concatenate. A trailing slash on the base is tolerated.
pub fn join_url(base: &str, path: &str) -> String {
    format!("{}{}", base.trim_end_matches('/'), path)
}

/// Strip userinfo and query/fragment from a URL for safe error reporting.
///
/// Endpoints in config should never carry embedded credentials, but defense
/// in depth is cheap: if they do, the credential must not appear in logs.
pub fn sanitize_url(url: &str) -> String {
    let mut output = String::with_capacity(url.len());
    let mut rest = url;
    if let Some(scheme_end) = rest.find("://") {
        output.push_str(&rest[..scheme_end + 3]);
        rest = &rest[scheme_end + 3..];
    }
    // Cut query/fragment first.
    let end = rest
        .find(['?', '#'])
        .map(|idx| &rest[..idx])
        .unwrap_or(rest);
    // Strip userinfo if present in the authority component.
    let authority_end = end.find('/').unwrap_or(end.len());
    let authority = &end[..authority_end];
    if let Some(at) = authority.rfind('@') {
        output.push_str("[redacted]@");
        output.push_str(&authority[at + 1..]);
        output.push_str(&end[authority_end..]);
    } else {
        output.push_str(end);
    }
    if output.is_empty() {
        url.chars().take(64).collect()
    } else {
        output
    }
}

/// Map a reqwest error into a provider error, classifying timeouts.
pub fn map_reqwest_error(err: &reqwest::Error, endpoint: &str, timeout: Duration) -> ProviderError {
    let safe_endpoint = sanitize_url(endpoint);
    if err.is_timeout() {
        return ProviderError::Timeout {
            endpoint: safe_endpoint,
            timeout_ms: timeout.as_millis() as u64,
        };
    }
    // reqwest error strings never contain request headers, but they can
    // contain the URL. The URL is already user-supplied config; scrub any
    // embedded userinfo defensively.
    let message = sanitize_url(&err.to_string());
    ProviderError::Transport {
        endpoint: safe_endpoint,
        message,
    }
}

/// Read a non-success response into an [`ProviderError::HttpStatus`].
pub async fn http_status_error(response: reqwest::Response, endpoint: &str) -> ProviderError {
    let status = response.status().as_u16();
    let body = response.text().await.unwrap_or_default();
    ProviderError::HttpStatus {
        endpoint: sanitize_url(endpoint),
        status,
        body_excerpt: body_excerpt(&body, 512),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_url_trims_trailing_slash() {
        assert_eq!(
            join_url("https://openrouter.ai/", "/api/alpha/decisions"),
            "https://openrouter.ai/api/alpha/decisions"
        );
        assert_eq!(
            join_url("https://openrouter.ai", "/api/alpha/decisions"),
            "https://openrouter.ai/api/alpha/decisions"
        );
    }

    #[test]
    fn sanitize_url_strips_userinfo_and_query() {
        assert_eq!(
            sanitize_url("https://user:pass@example.com/path?api-key=xyz"),
            "https://[redacted]@example.com/path"
        );
        assert_eq!(
            sanitize_url("https://example.com/path"),
            "https://example.com/path"
        );
    }
}
