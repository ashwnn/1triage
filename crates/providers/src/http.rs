//! Shared HTTP plumbing for remote adapters.
//!
//! One [`reqwest::Client`] per provider instance, a single configured timeout
//! per call, and error mapping that never includes credentials. There are no
//! retries here by design: retry policy belongs to routing and outbox layers.

use crate::error::{body_excerpt, ProviderError};
use crate::secret::SecretString;
use std::time::Duration;

/// Build a client with the adapter's configured timeout.
pub fn build_client(timeout: Duration) -> Result<reqwest::Client, ProviderError> {
    reqwest::Client::builder()
        .timeout(timeout)
        .build()
        .map_err(|err| ProviderError::Configuration(format!("failed to build http client: {err}")))
}

/// Authentication applied to one outbound request.
#[derive(Debug, Clone, Copy)]
pub enum Auth<'a> {
    /// No authentication.
    None,
    /// `Authorization: Bearer <token>`.
    Bearer(&'a SecretString),
    /// Single custom header, for example `api-key`.
    Header(&'a str, &'a SecretString),
}

/// Post a JSON body with auth and return the parsed JSON response, mapping
/// every failure mode onto the provider error taxonomy. This is the single
/// HTTP flow all remote adapters share; per-adapter differences are confined
/// to URL construction, auth selection, and envelope parsing.
///
/// Emits one debug-level trace per call with sanitized endpoint, status, and
/// latency. Request and response bodies are never logged: they can contain
/// alert data and, in error paths, echoed credential material.
pub async fn post_json(
    client: &reqwest::Client,
    url: &str,
    auth: Auth<'_>,
    extra_headers: &[(String, String)],
    body: &serde_json::Value,
    timeout: Duration,
) -> Result<serde_json::Value, ProviderError> {
    let started = std::time::Instant::now();
    let mut builder = client.post(url);
    match auth {
        Auth::None => {}
        Auth::Bearer(token) => {
            builder = builder.bearer_auth(token.expose());
        }
        Auth::Header(name, value) => {
            builder = builder.header(name, value.expose());
        }
    }
    for (name, value) in extra_headers {
        builder = builder.header(name, value);
    }

    let response = builder
        .json(body)
        .send()
        .await
        .map_err(|err| map_reqwest_error(&err, url, timeout))?;

    let status = response.status();
    tracing::debug!(
        endpoint = %sanitize_url(url),
        status = status.as_u16(),
        latency_ms = started.elapsed().as_millis() as u64,
        "decision provider http response"
    );

    if !status.is_success() {
        return Err(http_status_error(response, url).await);
    }

    response.json().await.map_err(|err| ProviderError::Schema {
        endpoint: sanitize_url(url),
        message: format!("response is not valid json: {err}"),
    })
}

/// Join a base URL and a path without double slashes.
///
/// The path is concatenated onto the base so gateway deployments can use a
/// base with a path prefix (for example `https://proxy.example/llm`). A
/// trailing slash on the base is tolerated.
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

/// Scrub userinfo, query strings, and fragments from URL-like tokens in text.
///
/// reqwest error messages embed the request URL inside a sentence, so simple
/// URL sanitizing does not apply; this scans for `scheme://` markers and
/// redacts any userinfo in the authority that follows.
pub fn scrub_urls_in_text(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(scheme_pos) = rest.find("://") {
        // Emit everything up to the end of `scheme://`.
        let after_scheme = scheme_pos + 3;
        output.push_str(&rest[..after_scheme]);
        rest = &rest[after_scheme..];
        let mut token_len = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let token = &rest[..token_len];
        if let Some(marker) = token.find("://") {
            let start = token[..marker]
                .char_indices()
                .rev()
                .find(|(_, c)| !c.is_ascii_alphanumeric() && !matches!(*c, '+' | '-' | '.'))
                .map_or(0, |(i, c)| i + c.len_utf8());
            if start < marker && !token[..start].contains(['?', '#']) {
                token_len = start;
            }
        }
        let token = &rest[..token_len];
        let clean = token.split(['?', '#']).next().unwrap_or_default();
        let authority_len = clean.find('/').unwrap_or(clean.len());
        let authority = &clean[..authority_len];
        if let Some(at) = authority.rfind('@') {
            output.push_str("[redacted]@");
            output.push_str(&authority[at + 1..]);
        } else {
            output.push_str(authority);
        }
        output.push_str(&clean[authority_len..]);
        rest = &rest[token_len..];
    }
    output.push_str(rest);
    output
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
    // reqwest error strings never contain request headers, but they embed
    // the request URL; scrub any embedded userinfo defensively.
    let message = scrub_urls_in_text(&err.to_string());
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

    #[test]
    fn scrub_urls_in_text_redacts_inside_sentences() {
        let text =
            "error sending request for url (https://user:pass@example.com/x): connection refused";
        let scrubbed = scrub_urls_in_text(text);
        assert!(!scrubbed.contains("user:pass"), "got: {scrubbed}");
        assert!(scrubbed.contains("example.com"), "got: {scrubbed}");
        assert!(scrubbed.contains("connection refused"));
        // Text without URLs passes through unchanged.
        assert_eq!(scrub_urls_in_text("plain error"), "plain error");
    }

    #[test]
    fn scrub_urls_removes_query_and_fragment_from_each_url() {
        let text = "failed (https://user:pass@example.com/x?api-key=secret#frag), then https://[::1]:8000?token=other: connection refused";
        let scrubbed = scrub_urls_in_text(text);
        for secret in ["user:pass", "api-key", "secret", "frag", "token", "other"] {
            assert!(!scrubbed.contains(secret), "{scrubbed}");
        }
        assert!(scrubbed.contains("https://[redacted]@example.com/x"));
        assert!(scrubbed.contains("https://[::1]:8000"));
        assert!(scrubbed.contains("connection refused"));
        let scrubbed = scrub_urls_in_text("failed https://example.com?api-key=abc)secret: error");
        assert!(!scrubbed.contains("secret"), "{scrubbed}");
        let scrubbed = scrub_urls_in_text("https://first/path,https://user:secret@second/path");
        assert!(!scrubbed.contains("user:secret"), "{scrubbed}");
        assert!(scrubbed.contains("https://[redacted]@second/path"));
        let scrubbed = scrub_urls_in_text("https://first?token=secret)leakhttps://second/path");
        assert!(!scrubbed.contains("secret"), "{scrubbed}");
        assert!(!scrubbed.contains("leak"), "{scrubbed}");
    }
}
