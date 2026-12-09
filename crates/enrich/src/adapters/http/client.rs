use crate::facts::truncate_chars;
use crate::{EnrichError, Result};
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, USER_AGENT};
use serde::de::DeserializeOwned;

const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Small shared JSON HTTP helper used by first-party adapters.
#[derive(Debug, Clone)]
pub(crate) struct HttpJsonClient {
    client: reqwest::Client,
}

impl HttpJsonClient {
    pub(crate) fn new() -> Self {
        let client = reqwest::Client::builder()
            .user_agent(concat!("1triage-enrich/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { client }
    }

    pub(crate) async fn get_json<T>(&self, url: &str, headers: HeaderMap) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let response = self.client.get(url).headers(headers).send().await?;
        decode_response(response).await
    }

    pub(crate) async fn post_json<T>(
        &self,
        url: &str,
        headers: HeaderMap,
        body: &serde_json::Value,
    ) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let response = self
            .client
            .post(url)
            .headers(headers)
            .json(body)
            .send()
            .await?;
        decode_response(response).await
    }
}

impl Default for HttpJsonClient {
    fn default() -> Self {
        Self::new()
    }
}

async fn decode_response<T>(response: reqwest::Response) -> Result<T>
where
    T: DeserializeOwned,
{
    let status = response.status();
    let bytes = response.bytes().await?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(EnrichError::invalid_response(format!(
            "response body exceeds {} bytes",
            MAX_RESPONSE_BYTES
        )));
    }
    if !status.is_success() {
        let body = truncate_chars(&String::from_utf8_lossy(&bytes), 512);
        return Err(EnrichError::HttpStatus {
            status: status.as_u16(),
            body,
        });
    }
    serde_json::from_slice(&bytes).map_err(EnrichError::from)
}

pub(crate) fn json_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    headers.insert(
        USER_AGENT,
        HeaderValue::from_static(concat!("1triage-enrich/", env!("CARGO_PKG_VERSION"))),
    );
    headers
}

/// Replace `{value}` and `{{value}}` with a percent-encoded entity value.
pub(crate) fn interpolate_encoded(template: &str, value: &str) -> String {
    let encoded: String = url::form_urlencoded::byte_serialize(value.as_bytes()).collect();
    template
        .replace("{{value}}", &encoded)
        .replace("{value}", &encoded)
}

/// Replace `{{value}}` literally. This is intentionally the documented custom
/// template behavior; it is not a full expression language.
pub(crate) fn interpolate_literal(template: &str, value: &str) -> String {
    template.replace("{{value}}", value)
}
