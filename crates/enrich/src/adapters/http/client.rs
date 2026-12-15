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
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("static enrichment HTTP client configuration");
        Self { client }
    }

    pub(crate) async fn get_json<T>(&self, url: &str, headers: HeaderMap) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let response = self
            .client
            .get(url)
            .headers(headers)
            .send()
            .await
            .map_err(redact)?;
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
            .await
            .map_err(redact)?;
        decode_response(response).await
    }

    pub(crate) async fn post_form<T>(
        &self,
        url: &str,
        headers: HeaderMap,
        form: &[(&str, &str)],
    ) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let response = self
            .client
            .post(url)
            .headers(headers)
            .form(form)
            .send()
            .await
            .map_err(redact)?;
        decode_response(response).await
    }
}

impl Default for HttpJsonClient {
    fn default() -> Self {
        Self::new()
    }
}

fn redact(error: reqwest::Error) -> EnrichError {
    EnrichError::Http(error.without_url())
}

async fn decode_response<T>(mut response: reqwest::Response) -> Result<T>
where
    T: DeserializeOwned,
{
    let status = response.status();
    if !status.is_success() {
        return Err(EnrichError::HttpStatus {
            status: status.as_u16(),
        });
    }
    if response
        .content_length()
        .is_some_and(|size| size > MAX_RESPONSE_BYTES as u64)
    {
        return Err(EnrichError::invalid_response("response exceeds size limit"));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(redact)? {
        if chunk.len() > MAX_RESPONSE_BYTES - bytes.len() {
            return Err(EnrichError::invalid_response("response exceeds size limit"));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| EnrichError::invalid_response("unexpected JSON response"))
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
