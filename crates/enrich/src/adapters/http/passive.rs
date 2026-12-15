use super::client::{interpolate_encoded, json_headers, HttpJsonClient};
use crate::{EnrichError, Enricher, EnrichmentTier, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::header::{HeaderMap, HeaderValue};
use serde::Deserialize;
use serde_json::{json, Value};
use triage_core::{Entity, EntityType, Fact};

/// Fixed-destination passive intelligence providers.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PassiveSource {
    /// abuse.ch IOC observations.
    Threatfox,
    /// abuse.ch malware delivery URLs.
    Urlhaus,
    /// abuse.ch malware hash intelligence.
    Malwarebazaar,
    /// Registration events from selected registry RDAP servers.
    Rdap,
    /// Shodan's indexed InternetDB observations.
    Shodan,
    /// IPinfo country and ASN classification.
    Ipinfo,
    /// AlienVault OTX pulse metadata.
    Otx,
    /// CIRCL's known-file hash database.
    Hashlookup,
}

impl PassiveSource {
    fn name(self) -> &'static str {
        match self {
            Self::Threatfox => "threatfox",
            Self::Urlhaus => "urlhaus",
            Self::Malwarebazaar => "malwarebazaar",
            Self::Rdap => "rdap",
            Self::Shodan => "shodan",
            Self::Ipinfo => "ipinfo",
            Self::Otx => "otx",
            Self::Hashlookup => "hashlookup",
        }
    }

    fn auth(self) -> Option<&'static str> {
        match self {
            Self::Threatfox | Self::Urlhaus | Self::Malwarebazaar => Some("auth-key"),
            Self::Ipinfo => Some("authorization"),
            Self::Otx => Some("x-otx-api-key"),
            _ => None,
        }
    }
}

/// Compact metadata-only lookup. No adapter fetches or scans an observed URL.
pub struct PassiveEnricher {
    source: PassiveSource,
    headers: HeaderMap,
    http: HttpJsonClient,
    #[cfg(test)]
    endpoint: Option<String>,
}

impl PassiveEnricher {
    /// Configure one provider with its optional credential.
    pub fn new(source: PassiveSource, key: Option<&str>) -> Result<Self> {
        let mut headers = json_headers();
        if let Some(header) = source.auth() {
            let key = key
                .filter(|key| !key.trim().is_empty())
                .ok_or_else(|| EnrichError::config("missing enrichment credential"))?;
            let value = if source == PassiveSource::Ipinfo {
                format!("Bearer {key}")
            } else {
                key.to_owned()
            };
            let mut value = HeaderValue::from_str(&value)
                .map_err(|_| EnrichError::config("invalid enrichment credential"))?;
            value.set_sensitive(true);
            headers.insert(header, value);
        }
        Ok(Self {
            source,
            headers,
            http: HttpJsonClient::new(),
            #[cfg(test)]
            endpoint: None,
        })
    }

    fn url(&self, url: &str) -> String {
        #[cfg(test)]
        if let Some(endpoint) = &self.endpoint {
            let parsed = url::Url::parse(url).expect("fixed adapter URL");
            return format!("{endpoint}{}", &parsed[url::Position::BeforePath..]);
        }
        url.to_owned()
    }

    async fn get<T: serde::de::DeserializeOwned>(
        &self,
        template: &str,
        value: &str,
    ) -> Result<Option<T>> {
        let url = interpolate_encoded(template, value);
        match self
            .http
            .get_json(&self.url(&url), self.headers.clone())
            .await
        {
            Ok(response) => Ok(Some(response)),
            Err(EnrichError::HttpStatus { status: 404 }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn evidence(&self, entity: &Entity) -> Result<Vec<(&'static str, Value)>> {
        let value = entity.value.trim();
        match self.source {
            PassiveSource::Threatfox => {
                let (query, field) = if entity.kind == EntityType::Hash {
                    ("search_hash", "hash")
                } else {
                    ("search_ioc", "search_term")
                };
                let mut body = json!({"query": query, "exact_match": true});
                body[field] = json!(value);
                let lookup: AbuseReply<Vec<ThreatFoxHit>> = self
                    .http
                    .post_json(
                        &self.url("https://threatfox-api.abuse.ch/api/v1/"),
                        self.headers.clone(),
                        &body,
                    )
                    .await?;
                let hits = lookup.data(&["no_result", "no_results"])?;
                Ok(hits
                    .map(|hits| {
                        let confidence = hits.iter().filter_map(|hit| hit.confidence_level).max();
                        let mut fields = vec![("ioc_count", json!(hits.len()))];
                        if let Some(confidence) = confidence {
                            fields.push(("ioc_confidence", json!(confidence)));
                        }
                        fields
                    })
                    .unwrap_or_default())
            }
            PassiveSource::Urlhaus => {
                let (path, field) = if entity.kind == EntityType::Domain {
                    ("host", "host")
                } else {
                    ("url", "url")
                };
                let url = self.url(&format!("https://urlhaus-api.abuse.ch/v1/{path}/"));
                let reply: UrlhausReply = self
                    .http
                    .post_form(&url, self.headers.clone(), &[(field, value)])
                    .await?;
                if !has_result(&reply.query_status, &["no_results", "no_result"])? {
                    return Ok(Vec::new());
                }
                let mut fields = vec![("listed", json!(true))];
                if let Some(count) = reply.url_count {
                    fields.push(("url_count", json!(count)));
                }
                if let Some(status) = reply
                    .url_status
                    .filter(|status| matches!(status.as_str(), "online" | "offline"))
                {
                    fields.push(("url_status", json!(status)));
                }
                Ok(fields)
            }
            PassiveSource::Malwarebazaar => {
                let reply: AbuseReply<Vec<MalwareBazaarHit>> = self
                    .http
                    .post_form(
                        &self.url("https://mb-api.abuse.ch/api/v1/"),
                        self.headers.clone(),
                        &[("query", "get_info"), ("hash", value)],
                    )
                    .await?;
                let hits = reply.data(&["hash_not_found"])?;
                Ok(hits
                    .filter(|hits| hits.iter().any(|hit| hit.matches(value)))
                    .map(|_| vec![("known_malware", json!(true))])
                    .unwrap_or_default())
            }
            PassiveSource::Rdap => {
                let Some((endpoint, domain)) = rdap_request(value) else {
                    return Ok(Vec::new());
                };
                let registered = self
                    .get::<RdapReply>(endpoint, domain)
                    .await?
                    .into_iter()
                    .flat_map(|reply| reply.events)
                    .filter(|event| event.event_action == "registration")
                    .map(|event| event.event_date)
                    .min();
                Ok(registered
                    .filter(|date| *date <= Utc::now())
                    .map(|date| {
                        vec![
                            ("registered_at", json!(date)),
                            ("domain_age_days", json!((Utc::now() - date).num_days())),
                        ]
                    })
                    .unwrap_or_default())
            }
            PassiveSource::Shodan => Ok(self
                .get::<InternetDb>("https://internetdb.shodan.io/{value}", value)
                .await?
                .map(|hit| {
                    vec![
                        ("internet_exposed", json!(!hit.ports.is_empty())),
                        ("open_ports", json!(hit.ports)),
                    ]
                })
                .unwrap_or_default()),
            PassiveSource::Ipinfo => Ok(self
                .get::<Ipinfo>("https://api.ipinfo.io/lite/{value}", value)
                .await?
                .map(|hit| {
                    let mut fields = Vec::new();
                    if let Some(country) = hit.country_code.filter(|code| {
                        code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase())
                    }) {
                        fields.push(("country_code", json!(country)));
                    }
                    if let Some(asn) = hit
                        .asn
                        .and_then(|asn| asn.strip_prefix("AS")?.parse::<u32>().ok())
                    {
                        fields.push(("asn", json!(asn)));
                    }
                    if let Some(kind) = hit.as_type.filter(|kind| {
                        matches!(
                            kind.as_str(),
                            "isp" | "hosting" | "business" | "education" | "government"
                        )
                    }) {
                        fields.push(("asn_type", json!(kind)));
                    }
                    fields
                })
                .unwrap_or_default()),
            PassiveSource::Otx => {
                let section = match entity.kind {
                    EntityType::Ip if value.contains(':') => "IPv6",
                    EntityType::Ip => "IPv4",
                    EntityType::Domain => "domain",
                    _ => "file",
                };
                let template = format!(
                    "https://otx.alienvault.com/api/v1/indicators/{section}/{{value}}/general"
                );
                Ok(self
                    .get::<OtxReply>(&template, value)
                    .await?
                    .map(|hit| vec![("pulse_count", json!(hit.pulse_info.count))])
                    .unwrap_or_default())
            }
            PassiveSource::Hashlookup => {
                let template = match value.len() {
                    32 => "https://hashlookup.circl.lu/lookup/md5/{value}",
                    40 => "https://hashlookup.circl.lu/lookup/sha1/{value}",
                    64 => "https://hashlookup.circl.lu/lookup/sha256/{value}",
                    _ => return Ok(Vec::new()),
                };
                let hit = self.get::<CirclReply>(template, value).await?;
                Ok(hit
                    .filter(|hit| hit.known_reference(value))
                    .map(|_| vec![("known_good", json!(true))])
                    .unwrap_or_default())
            }
        }
    }
}

#[async_trait]
impl Enricher for PassiveEnricher {
    fn name(&self) -> &str {
        self.source.name()
    }
    fn tier(&self) -> EnrichmentTier {
        EnrichmentTier::Tier1
    }
    fn supports(&self, kind: EntityType) -> bool {
        match self.source {
            PassiveSource::Threatfox => matches!(
                kind,
                EntityType::Ip | EntityType::Domain | EntityType::Url | EntityType::Hash
            ),
            PassiveSource::Urlhaus => matches!(kind, EntityType::Domain | EntityType::Url),
            PassiveSource::Malwarebazaar | PassiveSource::Hashlookup => kind == EntityType::Hash,
            PassiveSource::Rdap => kind == EntityType::Domain,
            PassiveSource::Shodan | PassiveSource::Ipinfo => kind == EntityType::Ip,
            PassiveSource::Otx => {
                matches!(kind, EntityType::Ip | EntityType::Domain | EntityType::Hash)
            }
        }
    }
    async fn enrich(&self, entity: &Entity) -> Result<Vec<Fact>> {
        if !self.supports(entity.kind) {
            return Ok(Vec::new());
        }
        Ok(self
            .evidence(entity)
            .await?
            .into_iter()
            .map(|(key, value)| Fact::new(self.name(), &entity.value, key, value))
            .collect())
    }
}

fn rdap_request(domain: &str) -> Option<(&'static str, &str)> {
    let domain = domain.trim_end_matches('.');
    let (labels, tld) = domain.rsplit_once('.')?;
    let label = labels.rsplit('.').next()?;
    if label.is_empty() {
        return None;
    }
    let registered = &domain[labels.len() - label.len()..];
    match tld {
        "com" => Some((
            "https://rdap.verisign.com/com/v1/domain/{value}",
            registered,
        )),
        "net" => Some((
            "https://rdap.verisign.com/net/v1/domain/{value}",
            registered,
        )),
        "org" => Some((
            "https://rdap.publicinterestregistry.org/rdap/domain/{value}",
            registered,
        )),
        _ => None,
    }
}

fn has_result(status: &str, empty_statuses: &[&str]) -> Result<bool> {
    if status == "ok" {
        Ok(true)
    } else if empty_statuses.contains(&status) {
        Ok(false)
    } else {
        Err(EnrichError::invalid_response("abuse.ch lookup failed"))
    }
}

#[derive(Deserialize)]
struct AbuseReply<T> {
    query_status: String,
    data: Option<T>,
}

impl<T> AbuseReply<T> {
    fn data(self, empty_statuses: &[&str]) -> Result<Option<T>> {
        if !has_result(&self.query_status, empty_statuses)? {
            return Ok(None);
        }
        self.data
            .map(Some)
            .ok_or_else(|| EnrichError::invalid_response("missing lookup data"))
    }
}

#[derive(Deserialize)]
struct ThreatFoxHit {
    confidence_level: Option<u8>,
}

#[derive(Deserialize)]
struct MalwareBazaarHit {
    md5_hash: Option<String>,
    sha1_hash: Option<String>,
    sha256_hash: Option<String>,
}

impl MalwareBazaarHit {
    fn matches(&self, hash: &str) -> bool {
        [&self.md5_hash, &self.sha1_hash, &self.sha256_hash]
            .into_iter()
            .flatten()
            .any(|value| value.eq_ignore_ascii_case(hash))
    }
}

#[derive(Deserialize)]
struct UrlhausReply {
    query_status: String,
    url_count: Option<u64>,
    url_status: Option<String>,
}

#[derive(Deserialize)]
struct RdapReply {
    #[serde(default)]
    events: Vec<RdapEvent>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RdapEvent {
    event_action: String,
    event_date: DateTime<Utc>,
}

#[derive(Deserialize)]
struct InternetDb {
    ports: Vec<u16>,
}

#[derive(Deserialize)]
struct Ipinfo {
    country_code: Option<String>,
    asn: Option<String>,
    as_type: Option<String>,
}

#[derive(Deserialize)]
struct OtxReply {
    pulse_info: PulseInfo,
}

#[derive(Deserialize)]
struct PulseInfo {
    count: u64,
}

#[derive(Deserialize)]
struct CirclReply {
    #[serde(rename = "MD5")]
    md5: Option<String>,
    #[serde(rename = "SHA-1")]
    sha1: Option<String>,
    #[serde(rename = "SHA-256")]
    sha256: Option<String>,
    source: Option<String>,
}

impl CirclReply {
    fn known_reference(&self, hash: &str) -> bool {
        self.source
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("NSRL") || s.starts_with("RDS_"))
            && [&self.md5, &self.sha1, &self.sha256]
                .into_iter()
                .flatten()
                .any(|value| value.eq_ignore_ascii_case(hash))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::extract::Request;
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex};

    struct Example {
        source: PassiveSource,
        kind: EntityType,
        input: &'static str,
        path: &'static str,
        body: &'static str,
        payload: Value,
        expected: (&'static str, Value),
    }

    #[tokio::test]
    async fn passive_sources_use_expected_requests_and_typed_facts() {
        let hash = "0123456789abcdef0123456789abcdef";
        let cases = [
            Example {
                source: PassiveSource::Threatfox,
                kind: EntityType::Domain,
                input: "example.com",
                path: "/api/v1/",
                body: "search_ioc",
                payload: json!({"query_status":"ok","data":[{"confidence_level":85,"comment":"canary"}]}),
                expected: ("ioc_confidence", json!(85)),
            },
            Example {
                source: PassiveSource::Urlhaus,
                kind: EntityType::Url,
                input: "https://example.com/blog",
                path: "/v1/url/",
                body: "url=https%3A%2F%2Fexample.com%2Fblog",
                payload: json!({"query_status":"ok","url_status":"online"}),
                expected: ("listed", json!(true)),
            },
            Example {
                source: PassiveSource::Malwarebazaar,
                kind: EntityType::Hash,
                input: hash,
                path: "/api/v1/",
                body: "query=get_info",
                payload: json!({"query_status":"ok","data":[{"md5_hash":hash}]}),
                expected: ("known_malware", json!(true)),
            },
            Example {
                source: PassiveSource::Rdap,
                kind: EntityType::Domain,
                input: "mail.example.com",
                path: "/com/v1/domain/example.com",
                body: "",
                payload: json!({"events":[{"eventAction":"registration","eventDate":"2020-01-01T00:00:00Z"}]}),
                expected: ("registered_at", json!("2020-01-01T00:00:00Z")),
            },
            Example {
                source: PassiveSource::Shodan,
                kind: EntityType::Ip,
                input: "8.8.8.8",
                path: "/8.8.8.8",
                body: "",
                payload: json!({"ports":[443]}),
                expected: ("internet_exposed", json!(true)),
            },
            Example {
                source: PassiveSource::Ipinfo,
                kind: EntityType::Ip,
                input: "8.8.8.8",
                path: "/lite/8.8.8.8",
                body: "",
                payload: json!({"country_code":"US","asn":"AS15169","as_type":"hosting"}),
                expected: ("asn_type", json!("hosting")),
            },
            Example {
                source: PassiveSource::Otx,
                kind: EntityType::Domain,
                input: "example.com",
                path: "/api/v1/indicators/domain/example.com/general",
                body: "",
                payload: json!({"pulse_info":{"count":3}}),
                expected: ("pulse_count", json!(3)),
            },
            Example {
                source: PassiveSource::Hashlookup,
                kind: EntityType::Hash,
                input: hash,
                path: "/lookup/md5/0123456789abcdef0123456789abcdef",
                body: "",
                payload: json!({"MD5":hash,"source":"RDS_2024.06.1"}),
                expected: ("known_good", json!(true)),
            },
        ];
        for case in cases {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let hits = seen.clone();
            let app = Router::new().fallback(move |request: Request| {
                let hits = hits.clone();
                let payload = case.payload.clone();
                async move {
                    let (parts, body) = request.into_parts();
                    let body = to_bytes(body, 4096).await.unwrap();
                    hits.lock().unwrap().push((parts, body));
                    Json(payload)
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let mut adapter = PassiveEnricher::new(case.source, Some("test-credential")).unwrap();
            adapter.endpoint = Some(format!("http://{addr}"));
            let facts = adapter
                .enrich(&Entity::new(case.kind, case.input))
                .await
                .unwrap();
            assert!(
                facts
                    .iter()
                    .any(|fact| fact.key == case.expected.0 && fact.value == case.expected.1),
                "{facts:?}"
            );
            assert!(!format!("{facts:?}").contains("canary"));
            let seen = seen.lock().unwrap();
            let [(parts, body)] = seen.as_slice() else {
                panic!("expected one mock request");
            };
            assert_eq!(parts.uri.to_string(), case.path);
            assert_eq!(
                parts.method.as_str(),
                if case.body.is_empty() { "GET" } else { "POST" }
            );
            assert!(std::str::from_utf8(body).unwrap().contains(case.body));
            if let Some(header) = case.source.auth() {
                let expected = if header == "authorization" {
                    "Bearer test-credential"
                } else {
                    "test-credential"
                };
                assert_eq!(parts.headers[header], expected);
            }
            server.abort();
        }
    }
}
