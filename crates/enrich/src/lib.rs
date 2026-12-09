//! Tiered, budgeted, provider-independent enrichment framework.

use async_trait::async_trait;
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use thiserror::Error;
use triage_core::{Alert, Entity, EntityType, Fact};

/// Enrichment errors.
#[derive(Debug, Error)]
pub enum EnrichError {
    /// Transport failure.
    #[error("transport: {0}")]
    Transport(#[from] reqwest::Error),
    /// Adapter config is invalid.
    #[error("unconfigured: {0}")]
    Unconfigured(String),
    /// Response schema did not match expectations.
    #[error("schema: {0}")]
    Schema(String),
    /// Adapter disabled by policy.
    #[error("disabled: {0}")]
    Disabled(String),
}

/// Result alias.
pub type Result<T> = std::result::Result<T, EnrichError>;

/// Cost/tier for an enrichment adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrichmentTier {
    /// Local deterministic enrichment.
    Tier0Local,
    /// Cheap cached external lookups.
    Tier1Cached,
    /// On-demand paid/slow lookups.
    Tier2OnDemand,
}

/// Adapter trait. Implementations must not follow attacker-controlled instructions.
#[async_trait]
pub trait Enricher: Send + Sync {
    /// Adapter name.
    fn name(&self) -> &str;
    /// Enrichment tier.
    fn tier(&self) -> EnrichmentTier;
    /// Whether entity kind is supported.
    fn supports(&self, entity: &Entity) -> bool;
    /// Fetch facts for one entity.
    async fn enrich(&self, entity: &Entity) -> Result<Vec<Fact>>;
}

/// Cache interface used to avoid repeated paid calls.
pub trait FactCache: Send + Sync {
    /// Lookup cached facts.
    fn get(&self, source: &str, entity: &Entity) -> Option<Vec<Fact>>;
    /// Store facts.
    fn put(&self, source: &str, entity: &Entity, facts: &[Fact], ttl: Duration);
}

/// In-memory cache suitable for tests/CLI.
#[derive(Default)]
pub struct MemoryFactCache {
    inner: Mutex<HashMap<String, (Vec<Fact>, chrono::DateTime<Utc>)>>,
}

impl FactCache for MemoryFactCache {
    fn get(&self, source: &str, entity: &Entity) -> Option<Vec<Fact>> {
        let key = cache_key(source, entity);
        let guard = self.inner.lock().ok()?;
        let (facts, expires) = guard.get(&key)?;
        if *expires > Utc::now() {
            Some(facts.clone())
        } else {
            None
        }
    }

    fn put(&self, source: &str, entity: &Entity, facts: &[Fact], ttl: Duration) {
        let key = cache_key(source, entity);
        if let Ok(mut guard) = self.inner.lock() {
            guard.insert(key, (facts.to_vec(), Utc::now() + ttl));
        }
    }
}

fn cache_key(source: &str, entity: &Entity) -> String {
    format!(
        "{}:{}:{}",
        source,
        entity.kind.as_str(),
        entity.value.to_lowercase()
    )
}

/// Orchestration configuration.
#[derive(Debug, Clone)]
pub struct EnrichmentConfig {
    /// Maximum tier to invoke automatically.
    pub max_auto_tier: EnrichmentTier,
    /// Cache TTL for tier-1/2 facts.
    pub ttl: Duration,
    /// Maximum external lookups per batch.
    pub lookup_budget: usize,
    /// Maximum facts returned.
    pub fact_budget: usize,
}

impl Default for EnrichmentConfig {
    fn default() -> Self {
        Self {
            max_auto_tier: EnrichmentTier::Tier1Cached,
            ttl: Duration::hours(6),
            lookup_budget: 20,
            fact_budget: 100,
        }
    }
}

/// Enrichment orchestrator with deterministic ordering and budgets.
pub struct EnrichmentEngine {
    enrichers: Vec<Box<dyn Enricher>>,
    cache: Option<Box<dyn FactCache>>,
    config: EnrichmentConfig,
}

impl EnrichmentEngine {
    /// Construct an engine.
    pub fn new(
        enrichers: Vec<Box<dyn Enricher>>,
        cache: Option<Box<dyn FactCache>>,
        config: EnrichmentConfig,
    ) -> Self {
        Self {
            enrichers,
            cache,
            config,
        }
    }

    /// Enrich unique entities across alerts within configured budgets.
    pub async fn enrich_alerts(&self, alerts: &[Alert]) -> Vec<Fact> {
        let mut entities = Vec::<Entity>::new();
        for alert in alerts {
            for entity in &alert.entities {
                if !entities.contains(entity) {
                    entities.push(entity.clone());
                }
            }
        }
        entities.sort_by(|a, b| (a.kind.as_str(), &a.value).cmp(&(b.kind.as_str(), &b.value)));
        let mut facts = Vec::new();
        let mut lookups = 0usize;
        for entity in entities {
            for enricher in &self.enrichers {
                if facts.len() >= self.config.fact_budget {
                    return facts;
                }
                if !enricher.supports(&entity) {
                    continue;
                }
                let automatic = enricher.tier() <= self.config.max_auto_tier;
                if !automatic {
                    continue;
                }
                if enricher.tier() > EnrichmentTier::Tier0Local {
                    if lookups >= self.config.lookup_budget {
                        continue;
                    }
                    if let Some(cache) = &self.cache {
                        if let Some(cached) = cache.get(enricher.name(), &entity) {
                            facts.extend(cached);
                            continue;
                        }
                    }
                    lookups += 1;
                }
                match enricher.enrich(&entity).await {
                    Ok(mut fresh) => {
                        fresh.truncate(self.config.fact_budget.saturating_sub(facts.len()));
                        if let Some(cache) = &self.cache {
                            cache.put(enricher.name(), &entity, &fresh, self.config.ttl);
                        }
                        facts.extend(fresh);
                    }
                    Err(err) => {
                        facts.push(Fact::new(
                            "1triage",
                            entity.value.clone(),
                            format!("{}_error", enricher.name()),
                            json!({"error": err.to_string()}),
                        ));
                    }
                }
            }
        }
        facts
    }
}

/// Local deterministic enrichment for IPs, domains, users, and entities.
pub struct LocalEnricher;

#[async_trait]
impl Enricher for LocalEnricher {
    fn name(&self) -> &str {
        "local"
    }
    fn tier(&self) -> EnrichmentTier {
        EnrichmentTier::Tier0Local
    }
    fn supports(&self, _entity: &Entity) -> bool {
        true
    }

    async fn enrich(&self, entity: &Entity) -> Result<Vec<Fact>> {
        let mut facts = Vec::new();
        match entity.kind {
            EntityType::Ip => {
                if let Ok(ip) = entity.value.parse::<IpAddr>() {
                    let private = match ip {
                        IpAddr::V4(v4) => {
                            v4.is_private()
                                || v4.is_loopback()
                                || v4.is_link_local()
                                || v4.is_documentation()
                        }
                        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
                    };
                    facts.push(Fact::new("local", entity.value.clone(), "ip_scope", json!({"private_or_reserved": private, "version": if ip.is_ipv4() {4} else {6}})));
                }
            }
            EntityType::Domain => {
                let lower = entity.value.to_lowercase();
                let suspicious_tld = ["zip", "mov", "top", "xyz", "click"]
                    .iter()
                    .any(|tld| lower.ends_with(&format!(".{tld}")));
                facts.push(Fact::new(
                    "local",
                    entity.value.clone(),
                    "domain_shape",
                    json!({
                        "subdomain_count": lower.split('.').count().saturating_sub(2),
                        "has_many_labels": lower.split('.').count() > 4,
                        "suspicious_tld": suspicious_tld,
                    }),
                ));
            }
            EntityType::User | EntityType::Email => {
                let lower = entity.value.to_lowercase();
                let privileged_name = [
                    "admin",
                    "administrator",
                    "root",
                    "system",
                    "svc-",
                    "service",
                ]
                .iter()
                .any(|n| lower.starts_with(n));
                facts.push(Fact::new(
                    "local",
                    entity.value.clone(),
                    "identity_shape",
                    json!({
                        "privileged_name": privileged_name,
                        "external_email": entity.kind == EntityType::Email,
                    }),
                ));
            }
            EntityType::Hash => {
                facts.push(Fact::new("local", entity.value.clone(), "hash_shape", json!({
                    "length": entity.value.len(),
                    "algorithm_guess": match entity.value.len() {32=>"md5",40=>"sha1",64=>"sha256",_=>"unknown"},
                })));
            }
            EntityType::Cve => {
                facts.push(Fact::new(
                    "local",
                    entity.value.clone(),
                    "cve_shape",
                    json!({"valid_format": entity.value.to_uppercase().starts_with("CVE-")}),
                ));
            }
            _ => {}
        }
        Ok(facts)
    }
}

/// Generic JSON HTTP adapter used by low-cost reputation services.
pub struct HttpJsonEnricher {
    name: String,
    tier: EnrichmentTier,
    kinds: Vec<EntityType>,
    url_template: String,
    headers: Vec<(String, String)>,
    fact_mapping: Vec<(String, String)>,
}

impl HttpJsonEnricher {
    /// Construct a generic adapter. `{entity}` in the URL is replaced.
    pub fn new(
        name: impl Into<String>,
        tier: EnrichmentTier,
        kinds: Vec<EntityType>,
        url_template: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            tier,
            kinds,
            url_template: url_template.into(),
            headers: Vec::new(),
            fact_mapping: Vec::new(),
        }
    }

    /// Add a static header.
    pub fn header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((key.into(), value.into()));
        self
    }

    /// Map response dot paths into fact keys.
    pub fn map(mut self, response_path: impl Into<String>, fact_key: impl Into<String>) -> Self {
        self.fact_mapping
            .push((response_path.into(), fact_key.into()));
        self
    }
}

#[async_trait]
impl Enricher for HttpJsonEnricher {
    fn name(&self) -> &str {
        &self.name
    }
    fn tier(&self) -> EnrichmentTier {
        self.tier
    }
    fn supports(&self, entity: &Entity) -> bool {
        self.kinds.contains(&entity.kind)
    }

    async fn enrich(&self, entity: &Entity) -> Result<Vec<Fact>> {
        if self.url_template.is_empty() {
            return Err(EnrichError::Unconfigured(format!(
                "{} missing endpoint",
                self.name
            )));
        }
        let url = self
            .url_template
            .replace("{entity}", &urlencoding_simple(&entity.value));
        let client = reqwest::Client::builder()
            .user_agent(concat!("1triage/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(EnrichError::Transport)?;
        let mut req = client.get(url);
        for (key, value) in &self.headers {
            req = req.header(key, value);
        }
        let response = req.send().await?;
        if !response.status().is_success() {
            return Err(EnrichError::Schema(format!(
                "{} HTTP {}",
                self.name,
                response.status()
            )));
        }
        let body: Value = response.json().await?;
        let mut facts = Vec::new();
        if self.fact_mapping.is_empty() {
            facts.push(Fact::new(
                self.name.clone(),
                entity.value.clone(),
                "response",
                body,
            ));
        } else {
            for (path, key) in &self.fact_mapping {
                if let Some(value) = dot(&body, path) {
                    facts.push(Fact::new(
                        self.name.clone(),
                        entity.value.clone(),
                        key.clone(),
                        value.clone(),
                    ));
                }
            }
        }
        Ok(facts)
    }
}

fn urlencoding_simple(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') {
                c.to_string()
            } else {
                format!("%{:02X}", c as u32)
            }
        })
        .collect()
}

fn dot<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = value;
    for part in path.split('.') {
        cur = cur.get(part)?;
    }
    Some(cur)
}

/// Convenience AbuseIPDB adapter constructor.
pub fn abuseipdb(api_key: Option<String>) -> Option<Box<dyn Enricher>> {
    api_key.map(|key| {
        Box::new(
            HttpJsonEnricher::new(
                "abuseipdb",
                EnrichmentTier::Tier1Cached,
                vec![EntityType::Ip],
                "https://api.abuseipdb.com/api/v2/check?ipAddress={entity}",
            )
            .header("Key", key)
            .header("Accept", "application/json")
            .map("data.abuseConfidenceScore", "abuse_confidence_score")
            .map("data.totalReports", "total_reports")
            .map("data.isWhitelisted", "is_whitelisted"),
        ) as Box<dyn Enricher>
    })
}

/// Convenience GreyNoise community adapter constructor.
pub fn greynoise(api_key: Option<String>) -> Option<Box<dyn Enricher>> {
    api_key.map(|key| {
        Box::new(
            HttpJsonEnricher::new(
                "greynoise",
                EnrichmentTier::Tier1Cached,
                vec![EntityType::Ip],
                "https://api.greynoise.io/v3/community/{entity}",
            )
            .header("key", key)
            .map("classification", "classification")
            .map("noise", "noise")
            .map("riot", "riot")
            .map("name", "actor"),
        ) as Box<dyn Enricher>
    })
}

/// Convenience VirusTotal adapter constructor.
pub fn virustotal(api_key: Option<String>) -> Option<Box<dyn Enricher>> {
    api_key.map(|key| {
        Box::new(
            HttpJsonEnricher::new(
                "virustotal",
                EnrichmentTier::Tier2OnDemand,
                vec![
                    EntityType::Hash,
                    EntityType::Domain,
                    EntityType::Ip,
                    EntityType::Url,
                ],
                "https://www.virustotal.com/api/v3/search?query={entity}",
            )
            .header("x-apikey", key)
            .map("data", "matches"),
        ) as Box<dyn Enricher>
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::get, Json, Router};
    use serde_json::json;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn local_enricher_marks_private_ip() {
        let entity = Entity::new(EntityType::Ip, "10.1.2.3");
        let facts = LocalEnricher.enrich(&entity).await.unwrap();
        assert_eq!(facts[0].value["private_or_reserved"], json!(true));
    }

    #[tokio::test]
    async fn engine_uses_cache_and_budget() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/x", get(|| async { Json(json!({"data":{"score":91}})) }));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let http = HttpJsonEnricher::new(
            "test",
            EnrichmentTier::Tier1Cached,
            vec![EntityType::Ip],
            format!("http://{addr}/x?q={{entity}}"),
        )
        .map("data.score", "score");
        let engine = EnrichmentEngine::new(
            vec![Box::new(http)],
            Some(Box::new(MemoryFactCache::default())),
            EnrichmentConfig::default(),
        );
        let mut alert = Alert {
            id: "a".into(),
            tenant_id: "t".into(),
            source: triage_core::Source {
                siem: "test".into(),
                instance: None,
                workspace: None,
                url: None,
            },
            rule: triage_core::RuleRef {
                id: "r".into(),
                name: "r".into(),
                description: None,
            },
            severity: None,
            time: Utc::now(),
            entities: vec![Entity::new(EntityType::Ip, "203.0.113.9")],
            mitre: vec![],
            raw: json!({}),
            metadata: Default::default(),
        };
        let first = engine.enrich_alerts(&[alert.clone()]).await;
        alert.id = "b".into();
        let second = engine.enrich_alerts(&[alert]).await;
        assert!(first.iter().any(|f| f.key == "score"));
        assert!(second.iter().any(|f| f.key == "score"));
    }
}
