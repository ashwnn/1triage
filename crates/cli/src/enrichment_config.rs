use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use triage_core::sha256_hex;
use triage_enrich::adapters::{
    AbuseIpDbEnricher, AllowlistEnricher, ContextSnapshot, EpssEnricher, GeoIpEnricher,
    GreyNoiseEnricher, KevEnricher, MispEnricher, PassiveEnricher, PassiveSource, PinnedEnricher,
    VirusTotalEnricher,
};
use triage_enrich::{CachePolicy, Enricher, EnrichmentTier, PrivacyPolicy, ProviderBudget};
use triage_server::service::{EnrichmentMode, StandardPipeline};
use triage_server::store::StoreContextEnricher;

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct EnrichmentConfig {
    mode: EnrichmentMode,
    context_snapshot: Option<PathBuf>,
    allowlist: Option<PinnedFile>,
    geoip: Option<PinnedFile>,
    kev: Option<PinnedFile>,
    epss: Option<PinnedFile>,
    store_context: bool,
    internal_domain_suffixes: Vec<String>,
    tier1_budget_ms: Option<u64>,
    providers: BTreeMap<String, ProviderConfig>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PinnedFile {
    path: PathBuf,
    captured_at: DateTime<Utc>,
    tenant: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderConfig {
    #[serde(default)]
    enabled: bool,
    api_key_env: Option<String>,
    endpoint: Option<String>,
    timeout_ms: Option<u64>,
    requests_per_minute: Option<u32>,
    daily_quota: Option<u32>,
    max_concurrency: Option<usize>,
    cache_ttl_secs: Option<u64>,
    negative_cache_ttl_secs: Option<u64>,
}

impl EnrichmentConfig {
    pub(crate) fn parse(section: &serde_yaml::Value) -> Result<Self> {
        const LEGACY: &[&str] = &[
            "enabled",
            "concurrency",
            "fail_open",
            "tiers",
            "cache",
            "egress",
        ];
        if let Some(mapping) = section.as_mapping() {
            let keys: Vec<_> = mapping
                .keys()
                .filter_map(serde_yaml::Value::as_str)
                .collect();
            if keys.iter().any(|key| LEGACY.contains(key))
                && keys.len() == mapping.len()
                && keys
                    .iter()
                    .all(|key| LEGACY.contains(key) || *key == "providers")
            {
                eprintln!("[1triage] warning: legacy enrichment configuration is ignored; using local mode. See docs/configuration.md to migrate.");
                return Ok(Self::default());
            }
        }
        serde_yaml::from_value(section.clone()).context("invalid enrichment configuration")
    }

    pub(crate) fn configure(
        &self,
        pipeline: StandardPipeline,
        serve: bool,
    ) -> Result<(StandardPipeline, BTreeMap<String, String>)> {
        let mode = match (serve, self.mode) {
            (false, EnrichmentMode::Live) => EnrichmentMode::Local,
            (_, mode) => mode,
        };
        let mut builder = StandardPipeline::enrichment_builder();
        let mut hashes = BTreeMap::new();
        if mode == EnrichmentMode::Off {
            return Ok((pipeline.with_enrichment(mode, builder.build()), hashes));
        }
        if let Some(path) = &self.context_snapshot {
            let bytes = read_pinned("context_snapshot", path, &mut hashes)?;
            builder = builder.add_enricher(Arc::new(
                ContextSnapshot::from_reader(bytes.as_slice())
                    .context("load enrichment context snapshot")?,
            ));
        }
        if let Some(file) = &self.allowlist {
            anyhow::ensure!(
                file.tenant
                    .as_ref()
                    .is_some_and(|tenant| !tenant.trim().is_empty()),
                "enrichment allowlist requires a tenant"
            );
            builder =
                builder.add_enricher(Arc::new(file.load("allowlist", &mut hashes, |bytes| {
                    Ok(AllowlistEnricher::from_str_auto(std::str::from_utf8(
                        &bytes,
                    )?)?)
                })?));
        }
        if let Some(file) = &self.geoip {
            builder = builder.add_enricher(Arc::new(file.load("geoip", &mut hashes, |bytes| {
                Ok(GeoIpEnricher::from_bytes(bytes)?)
            })?));
        }
        if let Some(file) = &self.kev {
            builder = builder.add_enricher(Arc::new(file.load("kev", &mut hashes, |bytes| {
                Ok(KevEnricher::from_json_str(std::str::from_utf8(&bytes)?)?)
            })?));
        }
        if let Some(file) = &self.epss {
            builder = builder.add_enricher(Arc::new(file.load("epss", &mut hashes, |bytes| {
                Ok(EpssEnricher::from_str_auto(std::str::from_utf8(&bytes)?)?)
            })?));
        }
        if serve
            && self.store_context
            && matches!(mode, EnrichmentMode::Local | EnrichmentMode::Live)
        {
            builder = builder.add_enricher(Arc::new(StoreContextEnricher::new(
                pipeline.store().clone(),
            )));
        }
        if mode == EnrichmentMode::Live {
            let privacy = self
                .internal_domain_suffixes
                .iter()
                .fold(PrivacyPolicy::default(), |policy, suffix| {
                    policy.with_additional_internal_domain(suffix)
                });
            builder = builder
                .cache(pipeline.store().clone())
                .privacy_policy(privacy);
            if let Some(ms) = self.tier1_budget_ms {
                anyhow::ensure!(ms > 0, "enrichment tier1_budget_ms must be positive");
                builder = builder.tier1_latency_budget(Duration::from_millis(ms));
            }
            for (kind, config) in self.providers.iter().filter(|(_, config)| config.enabled) {
                let adapter = config
                    .adapter(kind)
                    .with_context(|| format!("configure enrichment provider {kind}"))?;
                let name = adapter.name().to_owned();
                builder = builder
                    .provider_budget(&name, config.budget()?)
                    .provider_cache_policy(&name, config.cache_policy()?)
                    .add_enricher(adapter);
            }
        }
        Ok((pipeline.with_enrichment(mode, builder.build()), hashes))
    }
}

fn read_pinned(kind: &str, path: &Path, hashes: &mut BTreeMap<String, String>) -> Result<Vec<u8>> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("read enrichment snapshot {}", path.display()))?;
    hashes.insert(kind.to_owned(), sha256_hex(&bytes));
    Ok(bytes)
}

impl PinnedFile {
    fn load<E>(
        &self,
        kind: &str,
        hashes: &mut BTreeMap<String, String>,
        loader: impl FnOnce(Vec<u8>) -> Result<E>,
    ) -> Result<PinnedEnricher<E>> {
        let adapter = loader(read_pinned(kind, &self.path, hashes)?)
            .with_context(|| format!("load enrichment snapshot {}", self.path.display()))?;
        let adapter = PinnedEnricher::new(adapter, self.captured_at);
        Ok(match &self.tenant {
            Some(tenant) => adapter.for_tenant(tenant),
            None => adapter,
        })
    }
}

impl ProviderConfig {
    fn adapter(&self, kind: &str) -> Result<Arc<dyn Enricher>> {
        anyhow::ensure!(
            self.endpoint.is_none() || kind == "misp",
            "endpoint overrides are only supported for MISP"
        );
        let key = self
            .api_key_env
            .as_ref()
            .map(|name| {
                anyhow::ensure!(
                    !name.is_empty()
                        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                    "invalid api_key_env reference"
                );
                let value = std::env::var(name)
                    .map_err(|_| anyhow!("referenced enrichment credential is not set"))?;
                anyhow::ensure!(
                    !value.trim().is_empty(),
                    "referenced enrichment credential is empty"
                );
                Ok(value)
            })
            .transpose()?;
        let required_key = || {
            key.clone()
                .ok_or_else(|| anyhow!("api_key_env is required"))
        };
        Ok(match kind {
            "abuseipdb" => Arc::new(AbuseIpDbEnricher::new(required_key()?)),
            "greynoise" => Arc::new(GreyNoiseEnricher::new(key.unwrap_or_default())),
            "virustotal" => {
                Arc::new(VirusTotalEnricher::new(required_key()?).with_tier(EnrichmentTier::Tier1))
            }
            "misp" => {
                let endpoint = self
                    .endpoint
                    .as_deref()
                    .ok_or_else(|| anyhow!("MISP endpoint is required"))?;
                let url =
                    reqwest::Url::parse(endpoint).map_err(|_| anyhow!("invalid MISP endpoint"))?;
                anyhow::ensure!(url.scheme() == "https" && url.host().is_some() && url.username().is_empty()
                    && url.password().is_none() && url.query().is_none() && url.fragment().is_none(),
                    "MISP endpoint must be a fixed HTTPS URL without credentials, query or fragment");
                Arc::new(MispEnricher::new(required_key()?, endpoint))
            }
            name => {
                let source =
                    serde_yaml::from_value::<PassiveSource>(serde_yaml::Value::String(name.into()))
                        .map_err(|_| anyhow!("unknown enrichment provider"))?;
                Arc::new(PassiveEnricher::new(source, key.as_deref())?)
            }
        })
    }

    fn budget(&self) -> Result<ProviderBudget> {
        let max_concurrency = self.max_concurrency.unwrap_or(2);
        let requests_per_minute = self.requests_per_minute.unwrap_or(4);
        let daily_quota = self.daily_quota.unwrap_or(100);
        let timeout_ms = self.timeout_ms.unwrap_or(1_000);
        if max_concurrency == 0 || requests_per_minute == 0 || daily_quota == 0 || timeout_ms == 0 {
            bail!("enrichment provider budgets must be positive");
        }
        Ok(ProviderBudget {
            max_concurrency,
            rate_limit_per_minute: Some(requests_per_minute),
            daily_quota: Some(daily_quota),
            timeout: Duration::from_millis(timeout_ms),
            ..ProviderBudget::default()
        })
    }

    fn cache_policy(&self) -> Result<CachePolicy> {
        let defaults = CachePolicy::default();
        let ttl = |value: Option<u64>, default: Duration| -> Result<Duration> {
            let value = value.unwrap_or(default.as_secs());
            anyhow::ensure!(
                (1..=31_536_000).contains(&value),
                "cache TTL must be in 1..=31536000 seconds"
            );
            Ok(Duration::from_secs(value))
        };
        Ok(CachePolicy {
            positive_ttl: ttl(self.cache_ttl_secs, defaults.positive_ttl)?,
            negative_ttl: ttl(self.negative_cache_ttl_secs, defaults.negative_ttl)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use triage_providers::MockProvider;
    use triage_server::service::EvalOptions;
    use triage_server::store::Store;

    #[test]
    fn compose_greynoise_supports_keyless_and_passes_optional_host_credential() {
        let compose: serde_yaml::Value =
            serde_yaml::from_str(include_str!("../../../deploy/docker-compose.yaml")).unwrap();
        assert_eq!(
            compose["services"]["1triage"]["environment"]["GREYNOISE_API_KEY"].as_str(),
            Some("${GREYNOISE_API_KEY:-}")
        );
        let sample: serde_yaml::Value =
            serde_yaml::from_str(include_str!("../../../deploy/config.compose.yaml")).unwrap();
        let mut config = EnrichmentConfig::parse(&sample["enrichment"]).unwrap();
        config.mode = EnrichmentMode::Live;
        config.providers.get_mut("greynoise").unwrap().enabled = true;
        let pipeline = StandardPipeline::new(
            Store::open_memory().unwrap(),
            Arc::new(MockProvider::default()),
            "http://localhost",
        )
        .unwrap();
        assert!(config.configure(pipeline, true).is_ok());
    }

    #[tokio::test]
    async fn eval_uses_frozen_tenant_records_without_resolving_live_credentials() {
        let snapshot =
            std::env::temp_dir().join(format!("1triage-context-{}.json", uuid::Uuid::new_v4()));
        std::fs::write(&snapshot, r#"{"captured_at":"2026-01-01T00:00:00Z","records":[
            {"kind":"egress","tenant":"tenant","entity_type":"ip","entity":"8.8.8.8","corporate_egress":true},
            {"kind":"asset","tenant":"another","entity_type":"host","entity":"web01","asset_role":"internal"},
            {"kind":"attack","entity_type":"other","entity":"T1059","name":"Command and Scripting Interpreter","tactics":["execution"]}
        ]}"#).unwrap();
        let yaml = format!(
            "mode: live\ncontext_snapshot: {}\nproviders:\n  abuseipdb:\n    enabled: true\n    api_key_env: NO_SUCH_1TRIAGE_TEST_SECRET\n",
            snapshot.display(),
        );
        let config: EnrichmentConfig = serde_yaml::from_str(&yaml).unwrap();
        let pipeline = StandardPipeline::new(
            Store::open_memory().unwrap(),
            Arc::new(MockProvider::default()),
            "http://localhost",
        )
        .unwrap();
        let (pipeline, hashes) = config.configure(pipeline, false).unwrap();
        assert_eq!(
            hashes["context_snapshot"],
            crate::manifest::file_sha256(&snapshot).unwrap()
        );
        std::fs::remove_file(&snapshot).unwrap();
        let event = |time| {
            serde_json::json!({
                "schema":"1triage.eval-alert/v1","id":"synthetic","time":time,"mitre":["T1059"],
                "entities":{"ip":"8.8.8.8","host":"web01"}
            })
        };
        let opts = EvalOptions {
            include_enrichment: true,
            trusted_facts: vec![],
        };
        let prepared = pipeline
            .prepare_alerts("tenant", "generic", event("2026-01-02T00:00:00Z"), &opts)
            .await
            .unwrap();
        assert!(prepared[0]
            .facts
            .iter()
            .any(|fact| fact.key == "corporate_egress" && fact.value == true));
        assert!(prepared[0]
            .facts
            .iter()
            .any(|fact| fact.source == "mitre_attack"));
        assert!(!prepared[0]
            .facts
            .iter()
            .any(|fact| fact.source == "cmdb" || fact.source == "abuseipdb"));
        let repeat = pipeline
            .prepare_alerts("tenant", "generic", event("2026-01-02T00:00:00Z"), &opts)
            .await
            .unwrap();
        assert_eq!(prepared[0].state, repeat[0].state);
        let early = pipeline
            .prepare_alerts("tenant", "generic", event("2025-12-31T00:00:00Z"), &opts)
            .await
            .unwrap();
        assert!(!early[0]
            .facts
            .iter()
            .any(|fact| fact.key == "corporate_egress" || fact.source == "mitre_attack"));
    }
}
