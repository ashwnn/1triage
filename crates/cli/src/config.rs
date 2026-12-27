//! Runtime configuration loading for `1triage serve --config`.
//!
//! The supported schema is the implemented subset documented in
//! `docs/configuration.md`: server/storage/auth, decision-provider adapters
//! and fallback routing, sinks, outbox workers, policy selection, and shadow
//! mode. Unknown top-level sections are warned about; adapter keys are strict.
use crate::enrichment_config::EnrichmentConfig;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value as JsonValue;
use serde_yaml::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use triage_core::{DecisionRequest, DecisionResponse, RedactionConfig, Redactor};
use triage_providers::{
    AzureOpenAiAuth, AzureOpenAiConfig, AzureOpenAiProvider, DecisionProvider, FoundryAuth,
    FoundryConfig, FoundryProvider, LocalConfig, LocalProvider, LocalWireFormat, LogprobConfig,
    LogprobProvider, MockProvider, OpenRouterConfig, OpenRouterProvider, ProviderCapabilities,
    Router,
};
use triage_sinks::{GenericWebhookConfig, GenericWebhookSink, GrokConfig, GrokSink, Sink};

/// Loaded runtime configuration.
#[derive(Clone)]
pub struct RuntimeConfig {
    /// Bind address.
    pub listen: String,
    /// Public base URL.
    public_base_url: String,
    /// SQLite database path.
    pub database: PathBuf,
    /// Default tenant used for bootstrap keys.
    pub default_tenant: String,
    /// Enforce mode (false means shadow).
    pub enforce: bool,
    /// Authentication requirement.
    pub require_auth: bool,
    /// Bootstrap API keys to create in storage.
    pub bootstrap_keys: Vec<BootstrapKey>,
    /// Inline policy YAML when configured.
    pub inline_policy_yaml: Option<String>,
    /// Optional provider-state redaction.
    pub redaction: Option<RedactionConfig>,
    /// Optional enrichment engine configuration.
    pub enrichment: EnrichmentConfig,
    /// Provider routing plan.
    pub provider: Arc<dyn DecisionProvider>,
    /// Configured delivery sinks by logical name.
    pub sinks: BTreeMap<String, Arc<dyn Sink>>,
    /// Number of outbox workers.
    pub worker_count: usize,
    /// Worker idle poll interval.
    pub poll_interval: Duration,
}

impl RuntimeConfig {
    /// Public base URL.
    pub fn public_base_url(&self) -> &str {
        &self.public_base_url
    }
}

/// Bootstrap key loaded into the tenant-key store at startup.
#[derive(Debug, Clone)]
pub struct BootstrapKey {
    /// Tenant id.
    pub tenant_id: String,
    /// Plaintext startup secret. It is never logged.
    pub token: String,
    /// API scopes.
    pub scopes: Vec<String>,
    /// Operator label.
    pub label: String,
}

/// Load and interpolate a YAML configuration file.
pub fn load(path: &Path) -> Result<RuntimeConfig> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut yaml: Value =
        serde_yaml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    interpolate_env(&mut yaml)?;
    runtime_from_yaml(yaml)
}

fn runtime_from_yaml(yaml: Value) -> Result<RuntimeConfig> {
    if let Some(map) = yaml.as_mapping() {
        let ignored: Vec<String> = map
            .keys()
            .filter(|key| {
                !matches!(
                    key.as_str(),
                    Some(
                        "version"
                            | "server"
                            | "service"
                            | "storage"
                            | "database"
                            | "tenancy"
                            | "mode"
                            | "policy"
                            | "auth"
                            | "providers"
                            | "sinks"
                            | "outbox"
                            | "redaction"
                            | "enrichment"
                    )
                )
            })
            .map(yaml_key)
            .collect();
        if !ignored.is_empty() {
            eprintln!(
                "[1triage] warning: ignored unknown top-level configuration keys: {}",
                ignored.join(", ")
            );
        }
    }
    let redaction = parse_redaction(&yaml)?;
    let enrichment = match yaml.get("enrichment") {
        None => EnrichmentConfig::default(),
        Some(section) => EnrichmentConfig::parse(section)?,
    };

    let server = yaml.get("server").cloned().unwrap_or(Value::Null);
    let service = yaml.get("service").cloned().unwrap_or(Value::Null);
    let listen = string_at(&server, "bind")
        .or_else(|| string_at(&service, "bind"))
        .unwrap_or_else(|| "127.0.0.1:8080".into());
    let public_base_url = string_at(&server, "public_base_url")
        .or_else(|| string_at(&service, "public_base_url"))
        .unwrap_or_else(|| format!("http://{listen}"));

    let database = string_path(&yaml, &["storage", "sqlite", "path"])
        .or_else(|| string_path(&yaml, &["database", "path"]))
        .or_else(|| {
            string_path(&yaml, &["database", "url"]).map(|url| {
                url.strip_prefix("sqlite://")
                    .unwrap_or(&url)
                    .trim_start_matches('/')
                    .to_string()
            })
        })
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("1triage.db"));

    let default_tenant =
        string_path(&yaml, &["tenancy", "default_tenant"]).unwrap_or_else(|| "default".into());
    let mode = parse_mode(&yaml)?;
    let enforce = matches!(mode.as_str(), "enforce" | "enforced" | "live");
    let require_auth = bool_path(&yaml, &["auth", "required"]).unwrap_or(true);

    let mut bootstrap_keys = Vec::new();
    if let Some(token) = string_path(&yaml, &["auth", "admin", "token"]).filter(|v| !v.is_empty()) {
        bootstrap_keys.push(BootstrapKey {
            tenant_id: default_tenant.clone(),
            token,
            scopes: vec!["admin".into()],
            label: "config-admin".into(),
        });
    }
    if let Some(sources) = mapping_path(&yaml, &["auth", "ingest", "sources"]) {
        for (name, value) in sources {
            let tenant = string_at(value, "tenant_id").unwrap_or_else(|| default_tenant.clone());
            if let Some(token) = string_at(value, "token").filter(|v| !v.is_empty()) {
                bootstrap_keys.push(BootstrapKey {
                    tenant_id: tenant,
                    token,
                    scopes: vec!["ingest".into()],
                    label: format!("config-ingest-{}", yaml_key(name)),
                });
            }
        }
    }
    if let Some(keys) = sequence_path(&yaml, &["auth", "mcp", "api_keys"]) {
        for (index, value) in keys.iter().enumerate() {
            let tenant = string_at(value, "tenant_id").unwrap_or_else(|| default_tenant.clone());
            if let Some(token) = string_at(value, "value")
                .or_else(|| string_at(value, "token"))
                .filter(|v| !v.is_empty())
            {
                let mut scopes = vec!["mcp".into(), "read".into()];
                if let Some(configured) = value.get("scopes").and_then(Value::as_sequence) {
                    scopes.extend(
                        configured
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string),
                    );
                }
                scopes.sort();
                scopes.dedup();
                let label =
                    string_at(value, "name").unwrap_or_else(|| format!("config-mcp-{index}"));
                bootstrap_keys.push(BootstrapKey {
                    tenant_id: tenant,
                    token,
                    scopes,
                    label,
                });
            }
        }
    }

    let provider = build_provider(&yaml)?;
    let sinks = build_sinks(&yaml)?;
    let worker_count = usize_path(&yaml, &["outbox", "worker_count"])
        .unwrap_or(1)
        .max(1);
    let poll_interval =
        duration_path(&yaml, &["outbox", "poll_interval"])?.unwrap_or(Duration::from_millis(500));

    let inline_policy_yaml = yaml.get("policy").and_then(|policy| {
        let mut engine = serde_yaml::Mapping::new();
        for key in ["shadow_mode", "default_action", "policies"] {
            if let Some(value) = policy.get(key) {
                engine.insert(Value::String(key.into()), value.clone());
            }
        }
        if engine.is_empty() {
            None
        } else {
            if !engine.contains_key(Value::String("shadow_mode".into())) {
                engine.insert(Value::String("shadow_mode".into()), Value::Bool(!enforce));
            }
            serde_yaml::to_string(&Value::Mapping(engine)).ok()
        }
    });

    Ok(RuntimeConfig {
        listen,
        public_base_url,
        database,
        default_tenant,
        enforce,
        require_auth,
        bootstrap_keys,
        inline_policy_yaml,
        redaction,
        enrichment,
        provider,
        sinks,
        worker_count,
        poll_interval,
    })
}

fn parse_mode(root: &Value) -> Result<String> {
    for path in [&["mode"][..], &["policy", "mode"][..]] {
        if let Some(value) = get_path(root, path) {
            if !matches!(
                value.as_str(),
                Some("shadow" | "enforce" | "enforced" | "live")
            ) {
                bail!(
                    "invalid mode at `{}` (expected shadow or enforce)",
                    path.join(".")
                );
            }
        }
    }
    Ok(string_path(root, &["mode"])
        .or_else(|| string_path(root, &["policy", "mode"]))
        .unwrap_or_else(|| "shadow".into()))
}

fn parse_redaction(root: &Value) -> Result<Option<RedactionConfig>> {
    let Some(mut value) = root.get("redaction").cloned().filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    if let Some(map) = value.as_mapping() {
        for key in map.keys() {
            if !matches!(
                key.as_str(),
                Some("regexes" | "tokenize_usernames" | "tokenize_hosts" | "tokenize_ips")
            ) {
                bail!("unsupported redaction setting `{}`", yaml_key(key));
            }
        }
    }
    if let Some(rules) = value.get_mut("regexes").and_then(Value::as_sequence_mut) {
        for (index, rule) in rules.iter_mut().enumerate() {
            if let Some(map) = rule.as_mapping_mut() {
                map.entry(Value::String("name".into()))
                    .or_insert_with(|| Value::String(format!("rule-{index}")));
            }
        }
    }
    let config: RedactionConfig =
        serde_yaml::from_value(value).context("invalid redaction configuration")?;
    Redactor::from_config(&config).context("invalid redaction configuration")?;
    Ok(Some(config))
}

fn build_provider(root: &Value) -> Result<Arc<dyn DecisionProvider>> {
    let adapters_value = mapping_path(root, &["providers", "adapters"])
        .ok_or_else(|| anyhow!("configuration missing providers.adapters"))?;
    let mut adapters = BTreeMap::new();
    for (name, config) in adapters_value {
        let name = yaml_key(name);
        validate_adapter_keys(config).with_context(|| format!("provider adapter {name}"))?;
        if !bool_at(config, "enabled").unwrap_or(true) {
            continue;
        }
        let provider =
            build_adapter(&name, config).with_context(|| format!("provider adapter {name}"))?;
        adapters.insert(name, provider);
    }
    if adapters.is_empty() {
        return Err(anyhow!("no enabled decision provider adapters"));
    }
    let default = string_path(root, &["providers", "routing", "default"])
        .or_else(|| adapters.keys().next().cloned())
        .unwrap();
    let default_provider = adapters.get(&default).cloned().ok_or_else(|| {
        anyhow!("providers.routing.default `{default}` is not an enabled adapter")
    })?;
    let mut chain = vec![default_provider.clone()];
    if let Some(items) = sequence_path(root, &["providers", "routing", "fallback_chain"]) {
        for item in items.iter().filter_map(Value::as_str) {
            if item == default {
                continue;
            }
            let provider = adapters
                .get(item)
                .cloned()
                .ok_or_else(|| anyhow!("fallback provider `{item}` is not an enabled adapter"))?;
            chain.push(provider);
        }
    }
    let capabilities = default_provider.capabilities();
    let reservation_providers = chain.clone();
    let router = if chain.len() == 1 {
        Router::Single(chain.remove(0))
    } else {
        Router::Fallback(chain)
    };
    Ok(Arc::new(RouterProvider {
        router,
        capabilities,
        reservation_providers,
    }))
}

fn validate_adapter_keys(config: &Value) -> Result<()> {
    let kind = required_string(config, "type")?;
    let map = config
        .as_mapping()
        .ok_or_else(|| anyhow!("adapter must be a mapping"))?;
    let common = ["type", "enabled", "model"];
    let specific: &[&str] = match kind.as_str() {
        "mock" => &[],
        "local" => &[
            "endpoint",
            "timeout",
            "calibrated",
            "wire_format",
            "context_window",
            "auth",
            "token",
            "bearer_token",
        ],
        "openrouter" => &[
            "base_url",
            "timeout",
            "api_key",
            "auth",
            "token",
            "bearer_token",
        ],
        "foundry" | "azure" | "azure_openai" => &[
            "endpoint",
            "timeout",
            "api_key",
            "auth",
            "token",
            "bearer_token",
        ],
        "logprob" => &[
            "base_url",
            "timeout",
            "top_logprobs",
            "api_key",
            "auth",
            "token",
            "bearer_token",
            "extra_body",
        ],
        _ => return Ok(()),
    };
    for key in map.keys() {
        let Some(key) = key.as_str() else {
            bail!("adapter setting keys must be strings")
        };
        if !common.contains(&key) && !specific.contains(&key) {
            bail!("unknown adapter setting `{key}`");
        }
    }
    if config
        .get("enabled")
        .is_some_and(|value| value.as_bool().is_none())
    {
        bail!("`enabled` must be a boolean");
    }
    duration_at(config, "timeout")?;
    if let Some(auth) = config.get("auth") {
        let map = auth
            .as_mapping()
            .ok_or_else(|| anyhow!("adapter `auth` must be a mapping"))?;
        for key in map.keys() {
            if !matches!(
                key.as_str(),
                Some("type" | "api_key" | "token" | "bearer_token")
            ) {
                bail!("unknown adapter auth setting `{}`", yaml_key(key));
            }
        }
    }
    if matches!(
        kind.as_str(),
        "openrouter" | "foundry" | "azure" | "azure_openai"
    ) {
        for key in [
            config.get("api_key"),
            get_path(config, &["auth", "api_key"]),
        ]
        .into_iter()
        .flatten()
        {
            if key.as_str().is_none_or(|key| key.trim().is_empty()) {
                bail!("`api_key` must not be empty");
            }
        }
    }
    Ok(())
}

fn build_adapter(name: &str, config: &Value) -> Result<Arc<dyn DecisionProvider>> {
    let kind = required_string(config, "type")?;
    let timeout = duration_at(config, "timeout")?.unwrap_or(Duration::from_secs(4));
    match kind.as_str() {
        "mock" => {
            let model = string_at(config, "model").unwrap_or_else(|| format!("{name}-model"));
            Ok(Arc::new(MockProvider::new(model)))
        }
        "local" => {
            let endpoint = required_string(config, "endpoint")?;
            let model = required_string(config, "model")?;
            let mut local = LocalConfig::new(endpoint, model);
            local.timeout = timeout;
            local.calibrated = bool_at(config, "calibrated").unwrap_or(false);
            local.wire_format = match string_at(config, "wire_format").as_deref() {
                Some("systemone") => LocalWireFormat::SystemOne,
                None | Some("canonical") => LocalWireFormat::Canonical,
                Some(other) => bail!("unsupported local wire_format `{other}`"),
            };
            if let Some(value) = config.get("context_window") {
                let context_window = value
                    .as_u64()
                    .filter(|value| *value > 0)
                    .ok_or_else(|| anyhow!("`context_window` must be a positive integer"))?;
                local.context_window = Some(context_window);
            }
            local.auth_token = auth_token(config).map(triage_providers::SecretString::new);
            Ok(Arc::new(LocalProvider::new(local)?))
        }
        "openrouter" => {
            let model = required_string(config, "model")?;
            let mut openrouter = OpenRouterConfig::new(model);
            openrouter.base_url =
                string_at(config, "base_url").unwrap_or_else(|| "https://openrouter.ai".into());
            openrouter.timeout = timeout;
            openrouter.api_key = string_at(config, "api_key")
                .or_else(|| auth_token(config))
                .map(triage_providers::SecretString::new);
            Ok(Arc::new(OpenRouterProvider::new(openrouter)?))
        }
        "foundry" => {
            let endpoint = required_string(config, "endpoint")?;
            let model = required_string(config, "model")?;
            let mut foundry = FoundryConfig::new(endpoint, model);
            foundry.timeout = timeout;
            foundry.auth = foundry_auth(config)?;
            Ok(Arc::new(FoundryProvider::new(foundry)?))
        }
        "azure_openai" | "azure" => {
            let endpoint = required_string(config, "endpoint")?;
            let model = required_string(config, "model")?;
            let mut azure = AzureOpenAiConfig::new(endpoint, model);
            azure.timeout = timeout;
            azure.auth = azure_auth(config)?;
            Ok(Arc::new(AzureOpenAiProvider::new(azure)?))
        }
        "logprob" => {
            let base_url = required_string(config, "base_url")?;
            let model = required_string(config, "model")?;
            let mut logprob = LogprobConfig::new(base_url, model);
            // One request per question against a possibly local model:
            // a longer default than the hosted decision adapters.
            logprob.timeout = duration_at(config, "timeout")?.unwrap_or(Duration::from_secs(60));
            if let Some(top) = config.get("top_logprobs") {
                let top = top
                    .as_u64()
                    .and_then(|value| u32::try_from(value).ok())
                    .ok_or_else(|| anyhow!("`top_logprobs` must be a positive integer"))?;
                logprob.top_logprobs = top;
            }
            logprob.api_key = string_at(config, "api_key")
                .filter(|v| !v.is_empty())
                .or_else(|| auth_token(config))
                .map(triage_providers::SecretString::new);
            logprob.extra_body = logprob_extra_body(config)?;
            Ok(Arc::new(LogprobProvider::new(logprob)?))
        }
        other => Err(anyhow!("unsupported enabled provider type `{other}`")),
    }
}

/// Optional `extra_body` mapping merged into every logprob request body.
fn logprob_extra_body(config: &Value) -> Result<Option<serde_json::Map<String, JsonValue>>> {
    let Some(value) = config.get("extra_body") else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    if !value.is_mapping() {
        return Err(anyhow!("`extra_body` must be a mapping"));
    }
    match serde_json::to_value(value).context("convert `extra_body` to JSON")? {
        JsonValue::Object(map) => Ok(Some(map)),
        _ => Err(anyhow!("`extra_body` must be a mapping with string keys")),
    }
}

fn foundry_auth(config: &Value) -> Result<Option<FoundryAuth>> {
    if let Some(key) =
        string_path(config, &["auth", "api_key"]).or_else(|| string_at(config, "api_key"))
    {
        return Ok(Some(FoundryAuth::ApiKey(
            triage_providers::SecretString::new(key),
        )));
    }
    if let Some(token) = auth_token(config) {
        return Ok(Some(FoundryAuth::BearerToken(
            triage_providers::SecretString::new(token),
        )));
    }
    Ok(None)
}

fn azure_auth(config: &Value) -> Result<Option<AzureOpenAiAuth>> {
    if let Some(key) =
        string_path(config, &["auth", "api_key"]).or_else(|| string_at(config, "api_key"))
    {
        return Ok(Some(AzureOpenAiAuth::ApiKey(
            triage_providers::SecretString::new(key),
        )));
    }
    if let Some(token) = auth_token(config) {
        return Ok(Some(AzureOpenAiAuth::BearerToken(
            triage_providers::SecretString::new(token),
        )));
    }
    Ok(None)
}

fn build_sinks(root: &Value) -> Result<BTreeMap<String, Arc<dyn Sink>>> {
    let mut sinks = BTreeMap::new();
    let Some(mapping) = mapping_path(root, &["sinks"]) else {
        return Ok(sinks);
    };
    for (name, config) in mapping {
        let timeout = duration_at(config, "timeout")?.unwrap_or(Duration::from_secs(10));
        if !bool_at(config, "enabled").unwrap_or(true) {
            continue;
        }
        let name = yaml_key(name);
        let kind = string_at(config, "type").ok_or_else(|| anyhow!("sink {name} missing type"))?;
        match kind.as_str() {
            "grok" => {
                let url = string_at(config, "webhook_url")
                    .or_else(|| string_at(config, "url"))
                    .ok_or_else(|| anyhow!("grok sink {name} missing webhook_url"))?;
                let key = string_at(config, "webhook_key")
                    .or_else(|| string_at(config, "key"))
                    .ok_or_else(|| anyhow!("grok sink {name} missing webhook_key"))?;
                let mut grok = GrokConfig::new(url, key)
                    .with_name(name.clone())
                    .with_timeout(timeout);
                if let Some(cap) = usize_at(config, "max_payload_bytes") {
                    grok = grok.with_max_payload_bytes(cap);
                }
                sinks.insert(
                    name.clone(),
                    Arc::new(GrokSink::with_config(grok)?) as Arc<dyn Sink>,
                );
            }
            "generic_webhook" | "webhook" => {
                let url = string_at(config, "url")
                    .or_else(|| string_at(config, "webhook_url"))
                    .ok_or_else(|| anyhow!("generic webhook sink {name} missing url"))?;
                let mut generic = GenericWebhookConfig::new(url)
                    .with_name(name.clone())
                    .with_timeout(timeout);
                if let Some(secret) = string_at(config, "hmac_secret") {
                    generic = generic.with_hmac_secret(secret);
                }
                if let Some(token) = string_at(config, "bearer_token") {
                    generic = generic.with_bearer_token(token);
                }
                if let Some(cap) = usize_at(config, "max_payload_bytes") {
                    generic = generic.with_max_payload_bytes(cap);
                }
                sinks.insert(
                    name.clone(),
                    Arc::new(GenericWebhookSink::with_config(generic)?) as Arc<dyn Sink>,
                );
            }
            other => {
                return Err(anyhow!(
                    "unsupported enabled sink type `{other}` for {name}"
                ))
            }
        }
    }
    Ok(sinks)
}

struct RouterProvider {
    router: Router,
    capabilities: ProviderCapabilities,
    reservation_providers: Vec<Arc<dyn DecisionProvider>>,
}

#[async_trait::async_trait]
impl DecisionProvider for RouterProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        self.capabilities.clone()
    }

    fn reservation_calls(&self, questions: usize) -> usize {
        self.reservation_providers
            .iter()
            .map(|provider| provider.reservation_calls(questions))
            .sum()
    }

    fn requires_assumed_price(&self) -> bool {
        self.reservation_providers
            .iter()
            .any(|provider| provider.requires_assumed_price())
    }

    async fn decide(
        &self,
        request: &DecisionRequest,
    ) -> std::result::Result<DecisionResponse, triage_providers::ProviderError> {
        Ok(self.router.decide(request).await?.response)
    }
}

fn interpolate_env(value: &mut Value) -> Result<()> {
    interpolate_with(value, &|name| std::env::var(name).ok())
}

fn interpolate_with(value: &mut Value, lookup: &impl Fn(&str) -> Option<String>) -> Result<()> {
    match value {
        Value::String(text) => *text = expand_env(text, lookup)?,
        Value::Sequence(items) => {
            for item in items {
                interpolate_with(item, lookup)?;
            }
        }
        Value::Mapping(map) => {
            for item in map.values_mut() {
                interpolate_with(item, lookup)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn expand_env(input: &str, lookup: &impl Fn(&str) -> Option<String>) -> Result<String> {
    let mut out = String::new();
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return Ok(out);
        };
        let expr = &after[..end];
        let (name, default) = expr
            .split_once(":-")
            .map_or((expr, None), |(name, default)| (name, Some(default)));
        let value = lookup(name)
            .filter(|value| default.is_none() || !value.is_empty())
            .or_else(|| default.map(str::to_string))
            .ok_or_else(|| anyhow!("environment variable `{name}` is not set"))?;
        out.push_str(&value);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn yaml_key(value: &Value) -> String {
    value
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| format!("{value:?}"))
}

fn get_path<'a>(value: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut current = value;
    for part in path {
        current = current.get(*part)?;
    }
    Some(current)
}

fn string_path(value: &Value, path: &[&str]) -> Option<String> {
    get_path(value, path)
        .and_then(Value::as_str)
        .map(str::to_string)
}
fn bool_path(value: &Value, path: &[&str]) -> Option<bool> {
    get_path(value, path).and_then(Value::as_bool)
}
fn usize_path(value: &Value, path: &[&str]) -> Option<usize> {
    get_path(value, path)
        .and_then(Value::as_u64)
        .map(|v| v as usize)
}
fn mapping_path<'a>(value: &'a Value, path: &[&str]) -> Option<&'a serde_yaml::Mapping> {
    get_path(value, path).and_then(Value::as_mapping)
}
fn sequence_path<'a>(value: &'a Value, path: &[&str]) -> Option<&'a serde_yaml::Sequence> {
    get_path(value, path).and_then(Value::as_sequence)
}
fn string_at(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_string)
}
fn bool_at(value: &Value, key: &str) -> Option<bool> {
    value.get(key).and_then(Value::as_bool)
}
fn usize_at(value: &Value, key: &str) -> Option<usize> {
    value.get(key).and_then(Value::as_u64).map(|v| v as usize)
}
fn required_string(value: &Value, key: &str) -> Result<String> {
    string_at(value, key)
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| anyhow!("missing required `{key}`"))
}
fn auth_token(value: &Value) -> Option<String> {
    string_path(value, &["auth", "token"])
        .or_else(|| string_path(value, &["auth", "bearer_token"]))
        .or_else(|| string_at(value, "token"))
        .or_else(|| string_at(value, "bearer_token"))
        .filter(|v| !v.is_empty())
}

fn duration_at(value: &Value, key: &str) -> Result<Option<Duration>> {
    value
        .get(key)
        .map(|value| duration_value(value).ok_or_else(|| anyhow!("invalid duration `{key}`")))
        .transpose()
}
fn duration_path(value: &Value, path: &[&str]) -> Result<Option<Duration>> {
    get_path(value, path)
        .map(|value| {
            duration_value(value).ok_or_else(|| anyhow!("invalid duration `{}`", path.join(".")))
        })
        .transpose()
}
fn duration_value(value: &Value) -> Option<Duration> {
    if let Some(ms) = value.as_u64() {
        return Some(Duration::from_millis(ms));
    }
    let text = value.as_str()?;
    let split = text
        .find(|c: char| c.is_ascii_alphabetic())
        .unwrap_or(text.len());
    let number: u64 = text[..split].trim().parse().ok()?;
    match text[split..].trim() {
        "ms" => Some(Duration::from_millis(number)),
        "s" => Some(Duration::from_secs(number)),
        "m" => number.checked_mul(60).map(Duration::from_secs),
        "h" => number.checked_mul(3600).map(Duration::from_secs),
        _ => None,
    }
}

#[allow(dead_code)]
fn json_type_name(value: &JsonValue) -> &'static str {
    match value {
        JsonValue::Null => "null",
        JsonValue::Bool(_) => "bool",
        JsonValue::Number(_) => "number",
        JsonValue::String(_) => "string",
        JsonValue::Array(_) => "array",
        JsonValue::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> Value {
        let mut value: Value = serde_yaml::from_str(yaml).unwrap();
        interpolate_env(&mut value).unwrap();
        value
    }

    #[test]
    fn adapters_reject_missing_type_unknown_keys_bad_durations_and_empty_hosted_keys() {
        for (config, expected) in [
            ("typ: openrouter\nmodel: m", "type"),
            ("type: mock\ntyp: openrouter", "typ"),
            (
                "type: logprob\nbase_url: http://x\nmodel: m\ntimeout: '20 sec'",
                "timeout",
            ),
            ("type: local\nenabled: false\ntimeout: '20 sec'", "timeout"),
            ("type: openrouter\nmodel: m\napi_key: ''", "api_key"),
            (
                "type: foundry\nendpoint: http://x\nmodel: m\nauth:\n  api_key: ' '",
                "api_key",
            ),
            (
                "type: azure\nendpoint: http://x\nmodel: m\napi_key: ''",
                "api_key",
            ),
            (
                "type: local\nendpoint: http://x\nmodel: m\nauth:\n  tokn: abc",
                "tokn",
            ),
        ] {
            let yaml = parse(&format!(
                "providers:\n  adapters:\n    named-adapter:\n      {}\n",
                config.replace('\n', "\n      ")
            ));
            let error = format!("{:#}", build_provider(&yaml).err().unwrap());
            assert!(
                error.contains("named-adapter") && error.contains(expected),
                "{error}"
            );
        }
    }

    #[test]
    fn durations_and_modes_fail_closed() {
        assert!(duration_at(&parse("timeout: '20 sec'"), "timeout").is_err());
        assert!(duration_at(&parse("timeout: 2s"), "timeout")
            .unwrap()
            .is_some());
        assert!(parse_mode(&parse("mode: shdow")).is_err());
        assert!(parse_mode(&parse("mode: enforce\npolicy:\n  mode: shdow")).is_err());
        assert!(parse_mode(&parse("mode: shadow")).is_ok());
    }

    #[test]
    fn environment_interpolation_requires_unset_variables_and_honors_defaults() {
        let lookup = |name: &str| match name {
            "PRESENT" => Some("test-value".to_string()),
            "EMPTY" => Some(String::new()),
            _ => None,
        };
        let mut yaml: Value = serde_yaml::from_str(
            "a: '${PRESENT}'\nb: '${MISSING:-default}'\nc: '${EMPTY:-fallback}'\nd: '${MISSING:-}'",
        )
        .unwrap();
        interpolate_with(&mut yaml, &lookup).unwrap();
        assert_eq!(yaml["a"].as_str(), Some("test-value"));
        assert_eq!(yaml["b"].as_str(), Some("default"));
        assert_eq!(yaml["c"].as_str(), Some("fallback"));
        assert_eq!(yaml["d"].as_str(), Some(""));
        let mut bad: Value = serde_yaml::from_str("token: '${REQUIRED_SECRET}'").unwrap();
        let error = interpolate_with(&mut bad, &lookup).unwrap_err().to_string();
        assert!(error.contains("REQUIRED_SECRET"));
        assert!(!error.contains("test-value"));
    }

    #[test]
    fn missing_variable_fails_runtime_config_load() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!("TRIAGE_TEST_MISSING_{}_{}", std::process::id(), nonce);
        assert!(std::env::var_os(&name).is_none());
        let path = std::env::temp_dir().join(format!("{name}.yaml"));
        std::fs::write(
            &path,
            format!("auth:\n  ingest:\n    sources:\n      wazuh:\n        token: '${{{name}}}'\n"),
        )
        .unwrap();
        let error = load(&path).err().unwrap().to_string();
        std::fs::remove_file(path).unwrap();
        assert!(error.contains(&name));
    }

    #[test]
    fn redaction_config_accepts_unnamed_rules_and_rejects_invalid_settings() {
        let yaml = parse("redaction:\n  regexes:\n    - pattern: 'secret=[a-z]+'\n      replacement: '[REDACTED]'\n  tokenize_usernames: true\n");
        let config = parse_redaction(&yaml).unwrap().unwrap();
        assert_eq!(config.regexes[0].name, "rule-0");
        assert!(config.tokenize_usernames);
        let invalid = parse("redaction:\n  regexes:\n    - pattern: '['\n");
        assert!(parse_redaction(&invalid).is_err());
        let unknown = parse("redaction:\n  patterns: []\n");
        assert!(parse_redaction(&unknown)
            .unwrap_err()
            .to_string()
            .contains("patterns"));
    }

    #[test]
    fn committed_runtime_examples_load_with_dummy_variables() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let lookup = |name: &str| match name {
            "TRIAGE_PUBLIC_BASE_URL" => Some("http://localhost:18080".into()),
            "OPENROUTER_MODEL" => Some("example/model".into()),
            "TRIAGE_ADMIN_API_KEY"
            | "TRIAGE_INGEST_API_KEY"
            | "TRIAGE_WAZUH_INGEST_API_KEY"
            | "TRIAGE_READONLY_API_KEY"
            | "OPENROUTER_API_KEY"
            | "TRIAGE_LOCAL_DECISION_TOKEN"
            | "TRIAGE_LAB_ADMIN_TOKEN"
            | "TRIAGE_LAB_INGEST_TOKEN"
            | "TRIAGE_ADMIN_TOKEN"
            | "TRIAGE_INGEST_BEARER_GENERIC"
            | "TRIAGE_MCP_KEY_LOCAL"
            | "TRIAGE_PACKS_DIR"
            | "GENERIC_WEBHOOK_HMAC_SECRET" => Some("test-only".into()),
            _ => None,
        };
        let mut files: Vec<std::path::PathBuf> = [
            "deploy/config.compose.yaml",
            "eval/experiments/openrouter.yaml",
        ]
        .into_iter()
        .map(|name| root.join(name))
        .collect();
        files.extend(
            std::fs::read_dir(root.join("deploy/wazuh-lab"))
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|path| {
                    path.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.ends_with(".yaml") && n != "docker-compose.yaml")
                }),
        );
        files.extend(
            std::fs::read_dir(root.join("eval/local"))
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|path| {
                    path.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("config.") && n.ends_with(".yaml"))
                }),
        );
        files.sort();
        let check = |name: &str, text: &str| {
            let mut yaml: Value =
                serde_yaml::from_str(text).unwrap_or_else(|error| panic!("{name}: {error}"));
            interpolate_with(&mut yaml, &lookup).unwrap_or_else(|error| panic!("{name}: {error}"));
            let runtime =
                runtime_from_yaml(yaml).unwrap_or_else(|error| panic!("{name}: {error:#}"));
            if let Some(policy) = runtime.inline_policy_yaml {
                triage_core::PolicySet::from_yaml(&policy)
                    .unwrap_or_else(|error| panic!("{name}: {error}"));
            }
        };
        for path in files {
            check(
                &path.display().to_string(),
                &std::fs::read_to_string(&path).unwrap(),
            );
        }
        let quickstart = std::fs::read_to_string(root.join("docs/quickstart.md")).unwrap();
        let snippet = quickstart
            .split_once("cat > /tmp/1triage-quickstart.yaml <<'YAML'")
            .unwrap()
            .1
            .lines()
            .skip(1)
            .take_while(|line| *line != "YAML")
            .collect::<Vec<_>>()
            .join("\n");
        check("docs/quickstart.md runnable YAML", &snippet);
        let configuration = std::fs::read_to_string(root.join("docs/configuration.md")).unwrap();
        let redaction = configuration
            .split_once("```yaml")
            .unwrap()
            .1
            .split_once("```")
            .unwrap()
            .0;
        check(
            "docs/configuration.md redaction snippet",
            &format!("{redaction}\nproviders:\n  adapters:\n    mock:\n      type: mock\n"),
        );
        let compose =
            std::fs::read_to_string(root.join("deploy/wazuh-lab/docker-compose.yaml")).unwrap();
        let mut yaml: Value = serde_yaml::from_str(&compose).unwrap();
        interpolate_with(&mut yaml, &lookup).unwrap();
        assert!(yaml["services"].as_mapping().is_some());
    }

    #[test]
    fn local_context_window_is_validated_and_exposed() {
        let yaml = parse(
            r#"
providers:
  adapters:
    scene1-systemone:
      type: local
      endpoint: "http://127.0.0.1:8091/v1/systemone"
      model: "scene1-systemone"
      wire_format: systemone
      context_window: 2048
  routing:
    default: scene1-systemone
"#,
        );
        let provider = build_provider(&yaml).unwrap();
        assert_eq!(provider.capabilities().context_window, Some(2048));

        let bad = parse(
            r#"
providers:
  adapters:
    scene1-systemone:
      type: local
      endpoint: "http://127.0.0.1:8091/v1/systemone"
      model: "scene1-systemone"
      wire_format: systemone
      context_window: 0
  routing:
    default: scene1-systemone
"#,
        );
        let error = format!("{:#}", build_provider(&bad).err().unwrap());
        assert!(error.contains("context_window"), "{error}");
    }

    #[test]
    fn builds_logprob_provider_from_yaml() {
        let yaml = parse(
            r#"
providers:
  adapters:
    local-llm:
      type: logprob
      base_url: "http://127.0.0.1:8081/v1"
      model: "qwen3-4b-instruct-2507"
      api_key: "${TRIAGE_TEST_UNSET_LOGPROB_KEY:-}"
      timeout: "45s"
      top_logprobs: 10
      extra_body:
        cache_prompt: true
        chat_template_kwargs:
          enable_thinking: false
  routing:
    default: local-llm
"#,
        );
        let adapter = &yaml["providers"]["adapters"]["local-llm"];
        let extra = logprob_extra_body(adapter).unwrap().unwrap();
        assert_eq!(extra["cache_prompt"], JsonValue::Bool(true));
        assert_eq!(
            extra["chat_template_kwargs"]["enable_thinking"],
            JsonValue::Bool(false)
        );
        let provider = build_provider(&yaml).unwrap();
        let capabilities = provider.capabilities();
        assert_eq!(capabilities.provider, "logprob");
        assert_eq!(capabilities.model, "qwen3-4b-instruct-2507");
        assert!(!capabilities.calibrated);
    }

    #[test]
    fn logprob_requires_base_url_and_model() {
        let missing_url = parse(
            "providers:
  adapters:
    l:
      type: logprob
      model: m
",
        );
        let error = format!("{:#}", build_provider(&missing_url).err().unwrap());
        assert!(error.contains("base_url"), "{error}");
        let missing_model = parse(
            "providers:
  adapters:
    l:
      type: logprob
      base_url: http://x
",
        );
        let error = format!("{:#}", build_provider(&missing_model).err().unwrap());
        assert!(error.contains("model"), "{error}");
    }

    #[test]
    fn logprob_rejects_bad_extra_body_and_top_logprobs() {
        let reserved = parse(
            "providers:
  adapters:
    l:
      type: logprob
      base_url: http://x
      model: m
      extra_body:
        temperature: 1
",
        );
        let error = format!("{:#}", build_provider(&reserved).err().unwrap());
        assert!(error.contains("temperature"), "{error}");
        let not_mapping = parse(
            "providers:
  adapters:
    l:
      type: logprob
      base_url: http://x
      model: m
      extra_body: [1]
",
        );
        assert!(build_provider(&not_mapping).is_err());
        let bad_top = parse(
            "providers:
  adapters:
    l:
      type: logprob
      base_url: http://x
      model: m
      top_logprobs: many
",
        );
        assert!(build_provider(&bad_top).is_err());
    }
}
