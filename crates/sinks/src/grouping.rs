use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::Duration;
use triage_core::{stable_hash, Alert, Entity, EntityType};

/// Dimensions used to correlate alerts into one outbound case.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupingStrategy {
    /// Same tenant, source/rule, deterministic primary entity, and fixed time
    /// window. This is the conservative default described for alert storms.
    #[default]
    RuleEntityWindow,
    /// Same tenant and deterministic primary entity in the same fixed time
    /// window, regardless of rule. Useful for attack-chain correlation.
    EntityWindow,
    /// Same tenant, source/rule, and fixed time window regardless of entity.
    /// Useful for rule-level storms.
    RuleWindow,
}

impl GroupingStrategy {
    fn uses_rule(self) -> bool {
        matches!(self, Self::RuleEntityWindow | Self::RuleWindow)
    }

    fn uses_entity(self) -> bool {
        matches!(self, Self::RuleEntityWindow | Self::EntityWindow)
    }
}

/// Alert grouping configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupingConfig {
    /// Fixed window width. Windows are aligned to the Unix epoch, making keys
    /// deterministic across process restarts and input ordering.
    pub window: Duration,
    /// Grouping dimensions.
    pub strategy: GroupingStrategy,
}

impl Default for GroupingConfig {
    fn default() -> Self {
        Self::new(Duration::from_secs(5 * 60))
    }
}

impl GroupingConfig {
    /// Construct grouping configuration. Zero-width windows are clamped to one
    /// second rather than causing a panic in a worker.
    pub fn new(window: Duration) -> Self {
        Self {
            window: if window.is_zero() {
                Duration::from_secs(1)
            } else {
                window
            },
            strategy: GroupingStrategy::default(),
        }
    }

    /// Set grouping dimensions.
    pub fn with_strategy(mut self, strategy: GroupingStrategy) -> Self {
        self.strategy = strategy;
        self
    }
}

/// A deterministic alert group intended to become one outbound case payload.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AlertGroup {
    /// Stable opaque group key. It is a SHA-256 digest of the grouping schema,
    /// tenant, dimensions, and aligned window start; it does not depend on
    /// input ordering or process-local hash randomization.
    pub key: String,
    /// Strategy used to derive the key.
    pub strategy: GroupingStrategy,
    /// Inclusive aligned window start.
    pub window_start: DateTime<Utc>,
    /// Exclusive aligned window end.
    pub window_end: DateTime<Utc>,
    /// Every alert id in delivery order (time then id). Ids are never dropped.
    pub alert_ids: Vec<String>,
    /// Full normalized alerts used to construct one case payload.
    pub alerts: Vec<Alert>,
}

struct MutableGroup {
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    alerts: Vec<Alert>,
}

/// Group alerts into deterministic storm/correlation groups.
///
/// Alerts with several entities use one deterministic primary entity to avoid
/// duplicating an alert in multiple outbound cases. Entity preference is
/// user, host, IP, domain, hash, process, email, cloud account, asset, URL,
/// CVE, then other; ties use lexical value. This conservative choice preserves
/// at-least-once case coverage while still correlating common alert storms.
pub fn group_alerts<I>(alerts: I, config: &GroupingConfig) -> Vec<AlertGroup>
where
    I: IntoIterator<Item = Alert>,
{
    let window_secs = config.window.as_secs().max(1);
    let mut groups: BTreeMap<String, MutableGroup> = BTreeMap::new();

    for alert in alerts {
        let bucket = alert.time.timestamp().div_euclid(window_secs as i64);
        let window_start_ts = bucket.saturating_mul(window_secs as i64);
        let window_end_ts = window_start_ts.saturating_add(window_secs as i64);
        let key = group_key(&alert, config, window_start_ts);
        groups
            .entry(key)
            .or_insert_with(|| MutableGroup {
                window_start: timestamp_utc(window_start_ts),
                window_end: timestamp_utc(window_end_ts),
                alerts: Vec::new(),
            })
            .alerts
            .push(alert);
    }

    let mut output = groups
        .into_iter()
        .map(|(key, mut group)| {
            group.alerts.sort_by(|left, right| {
                left.time
                    .cmp(&right.time)
                    .then_with(|| left.id.cmp(&right.id))
            });
            let alert_ids = group
                .alerts
                .iter()
                .map(|alert| alert.id.clone())
                .collect::<Vec<_>>();
            AlertGroup {
                key,
                strategy: config.strategy,
                window_start: group.window_start,
                window_end: group.window_end,
                alert_ids,
                alerts: group.alerts,
            }
        })
        .collect::<Vec<_>>();
    output.sort_by(|left, right| {
        left.window_start
            .cmp(&right.window_start)
            .then_with(|| left.key.cmp(&right.key))
    });
    output
}

fn group_key(alert: &Alert, config: &GroupingConfig, window_start_ts: i64) -> String {
    let entity = primary_entity(&alert.entities);
    let rule = config.strategy.uses_rule().then(|| {
        json!({
            "source": alert.source.siem,
            "instance": alert.source.instance,
            "workspace": alert.source.workspace,
            "id": alert.rule.id,
        })
    });
    let entity = if config.strategy.uses_entity() {
        entity
            .map(|entity| {
                json!({
                    "kind": entity.kind.as_str(),
                    "value": entity.value,
                })
            })
            .unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    let material = json!({
        "schema": "1triage.alert-group-key/v1",
        "strategy": config.strategy,
        "tenant_id": alert.tenant_id,
        "window_start": window_start_ts,
        "rule": rule,
        "entity": entity,
    });
    stable_hash(&material).unwrap_or_else(|_| "group-key-error".to_string())
}

fn primary_entity(entities: &[Entity]) -> Option<&Entity> {
    entities.iter().min_by(|left, right| {
        entity_rank(left.kind)
            .cmp(&entity_rank(right.kind))
            .then_with(|| left.value.cmp(&right.value))
            .then_with(|| left.kind.as_str().cmp(right.kind.as_str()))
    })
}

fn entity_rank(kind: EntityType) -> u8 {
    match kind {
        EntityType::User => 0,
        EntityType::Host => 1,
        EntityType::Ip => 2,
        EntityType::Domain => 3,
        EntityType::Hash => 4,
        EntityType::Process => 5,
        EntityType::Email => 6,
        EntityType::CloudAccount => 7,
        EntityType::Asset => 8,
        EntityType::Url => 9,
        EntityType::Cve => 10,
        EntityType::Other => 11,
    }
}

fn timestamp_utc(timestamp: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(timestamp, 0).single().unwrap_or_else(|| {
        Utc.timestamp_opt(0, 0)
            .single()
            .expect("unix epoch is valid")
    })
}
