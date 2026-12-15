use crate::{canonical_entity_value, EgressClass, EnrichError, Enricher, EnrichmentTier, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use triage_core::{Entity, EntityType, Fact};

/// A file-backed snapshot with stable observation time and as-of filtering.
pub struct PinnedEnricher<E> {
    inner: E,
    captured_at: DateTime<Utc>,
    tenant: Option<String>,
}

impl<E> PinnedEnricher<E> {
    /// Attach the capture time of a local dataset.
    pub fn new(inner: E, captured_at: DateTime<Utc>) -> Self {
        Self {
            inner,
            captured_at,
            tenant: None,
        }
    }

    /// Limit a pinned source to one tenant.
    pub fn for_tenant(mut self, tenant: impl Into<String>) -> Self {
        self.tenant = Some(tenant.into());
        self
    }
}

#[async_trait]
impl<E: Enricher> Enricher for PinnedEnricher<E> {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn supports(&self, kind: EntityType) -> bool {
        self.inner.supports(kind)
    }
    fn tier(&self) -> EnrichmentTier {
        self.inner.tier()
    }
    fn egress_class(&self) -> EgressClass {
        self.inner.egress_class()
    }
    fn cacheable(&self) -> bool {
        false
    }

    async fn enrich(&self, entity: &Entity) -> Result<Vec<Fact>> {
        self.enrich_at(entity, "", None).await
    }

    async fn enrich_at(
        &self,
        entity: &Entity,
        tenant: &str,
        as_of: Option<DateTime<Utc>>,
    ) -> Result<Vec<Fact>> {
        if self.tenant.as_deref().is_some_and(|owner| owner != tenant)
            || as_of.is_some_and(|as_of| self.captured_at > as_of)
        {
            return Ok(Vec::new());
        }
        let mut facts = self.inner.enrich_at(entity, tenant, as_of).await?;
        for fact in &mut facts {
            fact.observed_at = self.captured_at;
        }
        Ok(facts)
    }
}

/// Typed tenant inventory/operations context and public indicator snapshots.
pub struct ContextSnapshot {
    captured_at: DateTime<Utc>,
    kinds: HashSet<EntityType>,
    records: HashMap<(EntityType, String), Vec<Record>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotFile {
    captured_at: DateTime<Utc>,
    records: Vec<Record>,
}

#[derive(Deserialize)]
struct Record {
    tenant: Option<String>,
    entity_type: EntityType,
    entity: String,
    #[serde(flatten)]
    context: Context,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Context {
    KnownGoodHash,
    Asn {
        asn: u32,
        asn_type: String,
    },
    Attack {
        name: String,
        tactics: Vec<String>,
    },
    Asset {
        asset_role: String,
        criticality: Option<String>,
    },
    Egress {
        corporate_egress: bool,
        partner_egress: Option<bool>,
    },
    Maintenance {
        change_id: String,
        starts_at: DateTime<Utc>,
        ends_at: DateTime<Utc>,
    },
}

impl Context {
    fn valid_for(&self, record: &Record) -> bool {
        match self {
            Self::KnownGoodHash => record.entity_type == EntityType::Hash,
            Self::Asn { .. } => record.entity_type == EntityType::Ip,
            Self::Attack { .. } => {
                record.entity_type == EntityType::Other && is_attack_id(&record.entity)
            }
            Self::Asset { .. } | Self::Egress { .. } => has_tenant(record),
            Self::Maintenance {
                starts_at, ends_at, ..
            } => has_tenant(record) && starts_at < ends_at,
        }
    }

    fn fields(&self, at: DateTime<Utc>) -> (&'static str, Vec<(&'static str, Value)>) {
        match self {
            Self::KnownGoodHash => ("hashlookup", vec![("known_good", json!(true))]),
            Self::Asn { asn, asn_type } => (
                "maxmind",
                vec![("asn", json!(asn)), ("asn_type", json!(asn_type))],
            ),
            Self::Attack { name, tactics } => (
                "mitre_attack",
                vec![("name", json!(name)), ("tactics", json!(tactics))],
            ),
            Self::Asset {
                asset_role,
                criticality,
            } => {
                let mut fields = vec![("asset_role", json!(asset_role))];
                if let Some(criticality) = criticality {
                    fields.push(("criticality", json!(criticality)));
                }
                ("cmdb", fields)
            }
            Self::Egress {
                corporate_egress,
                partner_egress,
            } => {
                let mut fields = vec![("corporate_egress", json!(corporate_egress))];
                if let Some(partner) = partner_egress {
                    fields.push(("partner_egress", json!(partner)));
                }
                ("custom_csv", fields)
            }
            Self::Maintenance {
                change_id,
                starts_at,
                ends_at,
            } if *starts_at <= at && at < *ends_at => (
                "servicenow",
                vec![(
                    "change_records",
                    json!([{ "id": change_id, "starts_at": starts_at, "ends_at": ends_at }]),
                )],
            ),
            Self::Maintenance { .. } => ("servicenow", Vec::new()),
        }
    }
}

fn has_tenant(record: &Record) -> bool {
    record
        .tenant
        .as_ref()
        .is_some_and(|tenant| !tenant.trim().is_empty())
}

pub(crate) fn is_attack_id(id: &str) -> bool {
    let Some(id) = id.strip_prefix('T') else {
        return false;
    };
    let valid = |digits: &str, n| digits.len() == n && digits.bytes().all(|b| b.is_ascii_digit());
    id.split_once('.').map_or_else(
        || valid(id, 4),
        |(base, sub)| valid(base, 4) && valid(sub, 3),
    )
}

impl ContextSnapshot {
    /// Read a JSON snapshot and index typed records by canonical entity.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_reader(std::io::BufReader::new(std::fs::File::open(path)?))
    }

    /// Read a JSON snapshot from an already opened input.
    pub fn from_reader(reader: impl std::io::Read) -> Result<Self> {
        let file: SnapshotFile = serde_json::from_reader(reader)?;
        let mut records: HashMap<_, Vec<_>> = HashMap::new();
        let mut kinds = HashSet::new();
        for record in file.records {
            if record.entity.trim().is_empty() || !record.context.valid_for(&record) {
                return Err(EnrichError::config("invalid local context record"));
            }
            let entity = Entity::new(record.entity_type, &record.entity);
            kinds.insert(record.entity_type);
            records
                .entry((record.entity_type, canonical_entity_value(&entity)))
                .or_default()
                .push(record);
        }
        Ok(Self {
            captured_at: file.captured_at,
            kinds,
            records,
        })
    }
}

#[async_trait]
impl Enricher for ContextSnapshot {
    fn name(&self) -> &str {
        "context_snapshot"
    }
    fn supports(&self, kind: EntityType) -> bool {
        self.kinds.contains(&kind)
    }
    fn tier(&self) -> EnrichmentTier {
        EnrichmentTier::Tier0
    }
    fn egress_class(&self) -> EgressClass {
        EgressClass::Local
    }
    fn cacheable(&self) -> bool {
        false
    }

    async fn enrich(&self, entity: &Entity) -> Result<Vec<Fact>> {
        self.enrich_at(entity, "", None).await
    }

    async fn enrich_at(
        &self,
        entity: &Entity,
        tenant: &str,
        as_of: Option<DateTime<Utc>>,
    ) -> Result<Vec<Fact>> {
        let at = as_of.unwrap_or_else(Utc::now);
        if self.captured_at > at {
            return Ok(Vec::new());
        }
        let key = (entity.kind, canonical_entity_value(entity));
        let mut facts = Vec::new();
        for record in self.records.get(&key).into_iter().flatten() {
            if record.tenant.as_ref().is_some_and(|owner| owner != tenant) {
                continue;
            }
            let (source, fields) = record.context.fields(at);
            facts.extend(fields.into_iter().map(|(key, value)| Fact {
                source: source.into(),
                key: key.into(),
                entity: entity.value.clone(),
                value,
                confidence: None,
                observed_at: self.captured_at,
            }));
        }
        Ok(facts)
    }
}
