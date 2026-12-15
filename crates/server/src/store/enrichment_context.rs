use super::{signal_entity_value, signal_from_row, Result as StoreResult, SignalRecord, Store};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use rusqlite::params;
use serde_json::json;
use triage_core::{Entity, EntityType, Fact};
use triage_enrich::{
    canonical_entity_value, EgressClass, EnrichError, Enricher, EnrichmentTier, Result,
};

/// Read-only, tenant-scoped operational context and disposition history.
pub struct StoreContextEnricher(Store);

impl StoreContextEnricher {
    /// Read context from the same store as the intake pipeline.
    pub fn new(store: Store) -> Self {
        Self(store)
    }
}

#[async_trait]
impl Enricher for StoreContextEnricher {
    fn name(&self) -> &str {
        "store_context"
    }
    fn supports(&self, kind: EntityType) -> bool {
        kind != EntityType::Other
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

    async fn enrich(&self, _: &Entity) -> Result<Vec<Fact>> {
        Ok(Vec::new())
    }

    async fn enrich_at(
        &self,
        entity: &Entity,
        tenant: &str,
        as_of: Option<DateTime<Utc>>,
    ) -> Result<Vec<Fact>> {
        let as_of = as_of.unwrap_or_else(Utc::now);
        let store = self.0.clone();
        let entity = entity.clone();
        let tenant = tenant.to_owned();
        tokio::task::spawn_blocking(move || store.context_facts(&tenant, &entity, as_of))
            .await
            .map_err(|_| EnrichError::history("context lookup interrupted"))?
            .map_err(|_| EnrichError::history("context lookup failed"))
    }
}

impl Store {
    fn context_facts(
        &self,
        tenant: &str,
        entity: &Entity,
        at: DateTime<Utc>,
    ) -> StoreResult<Vec<Fact>> {
        let mut facts: Vec<_> = self
            .context_signals(tenant, entity, at)?
            .into_iter()
            .filter_map(signal_fact)
            .collect();
        let (prior_benign_90d, prior_fp_30d, count) =
            self.prior_dispositions(tenant, entity, at)?;
        if count != 0 {
            for (key, value) in [
                ("prior_benign_90d", prior_benign_90d),
                ("prior_fp_30d", prior_fp_30d),
            ] {
                let mut fact = Fact::new("1triage", &entity.value, key, json!(value));
                fact.observed_at = at;
                facts.push(fact);
            }
        }
        Ok(facts)
    }

    fn context_signals(
        &self,
        tenant: &str,
        entity: &Entity,
        at: DateTime<Utc>,
    ) -> StoreResult<Vec<SignalRecord>> {
        let conn = self.lock();
        let mut statement = conn.prepare(
            "SELECT id, tenant_id, entity_type, entity, key, value_json, source, starts_at, ends_at, created_at
             FROM signals
             WHERE tenant_id = ?1 AND entity_type = ?2
               AND (entity = ?3 OR (?2 IN ('host', 'domain') AND lower(rtrim(trim(entity), '.')) = ?3))
               AND julianday(created_at) <= julianday(?4)
               AND (starts_at IS NULL OR julianday(starts_at) <= julianday(?4))
               AND (ends_at IS NULL OR julianday(ends_at) > julianday(?4))
             ORDER BY created_at DESC, id LIMIT 32",
        )?;
        let rows = statement.query_map(
            params![
                tenant,
                entity.kind.as_str(),
                canonical_entity_value(entity),
                at.to_rfc3339()
            ],
            signal_from_row,
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn prior_dispositions(
        &self,
        tenant: &str,
        entity: &Entity,
        at: DateTime<Utc>,
    ) -> StoreResult<(u64, u64, u64)> {
        let conn = self.lock();
        let counts = conn.query_row(
            "WITH recent AS (
               SELECT v.case_id, v.created_at, v.verdict,
                      row_number() OVER (PARTITION BY v.case_id ORDER BY v.created_at DESC, v.id DESC) AS seq
               FROM verdicts v
               WHERE v.tenant_id = ?1 AND julianday(v.created_at) < julianday(?2)
                 AND julianday(v.created_at) >= julianday(?3)
             )
             SELECT
               count(*) FILTER (WHERE verdict IN ('benign', 'benign_authorized', 'false_positive')),
               count(*) FILTER (WHERE verdict = 'false_positive' AND julianday(created_at) >= julianday(?4)),
               count(*)
             FROM recent r
             WHERE r.seq = 1 AND EXISTS (
               SELECT 1 FROM case_alerts ca
               JOIN alerts a ON a.id = ca.alert_id
               JOIN json_each(a.alert_json, '$.entities') e
               WHERE ca.case_id = r.case_id AND a.tenant_id = ?1
                 AND julianday(a.received_at) < julianday(?2)
                 AND json_extract(e.value, '$.kind') = ?5 AND json_extract(e.value, '$.value') = ?6
             )",
            params![tenant, at.to_rfc3339(), (at - Duration::days(90)).to_rfc3339(),
                (at - Duration::days(30)).to_rfc3339(), entity.kind.as_str(), canonical_entity_value(entity)],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        Ok(counts)
    }
}

fn signal_fact(signal: SignalRecord) -> Option<Fact> {
    let valid = match (signal.source.as_str(), signal.key.as_str()) {
        ("cmdb", "asset_role" | "criticality") => signal.value.is_string(),
        ("custom_csv", "corporate_egress" | "partner_egress" | "sanctioned_destination") => {
            signal.value.is_boolean()
        }
        ("signals", "change_window") | ("cmdb", "maintenance_window") => signal.value.is_boolean(),
        _ => false,
    };
    valid.then_some(Fact {
        source: signal.source,
        entity: signal_entity_value(&signal.entity_type, &signal.entity).into_owned(),
        key: signal.key,
        value: signal.value,
        confidence: None,
        observed_at: signal.created_at,
    })
}
