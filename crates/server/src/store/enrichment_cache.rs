use super::{parse_time, Store};
use async_trait::async_trait;
use chrono::{SecondsFormat, Utc};
use rusqlite::{params, OptionalExtension};
use triage_core::{Entity, Fact};
use triage_enrich::{
    canonical_entity_value, CacheEntry, CacheError, CacheKey, CacheResult, EnrichmentCache,
};

fn backend(_: impl std::error::Error) -> CacheError {
    CacheError::backend("sqlite enrichment cache operation failed")
}

fn decode_entry(
    key: &CacheKey,
    data: &str,
    confidence: Option<f64>,
    observed_at: &str,
    expires_at: &str,
) -> CacheResult<CacheEntry> {
    if let Ok(entry) = serde_json::from_str(data) {
        return Ok(entry);
    }
    Ok(CacheEntry::positive(
        Fact {
            source: key.source.clone(),
            entity: key.entity.clone(),
            key: key.key.clone(),
            value: serde_json::from_str(data).map_err(backend)?,
            confidence,
            observed_at: parse_time(observed_at).map_err(backend)?,
        },
        parse_time(expires_at).map_err(backend)?,
    ))
}

#[async_trait]
impl EnrichmentCache for Store {
    async fn get(&self, key: &CacheKey) -> CacheResult<Option<CacheEntry>> {
        let conn = self.lock();
        let value: Option<(String, Option<f64>, String, String)> = conn
            .query_row(
                "SELECT value_json, confidence, observed_at, expires_at FROM enrichment_cache
             WHERE tenant_id = ?1 AND entity_type = ?2 AND entity = ?3 AND source = ?4 AND key = ?5
             AND julianday(expires_at) > julianday(?6)",
                params![
                    key.tenant_id,
                    key.entity_type.as_str(),
                    key.entity,
                    key.source,
                    key.key,
                    Utc::now().to_rfc3339()
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(backend)?;
        value
            .map(|(data, confidence, observed, expires)| {
                decode_entry(key, &data, confidence, &observed, &expires)
            })
            .transpose()
    }

    async fn entries_for_entity(
        &self,
        tenant_id: &str,
        entity: &Entity,
        source: &str,
    ) -> CacheResult<Vec<(String, CacheEntry)>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT key, value_json, confidence, observed_at, expires_at FROM enrichment_cache
             WHERE tenant_id = ?1 AND entity_type = ?2 AND entity = ?3 AND source = ?4
             AND julianday(expires_at) > julianday(?5) ORDER BY key",
            )
            .map_err(backend)?;
        let rows = stmt
            .query_map(
                params![
                    tenant_id,
                    entity.kind.as_str(),
                    canonical_entity_value(entity),
                    source,
                    Utc::now().to_rfc3339()
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                },
            )
            .map_err(backend)?;
        rows.map(|row| {
            let (key, data, confidence, observed, expires) = row.map_err(backend)?;
            let cache_key = CacheKey::new(tenant_id, entity, source, key.clone());
            Ok((
                key,
                decode_entry(&cache_key, &data, confidence, &observed, &expires)?,
            ))
        })
        .collect()
    }

    async fn put(&self, key: CacheKey, entry: CacheEntry) -> CacheResult<()> {
        let (observed, confidence) = match &entry {
            CacheEntry::Positive { fact, .. } => (fact.observed_at, fact.confidence),
            CacheEntry::Negative { observed_at, .. } => (*observed_at, None),
        };
        let data = serde_json::to_string(&entry).map_err(backend)?;
        self.lock().execute(
            "INSERT INTO enrichment_cache (tenant_id, entity_type, entity, source, key, value_json, confidence, observed_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(tenant_id, entity_type, entity, source, key) DO UPDATE SET
               value_json = excluded.value_json, confidence = excluded.confidence,
               observed_at = excluded.observed_at, expires_at = excluded.expires_at",
            params![key.tenant_id, key.entity_type.as_str(), key.entity, key.source, key.key, data,
                confidence, observed.to_rfc3339(), entry.expires_at().to_rfc3339_opts(SecondsFormat::Nanos, true)],
        ).map_err(backend)?;
        Ok(())
    }

    async fn remove(&self, key: &CacheKey) -> CacheResult<bool> {
        self.lock().execute(
            "DELETE FROM enrichment_cache WHERE tenant_id = ?1 AND entity_type = ?2 AND entity = ?3 AND source = ?4 AND key = ?5",
            params![key.tenant_id, key.entity_type.as_str(), key.entity, key.source, key.key],
        ).map(|rows| rows > 0).map_err(backend)
    }
}
