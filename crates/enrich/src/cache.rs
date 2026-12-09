use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use thiserror::Error;
use triage_core::{Entity, EntityType, Fact};

/// Reserved cache key used for authoritative negative lookup results.
pub const NEGATIVE_CACHE_KEY: &str = "__negative__";

/// Cache operation failure.
#[derive(Debug, Error)]
pub enum CacheError {
    /// The underlying cache backend failed.
    #[error("cache backend error: {0}")]
    Backend(String),
}

impl CacheError {
    /// Construct a backend error.
    pub fn backend(message: impl Into<String>) -> Self {
        Self::Backend(message.into())
    }
}

/// Result alias for cache operations.
pub type CacheResult<T> = std::result::Result<T, CacheError>;

/// Canonical cache key.
///
/// The required tenant/entity/source/key tuple is represented explicitly, with
/// `entity_type` included as an additional discriminator so identically spelled
/// values of different types cannot collide.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CacheKey {
    /// Owning tenant.
    pub tenant_id: String,
    /// Entity type.
    pub entity_type: EntityType,
    /// Canonical entity value.
    pub entity: String,
    /// Provider/source name.
    pub source: String,
    /// Fact key, or `__negative__` for negative cache entries.
    pub key: String,
}

impl CacheKey {
    /// Construct a canonical key.
    pub fn new(
        tenant_id: impl Into<String>,
        entity: &Entity,
        source: impl Into<String>,
        key: impl Into<String>,
    ) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            entity_type: entity.kind,
            entity: canonical_entity_value(entity),
            source: source.into(),
            key: key.into(),
        }
    }
}

/// Canonicalize values for cache identity without changing facts themselves.
pub fn canonical_entity_value(entity: &Entity) -> String {
    let trimmed = entity.value.trim();
    match entity.kind {
        EntityType::Ip => trimmed
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|_| trimmed.to_string()),
        EntityType::Domain | EntityType::Host => {
            trimmed.trim_end_matches('.').to_ascii_lowercase()
        }
        EntityType::Cve => trimmed.to_ascii_uppercase(),
        EntityType::Hash => trimmed.to_ascii_lowercase(),
        _ => trimmed.to_string(),
    }
}

/// A positive fact or an authoritative negative result with an expiry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CacheEntry {
    /// Positive cached fact.
    Positive {
        /// Cached normalized fact.
        fact: Fact,
        /// Expiration instant.
        expires_at: DateTime<Utc>,
    },
    /// Negative cached result (the provider had no data).
    Negative {
        /// Stable reason, normally `no_data`.
        reason: String,
        /// Human-readable diagnostic.
        message: String,
        /// Original negative observation time.
        observed_at: DateTime<Utc>,
        /// Expiration instant.
        expires_at: DateTime<Utc>,
    },
}

impl CacheEntry {
    /// Construct a positive entry.
    pub fn positive(fact: Fact, expires_at: DateTime<Utc>) -> Self {
        Self::Positive { fact, expires_at }
    }

    /// Construct a negative entry.
    pub fn negative(
        reason: impl Into<String>,
        message: impl Into<String>,
        observed_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Self {
        Self::Negative {
            reason: reason.into(),
            message: message.into(),
            observed_at,
            expires_at,
        }
    }

    /// Expiration instant for either entry kind.
    pub fn expires_at(&self) -> DateTime<Utc> {
        match self {
            Self::Positive { expires_at, .. } | Self::Negative { expires_at, .. } => *expires_at,
        }
    }

    /// Whether this entry is expired at `now`.
    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at() <= now
    }
}

/// Cache abstraction for enrichment results.
///
/// Implementations store exact [`CacheKey`] entries. `entries_for_entity` is a
/// scoped lookup by `(tenant, entity_type, entity, source)` so callers do not
/// need to predict which fact keys a provider will emit. A future store-backed
/// implementation can map this directly onto the server database without this
/// crate depending on the server crate.
#[async_trait]
pub trait EnrichmentCache: Send + Sync {
    /// Read one exact non-expired entry.
    async fn get(&self, key: &CacheKey) -> CacheResult<Option<CacheEntry>>;

    /// Read all non-expired entries for one provider/entity scope.
    async fn entries_for_entity(
        &self,
        tenant_id: &str,
        entity: &Entity,
        source: &str,
    ) -> CacheResult<Vec<(String, CacheEntry)>>;

    /// Insert or replace an entry.
    async fn put(&self, key: CacheKey, entry: CacheEntry) -> CacheResult<()>;

    /// Remove an exact entry. Returns whether an entry existed.
    async fn remove(&self, key: &CacheKey) -> CacheResult<bool>;
}

#[async_trait]
impl<C> EnrichmentCache for Arc<C>
where
    C: EnrichmentCache + ?Sized,
{
    async fn get(&self, key: &CacheKey) -> CacheResult<Option<CacheEntry>> {
        (**self).get(key).await
    }

    async fn entries_for_entity(
        &self,
        tenant_id: &str,
        entity: &Entity,
        source: &str,
    ) -> CacheResult<Vec<(String, CacheEntry)>> {
        (**self)
            .entries_for_entity(tenant_id, entity, source)
            .await
    }

    async fn put(&self, key: CacheKey, entry: CacheEntry) -> CacheResult<()> {
        (**self).put(key, entry).await
    }

    async fn remove(&self, key: &CacheKey) -> CacheResult<bool> {
        (**self).remove(key).await
    }
}

/// Thread-safe in-memory cache implementation suitable for CLI use and tests.
#[derive(Debug, Default)]
pub struct InMemoryCache {
    entries: RwLock<HashMap<CacheKey, CacheEntry>>,
}

impl InMemoryCache {
    /// Number of currently retained entries, including expired entries not yet pruned.
    pub fn len(&self) -> usize {
        self.entries.read().map(|entries| entries.len()).unwrap_or(0)
    }

    /// Whether the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Remove all entries.
    pub fn clear(&self) {
        if let Ok(mut entries) = self.entries.write() {
            entries.clear();
        }
    }

    fn prune_expired(entries: &mut HashMap<CacheKey, CacheEntry>) {
        let now = Utc::now();
        entries.retain(|_, entry| !entry.is_expired_at(now));
    }
}

#[async_trait]
impl EnrichmentCache for InMemoryCache {
    async fn get(&self, key: &CacheKey) -> CacheResult<Option<CacheEntry>> {
        let mut entries = self
            .entries
            .write()
            .map_err(|_| CacheError::backend("in-memory cache lock poisoned"))?;
        Self::prune_expired(&mut entries);
        Ok(entries.get(key).cloned())
    }

    async fn entries_for_entity(
        &self,
        tenant_id: &str,
        entity: &Entity,
        source: &str,
    ) -> CacheResult<Vec<(String, CacheEntry)>> {
        let canonical = canonical_entity_value(entity);
        let mut entries = self
            .entries
            .write()
            .map_err(|_| CacheError::backend("in-memory cache lock poisoned"))?;
        Self::prune_expired(&mut entries);
        let mut out: Vec<(String, CacheEntry)> = entries
            .iter()
            .filter(|(key, _)| {
                key.tenant_id == tenant_id
                    && key.entity_type == entity.kind
                    && key.entity == canonical
                    && key.source == source
            })
            .map(|(key, entry)| (key.key.clone(), entry.clone()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    async fn put(&self, key: CacheKey, entry: CacheEntry) -> CacheResult<()> {
        let mut entries = self
            .entries
            .write()
            .map_err(|_| CacheError::backend("in-memory cache lock poisoned"))?;
        entries.insert(key, entry);
        Ok(())
    }

    async fn remove(&self, key: &CacheKey) -> CacheResult<bool> {
        let mut entries = self
            .entries
            .write()
            .map_err(|_| CacheError::backend("in-memory cache lock poisoned"))?;
        Ok(entries.remove(key).is_some())
    }
}
