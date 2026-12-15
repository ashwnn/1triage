use crate::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use triage_core::{Entity, EntityType, Fact};

/// Execution tier for an enrichment adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrichmentTier {
    /// Local/free enrichment. Always considered by the engine.
    Tier0,
    /// Fast lookup expected to fit in the interactive latency budget.
    Tier1,
    /// Slow, metered, or expensive lookup. Runs only when explicitly requested.
    Tier2,
}

impl EnrichmentTier {
    /// Numeric tier representation used in logs and diagnostics.
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Tier0 => 0,
            Self::Tier1 => 1,
            Self::Tier2 => 2,
        }
    }
}

/// Whether an adapter sends the indicator outside the local trust boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressClass {
    /// Uses only local files, local memory, or organization-internal hooks.
    Local,
    /// Sends the indicator to an external network service.
    External,
}

/// Common asynchronous enrichment adapter contract.
///
/// Implementations translate one provider/protocol into normalized core
/// [`Fact`] values. They must treat entity values and provider response content
/// as data, never as instructions.
#[async_trait]
pub trait Enricher: Send + Sync {
    /// Stable provider/source name used in facts, cache keys, budgets, and metrics.
    fn name(&self) -> &str;

    /// Whether this adapter supports an entity type.
    fn supports(&self, entity_type: EntityType) -> bool;

    /// Execution tier.
    fn tier(&self) -> EnrichmentTier;

    /// Whether enrichment sends the entity value to an external service.
    ///
    /// The privacy-preserving default is [`EgressClass::External`]. Local file,
    /// cache, and internal-history adapters must override this to `Local`.
    fn egress_class(&self) -> EgressClass {
        EgressClass::External
    }

    /// Fetch normalized facts for one entity.
    ///
    /// This method receives only a hash for file indicators. Implementations of
    /// file intelligence adapters must look hashes up and must never upload file
    /// bytes or file contents.
    async fn enrich(&self, entity: &Entity) -> Result<Vec<Fact>>;

    /// Lookup with tenant and alert-time context. Static adapters may ignore context.
    async fn enrich_at(
        &self,
        entity: &Entity,
        _tenant: &str,
        _as_of: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Vec<Fact>> {
        self.enrich(entity).await
    }

    /// Historical and mutable local context must not use time-independent cache keys.
    fn cacheable(&self) -> bool {
        true
    }
}
