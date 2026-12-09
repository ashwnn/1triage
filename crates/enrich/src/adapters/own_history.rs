use crate::{EgressClass, Enricher, EnrichmentTier, Result};
use async_trait::async_trait;
use std::collections::HashSet;
use std::sync::Arc;
use triage_core::{Entity, EntityType, Fact};

/// Interface implemented by the server (or another host) to supply first-party
/// history without creating a circular crate dependency.
///
/// Implementations typically query prior case verdicts, entity prevalence, and
/// active pushed signals. Methods return already-normalized facts. Default
/// methods return no facts so hosts can implement only the signals they have.
#[async_trait]
pub trait OwnHistoryProvider: Send + Sync {
    /// Prior analyst/agent verdict facts relevant to this entity.
    async fn prior_verdict_facts(&self, tenant_id: &str, entity: &Entity) -> Result<Vec<Fact>> {
        let _ = (tenant_id, entity);
        Ok(Vec::new())
    }

    /// First-seen/prevalence/count facts relevant to this entity.
    async fn prevalence_facts(&self, tenant_id: &str, entity: &Entity) -> Result<Vec<Fact>> {
        let _ = (tenant_id, entity);
        Ok(Vec::new())
    }

    /// Currently active operational/contextual signal facts relevant to this entity.
    async fn active_signal_facts(&self, tenant_id: &str, entity: &Entity) -> Result<Vec<Fact>> {
        let _ = (tenant_id, entity);
        Ok(Vec::new())
    }
}

/// Tier-0 adapter over [`OwnHistoryProvider`].
///
/// Because the core [`Enricher`] contract intentionally receives only an
/// `Entity`, construct one cheap adapter per tenant. The provider itself can be
/// shared across tenants because each hook receives `tenant_id` explicitly.
pub struct OwnHistoryEnricher {
    provider: Arc<dyn OwnHistoryProvider>,
    tenant_id: String,
    supported: HashSet<EntityType>,
}

impl OwnHistoryEnricher {
    /// Construct a tenant-scoped adapter around a shared history provider.
    pub fn new(provider: Arc<dyn OwnHistoryProvider>, tenant_id: impl Into<String>) -> Self {
        Self {
            provider,
            tenant_id: tenant_id.into(),
            supported: all_entity_types(),
        }
    }

    /// Restrict supported entity types.
    pub fn with_entity_types(mut self, kinds: impl IntoIterator<Item = EntityType>) -> Self {
        self.supported = kinds.into_iter().collect();
        self
    }
}

#[async_trait]
impl Enricher for OwnHistoryEnricher {
    fn name(&self) -> &str {
        "own_history"
    }

    fn supports(&self, entity_type: EntityType) -> bool {
        self.supported.contains(&entity_type)
    }

    fn tier(&self) -> EnrichmentTier {
        EnrichmentTier::Tier0
    }

    fn egress_class(&self) -> EgressClass {
        EgressClass::Local
    }

    async fn enrich(&self, entity: &Entity) -> Result<Vec<Fact>> {
        let mut facts = self
            .provider
            .prior_verdict_facts(&self.tenant_id, entity)
            .await?;
        facts.extend(
            self.provider
                .prevalence_facts(&self.tenant_id, entity)
                .await?,
        );
        facts.extend(
            self.provider
                .active_signal_facts(&self.tenant_id, entity)
                .await?,
        );
        Ok(facts)
    }
}

fn all_entity_types() -> HashSet<EntityType> {
    [
        EntityType::Host,
        EntityType::User,
        EntityType::Ip,
        EntityType::Domain,
        EntityType::Url,
        EntityType::Process,
        EntityType::Hash,
        EntityType::Cve,
        EntityType::Asset,
        EntityType::Email,
        EntityType::CloudAccount,
        EntityType::Other,
    ]
    .into_iter()
    .collect()
}
