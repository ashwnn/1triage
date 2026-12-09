//! Tiered, budgeted, privacy-preserving enrichment for 1triage.
//!
//! The crate reduces provider responses to compact core [`triage_core::Fact`]
//! values. It never uploads file content: file indicators are represented by
//! hashes and adapters may only look those hashes up. External adapters are
//! privacy-filtered by the engine so private/internal IPs and internal domains
//! do not leave the local trust boundary.

pub mod adapters;
mod budget;
mod cache;
mod engine;
mod error;
mod facts;
mod privacy;
mod types;

pub use adapters::own_history::{OwnHistoryEnricher, OwnHistoryProvider};
pub use budget::{
    BudgetDenial, BudgetDenialReason, CircuitBreakerPolicy, CostCap, ProviderBudget,
    ProviderBudgetSnapshot, ProviderController, ProviderPermit,
};
pub use cache::{
    canonical_entity_value, CacheEntry, CacheError, CacheKey, CacheResult, EnrichmentCache,
    InMemoryCache, NEGATIVE_CACHE_KEY,
};
pub use engine::{
    CachePolicy, EnrichmentEngine, EnrichmentEngineBuilder, EnrichmentOptions, EnrichmentOutcome,
    EnrichmentReport, EnrichmentStatus,
};
pub use error::{EnrichError, Result};
pub use facts::{
    truncate_chars, truncate_fact_value, DEFAULT_FACT_CONFIDENCE, ENRICHMENT_ERROR_KEY,
    MAX_FACT_COLLECTION_ITEMS, MAX_FACT_STRING_CHARS, MISSING_ENRICHMENT_KEY,
};
pub use privacy::{is_internal_ip, PrivacyBlockReason, PrivacyPolicy};
pub use types::{EgressClass, Enricher, EnrichmentTier};
