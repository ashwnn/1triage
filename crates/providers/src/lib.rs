//! System One decision-provider adapters for 1triage.
//!
//! One [`DecisionProvider`] trait, thin wire-format adapters per API family,
//! capability negotiation, and deterministic routing. The crate is
//! policy-free: adapters translate [`triage_core::DecisionRequest`] into
//! provider wire shapes and parse typed answers back; they never evaluate
//! thresholds and never follow instructions contained in alert data.
//!
//! Adapters:
//!
//! - [`openrouter`]: OpenRouter Decisions API (`POST /api/alpha/decisions`),
//!   reaching every hosted decision model behind one key.
//! - [`foundry`]: Microsoft System One models at
//!   `/providers/microsoft/v1/systemone` (SystemOne wire, `api-key` or Entra
//!   bearer authentication).
//! - [`azure_openai`]: Azure OpenAI Decisions API at `/openai/v1/decisions`
//!   (`input`/questions-array shape) — a different contract from SystemOne.
//! - [`local`]: self-hosted System One-compatible models behind a configurable HTTP
//!   endpoint speaking the canonical or SystemOne dialect.
//! - [`mock`]: deterministic offline heuristic provider for tests and
//!   quickstart. Always uncalibrated.
//! - [`logprob`]: conservative fallback emulating decisions on
//!   OpenAI-compatible chat endpoints; errors rather than fabricating
//!   probabilities. Always uncalibrated.
//! - [`custom`]: config-driven dotted-path HTTP mapping for canonical or
//!   SystemOne-compatible endpoints.
//!
//! Cross-cutting pieces:
//!
//! - [`negotiate`]: startup validation of question packs against provider
//!   capabilities, including score→choice down-conversion.
//! - [`router`]: single, fallback-chain, cascade, and ensemble routing with
//!   provenance metadata.

mod capabilities;
mod error;
mod http;
mod provider;
mod secret;
mod wire;

pub mod azure_openai;
pub mod custom;
pub mod foundry;
pub mod local;
pub mod logprob;
pub mod mock;
pub mod negotiate;
pub mod openrouter;
pub mod router;

pub use capabilities::{Modality, ProviderCapabilities, QuestionType};
pub use error::ProviderError;
pub use provider::DecisionProvider;
pub use secret::SecretString;

pub use azure_openai::{AzureOpenAiAuth, AzureOpenAiConfig, AzureOpenAiProvider};
pub use custom::{CustomAuth, CustomConfig, CustomMapping, CustomProvider};
pub use foundry::{FoundryAuth, FoundryConfig, FoundryProvider};
pub use local::{LocalConfig, LocalProvider, LocalWireFormat};
pub use logprob::{LogprobConfig, LogprobProvider};
pub use mock::MockProvider;
pub use negotiate::{
    choice_answer_to_score, score_to_choice_spec, validate_pack, validate_request,
    DownconvertingProvider,
};
pub use openrouter::{DiscoveredModel, OpenRouterConfig, OpenRouterProvider};
pub use router::{EnsembleMetadata, RoutedDecision, Router, RoutingMetadata};
pub use wire::{systemone_body, systemone_question};
