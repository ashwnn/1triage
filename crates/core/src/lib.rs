//! Core domain types and deterministic logic for 1triage.

mod decision;
mod model;
mod pack;
mod policy;
mod redact;
mod state;
mod util;

pub use decision::{Answer, DecisionRequest, DecisionResponse, ModelInfo, PolicyValue, Usage};
pub use model::{Alert, Entity, EntityType, Fact, RuleRef, Source};
pub use pack::{Question, QuestionKind, QuestionPack, QuestionSpec};
pub use policy::{PolicyAction, PolicyOutcome, PolicySet};
pub use redact::{RedactionError, Redactor};
pub use state::{StateBuildError, StateBuilder};
pub use util::{canonical_json, stable_hash, CoreError};
