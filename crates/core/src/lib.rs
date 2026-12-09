//! Core domain types and deterministic logic for 1triage.
//!
//! Everything in this crate is data modeling or pure deterministic evaluation.
//! Alert, model, and agent text is never executed or interpreted as instructions.

mod decision;
mod injection;
mod model;
mod pack;
mod policy;
mod redact;
mod state;
mod util;

pub use decision::{
    Answer, AnswerValidationError, DecisionRequest, DecisionResponse, ModelInfo, PolicyValue, Usage,
};
pub use injection::{
    assess_prompt_injection, injection_probability_floor, PromptInjectionAssessment,
    PromptInjectionHit,
};
pub use model::{
    matching_facts, Alert, Entities, Entity, EntityType, Fact, FactValidationError, RuleRef,
    Severity, Source,
};
pub use pack::{PackRef, Question, QuestionKind, QuestionPack, QuestionSpec};
pub use policy::{
    DefaultPolicy, Expression, ExpressionResult, PolicyAction, PolicyConfig, PolicyContext,
    PolicyEngine, PolicyEntry, PolicyError, PolicyExplanation, PolicyOutcome, PolicyRule,
    PolicySet,
};
pub use redact::{RedactionConfig, RedactionError, RedactionRule, Redactor, TokenizationMap};
pub use state::{
    estimate_tokens, BuiltState, StateBudget, StateBuildError, StateBuilder, TruncationInfo,
};
pub use util::{
    canonical_json, canonical_json_value, new_id, sha256_hex, stable_hash, time_bucket_epoch,
    utc_now, CoreError,
};
