//! Offline evaluation record types and deterministic statistical primitives.
#![warn(missing_docs)]

pub mod analysis;
pub mod contrast;
pub mod drift;
pub mod fact_rules;
pub mod metrics;
pub mod partition;
pub mod record;
pub mod report;
pub mod score;
mod views;

pub use analysis::{
    analyze, evaluate_gates, summary, Analysis, AnalysisConfig, GateFailure, Gates,
};
pub use report::{render_html, write_charts, ReportContext};
