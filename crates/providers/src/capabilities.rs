use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// Typed question kinds a provider can answer, mirroring [`triage_core::QuestionKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuestionType {
    /// Yes/no probability question.
    Noul,
    /// Selection from a fixed option set.
    Choice,
    /// Position on an ordered scale.
    Score,
}

impl fmt::Display for QuestionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Noul => "noul",
            Self::Choice => "choice",
            Self::Score => "score",
        })
    }
}

/// Input modalities a provider can evaluate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Modality {
    /// Text or JSON state.
    Text,
    /// Image inputs.
    Image,
    /// Audio inputs.
    Audio,
    /// Video inputs.
    Video,
}

/// Declared capabilities of a configured decision provider.
///
/// Capabilities are validated against question packs at startup. They are
/// static adapter declarations; they do not probe the live endpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderCapabilities {
    /// Adapter type, for example `openrouter`, `foundry`, `mock`.
    pub provider: String,
    /// Configured model or deployment name.
    pub model: String,
    /// Question types the adapter can serve.
    pub question_types: BTreeSet<QuestionType>,
    /// Context window in tokens when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u64>,
    /// Input modalities the adapter forwards. Current adapters are text-only.
    pub input_modalities: BTreeSet<Modality>,
    /// Whether the provider's probabilities are calibrated decision-model
    /// outputs. Emulation adapters (`logprob`, `mock`) are always `false`.
    pub calibrated: bool,
}

impl ProviderCapabilities {
    /// Construct capabilities for a text-only provider answering all three
    /// question types.
    pub fn full_text(
        provider: impl Into<String>,
        model: impl Into<String>,
        calibrated: bool,
    ) -> Self {
        Self {
            provider: provider.into(),
            model: model.into(),
            question_types: [
                QuestionType::Noul,
                QuestionType::Choice,
                QuestionType::Score,
            ]
            .into_iter()
            .collect(),
            context_window: None,
            input_modalities: [Modality::Text].into_iter().collect(),
            calibrated,
        }
    }

    /// Whether the provider declares support for a question type.
    pub fn supports(&self, kind: QuestionType) -> bool {
        self.question_types.contains(&kind)
    }
}
