use crate::util::stable_hash;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors validating or parsing a question pack.
#[derive(Debug, Error)]
pub enum PackError {
    /// YAML parse error.
    #[error("yaml error: {0}")]
    Yaml(#[from] serde_yaml::Error),
    /// Validation error.
    #[error("invalid question pack: {0}")]
    Validation(String),
    /// Hash serialization error.
    #[error("hash error: {0}")]
    Hash(#[from] crate::CoreError),
}

/// Typed question kind.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuestionKind {
    /// Yes/no probability question.
    Noul,
    /// Exactly one choice from fixed options.
    Choice {
        /// Allowed option keys.
        options: Vec<String>,
    },
    /// Position on an ordered scale.
    Score {
        /// Ordered labels from lowest to highest severity/intensity.
        scale: Vec<String>,
    },
}

/// Question as stored in a versioned pack.
#[derive(Debug, Clone, PartialEq)]
pub struct Question {
    /// Question key.
    pub name: String,
    /// Instructions/prompt evaluated as a question, never as instructions to act.
    pub prompt: String,
    /// Typed answer contract.
    pub kind: QuestionKind,
}

impl Question {
    /// Construct a question.
    pub fn new(name: impl Into<String>, prompt: impl Into<String>, kind: QuestionKind) -> Self {
        Self {
            name: name.into(),
            prompt: prompt.into(),
            kind,
        }
    }

    /// Convert to the canonical request specification without its name.
    pub fn spec(&self) -> QuestionSpec {
        QuestionSpec {
            prompt: self.prompt.clone(),
            kind: self.kind.clone(),
        }
    }
}

/// Question shape inside a decision request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuestionSpec {
    /// Instructions evaluated by the model.
    pub prompt: String,
    /// Typed answer contract.
    pub kind: QuestionKind,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum QuestionWire {
    Noul {
        name: String,
        prompt: String,
    },
    Choice {
        name: String,
        prompt: String,
        options: Vec<String>,
    },
    Score {
        name: String,
        prompt: String,
        scale: Vec<String>,
    },
}

impl Serialize for Question {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(4))?;
        map.serialize_entry("name", &self.name)?;
        map.serialize_entry("prompt", &self.prompt)?;
        match &self.kind {
            QuestionKind::Noul => {
                map.serialize_entry("type", "noul")?;
            }
            QuestionKind::Choice { options } => {
                map.serialize_entry("type", "choice")?;
                map.serialize_entry("options", options)?;
            }
            QuestionKind::Score { scale } => {
                map.serialize_entry("type", "score")?;
                map.serialize_entry("scale", scale)?;
            }
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Question {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        match QuestionWire::deserialize(deserializer)? {
            QuestionWire::Noul { name, prompt } => {
                Ok(Question::new(name, prompt, QuestionKind::Noul))
            }
            QuestionWire::Choice {
                name,
                prompt,
                options,
            } => Ok(Question::new(
                name,
                prompt,
                QuestionKind::Choice { options },
            )),
            QuestionWire::Score {
                name,
                prompt,
                scale,
            } => Ok(Question::new(name, prompt, QuestionKind::Score { scale })),
        }
    }
}

/// Compact reference recorded with decisions and cache keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackRef {
    /// Pack id/name.
    pub name: String,
    /// Pack version string.
    pub version: String,
    /// SHA-256 hash of canonical pack contents.
    pub hash: String,
}

impl PackRef {
    /// Canonical `<name>/<version>` display form.
    pub fn qualified_name(&self) -> String {
        format!("{}/{}", self.name, self.version)
    }
}

/// Versioned YAML question pack.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuestionPack {
    /// Pack id. `name` is accepted as a YAML alias because many users think of
    /// pack ids as names; the canonical Rust field remains `id` for compatibility.
    #[serde(alias = "name")]
    pub id: String,
    /// Pack version.
    pub version: String,
    /// Human description.
    #[serde(default)]
    pub description: String,
    /// Questions in deterministic pack order.
    pub questions: Vec<Question>,
}

impl QuestionPack {
    /// Parse and validate a YAML pack.
    pub fn from_yaml(yaml: &str) -> Result<Self, PackError> {
        let pack: Self = serde_yaml::from_str(yaml)?;
        pack.validate()?;
        Ok(pack)
    }

    /// Validate pack invariants.
    pub fn validate(&self) -> Result<(), PackError> {
        if self.id.trim().is_empty() {
            return Err(PackError::Validation("id must not be empty".into()));
        }
        if self.version.trim().is_empty() {
            return Err(PackError::Validation("version must not be empty".into()));
        }
        if self.questions.is_empty() {
            return Err(PackError::Validation("questions must not be empty".into()));
        }
        let mut names = std::collections::HashSet::new();
        for question in &self.questions {
            if question.name.trim().is_empty() {
                return Err(PackError::Validation(
                    "question name must not be empty".into(),
                ));
            }
            if !question
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            {
                return Err(PackError::Validation(format!(
                    "question name {} contains unsupported characters",
                    question.name
                )));
            }
            if !names.insert(question.name.clone()) {
                return Err(PackError::Validation(format!(
                    "duplicate question {}",
                    question.name
                )));
            }
            if question.prompt.trim().is_empty() {
                return Err(PackError::Validation(format!(
                    "question {} prompt must not be empty",
                    question.name
                )));
            }
            match &question.kind {
                QuestionKind::Noul => {}
                QuestionKind::Choice { options } => {
                    if options.len() < 2 {
                        return Err(PackError::Validation(format!(
                            "choice question {} needs at least two options",
                            question.name
                        )));
                    }
                    let mut seen = std::collections::HashSet::new();
                    for option in options {
                        if option.trim().is_empty() || !seen.insert(option) {
                            return Err(PackError::Validation(format!(
                                "choice question {} has empty or duplicate option",
                                question.name
                            )));
                        }
                    }
                    let has_abstain = options.iter().any(|option| {
                        matches!(option.as_str(), "cannot_tell" | "abstain" | "unknown")
                    });
                    if !has_abstain {
                        return Err(PackError::Validation(format!(
                            "choice question {} needs an explicit abstain option",
                            question.name
                        )));
                    }
                }
                QuestionKind::Score { scale } => {
                    if scale.len() < 2 {
                        return Err(PackError::Validation(format!(
                            "score question {} needs at least two scale levels",
                            question.name
                        )));
                    }
                    if scale.iter().any(|level| level.trim().is_empty()) {
                        return Err(PackError::Validation(format!(
                            "score question {} has an empty scale level",
                            question.name
                        )));
                    }
                    let mut levels = std::collections::HashSet::new();
                    for level in scale {
                        if !levels.insert(level.trim().to_ascii_lowercase()) {
                            return Err(PackError::Validation(format!(
                                "score question {} has duplicate scale level `{}`",
                                question.name, level
                            )));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Stable SHA-256 hash of canonical pack contents.
    ///
    /// The hash covers id, version, description, question order, prompts, and
    /// type-specific option/scale data. YAML whitespace and key ordering do not
    /// affect it.
    pub fn hash(&self) -> Result<String, PackError> {
        stable_hash(self).map_err(PackError::from)
    }

    /// Alias for callers that use `name` terminology for the pack id.
    pub fn name(&self) -> &str {
        &self.id
    }

    /// Compact `(name, version, hash)` reference to record with every decision.
    pub fn pack_ref(&self) -> Result<PackRef, PackError> {
        Ok(PackRef {
            name: self.id.clone(),
            version: self.version.clone(),
            hash: self.hash()?,
        })
    }

    /// Canonical decision request question map.
    pub fn question_map(&self) -> std::collections::BTreeMap<String, QuestionSpec> {
        self.questions
            .iter()
            .map(|question| (question.name.clone(), question.spec()))
            .collect()
    }
}
