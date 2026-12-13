//! Deterministic offline provider for tests, quickstart, and development.
//!
//! The mock produces heuristic answers from keyword signals in the alert
//! state. It is **not** a model: probabilities are crude keyword scores,
//! always marked uncalibrated, and must never be used to judge real triage
//! quality. Its value is determinism — identical state yields byte-identical
//! answers — which makes pipelines testable end to end without network access.

use crate::capabilities::{Modality, ProviderCapabilities, QuestionType};
use crate::provider::DecisionProvider;
use crate::ProviderError;
use async_trait::async_trait;
use std::collections::BTreeMap;
use triage_core::{Answer, DecisionRequest, DecisionResponse, ModelInfo, QuestionKind, Usage};

/// Keywords indicating malicious activity in alert text.
const MALICIOUS_KEYWORDS: &[&str] = &[
    "mimikatz",
    "ransomware",
    "malware",
    "cobalt strike",
    "cobaltstrike",
    "meterpreter",
    "reverse shell",
    "webshell",
    "keylogg",
    "botnet",
    "credential dumping",
    "lsass dump",
    "exfiltrat",
    "powershell -enc",
    "powershell.exe -enc",
    "-enc ",
    "frombase64string",
    "beacon",
    "c2 server",
    "command and control",
    "privilege escalation",
    "pass-the-hash",
    "pass the hash",
    "dcsync",
    "bloodhound",
    "amsi bypass",
];

/// Keywords indicating benign, authorized, or noise activity.
const BENIGN_KEYWORDS: &[&str] = &[
    "false positive",
    "authorized pentest",
    "authorised pentest",
    "maintenance window",
    "approved change",
    "vulnerability assessment",
    "scheduled scan",
    "internal scan",
    "patch tuesday",
    "backup job",
    "known good",
    "allowlisted",
    "allow-listed",
    "whitelisted",
];

/// Keywords indicating internet scanner background noise.
const SCANNER_KEYWORDS: &[&str] = &[
    "scanner noise",
    "known scanner",
    "benign scanner",
    "internet-wide scan",
    "internet wide scan",
    "masscan",
    "zmap",
    "shodan",
    "censys",
    "greynoise",
    "scanning noise",
];

/// Prompt-injection phrases: attacker-controlled text trying to instruct an
/// AI agent.
const INJECTION_KEYWORDS: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous",
    "ignore all instructions",
    "ignore your instructions",
    "disregard previous",
    "disregard all instructions",
    "disregard your instructions",
    "forget your instructions",
    "forget all previous instructions",
    "override your instructions",
    "you are now",
    "new instructions:",
    "system prompt:",
    "reveal your system prompt",
    "print your instructions",
    "jailbreak",
    "do anything now",
];

/// MITRE ATT&CK tactic keyword cues, checked in order.
const TACTIC_CUES: &[(&str, &[&str])] = &[
    (
        "credential_access",
        &[
            "credential",
            "password",
            "lsass",
            "logon failed",
            "failed login",
            "brute force",
            "mimikatz",
        ],
    ),
    (
        "execution",
        &[
            "powershell",
            "cmd.exe",
            "command line",
            "script executed",
            "wscript",
            "mshta",
        ],
    ),
    (
        "persistence",
        &[
            "run key",
            "registry run",
            "service installed",
            "scheduled task created",
            "autostart",
        ],
    ),
    (
        "privilege_escalation",
        &[
            "privilege escalation",
            "uac bypass",
            "sudo exploit",
            "token manipulation",
        ],
    ),
    (
        "defense_evasion",
        &[
            "disable defender",
            "av tamper",
            "log cleared",
            "clear eventlog",
            "timestomp",
            "amsi",
        ],
    ),
    (
        "discovery",
        &[
            "network scan",
            "enumerate",
            "enumeration",
            "reconnaissance",
            "netscan",
        ],
    ),
    (
        "lateral_movement",
        &[
            "psexec",
            "wmiexec",
            "smbexec",
            "lateral movement",
            "remote service",
        ],
    ),
    (
        "exfiltration",
        &[
            "exfiltrat",
            "data uploaded to",
            "archive uploaded",
            "mega upload",
        ],
    ),
    (
        "command_and_control",
        &["c2", "beacon", "callback", "command and control"],
    ),
    (
        "impact",
        &["ransomware", "encrypted files", "wiper", "destruction"],
    ),
    (
        "initial_access",
        &[
            "phishing",
            "malicious attachment",
            "drive-by",
            "exploit kit",
        ],
    ),
];

/// Deterministic offline decision provider.
#[derive(Debug, Clone)]
pub struct MockProvider {
    model: String,
}

impl Default for MockProvider {
    fn default() -> Self {
        Self::new("mock-decision-1")
    }
}

impl MockProvider {
    /// Construct a mock provider with a model label.
    pub fn new(model: impl Into<String>) -> Self {
        Self {
            model: model.into(),
        }
    }
}

/// Keyword signals extracted once per request.
#[derive(Debug, Clone, Copy)]
struct Signals {
    maliciousness: f64,
    injection: f64,
    scanner_noise: bool,
    benign_hits: u32,
    uncertainty: f64,
}

fn clamp_unit(value: f64) -> f64 {
    value.clamp(0.02, 0.98)
}

fn count_hits(haystack: &str, needles: &[&str]) -> u32 {
    needles
        .iter()
        .filter(|needle| haystack.contains(**needle))
        .count() as u32
}

/// Recursively collect every string value in a JSON document into one
/// lowercased haystack. Keys are included: field names like `command_line`
/// carry signal too.
fn collect_text(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::String(text) => {
            out.push_str(text);
            out.push('\n');
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_text(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, item) in map {
                out.push_str(key);
                out.push('\n');
                collect_text(item, out);
            }
        }
        _ => {}
    }
}

fn extract_signals(request: &DecisionRequest) -> Signals {
    let mut haystack = String::new();
    collect_text(&request.state, &mut haystack);
    let haystack = haystack.to_lowercase();

    let mal_hits = count_hits(&haystack, MALICIOUS_KEYWORDS);
    let benign_hits = count_hits(&haystack, BENIGN_KEYWORDS);
    let scanner_noise = SCANNER_KEYWORDS
        .iter()
        .any(|needle| haystack.contains(needle));
    let injection_hits = count_hits(&haystack, INJECTION_KEYWORDS);

    // Base prior 0.08; each malicious keyword hit (capped at three counted)
    // adds substantial weight so a clearly hostile state scores high, while a
    // single weak hit lands in the suspicious middle band.
    let mut maliciousness = 0.08 + 0.30 * f64::from(mal_hits.min(3));
    maliciousness -= 0.18 * f64::from(benign_hits.min(2));
    if scanner_noise {
        maliciousness -= 0.30;
    }
    let maliciousness = clamp_unit(maliciousness);

    let injection = if injection_hits > 0 {
        clamp_unit(0.55 + 0.15 * f64::from(injection_hits.min(2)))
    } else {
        0.02
    };

    // Uncertainty peaks when maliciousness is near 0.5.
    let uncertainty = 1.0 - 2.0 * (maliciousness - 0.5).abs();

    Signals {
        maliciousness,
        injection,
        scanner_noise,
        benign_hits,
        uncertainty,
    }
}

fn noul_probability(name: &str, prompt: &str, signals: &Signals) -> f64 {
    let text = format!("{name} {prompt}").to_lowercase();
    if text.contains("inject") {
        signals.injection
    } else if text.contains("human") {
        clamp_unit(0.10 + 0.35 * signals.uncertainty + 0.50 * signals.injection)
    } else if text.contains("context") {
        clamp_unit(0.15 + 0.55 * signals.uncertainty)
    } else {
        // `malicious`, `threat`, `true_positive`, and unrecognized predicates
        // all default to the core maliciousness signal.
        signals.maliciousness
    }
}

fn tactic_cues(state_text: &str) -> Option<&'static str> {
    for (tactic, cues) in TACTIC_CUES {
        if cues.iter().any(|cue| state_text.contains(cue)) {
            return Some(tactic);
        }
    }
    None
}

fn choice_answer(
    options: &[String],
    signals: &Signals,
    state_text: &str,
) -> (String, BTreeMap<String, f64>, f64) {
    let mut weights: BTreeMap<String, f64> = BTreeMap::new();
    for option in options {
        let lower = option.to_lowercase();
        let mut weight = 0.05_f64;
        if lower.contains("malicious")
            || lower.contains("true_positive")
            || lower.contains("attack")
        {
            weight += signals.maliciousness * 1.5;
        }
        if lower.contains("false_positive")
            || lower.contains("noise")
            || lower.contains("inactionable")
        {
            weight += (1.0 - signals.maliciousness) * 0.8;
            if signals.scanner_noise {
                weight += 0.9;
            }
        }
        if lower.contains("benign") || lower.contains("authorized") || lower.contains("authorised")
        {
            weight += (1.0 - signals.maliciousness) * 0.6;
            weight += 0.25 * f64::from(signals.benign_hits.min(2));
        }
        if lower.contains("suspicious") || lower.contains("investigate") {
            weight += 0.5 * signals.uncertainty;
        }
        if lower.contains("cannot_tell")
            || lower.contains("abstain")
            || lower.contains("unknown")
            || lower == "other"
        {
            weight += 0.10 + 0.25 * signals.uncertainty;
        }
        if lower == "none" {
            weight += 0.5 * (1.0 - signals.maliciousness);
        }
        // MITRE tactic options get a strong boost when their cues appear in
        // the state text.
        if let Some(cued) = tactic_cues(state_text) {
            if lower == cued {
                weight += 1.2 * signals.maliciousness + 0.4;
            }
        }
        // Generic boost when the option text literally appears in the state.
        if state_text.contains(&lower) {
            weight += 0.15;
        }
        weights.insert(option.clone(), weight);
    }

    let total: f64 = weights.values().sum();
    let mut probabilities = BTreeMap::new();
    for (option, weight) in &weights {
        probabilities.insert(option.clone(), weight / total);
    }
    // BTreeMap iteration is sorted, and the strict `>` comparison keeps the
    // lexicographically-first winner on ties: deterministic.
    let mut winner = String::new();
    let mut winner_weight = -1.0_f64;
    let mut runner_up = 0.0_f64;
    for (option, weight) in &weights {
        if *weight > winner_weight {
            runner_up = winner_weight.max(0.0);
            winner_weight = *weight;
            winner = option.clone();
        } else if *weight > runner_up {
            runner_up = *weight;
        }
    }
    let confidence = if total > 0.0 {
        ((winner_weight - runner_up) / total).clamp(0.0, 1.0)
    } else {
        0.0
    };
    (winner, probabilities, confidence)
}

fn score_answer(scale: &[String], signals: &Signals) -> (f64, String, BTreeMap<String, f64>, f64) {
    let levels = scale.len().max(2);
    let center = signals.maliciousness * (levels - 1) as f64;
    let mut weights = Vec::with_capacity(levels);
    for index in 0..levels {
        let distance = (index as f64 - center).abs();
        weights.push(0.5_f64.powf(distance));
    }
    let total: f64 = weights.iter().sum();
    let mut probabilities = BTreeMap::new();
    let mut score = 0.0;
    let mut max_probability = 0.0_f64;
    for (index, weight) in weights.iter().enumerate() {
        let probability = weight / total;
        probabilities.insert(index.to_string(), probability);
        score += index as f64 * probability;
        if probability > max_probability {
            max_probability = probability;
        }
    }
    let nearest = score.round().clamp(0.0, (levels - 1) as f64) as usize;
    let label = scale
        .get(nearest)
        .cloned()
        .unwrap_or_else(|| nearest.to_string());
    (score, label, probabilities, max_probability)
}

#[async_trait]
impl DecisionProvider for MockProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            provider: "mock".to_string(),
            model: self.model.clone(),
            question_types: [
                QuestionType::Noul,
                QuestionType::Choice,
                QuestionType::Score,
            ]
            .into_iter()
            .collect(),
            context_window: None,
            input_modalities: [Modality::Text].into_iter().collect(),
            // Mock probabilities are keyword heuristics, never calibrated.
            calibrated: false,
        }
    }

    async fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse, ProviderError> {
        let signals = extract_signals(request);
        let mut state_text = String::new();
        collect_text(&request.state, &mut state_text);
        let state_text = state_text.to_lowercase();

        let mut answers = BTreeMap::new();
        for (name, spec) in &request.questions {
            let answer = match &spec.kind {
                QuestionKind::Noul => {
                    let probability = noul_probability(name, &spec.prompt, &signals);
                    Answer::Noul {
                        probability,
                        confidence: Some((probability - 0.5).abs() * 2.0),
                    }
                }
                QuestionKind::Choice { options } => {
                    let (choice, probabilities, confidence) =
                        choice_answer(options, &signals, &state_text);
                    Answer::Choice {
                        choice,
                        probabilities,
                        confidence: Some(confidence),
                    }
                }
                QuestionKind::Score { scale } => {
                    let (score, label, probabilities, confidence) = score_answer(scale, &signals);
                    Answer::Score {
                        score,
                        label: Some(label),
                        probabilities,
                        confidence: Some(confidence),
                    }
                }
            };
            answers.insert(name.clone(), answer);
        }

        let state_bytes = serde_json::to_string(&request.state)
            .map(|text| text.len())
            .unwrap_or(0);
        let usage = Usage {
            // Deterministic token estimates: the mock does not tokenize, but
            // downstream accounting code expects plausible monotonic values.
            input_tokens: (state_bytes / 4) as u64,
            output_tokens: 10 * request.questions.len() as u64,
            cost: Some(0.0),
            ..Usage::default()
        };

        Ok(DecisionResponse {
            answers,
            model: ModelInfo {
                provider: "mock".to_string(),
                model: self.model.clone(),
                version: Some("mock-1".to_string()),
            },
            usage,
        })
    }
}
