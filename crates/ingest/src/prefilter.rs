//! Deterministic pre-filtering: fingerprint dedupe, time-window grouping,
//! allow/suppress list matching, and hash-based sampling for raw-log mode.
//!
//! Everything here is a pure function of alert content and operator
//! configuration — no randomness, no wall-clock reads inside decision logic —
//! so independent pipeline instances reach identical verdicts for identical
//! inputs. Nothing in this module interprets alert content as instructions;
//! matching is exact-equality or operator-supplied regex over fixed fields.

use crate::normalize_entity_value;
use chrono::{DateTime, Utc};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use triage_core::{Alert, EntityType};

fn sha_hex(input: &[u8]) -> String {
    hex::encode(Sha256::digest(input))
}

/// Bounded TTL cache for duplicate fingerprints.
///
/// Semantics: a fingerprint is a duplicate when it was last seen within the
/// TTL. Repeat sightings refresh the expiry (sliding window), so an ongoing
/// alert storm stays collapsed until it actually quiets down. Expiry uses a
/// caller-supplied clock, which keeps replay and tests deterministic.
pub struct DedupeCache {
    ttl_secs: i64,
    capacity: usize,
    /// fingerprint -> expiry epoch seconds
    entries: HashMap<String, i64>,
    /// (fingerprint, expiry) in insertion order for lazy eviction; may contain
    /// stale entries superseded by refreshes, which are skipped when popped
    order: VecDeque<(String, i64)>,
}

impl DedupeCache {
    /// Construct a cache. `capacity` is bounded and oldest entries evict first.
    pub fn new(ttl_secs: i64, capacity: usize) -> Self {
        Self {
            ttl_secs: ttl_secs.max(1),
            capacity: capacity.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Returns true when the fingerprint was already seen within the TTL.
    /// Sightings refresh the sliding-window expiry.
    pub fn check_and_insert(&mut self, fingerprint: &str, now: DateTime<Utc>) -> bool {
        let now_epoch = now.timestamp();
        let expiry = now_epoch + self.ttl_secs;
        self.evict_expired(now_epoch);
        if let Some(current_expiry) = self.entries.get(fingerprint).copied() {
            if current_expiry > now_epoch {
                // duplicate within the window: refresh expiry and report hit
                self.entries.insert(fingerprint.to_string(), expiry);
                self.order.push_back((fingerprint.to_string(), expiry));
                return true;
            }
        }
        while self.entries.len() >= self.capacity {
            if let Some((oldest, expiry_at_push)) = self.order.pop_front() {
                // only evict when this queue entry is still the live one;
                // refreshed entries have a newer expiry and must survive
                if self.entries.get(&oldest).copied() == Some(expiry_at_push) {
                    self.entries.remove(&oldest);
                }
            } else {
                break;
            }
        }
        self.entries.insert(fingerprint.to_string(), expiry);
        self.order.push_back((fingerprint.to_string(), expiry));
        false
    }

    fn evict_expired(&mut self, now_epoch: i64) {
        self.entries.retain(|_, expiry| *expiry > now_epoch);
    }
}

/// Deterministic grouping key for alerts in a shared time window.
///
/// The key is a compact SHA-256 hash over the source, rule, normalized sorted
/// entities, and the window bucket. Entity values never appear in the key in
/// plaintext, so it is safe to use in logs, metrics, and case identifiers.
pub fn window_group_key(alert: &Alert, window_secs: i64) -> String {
    let window_secs = window_secs.max(1);
    let window = alert.time.timestamp().div_euclid(window_secs);
    let mut entities = alert
        .entities
        .iter()
        .map(|e| {
            format!(
                "{}={}",
                e.kind.as_str(),
                normalize_entity_value(e.kind, &e.value).unwrap_or_else(|| e.value.clone())
            )
        })
        .collect::<Vec<_>>();
    entities.sort();
    entities.dedup();
    let material = serde_json::json!({
        "siem": alert.source.siem,
        "rule": alert.rule.id,
        "entities": entities,
        "window": window,
    });
    sha_hex(
        serde_json::to_string(&material)
            .unwrap_or_default()
            .as_bytes(),
    )
}

/// Allow or suppress action for a match list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListAction {
    /// Matching alerts are always kept (evaluated before every other rule).
    Allow,
    /// Matching alerts are dropped before any model call.
    Suppress,
}

/// One match entry. Multiple fields inside one entry use AND semantics.
///
/// An entry with no conditions matches nothing: a misconfigured empty entry
/// can never silently suppress (or allow) every alert.
#[derive(Debug, Clone)]
pub struct MatchEntry {
    rule_id: Option<String>,
    rule_regex: Option<Regex>,
    entity: Option<(EntityType, String)>,
    severity: Option<String>,
}

impl Default for MatchEntry {
    fn default() -> Self {
        Self::new()
    }
}

impl MatchEntry {
    /// Empty entry (matches nothing until conditions are added).
    pub fn new() -> Self {
        Self {
            rule_id: None,
            rule_regex: None,
            entity: None,
            severity: None,
        }
    }
    /// Exact rule id match.
    pub fn with_rule_id(mut self, id: impl Into<String>) -> Self {
        self.rule_id = Some(id.into());
        self
    }
    /// Operator-supplied regex tested against rule name and rule id. Invalid
    /// patterns are dropped, which makes the entry match nothing rather than
    /// everything.
    pub fn with_rule_regex(mut self, pattern: &str) -> Self {
        self.rule_regex = Regex::new(pattern).ok();
        self
    }
    /// Entity presence match. The value is normalized at construction time so
    /// comparison against normalized alert entities is exact.
    pub fn with_entity(mut self, kind: EntityType, value: &str) -> Self {
        self.entity = Some((
            kind,
            normalize_entity_value(kind, value).unwrap_or_else(|| value.to_string()),
        ));
        self
    }
    /// Severity label match, case-insensitive.
    pub fn with_severity(mut self, severity: &str) -> Self {
        self.severity = Some(severity.to_lowercase());
        self
    }

    fn matches(&self, alert: &Alert) -> bool {
        if let Some(id) = &self.rule_id {
            if &alert.rule.id != id {
                return false;
            }
        }
        if let Some(regex) = &self.rule_regex {
            if !regex.is_match(&alert.rule.name) && !regex.is_match(&alert.rule.id) {
                return false;
            }
        }
        if let Some((kind, expected)) = &self.entity {
            let hit = alert.entities.iter().any(|entity| {
                entity.kind == *kind
                    && normalize_entity_value(entity.kind, &entity.value)
                        .unwrap_or_else(|| entity.value.clone())
                        == *expected
            });
            if !hit {
                return false;
            }
        }
        if let Some(severity) = &self.severity {
            if alert.severity.as_deref().map(str::to_lowercase).as_deref() != Some(severity) {
                return false;
            }
        }
        self.rule_id.is_some()
            || self.rule_regex.is_some()
            || self.entity.is_some()
            || self.severity.is_some()
    }
}

/// Ordered list of independent entries; entries combine with OR semantics.
#[derive(Debug, Clone)]
pub struct MatchList {
    action: ListAction,
    entries: Vec<MatchEntry>,
}

impl MatchList {
    /// Construct a list with its intended action.
    pub fn new(action: ListAction, entries: Vec<MatchEntry>) -> Self {
        Self { action, entries }
    }
    /// The configured action.
    pub fn action(&self) -> ListAction {
        self.action
    }
    /// First matching entry description, if any.
    pub fn matches(&self, alert: &Alert) -> Option<String> {
        self.entries.iter().enumerate().find_map(|(idx, entry)| {
            entry
                .matches(alert)
                .then(|| format!("{:?} list entry {idx}", self.action))
        })
    }
}

/// Deterministic hash sampler.
///
/// The decision is a pure function of the key: the same fingerprint is either
/// always kept or always dropped for a given ratio, which keeps sampling
/// coherent across restarts and across duplicate retries.
#[derive(Debug, Clone)]
pub struct Sampler {
    ratio: f64,
}

impl Sampler {
    /// Construct a sampler. `ratio` is the kept fraction in `[0, 1]`.
    pub fn new(ratio: f64) -> Result<Self, String> {
        if !ratio.is_finite() || !(0.0..=1.0).contains(&ratio) {
            return Err("sample ratio must be finite and within [0,1]".into());
        }
        Ok(Self { ratio })
    }
    /// Whether this key is inside the kept fraction.
    pub fn keep(&self, key: &str) -> bool {
        if self.ratio <= 0.0 {
            return false;
        }
        if self.ratio >= 1.0 {
            return true;
        }
        let digest = Sha256::digest(key.as_bytes());
        // first 8 hash bytes as a uniform fraction of the u64 range
        let value =
            u64::from_be_bytes(digest[..8].try_into().unwrap()) as f64 / 18446744073709551616.0_f64; // 2^64, avoids the u64::MAX boundary
        value < self.ratio
    }
}

/// Keep/drop decision with a machine-readable reason for drops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreFilterDecision {
    /// Alert proceeds through the pipeline.
    Keep,
    /// Alert is filtered out before any model call. The string carries a
    /// stable machine-grepable prefix (`suppressed`, `duplicate`, `sampled`).
    Drop(String),
}

/// Deterministic alert pre-filter.
///
/// Evaluation order is fixed and documented:
/// 1. allow lists — explicit operator intent always wins
/// 2. suppress lists — known noise is dropped before anything else
/// 3. fingerprint dedupe — repeats inside the TTL window collapse
/// 4. sampling — only in raw-log mode ([`PreFilter::evaluate_raw_log`])
///
/// The dedupe cache uses interior mutability so the filter can be shared
/// across the pipeline behind a plain reference or an `Arc`.
pub struct PreFilter {
    allow: Vec<MatchList>,
    suppress: Vec<MatchList>,
    sampler: Option<Sampler>,
    dedupe: Mutex<DedupeCache>,
}

impl PreFilter {
    /// Empty filter: dedupe enabled with a 5 minute sliding window.
    pub fn new() -> Self {
        Self {
            allow: vec![],
            suppress: vec![],
            sampler: None,
            dedupe: Mutex::new(DedupeCache::new(300, 4096)),
        }
    }
    /// Add an allow list (evaluated first; a hit always keeps the alert).
    pub fn with_allow_list(mut self, list: MatchList) -> Self {
        self.allow.push(list);
        self
    }
    /// Add a suppress list.
    pub fn with_suppress_list(mut self, list: MatchList) -> Self {
        self.suppress.push(list);
        self
    }
    /// Attach a sampler used in raw-log mode.
    pub fn with_sampler(mut self, sampler: Sampler) -> Self {
        self.sampler = Some(sampler);
        self
    }
    /// Override the dedupe TTL in seconds.
    pub fn with_dedupe_ttl(self, ttl_secs: i64) -> Self {
        let capacity = self.dedupe.lock().map(|c| c.capacity).unwrap_or(4096);
        Self {
            dedupe: Mutex::new(DedupeCache::new(ttl_secs, capacity)),
            ..self
        }
    }

    /// Evaluate in alert mode: allow, suppress, dedupe. Sampling never applies
    /// to rule-matched SIEM alerts.
    pub fn evaluate(&self, alert: &Alert) -> PreFilterDecision {
        self.evaluate_inner(alert, false)
    }

    /// Evaluate in raw-log mode: additionally applies deterministic sampling.
    pub fn evaluate_raw_log(&self, alert: &Alert) -> PreFilterDecision {
        self.evaluate_inner(alert, true)
    }

    fn evaluate_inner(&self, alert: &Alert, raw_log_mode: bool) -> PreFilterDecision {
        if self.allow.iter().any(|list| list.matches(alert).is_some()) {
            return PreFilterDecision::Keep;
        }
        if let Some(reason) = self.suppress.iter().find_map(|list| list.matches(alert)) {
            return PreFilterDecision::Drop(format!("suppressed by {reason}"));
        }
        // The core fingerprint buckets by minute and covers source, rule, and
        // sorted entities — exactly the repeat semantics dedupe needs. Raw
        // payload content must never participate: repeat firings differ in
        // log text by definition.
        let fp = alert.fingerprint();
        let duplicate = self
            .dedupe
            .lock()
            .map(|mut cache| cache.check_and_insert(&fp, alert.time))
            .unwrap_or(false);
        if duplicate {
            return PreFilterDecision::Drop("duplicate alert fingerprint".into());
        }
        if raw_log_mode {
            if let Some(sampler) = &self.sampler {
                if !sampler.keep(&fp) {
                    return PreFilterDecision::Drop(
                        "sampled out by deterministic raw-log sampler".into(),
                    );
                }
            }
        }
        PreFilterDecision::Keep
    }
}

impl Default for PreFilter {
    fn default() -> Self {
        Self::new()
    }
}
