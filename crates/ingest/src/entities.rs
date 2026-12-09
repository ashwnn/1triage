//! Indicator normalization, classification, bounded extraction, and entity sets.

use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::HashSet;
use triage_core::{Entity, EntityType};

static DOMAIN_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?").unwrap()
});
static URL_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r#"(?i)https?://[^\s\"'<>)\]}]+"#).unwrap());
static EMAIL_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b").unwrap());
static HASH_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\b(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})\b").unwrap());
static CVE_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\bCVE-\d{4}-\d{4,7}\b").unwrap());

/// Maximum characters considered for one entity value.
pub const MAX_ENTITY_LEN: usize = 2048;
/// Maximum extracted entities per payload/text.
pub const MAX_EXTRACTED_ENTITIES: usize = 256;

const MAX_ENTITIES: usize = MAX_EXTRACTED_ENTITIES;

/// Normalize one typed entity value. Invalid values return `None`.
pub fn normalize_entity_value(kind: EntityType, value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    match kind {
        EntityType::Ip => trimmed
            .parse::<std::net::IpAddr>()
            .ok()
            .map(|ip| ip.to_string())
            .filter(|out| {
                out == trimmed
                    || trimmed.parse::<std::net::IpAddr>().is_ok()
                        && !trimmed.chars().any(|c| c.is_ascii_uppercase())
                    || trimmed.contains(':')
            })
            .filter(|_| !is_ipv4_with_leading_zero(trimmed)),
        EntityType::Domain | EntityType::Host => normalize_dns_name(trimmed),
        EntityType::Url => normalize_url(trimmed),
        EntityType::Email => {
            let lower = trimmed.to_lowercase();
            EMAIL_RE.is_match(&lower).then_some(lower)
        }
        EntityType::Hash => {
            let lower = trimmed.to_lowercase();
            (matches!(lower.len(), 32 | 40 | 64) && lower.chars().all(|c| c.is_ascii_hexdigit()))
                .then_some(lower)
        }
        EntityType::Cve => {
            let upper = trimmed.to_uppercase();
            CVE_RE.is_match(&upper).then_some(upper)
        }
        EntityType::User
        | EntityType::Process
        | EntityType::Asset
        | EntityType::CloudAccount
        | EntityType::Other => Some(trimmed.to_string()),
    }
}

fn is_ipv4_with_leading_zero(input: &str) -> bool {
    let parts: Vec<&str> = input.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .any(|part| part.len() > 1 && part.starts_with('0'))
}

fn normalize_dns_name(input: &str) -> Option<String> {
    let lower = input.trim_end_matches('.').to_lowercase();
    if lower.len() > 253 || lower.is_empty() {
        return None;
    }
    let valid = lower.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            && !label.starts_with('-')
            && !label.ends_with('-')
    });
    valid.then_some(lower)
}

fn normalize_url(input: &str) -> Option<String> {
    let parsed = url::Url::parse(input).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let scheme = parsed.scheme().to_string();
    let host = parsed.host_str()?.to_lowercase();
    let port = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
    let auth = if parsed.username().is_empty() {
        String::new()
    } else {
        let mut a = format!("{}@", parsed.username().to_lowercase());
        if let Some(pass) = parsed.password() {
            a = format!(
                "{}:{}@",
                parsed.username().to_lowercase(),
                pass.to_lowercase()
            );
        }
        a
    };
    let path = if parsed.path() == "/" && parsed.query().is_none() && parsed.fragment().is_none() {
        ""
    } else {
        parsed.path()
    };
    let mut out = format!("{scheme}://{auth}{host}{port}{path}");
    if let Some(q) = parsed.query() {
        out.push('?');
        out.push_str(q);
    }
    if let Some(f) = parsed.fragment() {
        out.push('#');
        out.push_str(f);
    }
    Some(out)
}

/// Classify one standalone string as an indicator.
pub fn classify_value(value: &str) -> Option<(EntityType, String)> {
    let trimmed = value.trim();
    for kind in [
        EntityType::Ip,
        EntityType::Email,
        EntityType::Url,
        EntityType::Hash,
        EntityType::Cve,
    ] {
        if let Some(v) = normalize_entity_value(kind, trimmed) {
            return Some((kind, v));
        }
    }
    if trimmed.contains('.') && !trimmed.chars().all(|c| c.is_ascii_digit() || c == '.') {
        if let Some(v) = normalize_entity_value(EntityType::Domain, trimmed) {
            return Some((EntityType::Domain, v));
        }
    }
    None
}

/// Extract unique typed indicators from free text with a hard cap.
pub fn extract_entities_from_text(text: &str) -> Vec<Entity> {
    let mut set = EntitySet::new();
    for capture in URL_RE.find_iter(text).take(MAX_ENTITIES) {
        set.push(EntityType::Url, capture.as_str());
    }
    for capture in EMAIL_RE.find_iter(text).take(MAX_ENTITIES) {
        set.push(EntityType::Email, capture.as_str());
    }
    for capture in HASH_RE.find_iter(text).take(MAX_ENTITIES) {
        set.push(EntityType::Hash, capture.as_str());
    }
    for capture in CVE_RE.find_iter(text).take(MAX_ENTITIES) {
        set.push(EntityType::Cve, capture.as_str());
    }
    for capture in text.split_whitespace().take(8192) {
        let cleaned = capture.trim_matches(|c: char| {
            matches!(
                c,
                ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\''
            )
        });
        if let Some((kind, value)) = classify_value(cleaned) {
            // Domains inside URLs/emails are already represented more precisely.
            if kind == EntityType::Domain && (cleaned.contains('@') || cleaned.contains("://")) {
                continue;
            }
            set.insert_normalized(kind, value);
        }
    }
    set.into_vec()
}

/// Insertion-ordered normalized entity set.
#[derive(Debug, Default)]
pub struct EntitySet {
    entities: Vec<Entity>,
    seen: HashSet<(EntityType, String)>,
}

impl EntitySet {
    /// Construct an empty set.
    pub fn new() -> Self {
        Self::default()
    }
    /// Normalize and push if valid/non-duplicate.
    pub fn push(&mut self, kind: EntityType, value: &str) {
        if let Some(normalized) = normalize_entity_value(kind, value) {
            self.insert_normalized(kind, normalized);
        }
    }
    /// Normalize and push an entity object if valid/non-duplicate.
    pub fn push_entity(&mut self, entity: Entity) {
        self.push(entity.kind, &entity.value);
    }

    /// Insert an already normalized value.
    pub fn insert_normalized(&mut self, kind: EntityType, value: String) {
        if self.entities.len() >= MAX_ENTITIES {
            return;
        }
        if self.seen.insert((kind, value.clone())) {
            self.entities.push(Entity::new(kind, value));
        }
    }
    /// Consume into insertion order.
    pub fn into_vec(self) -> Vec<Entity> {
        self.entities
    }
    /// Iterate entities.
    pub fn iter(&self) -> impl Iterator<Item = &Entity> {
        self.entities.iter()
    }
}
