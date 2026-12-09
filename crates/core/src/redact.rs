use crate::{Alert, Entity, EntityType, Fact};
use hmac::{Hmac, Mac};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// Errors configuring redaction.
#[derive(Debug, Error)]
pub enum RedactionError {
    /// Invalid regex.
    #[error("invalid redaction regex in rule `{rule}`: {source}")]
    Regex {
        /// Rule name.
        rule: String,
        /// Regex compile error.
        source: regex::Error,
    },
    /// A rule was missing a name.
    #[error("redaction rule name must not be empty")]
    EmptyRuleName,
    /// A rule was missing its pattern.
    #[error("redaction rule `{0}` pattern must not be empty")]
    EmptyPattern(String),
}

/// Serializable regex redaction rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionRule {
    /// Stable rule name used in the replacement marker and diagnostics.
    pub name: String,
    /// Regex pattern. The matched text is never retained by this crate.
    pub pattern: String,
    /// Optional replacement. Regex capture references such as `$1` are supported.
    /// Defaults to `[REDACTED:<name>]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<String>,
}

/// Serializable redaction configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionConfig {
    /// Regex rules applied before tokenization and before state construction.
    #[serde(default)]
    pub regexes: Vec<RedactionRule>,
    /// Tokenize values of user/email entities.
    #[serde(default)]
    pub tokenize_usernames: bool,
    /// Tokenize values of host/domain entities and domain-like strings.
    #[serde(default)]
    pub tokenize_hosts: bool,
    /// Tokenize values of IP entities and IPv4/IPv6 literal strings.
    #[serde(default)]
    pub tokenize_ips: bool,
}

#[derive(Clone)]
struct CompiledRule {
    regex: Regex,
    replacement: String,
}

/// Reversible token-to-original mapping.
///
/// This type deliberately has a redacted `Debug` implementation because the
/// original values are sensitive. Treat any serialized copy as a secret.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct TokenizationMap {
    token_to_value: BTreeMap<String, String>,
}

impl TokenizationMap {
    /// Number of reversible mappings.
    pub fn len(&self) -> usize {
        self.token_to_value.len()
    }

    /// Whether the map is empty.
    pub fn is_empty(&self) -> bool {
        self.token_to_value.is_empty()
    }

    /// Iterate `(token, original)` pairs. The originals are sensitive.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &String)> {
        self.token_to_value.iter()
    }

    /// Look up one original value by token.
    pub fn get(&self, token: &str) -> Option<&str> {
        self.token_to_value.get(token).map(String::as_str)
    }
}

impl fmt::Debug for TokenizationMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenizationMap")
            .field("len", &self.token_to_value.len())
            .field("values", &"[redacted]")
            .finish()
    }
}

/// Deterministic regex and entity redactor applied before data leaves 1triage.
///
/// The redactor never logs or stores regex matches. Reversible token mappings
/// are process-local and must be protected as secrets if persisted.
#[derive(Clone)]
pub struct Redactor {
    rules: Vec<CompiledRule>,
    token_key: Option<Vec<u8>>,
    /// `(kind, value)` composite key to token.
    forward: HashMap<String, String>,
    /// Plaintext value to replacement token. If the same plaintext is registered
    /// as multiple kinds, the first registration wins for text replacement.
    replacement_terms: HashMap<String, String>,
    /// Token to plaintext value. This is sensitive.
    reverse: HashMap<String, String>,
    counters: HashMap<String, usize>,
    tokenize_usernames: bool,
    tokenize_hosts: bool,
    tokenize_ips: bool,
    ipv4_pattern: Regex,
    ipv6_pattern: Regex,
    fqdn_pattern: Regex,
}

impl fmt::Debug for Redactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Redactor")
            .field("rules", &self.rules.len())
            .field("tokenized_values", &self.reverse.len())
            .field("tokenize_usernames", &self.tokenize_usernames)
            .field("tokenize_hosts", &self.tokenize_hosts)
            .field("tokenize_ips", &self.tokenize_ips)
            .finish_non_exhaustive()
    }
}

impl Default for Redactor {
    fn default() -> Self {
        Self::new()
    }
}

impl Redactor {
    /// Empty redactor.
    pub fn new() -> Self {
        Self::from_parts(Vec::new(), false, false, false)
            .expect("an empty redactor configuration is valid")
    }

    /// Build a redactor from regex strings. Each match is replaced with
    /// `[REDACTED:<index>]`, preserving the legacy simple API.
    pub fn with_regexes<I, S>(patterns: I) -> Result<Self, RedactionError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let rules = patterns
            .into_iter()
            .enumerate()
            .map(|(index, pattern)| RedactionRule {
                name: index.to_string(),
                pattern: pattern.as_ref().to_string(),
                replacement: Some(format!("[REDACTED:{index}]")),
            })
            .collect::<Vec<_>>();
        Self::from_config(&RedactionConfig {
            regexes: rules,
            tokenize_usernames: false,
            tokenize_hosts: false,
            tokenize_ips: false,
        })
    }

    /// Compile a serializable redaction configuration.
    pub fn from_config(config: &RedactionConfig) -> Result<Self, RedactionError> {
        let mut compiled = Vec::with_capacity(config.regexes.len());
        for rule in &config.regexes {
            if rule.name.trim().is_empty() {
                return Err(RedactionError::EmptyRuleName);
            }
            if rule.pattern.is_empty() {
                return Err(RedactionError::EmptyPattern(rule.name.clone()));
            }
            let regex = Regex::new(&rule.pattern).map_err(|source| RedactionError::Regex {
                rule: rule.name.clone(),
                source,
            })?;
            compiled.push(CompiledRule {
                regex,
                replacement: rule
                    .replacement
                    .clone()
                    .unwrap_or_else(|| format!("[REDACTED:{}]", rule.name)),
            });
        }
        Self::from_parts(
            compiled,
            config.tokenize_usernames,
            config.tokenize_hosts,
            config.tokenize_ips,
        )
    }

    fn from_parts(
        rules: Vec<CompiledRule>,
        tokenize_usernames: bool,
        tokenize_hosts: bool,
        tokenize_ips: bool,
    ) -> Result<Self, RedactionError> {
        let ipv4_pattern =
            Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").map_err(|source| RedactionError::Regex {
                rule: "builtin-ipv4".to_string(),
                source,
            })?;
        let ipv6_pattern =
            Regex::new(r"(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}").map_err(|source| {
                RedactionError::Regex {
                    rule: "builtin-ipv6".to_string(),
                    source,
                }
            })?;
        let fqdn_pattern =
            Regex::new(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\b")
                .map_err(|source| RedactionError::Regex {
                rule: "builtin-fqdn".to_string(),
                source,
            })?;
        Ok(Self {
            rules,
            token_key: None,
            forward: HashMap::new(),
            replacement_terms: HashMap::new(),
            reverse: HashMap::new(),
            counters: HashMap::new(),
            tokenize_usernames,
            tokenize_hosts,
            tokenize_ips,
            ipv4_pattern,
            ipv6_pattern,
            fqdn_pattern,
        })
    }

    /// Enable deterministic token generation using a secret key. Without a key,
    /// tokens use process-local sequence numbers; with a key they are stable
    /// HMAC prefixes for the same `(kind, value)` pair. The key itself is never
    /// exposed through debug output or token mappings.
    pub fn with_tokenization_key(mut self, key: impl AsRef<[u8]>) -> Self {
        self.token_key = Some(key.as_ref().to_vec());
        self
    }

    /// Enable or disable automatic entity tokenization.
    pub fn with_entity_tokenization(mut self, usernames: bool, hosts: bool, ips: bool) -> Self {
        self.tokenize_usernames = usernames;
        self.tokenize_hosts = hosts;
        self.tokenize_ips = ips;
        self
    }

    /// Redact regex matches and already-registered token values in a string.
    ///
    /// This legacy non-mutating method does not scan for new entities. State
    /// construction uses [`Redactor::redact_str_with_tokens`] after registering
    /// typed alert entities.
    pub fn redact_str(&self, input: &str) -> String {
        let mut output = input.to_string();
        for rule in &self.rules {
            output = rule
                .regex
                .replace_all(&output, rule.replacement.as_str())
                .to_string();
        }
        self.replace_registered(output)
    }

    /// Redact a string, scanning for enabled IP/host-like values and recording
    /// reversible mappings for new tokens.
    pub fn redact_str_with_tokens(&mut self, input: &str) -> String {
        let mut output = self.redact_str(input);
        if self.tokenize_ips {
            output = self.tokenize_ipv4_literals(&output);
            output = self.tokenize_ipv6_literals(&output);
        }
        if self.tokenize_hosts {
            output = self.tokenize_fqdn_literals(&output);
        }
        output
    }

    /// Tokenize an entity value deterministically and record the local reversible mapping.
    ///
    /// Empty values are returned unchanged. The `kind` is part of the token key,
    /// so the same string can have distinct user/host tokens when required.
    pub fn tokenize(&mut self, kind: &str, value: &str) -> String {
        if value.is_empty() {
            return String::new();
        }
        let forward_key = format!("{kind}\0{value}");
        if let Some(existing) = self.forward.get(&forward_key) {
            return existing.clone();
        }
        let mut token = if let Some(key) = &self.token_key {
            let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(kind.as_bytes());
            mac.update(b":");
            mac.update(value.as_bytes());
            format!(
                "tok_{}_{}",
                kind,
                &hex::encode(mac.finalize().into_bytes())[..16]
            )
        } else {
            let counter = self.counters.entry(kind.to_string()).or_insert(0);
            *counter += 1;
            format!("tok_{kind}_{counter}")
        };
        if self.reverse.contains_key(&token) {
            // HMAC truncation collisions are extraordinarily unlikely, but never
            // overwrite an existing plaintext mapping. A sequence suffix keeps
            // behavior deterministic in registration order if one occurs.
            let base = token;
            let mut suffix = 2usize;
            loop {
                let candidate = format!("{base}_{suffix}");
                if !self.reverse.contains_key(&candidate) {
                    token = candidate;
                    break;
                }
                suffix += 1;
            }
        }
        self.forward.insert(forward_key, token.clone());
        self.replacement_terms
            .entry(value.to_string())
            .or_insert_with(|| token.clone());
        self.reverse.insert(token.clone(), value.to_string());
        token
    }

    /// Register a typed alert entity when its kind is enabled and return its token.
    pub fn register_entity(&mut self, entity: &Entity) -> Option<String> {
        let kind = match entity.kind {
            EntityType::User | EntityType::Email if self.tokenize_usernames => "user",
            EntityType::Host | EntityType::Domain if self.tokenize_hosts => "host",
            EntityType::Ip if self.tokenize_ips => "ip",
            _ => return None,
        };
        Some(self.tokenize(kind, &entity.value))
    }

    /// Reverse a process-local token when reversible tokenization is enabled.
    pub fn detokenize(&self, token: &str) -> Option<&str> {
        self.reverse.get(token).map(String::as_str)
    }

    /// Replace every known token in a text with its original value.
    ///
    /// This operation is intentionally explicit. Only pass trusted text through
    /// it; attacker-controlled text can otherwise forge token-shaped strings.
    pub fn detokenize_text(&self, input: &str) -> String {
        let mut output = input.to_string();
        let mut tokens: Vec<&String> = self.reverse.keys().collect();
        tokens.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        for token in tokens {
            if let Some(original) = self.reverse.get(token) {
                output = output.replace(token, original);
            }
        }
        output
    }

    /// Export the reversible mapping. Treat the result as secret material.
    pub fn tokenization_map(&self) -> TokenizationMap {
        TokenizationMap {
            token_to_value: self
                .reverse
                .iter()
                .map(|(token, value)| (token.clone(), value.clone()))
                .collect(),
        }
    }

    /// Redact all strings in a JSON value, including object keys.
    pub fn redact_value(&mut self, value: &Value) -> Value {
        match value {
            Value::String(text) => Value::String(self.redact_str_with_tokens(text)),
            Value::Array(items) => {
                Value::Array(items.iter().map(|item| self.redact_value(item)).collect())
            }
            Value::Object(map) => {
                let mut output = Map::new();
                for (key, item) in map {
                    let redacted_key = self.redact_str_with_tokens(key);
                    let redacted_value = self.redact_value(item);
                    output.insert(redacted_key, redacted_value);
                }
                Value::Object(output)
            }
            other => other.clone(),
        }
    }

    /// Redact a complete alert after registering its typed entities.
    pub fn redact_alert(&mut self, alert: &Alert) -> Alert {
        let mut registration_entities = alert.entities.clone();
        registration_entities.sort_by_key(|entity| entity.canonical_key());
        for entity in &registration_entities {
            self.register_entity(entity);
        }
        let mut redacted = alert.clone();
        redacted.id = self.redact_str_with_tokens(&redacted.id);
        redacted.tenant_id = self.redact_str_with_tokens(&redacted.tenant_id);
        redacted.source.siem = self.redact_str_with_tokens(&redacted.source.siem);
        if let Some(value) = &mut redacted.source.instance {
            *value = self.redact_str_with_tokens(value);
        }
        if let Some(value) = &mut redacted.source.workspace {
            *value = self.redact_str_with_tokens(value);
        }
        if let Some(value) = &mut redacted.source.url {
            *value = self.redact_str_with_tokens(value);
        }
        redacted.rule.id = self.redact_str_with_tokens(&redacted.rule.id);
        redacted.rule.name = self.redact_str_with_tokens(&redacted.rule.name);
        if let Some(value) = &mut redacted.rule.description {
            *value = self.redact_str_with_tokens(value);
        }
        if let Some(value) = &mut redacted.severity {
            *value = self.redact_str_with_tokens(value);
        }
        for entity in &mut redacted.entities {
            entity.value = self.redact_str_with_tokens(&entity.value);
        }
        for tag in &mut redacted.mitre {
            *tag = self.redact_str_with_tokens(tag);
        }
        redacted.raw = self.redact_value(&redacted.raw);
        redacted.metadata = match self.redact_value(&Value::Object(redacted.metadata.clone())) {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        redacted
    }

    /// Redact a fact, including strings inside its value and object keys.
    pub fn redact_fact(&mut self, fact: &Fact) -> Fact {
        let mut redacted = fact.clone();
        redacted.source = self.redact_str_with_tokens(&redacted.source);
        redacted.entity = self.redact_str_with_tokens(&redacted.entity);
        redacted.key = self.redact_str_with_tokens(&redacted.key);
        redacted.value = self.redact_value(&redacted.value);
        redacted
    }

    fn replace_registered(&self, input: String) -> String {
        if self.replacement_terms.is_empty() {
            return input;
        }
        let mut output = input;
        let mut terms: Vec<(&String, &String)> = self.replacement_terms.iter().collect();
        terms.sort_by(|(value_a, token_a), (value_b, token_b)| {
            value_b
                .len()
                .cmp(&value_a.len())
                .then_with(|| value_a.cmp(value_b))
                .then_with(|| token_a.cmp(token_b))
        });
        for (value, token) in terms {
            output = output.replace(value, token);
        }
        output
    }

    fn tokenize_ipv4_literals(&mut self, input: &str) -> String {
        let matches = self
            .ipv4_pattern
            .find_iter(input)
            .filter(|mat| mat.as_str().parse::<std::net::Ipv4Addr>().is_ok())
            .map(|mat| (mat.start(), mat.end(), mat.as_str().to_string()))
            .collect::<Vec<_>>();
        let mut output = String::with_capacity(input.len());
        let mut last = 0usize;
        let mut changed = false;
        for (start, end, literal) in matches {
            output.push_str(&input[last..start]);
            let token = self.tokenize("ip", &literal);
            output.push_str(&token);
            last = end;
            changed = true;
        }
        if !changed {
            return input.to_string();
        }
        output.push_str(&input[last..]);
        output
    }

    fn tokenize_ipv6_literals(&mut self, input: &str) -> String {
        let matches = self
            .ipv6_pattern
            .find_iter(input)
            .filter(|mat| {
                if mat.as_str().parse::<std::net::Ipv6Addr>().is_err() {
                    return false;
                }
                let previous = mat
                    .start()
                    .checked_sub(1)
                    .and_then(|idx| input.as_bytes().get(idx));
                let next = input.as_bytes().get(mat.end());
                let bounded = |byte: Option<&u8>| {
                    !byte.is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.'))
                };
                bounded(previous) && bounded(next)
            })
            .map(|mat| (mat.start(), mat.end(), mat.as_str().to_string()))
            .collect::<Vec<_>>();
        if matches.is_empty() {
            return input.to_string();
        }
        let mut output = String::with_capacity(input.len());
        let mut last = 0usize;
        for (start, end, literal) in matches {
            output.push_str(&input[last..start]);
            let token = self.tokenize("ip", &literal);
            output.push_str(&token);
            last = end;
        }
        output.push_str(&input[last..]);
        output
    }

    fn tokenize_fqdn_literals(&mut self, input: &str) -> String {
        let matches = self
            .fqdn_pattern
            .find_iter(input)
            .map(|mat| (mat.start(), mat.end(), mat.as_str().to_string()))
            .collect::<Vec<_>>();
        let mut output = String::with_capacity(input.len());
        let mut last = 0usize;
        let mut changed = false;
        for (start, end, literal) in matches {
            output.push_str(&input[last..start]);
            let token = self.tokenize("host", &literal);
            output.push_str(&token);
            last = end;
            changed = true;
        }
        if !changed {
            return input.to_string();
        }
        output.push_str(&input[last..]);
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_does_not_expose_token_plaintext() {
        let mut redactor = Redactor::new();
        let token = redactor.tokenize("user", "alice@example.com");
        assert_eq!(redactor.detokenize(&token), Some("alice@example.com"));
        let debug = format!("{redactor:?}");
        assert!(!debug.contains("alice@example.com"));
        assert!(!debug.contains(&token));
    }

    #[test]
    fn regex_replacement_does_not_retain_match() {
        let redactor = Redactor::with_regexes(["secret-[a-z]+"]).unwrap();
        assert_eq!(redactor.redact_str("a secret-token b"), "a [REDACTED:0] b");
    }

    #[test]
    fn ipv4_and_ipv6_literals_are_tokenized_reversibly() {
        let mut redactor = Redactor::new().with_entity_tokenization(false, false, true);
        let output = redactor.redact_str_with_tokens("src 2001:db8::1 dst 10.0.0.1");
        assert!(!output.contains("2001:db8::1"));
        assert!(!output.contains("10.0.0.1"));
        let restored = redactor.detokenize_text(&output);
        assert!(restored.contains("2001:db8::1"));
        assert!(restored.contains("10.0.0.1"));
    }
}
