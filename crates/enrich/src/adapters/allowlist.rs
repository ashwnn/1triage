use crate::{EgressClass, Enricher, EnrichmentTier, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use triage_core::{Entity, EntityType, Fact};

/// One local allowlist/context-list entry.
///
/// JSON accepts either a top-level array of these objects or an object with an
/// `entities`/`entries` array. `type` is accepted as an alias for
/// `entity_type` because `type` is a natural config-file field name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AllowlistEntry {
    /// Entity type.
    #[serde(rename = "entity_type", alias = "type")]
    pub kind: EntityType,
    /// Entity value. Domains/hosts are matched case-insensitively.
    pub value: String,
    /// Primary classification such as `vip`, `crown_jewel`, `maintenance`, or `internal`.
    pub classification: String,
    /// Optional human-readable label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Additional normalized facts to emit. Keys colliding with built-in keys are ignored.
    #[serde(default)]
    pub facts: Map<String, Value>,
}

/// Tier-0 local list enricher for VIPs, crown-jewel assets, maintenance
/// windows, internal entities, and organization-specific allow/context lists.
///
/// CSV format requires headers `entity_type,value,classification`; `label` is
/// optional and any additional columns become string facts. JSON format is
/// preferred for typed custom facts.
pub struct AllowlistEnricher {
    name: String,
    entries: HashMap<(EntityType, String), AllowlistEntry>,
    supported: HashSet<EntityType>,
}

impl AllowlistEnricher {
    /// Construct from typed entries.
    pub fn new(entries: Vec<AllowlistEntry>) -> Self {
        Self::with_name("allowlist", entries)
    }

    /// Construct with a custom source name.
    pub fn with_name(name: impl Into<String>, entries: Vec<AllowlistEntry>) -> Self {
        let mut map = HashMap::new();
        let mut supported = HashSet::new();
        for entry in entries {
            supported.insert(entry.kind);
            map.insert(
                (entry.kind, normalize_list_value(entry.kind, &entry.value)),
                entry,
            );
        }
        Self {
            name: name.into(),
            entries: map,
            supported,
        }
    }

    /// Parse a JSON list. Accepts a top-level array or `{ "entities": [...] }`.
    pub fn from_json_str(input: &str) -> Result<Self> {
        let value: Value = serde_json::from_str(input)?;
        let entries_value = if value.is_array() {
            value
        } else if let Some(entries) = value.get("entities").or_else(|| value.get("entries")) {
            entries.clone()
        } else {
            return Err(crate::EnrichError::config(
                "allowlist JSON must be an array or contain an entities array",
            ));
        };
        let entries: Vec<AllowlistEntry> = serde_json::from_value(entries_value)?;
        Ok(Self::new(entries))
    }

    /// Parse a CSV list with a header row.
    pub fn from_csv_str(input: &str) -> Result<Self> {
        let rows = parse_csv(input)?;
        let Some((headers, records)) = rows.split_first() else {
            return Err(crate::EnrichError::config("allowlist CSV is empty"));
        };
        let headers: Vec<String> = headers
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        let mut entries = Vec::new();
        for (line_index, record) in records.iter().enumerate() {
            if record.iter().all(|field| field.trim().is_empty()) {
                continue;
            }
            let mut columns: HashMap<&str, &str> = HashMap::new();
            for (index, header) in headers.iter().enumerate() {
                if let Some(value) = record.get(index) {
                    columns.insert(header, value);
                }
            }
            let kind_text = required_column(&columns, "entity_type", line_index)?;
            let kind = parse_entity_type(kind_text).ok_or_else(|| {
                crate::EnrichError::config(format!(
                    "allowlist CSV line {} has unknown entity_type `{kind_text}`",
                    line_index + 2
                ))
            })?;
            let value = required_column(&columns, "value", line_index)?.to_string();
            let classification =
                required_column(&columns, "classification", line_index)?.to_string();
            let label = columns
                .get("label")
                .map(|value| value.trim())
                .filter(|value| !value.is_empty())
                .map(str::to_string);
            let mut facts = Map::new();
            for (header, value) in &columns {
                if matches!(
                    *header,
                    "entity_type" | "type" | "value" | "classification" | "label"
                ) || value.trim().is_empty()
                {
                    continue;
                }
                facts.insert(
                    (*header).to_string(),
                    Value::String(value.trim().to_string()),
                );
            }
            entries.push(AllowlistEntry {
                kind,
                value,
                classification,
                label,
                facts,
            });
        }
        Ok(Self::new(entries))
    }

    /// Load JSON or CSV based on the first non-whitespace character.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_str_auto(&std::fs::read_to_string(path)?)
    }

    /// Load JSON or CSV from text.
    pub fn from_str_auto(content: &str) -> Result<Self> {
        let trimmed = content.trim_start();
        if trimmed.starts_with('[') || trimmed.starts_with('{') {
            Self::from_json_str(content)
        } else {
            Self::from_csv_str(content)
        }
    }

    /// Load JSON from a file.
    pub fn from_json_file(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_json_str(&std::fs::read_to_string(path)?)
    }

    /// Load CSV from a file.
    pub fn from_csv_file(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_csv_str(&std::fs::read_to_string(path)?)
    }
}

#[async_trait]
impl Enricher for AllowlistEnricher {
    fn name(&self) -> &str {
        &self.name
    }

    fn supports(&self, entity_type: EntityType) -> bool {
        self.supported.contains(&entity_type)
    }

    fn tier(&self) -> EnrichmentTier {
        EnrichmentTier::Tier0
    }

    fn egress_class(&self) -> EgressClass {
        EgressClass::Local
    }

    async fn enrich(&self, entity: &Entity) -> Result<Vec<Fact>> {
        let key = (
            entity.kind,
            normalize_list_value(entity.kind, &entity.value),
        );
        let Some(entry) = self.entries.get(&key) else {
            return Ok(Vec::new());
        };
        let mut facts = Vec::new();
        push_fact(&mut facts, &self.name, entity, "listed", true.into());
        push_fact(
            &mut facts,
            &self.name,
            entity,
            "classification",
            entry.classification.clone().into(),
        );
        if let Some(label) = &entry.label {
            push_fact(
                &mut facts,
                &self.name,
                entity,
                "label",
                label.clone().into(),
            );
        }

        let classification = entry
            .classification
            .trim()
            .to_ascii_lowercase()
            .replace('-', "_");
        if classification == "vip" {
            push_fact(&mut facts, &self.name, entity, "vip", true.into());
        }
        if matches!(classification.as_str(), "crown_jewel" | "crownjewel") {
            push_fact(&mut facts, &self.name, entity, "crown_jewel", true.into());
        }
        if matches!(
            classification.as_str(),
            "maintenance" | "maintenance_window"
        ) {
            push_fact(
                &mut facts,
                &self.name,
                entity,
                "in_maintenance_window",
                true.into(),
            );
        }
        if classification == "internal" {
            push_fact(&mut facts, &self.name, entity, "internal", true.into());
        }

        let mut keys: Vec<&String> = entry.facts.keys().collect();
        keys.sort();
        for key in keys {
            if facts.iter().any(|fact| &fact.key == key) {
                continue;
            }
            if let Some(value) = entry.facts.get(key) {
                push_fact(&mut facts, &self.name, entity, key, value.clone());
            }
        }
        Ok(facts)
    }
}

fn push_fact(facts: &mut Vec<Fact>, source: &str, entity: &Entity, key: &str, value: Value) {
    let mut fact = Fact::new(source, entity.value.clone(), key, value);
    fact.confidence = Some(1.0);
    facts.push(fact);
}

fn normalize_list_value(kind: EntityType, value: &str) -> String {
    let trimmed = value.trim();
    match kind {
        EntityType::Ip => trimmed
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|_| trimmed.to_ascii_lowercase()),
        EntityType::Domain | EntityType::Host => trimmed.trim_end_matches('.').to_ascii_lowercase(),
        EntityType::Cve => trimmed.to_ascii_uppercase(),
        EntityType::Hash => trimmed.to_ascii_lowercase(),
        _ => trimmed.to_ascii_lowercase(),
    }
}

fn parse_entity_type(value: &str) -> Option<EntityType> {
    match value.trim().to_ascii_lowercase().as_str() {
        "host" => Some(EntityType::Host),
        "user" => Some(EntityType::User),
        "ip" | "ip_address" => Some(EntityType::Ip),
        "domain" => Some(EntityType::Domain),
        "url" => Some(EntityType::Url),
        "process" => Some(EntityType::Process),
        "hash" | "file_hash" => Some(EntityType::Hash),
        "cve" | "vulnerability" => Some(EntityType::Cve),
        "asset" => Some(EntityType::Asset),
        "email" => Some(EntityType::Email),
        "cloud_account" | "cloudaccount" => Some(EntityType::CloudAccount),
        "other" => Some(EntityType::Other),
        _ => None,
    }
}

fn required_column<'a>(
    columns: &HashMap<&'a str, &'a str>,
    name: &'a str,
    line_index: usize,
) -> Result<&'a str> {
    columns
        .get(name)
        .copied()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            crate::EnrichError::config(format!(
                "allowlist CSV line {} missing required `{name}` column",
                line_index + 2
            ))
        })
}

/// Small CSV parser sufficient for operator-maintained list files. It supports
/// quoted fields and doubled quotes, but intentionally does not support embedded
/// newlines in quoted fields.
fn parse_csv(input: &str) -> Result<Vec<Vec<String>>> {
    let normalized = input.replace("\r\n", "\n").replace('\r', "\n");
    let mut rows = Vec::new();
    for line in normalized.lines() {
        if line.trim().is_empty() {
            rows.push(Vec::new());
            continue;
        }
        let mut fields = Vec::new();
        let mut field = String::new();
        let mut chars = line.chars().peekable();
        let mut in_quotes = false;
        while let Some(ch) = chars.next() {
            match ch {
                '"' if in_quotes => {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        field.push('"');
                    } else {
                        in_quotes = false;
                    }
                }
                '"' if field.trim().is_empty() => {
                    in_quotes = true;
                }
                ',' if !in_quotes => {
                    fields.push(field.trim().to_string());
                    field.clear();
                }
                '\n' if !in_quotes => break,
                _ => field.push(ch),
            }
        }
        if in_quotes {
            return Err(crate::EnrichError::config("unterminated quoted CSV field"));
        }
        fields.push(field.trim().to_string());
        rows.push(fields);
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_parser_handles_quoted_commas() {
        let rows = parse_csv("a,b\n\"x,y\",z").unwrap();
        assert_eq!(rows[1], vec!["x,y", "z"]);
    }
}
