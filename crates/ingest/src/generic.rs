//! Configurable generic normalizer driven by operator-supplied dot paths.

use crate::{
    parse_time_value, resolve_path, stable_id, value_to_string, DotPath, EntitySet, IngestError,
    Result,
};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::collections::BTreeMap;
use triage_core::{Alert, EntityType, RuleRef, Source};

fn parse_one_path(value: &serde_yaml::Value) -> std::result::Result<Vec<String>, String> {
    match value {
        serde_yaml::Value::String(s) => {
            DotPath::parse(s).map_err(|e| format!("invalid path `{s}`: {e}"))?;
            Ok(vec![s.clone()])
        }
        serde_yaml::Value::Sequence(items) => {
            let mut out = Vec::new();
            for item in items {
                out.extend(parse_one_path(item)?);
            }
            Ok(out)
        }
        _ => Err("path entries must be strings".to_string()),
    }
}

fn parse_paths(value: &serde_yaml::Value, key: &str) -> std::result::Result<Vec<String>, String> {
    let Some(value) = value.get(key) else {
        return Ok(vec![]);
    };
    parse_one_path(value).map_err(|e| format!("`{key}`: {e}"))
}

fn first_path_value<'a>(payload: &'a Value, paths: &[String]) -> Option<&'a Value> {
    paths.iter().find_map(|path| resolve_path(payload, path))
}

/// Operator-configured field mapping. YAML values are safe dot paths or lists
/// of fallback dot paths; payload strings are always inert data.
#[derive(Debug, Clone)]
pub struct FieldMap {
    pub id: Vec<String>,
    pub rule_id: Vec<String>,
    pub rule_name: Vec<String>,
    pub severity: Vec<String>,
    pub time: Vec<String>,
    pub entities: BTreeMap<String, Vec<String>>,
    pub mitre: Vec<String>,
    pub raw: Vec<String>,
}

impl Default for FieldMap {
    fn default() -> Self {
        Self::from_yaml(
            r#"
id: "alert_id"
rule: "rule"
severity: "severity"
time: "time"
entities:
  host: "host"
  user: "user"
  ip: "src_ip"
  domain: "domain"
  hash: "hash"
  process: "process"
mitre: "mitre"
raw: "@"
"#,
        )
        .expect("built-in generic map is valid")
    }
}

impl FieldMap {
    /// Parse and validate a YAML field map.
    pub fn from_yaml(yaml: &str) -> std::result::Result<Self, String> {
        let root: serde_yaml::Value =
            serde_yaml::from_str(yaml).map_err(|e| format!("invalid yaml: {e}"))?;
        if !root.is_mapping() {
            return Err("field map must be a YAML mapping".into());
        }
        let mut map = Self {
            id: parse_paths(&root, "id")?,
            rule_id: vec![],
            rule_name: vec![],
            severity: parse_paths(&root, "severity")?,
            time: parse_paths(&root, "time")?,
            entities: BTreeMap::new(),
            mitre: parse_paths(&root, "mitre")?,
            raw: parse_paths(&root, "raw")?,
        };
        if map.raw.is_empty() {
            map.raw = vec!["@".into()];
        }
        if let Some(rule) = root.get("rule") {
            match rule {
                serde_yaml::Value::String(_) | serde_yaml::Value::Sequence(_) => {
                    let paths = parse_paths(&root, "rule")?;
                    map.rule_id = paths.clone();
                    map.rule_name = paths;
                }
                serde_yaml::Value::Mapping(_) => {
                    map.rule_id = parse_paths(rule, "id")?;
                    map.rule_name = parse_paths(rule, "name")?;
                }
                _ => return Err("`rule` must be a path, path list, or mapping".into()),
            }
        }
        if let Some(serde_yaml::Value::Mapping(entries)) = root.get("entities") {
            for (kind, _) in entries {
                let kind = kind
                    .as_str()
                    .ok_or_else(|| "entity kinds must be strings".to_string())?;
                if entity_kind(kind).is_none() {
                    return Err(format!(
                        "unknown entity kind `{kind}`: expected one of host, domain, ip, user, \
                         email, hash, url, process, cve, asset, cloud_account, other"
                    ));
                }
                map.entities
                    .insert(kind.to_string(), parse_paths(&root["entities"], kind)?);
            }
        }
        Ok(map)
    }
}

impl crate::GenericNormalizer {
    /// Construct a configurable generic normalizer.
    pub fn new(map: FieldMap) -> Self {
        Self { map: Some(map) }
    }
}

impl crate::Normalizer for crate::GenericNormalizer {
    fn source(&self) -> &'static str {
        "generic"
    }

    fn normalize_at(
        &self,
        tenant_id: &str,
        payload: Value,
        received_at: DateTime<Utc>,
    ) -> Result<Vec<Alert>> {
        if !payload.is_object() {
            return Err(IngestError::InvalidPayload(
                "generic payload must be an object".into(),
            ));
        }
        let default_map;
        let map = if let Some(map) = &self.map {
            map
        } else {
            default_map = FieldMap::default();
            &default_map
        };
        let mut warnings = Vec::new();
        let id = first_path_value(&payload, &map.id)
            .and_then(value_to_string)
            .unwrap_or_else(|| format!("generic-{}", stable_id(&payload)));
        let rule_id = first_path_value(&payload, &map.rule_id)
            .and_then(value_to_string)
            .unwrap_or_else(|| "unknown".into());
        if rule_id == "unknown" {
            warnings.push("rule_id_missing".into());
        }
        let rule_name = first_path_value(&payload, &map.rule_name)
            .and_then(value_to_string)
            .unwrap_or_else(|| rule_id.clone());
        let severity = first_path_value(&payload, &map.severity)
            .and_then(value_to_string)
            .map(|s| s.to_lowercase());
        let time_value = first_path_value(&payload, &map.time)
            .cloned()
            .unwrap_or(Value::Null);
        let (time, warning) = parse_time_value(&time_value, received_at);
        if let Some(warning) = warning {
            warnings.push(warning.reason());
        }
        if time_value.is_null() {
            warnings.push("time_missing".into());
        }

        let mut entities = EntitySet::new();
        for (kind_name, paths) in &map.entities {
            let Some(kind) = entity_kind(kind_name) else {
                continue;
            };
            for path in paths {
                if let Some(value) = resolve_path(&payload, path) {
                    insert_entity_values(&mut entities, kind, value);
                }
            }
        }
        let mut mitre = Vec::new();
        for path in &map.mitre {
            if let Some(value) = resolve_path(&payload, path) {
                crate::collect_strings(value, &mut mitre);
            }
        }
        mitre.sort();
        mitre.dedup();
        let raw = first_path_value(&payload, &map.raw)
            .cloned()
            .unwrap_or_else(|| payload.clone());
        warnings.sort();
        warnings.dedup();
        let mut metadata = serde_json::Map::new();
        metadata.insert("normalizer".into(), Value::String("generic".into()));
        if !warnings.is_empty() {
            metadata.insert(
                "normalization_warnings".into(),
                Value::Array(warnings.into_iter().map(Value::String).collect()),
            );
        }
        Ok(vec![Alert {
            id,
            tenant_id: tenant_id.into(),
            source: Source {
                siem: "generic".into(),
                instance: None,
                workspace: None,
                url: None,
            },
            rule: RuleRef {
                id: rule_id,
                name: rule_name,
                description: None,
            },
            severity,
            time,
            entities: entities.into_vec(),
            mitre,
            raw,
            metadata,
        }])
    }
}

fn insert_entity_values(set: &mut EntitySet, kind: EntityType, value: &Value) {
    match value {
        Value::Array(items) => items
            .iter()
            .for_each(|v| insert_entity_values(set, kind, v)),
        Value::String(text) => set.push(kind, text),
        Value::Number(n) => set.push(kind, &n.to_string()),
        _ => {}
    }
}

fn entity_kind(name: &str) -> Option<EntityType> {
    Some(match name {
        "host" => EntityType::Host,
        "domain" => EntityType::Domain,
        "ip" => EntityType::Ip,
        "user" => EntityType::User,
        "email" => EntityType::Email,
        "hash" => EntityType::Hash,
        "url" => EntityType::Url,
        "process" => EntityType::Process,
        "cve" => EntityType::Cve,
        "asset" => EntityType::Asset,
        "cloud_account" => EntityType::CloudAccount,
        "other" => EntityType::Other,
        _ => return None,
    })
}
