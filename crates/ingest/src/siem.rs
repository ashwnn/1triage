//! SIEM-specific deterministic normalizers backed by the safe dot-path,
//! timestamp, and entity utilities.

use crate::{
    collect_strings, extract_entities_from_text, parse_time_value, resolve_path, stable_id,
    unwrap_envelope, value_to_string, ElasticNormalizer, EntitySet, GraylogNormalizer, IngestError,
    Normalizer, OpenSearchNormalizer, Result, SentinelNormalizer, SplunkNormalizer,
    WazuhNormalizer,
};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use triage_core::{Alert, Entity, EntityType, RuleRef, Source};

// Positional constructor mirroring the Alert struct fields exactly; a builder
// for a single internal construction site shape would be pure noise.
#[allow(clippy::too_many_arguments)]
fn base_alert(
    tenant_id: &str,
    siem: &str,
    id: String,
    rule_id: String,
    rule_name: String,
    severity: Option<String>,
    time: DateTime<Utc>,
    entities: Vec<Entity>,
    raw: Value,
    metadata: serde_json::Map<String, Value>,
) -> Alert {
    Alert {
        id,
        tenant_id: tenant_id.to_string(),
        source: Source {
            siem: siem.into(),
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
        entities,
        mitre: Vec::new(),
        raw,
        metadata,
    }
}

fn warning_metadata(warnings: &mut Vec<String>, metadata: &mut serde_json::Map<String, Value>) {
    if !warnings.is_empty() {
        warnings.sort();
        warnings.dedup();
        metadata.insert(
            "normalization_warnings".into(),
            Value::Array(warnings.iter().cloned().map(Value::String).collect()),
        );
    }
}

fn timed(
    value: Option<&Value>,
    fallback: DateTime<Utc>,
    warnings: &mut Vec<String>,
) -> DateTime<Utc> {
    let (time, warning) = parse_time_value(&value.cloned().unwrap_or(Value::Null), fallback);
    if let Some(warning) = warning {
        warnings.push(warning.reason());
    }
    time
}

fn add_field_entities(set: &mut EntitySet, value: &Value, kind: EntityType, paths: &[&str]) {
    for path in paths {
        if let Some(text) = resolve_path(value, path).and_then(Value::as_str) {
            set.push(kind, text);
        }
    }
}

fn scan_text_entities(set: &mut EntitySet, value: &Value, paths: &[&str]) {
    for path in paths {
        if let Some(text) = resolve_path(value, path).and_then(Value::as_str) {
            for entity in extract_entities_from_text(text) {
                set.insert_normalized(entity.kind, entity.value);
            }
        }
    }
}

fn severity_lower(value: Option<&Value>) -> Option<String> {
    value.and_then(value_to_string).map(|s| s.to_lowercase())
}

// ---------------------------------------------------------------------------
// Wazuh

impl Normalizer for WazuhNormalizer {
    fn source(&self) -> &'static str {
        "wazuh"
    }

    /// Normalize a Wazuh custom-integration alert, either as the raw alert
    /// file JSON or wrapped in the plugin's `1triage.ingest/v1` envelope.
    fn normalize_at(
        &self,
        tenant_id: &str,
        payload: Value,
        received_at: DateTime<Utc>,
    ) -> Result<Vec<Alert>> {
        if !payload.is_object() {
            return Err(IngestError::InvalidPayload(
                "wazuh payload must be a JSON object".into(),
            ));
        }

        let mut envelope_metadata = Vec::new();
        let mut raw = payload.clone();
        let envelope = unwrap_envelope(payload);
        if envelope.is_envelope {
            if envelope.inner.is_null() {
                return Err(IngestError::InvalidPayload(format!(
                    "wazuh plugin envelope contains no usable alert{}",
                    envelope
                        .parse_error
                        .as_deref()
                        .map(|e| format!("; parse error: {e}"))
                        .unwrap_or_default()
                )));
            }
            raw = envelope.inner.clone();
            if let Some(v) = &envelope.installation_id {
                envelope_metadata.push((
                    "envelope.installation_id".to_string(),
                    Value::String(v.clone()),
                ));
            }
            if let Some(plugin) = &envelope.plugin {
                let name = plugin
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let version = plugin
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                envelope_metadata.push((
                    "envelope.plugin".to_string(),
                    Value::String(format!("{name}/{version}")),
                ));
            }
            if let Some(v) = &envelope.mechanism {
                envelope_metadata
                    .push(("envelope.mechanism".to_string(), Value::String(v.clone())));
            }
            if let Some(v) = &envelope.sent_at {
                envelope_metadata.push(("envelope.sent_at".to_string(), Value::String(v.clone())));
            }
        }
        if !raw.is_object() {
            return Err(IngestError::InvalidPayload(
                "wazuh alert content must be a JSON object".into(),
            ));
        }

        let mut warnings = Vec::new();
        let time_value = resolve_path(&raw, "timestamp")
            .or_else(|| resolve_path(&raw, "time"))
            .cloned()
            .unwrap_or(Value::Null);
        let time = timed(Some(&time_value), received_at, &mut warnings);

        let id = resolve_path(&raw, "id")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("wazuh-{}", stable_id(&raw)));
        let rule_id = resolve_path(&raw, "rule.id")
            .and_then(value_to_string)
            .unwrap_or_else(|| "unknown".into());
        if rule_id == "unknown" {
            warnings.push("rule_id_missing".into());
        }
        let rule_name = resolve_path(&raw, "rule.description")
            .or_else(|| resolve_path(&raw, "rule.name"))
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .unwrap_or(&rule_id)
            .to_string();
        let level = resolve_path(&raw, "rule.level").and_then(Value::as_i64);
        let severity = level.map(wazuh_severity);

        let mut entity_set = EntitySet::new();
        for (kind, paths) in [
            (
                // `predecoder.hostname` is the syslog header host. For logs
                // the manager collects on behalf of other devices (remote
                // syslog, shared files) `agent.name` is the manager itself
                // and this is the only field naming the originating host.
                EntityType::Host,
                vec![
                    "agent.name",
                    "predecoder.hostname",
                    "data.dsthost",
                    "data.dst_host",
                    "data.host",
                ],
            ),
            (
                EntityType::User,
                vec!["data.dstuser", "data.srcuser", "data.user", "user.name"],
            ),
            (EntityType::Ip, vec!["data.srcip", "data.dstip", "agent.ip"]),
            (
                EntityType::Hash,
                vec!["data.md5", "data.sha1", "data.sha256"],
            ),
        ] {
            for path in paths {
                if let Some(value) = resolve_path(&raw, path).and_then(Value::as_str) {
                    entity_set.push(kind, value);
                }
            }
        }
        // syscheck hash fields also surface as entities when typed correctly
        if let Some(full_log) = resolve_path(&raw, "full_log").and_then(Value::as_str) {
            for entity in extract_entities_from_text(full_log) {
                entity_set.insert_normalized(entity.kind, entity.value);
            }
        }
        let entities = entity_set.into_vec();

        let mut mitre = Vec::new();
        for path in ["rule.mitre.id", "rule.mitre.technique", "mitre"] {
            if let Some(value) = resolve_path(&raw, path) {
                collect_strings(value, &mut mitre);
            }
        }
        mitre.sort();
        mitre.dedup();

        let mut metadata = serde_json::Map::new();
        metadata.insert("normalizer".into(), Value::String("wazuh".into()));
        if let Some(level) = level {
            metadata.insert("wazuh.rule_level".into(), Value::from(level));
        }
        for (key, paths) in [
            ("wazuh.agent_id", vec!["agent.id"]),
            ("wazuh.manager", vec!["manager.name"]),
            ("wazuh.decoder", vec!["decoder.name"]),
            ("wazuh.location", vec!["location"]),
        ] {
            for path in paths {
                if let Some(value) = resolve_path(&raw, path).and_then(value_to_string) {
                    metadata.insert(key.into(), Value::String(value));
                    break;
                }
            }
        }
        if let Some(agent_ip) = resolve_path(&raw, "agent.ip").and_then(value_to_string) {
            metadata.insert("wazuh.agent_ip".into(), Value::String(agent_ip));
        }
        if let Some(groups) = resolve_path(&raw, "rule.groups").and_then(Value::as_array) {
            metadata.insert("wazuh.groups".into(), Value::Array(groups.clone()));
        }
        for (key, value) in envelope_metadata {
            metadata.insert(key, value);
        }
        if time_value.is_null() {
            warnings.push("time_missing".into());
        }
        warning_metadata(&mut warnings, &mut metadata);

        Ok(vec![Alert {
            id,
            tenant_id: tenant_id.to_string(),
            source: Source {
                siem: "wazuh".into(),
                instance: resolve_path(&raw, "manager.name")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                workspace: None,
                url: None,
            },
            rule: RuleRef {
                id: rule_id,
                name: rule_name,
                description: resolve_path(&raw, "rule.description")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            },
            severity: severity.map(str::to_string),
            time,
            entities,
            mitre,
            raw,
            metadata,
        }])
    }
}

fn wazuh_severity(level: i64) -> &'static str {
    // wazuh rule levels run 0-15; mapping documented for operators
    match level {
        i64::MIN..=2 => "informational",
        3..=4 => "low",
        5..=7 => "medium",
        8..=11 => "high",
        _ => "critical",
    }
}

// ---------------------------------------------------------------------------
// Microsoft Sentinel

impl Normalizer for SentinelNormalizer {
    fn source(&self) -> &'static str {
        "sentinel"
    }

    /// Deterministically normalize a Sentinel incident or flattened playbook payload.
    fn normalize_at(
        &self,
        tenant_id: &str,
        payload: Value,
        received_at: DateTime<Utc>,
    ) -> Result<Vec<Alert>> {
        if !payload.is_object() {
            return Err(IngestError::InvalidPayload(
                "sentinel payload must be an object".into(),
            ));
        }
        let props = payload.get("properties").unwrap_or(&payload);
        let incident_id = payload
            .get("incidentName")
            .or_else(|| payload.get("name"))
            .or_else(|| props.get("name"))
            .and_then(value_to_string)
            .or_else(|| {
                payload
                    .get("id")
                    .and_then(Value::as_str)
                    .and_then(|id| id.rsplit('/').next().map(str::to_string))
            })
            .unwrap_or_else(|| stable_id(&payload));
        let workspace = payload
            .get("workspaceName")
            .or_else(|| props.get("workspaceName"))
            .and_then(value_to_string)
            .or_else(|| workspace_from_arm_id(payload.get("id").and_then(Value::as_str)));
        let incident_url = props
            .get("incidentUrl")
            .or_else(|| payload.get("incidentUrl"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let base_title = props
            .get("title")
            .or_else(|| payload.get("title"))
            .and_then(value_to_string)
            .unwrap_or_else(|| "Sentinel incident".into());
        let base_description = props
            .get("description")
            .or_else(|| payload.get("description"))
            .and_then(value_to_string);
        let base_severity =
            severity_lower(props.get("severity").or_else(|| payload.get("severity")));
        let status = props
            .get("status")
            .or_else(|| payload.get("status"))
            .and_then(value_to_string);
        let incident_number = props
            .get("incidentNumber")
            .or_else(|| payload.get("incidentNumber"))
            .and_then(Value::as_i64);
        let created = props
            .get("createdTimeUtc")
            .or_else(|| payload.get("createdTimeUtc"));
        let techniques = props
            .pointer("/additionalData/techniques")
            .or_else(|| payload.pointer("/additionalData/techniques"))
            .cloned();

        let empty = Vec::new();
        let alert_values = payload
            .get("alerts")
            .or_else(|| props.get("alerts"))
            .and_then(Value::as_array)
            .unwrap_or(&empty);
        let expand = !alert_values.is_empty();
        let iter: Vec<Value> = if expand {
            alert_values.clone()
        } else {
            vec![props.clone()]
        };
        let mut out = Vec::new();
        for item in iter {
            let mut warnings = Vec::new();
            let is_expanded = expand && item.pointer("/timeGenerated").is_some();
            let item_id = if expand {
                let alert_id = item
                    .get("id")
                    .and_then(value_to_string)
                    .unwrap_or_else(|| stable_id(&item));
                format!("{incident_id}/{alert_id}")
            } else {
                incident_id.clone()
            };
            let time_value = item
                .get("timeGenerated")
                .or_else(|| item.get("createdTimeUtc"))
                .or(created);
            let time = timed(time_value, received_at, &mut warnings);
            let rule_name = item
                .get("displayName")
                .or_else(|| item.get("title"))
                .and_then(value_to_string)
                .unwrap_or_else(|| base_title.clone());
            let severity = severity_lower(item.get("severity")).or_else(|| base_severity.clone());
            let mut entities = EntitySet::new();
            if let Some(list) = item.get("entities").and_then(Value::as_array) {
                for entity in list {
                    add_sentinel_entity(&mut entities, entity);
                }
            }
            if let Some(list) = props.get("relatedEntities").and_then(Value::as_array) {
                for entity in list {
                    add_sentinel_entity(&mut entities, entity);
                }
            }
            let mut metadata = serde_json::Map::new();
            metadata.insert("normalizer".into(), Value::String("sentinel".into()));
            metadata.insert(
                "sentinel.incident".into(),
                Value::String(incident_id.clone()),
            );
            if let Some(status) = &status {
                metadata.insert("sentinel.status".into(), Value::String(status.clone()));
            }
            if let Some(number) = incident_number {
                metadata.insert("sentinel.incident_number".into(), Value::from(number));
            }
            if is_expanded {
                if let Some(product) = item.get("productName").and_then(value_to_string) {
                    metadata.insert("sentinel.product".into(), Value::String(product));
                }
            }
            warning_metadata(&mut warnings, &mut metadata);
            let mut mitre = Vec::new();
            if let Some(value) = &techniques {
                collect_strings(value, &mut mitre);
            }
            if let Some(value) = item.get("techniques") {
                collect_strings(value, &mut mitre);
            }
            mitre.sort();
            mitre.dedup();
            // Rule identity must be the detection *type*, not the incident
            // instance: a per-incident GUID can never group repeat detections
            // for dedupe, pack selection, or feedback. Expanded alerts carry
            // the product name; bare incidents fall back to a stable constant.
            let rule_id = item
                .get("productName")
                .or_else(|| item.pointer("/properties/productName"))
                .and_then(value_to_string)
                .unwrap_or_else(|| "sentinel-incident".to_string());
            let mut alert = base_alert(
                tenant_id,
                "sentinel",
                item_id,
                rule_id,
                rule_name,
                severity,
                time,
                entities.into_vec(),
                item.clone(),
                metadata,
            );
            alert.rule.description = base_description.clone();
            alert.source.workspace = workspace.clone();
            alert.source.url = incident_url.clone();
            alert.mitre = mitre;
            out.push(alert);
        }
        Ok(out)
    }
}

fn workspace_from_arm_id(id: Option<&str>) -> Option<String> {
    let parts: Vec<&str> = id?.split('/').collect();
    parts
        .windows(2)
        .find(|pair| pair[0].eq_ignore_ascii_case("workspaces"))
        .map(|pair| pair[1].to_string())
}

fn add_sentinel_entity(set: &mut EntitySet, entity: &Value) {
    let kind = entity.get("kind").and_then(Value::as_str).unwrap_or("");
    let props = entity.get("properties").unwrap_or(entity);
    match kind {
        "Account" => {
            let value = props
                .get("friendlyName")
                .and_then(value_to_string)
                .or_else(|| {
                    let name = props.get("accountName").and_then(value_to_string)?;
                    let suffix = props.get("upnSuffix").and_then(value_to_string);
                    Some(suffix.map(|s| format!("{name}@{s}")).unwrap_or(name))
                });
            if let Some(value) = value {
                if value.contains('@') {
                    set.push(EntityType::Email, &value);
                    set.push(EntityType::User, &value);
                } else {
                    set.push(EntityType::User, &value);
                }
            }
        }
        "Host" => {
            if let Some(value) = props
                .get("friendlyName")
                .or_else(|| props.get("hostName"))
                .and_then(value_to_string)
            {
                set.push(EntityType::Host, &value);
            }
        }
        "Ip" => {
            if let Some(value) = props
                .get("address")
                .or_else(|| props.get("friendlyName"))
                .and_then(value_to_string)
            {
                set.push(EntityType::Ip, &value);
            }
        }
        "Url" => {
            if let Some(value) = props.get("url").and_then(value_to_string) {
                set.push(EntityType::Url, &value);
            }
        }
        "FileHash" => {
            if let Some(value) = props.get("value").and_then(value_to_string) {
                set.push(EntityType::Hash, &value);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Elastic Security

impl Normalizer for ElasticNormalizer {
    fn source(&self) -> &'static str {
        "elastic"
    }

    /// Deterministically normalize one or more Elastic Security alert documents.
    fn normalize_at(
        &self,
        tenant_id: &str,
        payload: Value,
        received_at: DateTime<Utc>,
    ) -> Result<Vec<Alert>> {
        let docs: Vec<Value> = match &payload {
            Value::Array(items) => items.clone(),
            Value::Object(_) => {
                if let Some(items) = payload.get("alerts").and_then(Value::as_array) {
                    items.clone()
                } else {
                    vec![payload]
                }
            }
            _ => {
                return Err(IngestError::InvalidPayload(
                    "elastic payload must be object or array".into(),
                ))
            }
        };
        let mut out = Vec::new();
        for doc in docs {
            if !doc.is_object() {
                return Err(IngestError::InvalidPayload(
                    "elastic alert document must be an object".into(),
                ));
            }
            let mut warnings = Vec::new();
            let id = resolve_path(&doc, "_id")
                .or_else(|| resolve_path(&doc, "kibana.alert.uuid"))
                .and_then(value_to_string)
                .unwrap_or_else(|| stable_id(&doc));
            let rule_id = resolve_path(&doc, "kibana.alert.rule.rule_id")
                .or_else(|| resolve_path(&doc, "kibana.alert.rule.id"))
                .and_then(value_to_string)
                .unwrap_or_else(|| "unknown".into());
            let rule_name = resolve_path(&doc, "kibana.alert.rule.name")
                .and_then(value_to_string)
                .unwrap_or_else(|| rule_id.clone());
            let severity = severity_lower(
                resolve_path(&doc, "kibana.alert.severity")
                    .or_else(|| resolve_path(&doc, "kibana.alert.rule.severity")),
            );
            let time = timed(
                resolve_path(&doc, "kibana.alert.original_time")
                    .or_else(|| resolve_path(&doc, "@timestamp")),
                received_at,
                &mut warnings,
            );
            let mut entities = EntitySet::new();
            add_field_entities(
                &mut entities,
                &doc,
                EntityType::Host,
                &["host.name", "host.hostname"],
            );
            add_field_entities(
                &mut entities,
                &doc,
                EntityType::User,
                &["user.name", "user.id"],
            );
            add_field_entities(&mut entities, &doc, EntityType::Email, &["user.email"]);
            add_field_entities(
                &mut entities,
                &doc,
                EntityType::Ip,
                &["source.ip", "destination.ip", "client.ip", "server.ip"],
            );
            add_field_entities(
                &mut entities,
                &doc,
                EntityType::Process,
                &["process.executable", "process.name"],
            );
            add_field_entities(
                &mut entities,
                &doc,
                EntityType::Hash,
                &[
                    "file.hash.sha256",
                    "file.hash.sha1",
                    "file.hash.md5",
                    "process.hash.sha256",
                ],
            );
            add_field_entities(
                &mut entities,
                &doc,
                EntityType::Url,
                &["url.full", "url.original"],
            );
            scan_text_entities(
                &mut entities,
                &doc,
                &["process.command_line", "message", "event.original"],
            );
            let mut metadata = serde_json::Map::new();
            metadata.insert("normalizer".into(), Value::String("elastic".into()));
            if let Some(index) = resolve_path(&doc, "_index").and_then(value_to_string) {
                metadata.insert("elastic.index".into(), Value::String(index));
            }
            if let Some(status) =
                resolve_path(&doc, "kibana.alert.status").and_then(value_to_string)
            {
                metadata.insert("elastic.status".into(), Value::String(status));
            }
            warning_metadata(&mut warnings, &mut metadata);
            out.push(base_alert(
                tenant_id,
                "elastic",
                id,
                rule_id,
                rule_name,
                severity,
                time,
                entities.into_vec(),
                doc.clone(),
                metadata,
            ));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Splunk

impl Normalizer for SplunkNormalizer {
    fn source(&self) -> &'static str {
        "splunk"
    }

    /// Deterministically normalize a Splunk custom alert-action payload.
    fn normalize_at(
        &self,
        tenant_id: &str,
        payload: Value,
        received_at: DateTime<Utc>,
    ) -> Result<Vec<Alert>> {
        if !payload.is_object() {
            return Err(IngestError::InvalidPayload(
                "splunk payload must be an object".into(),
            ));
        }
        let had_session_key = contains_key(&payload, "session_key");
        let sanitized = strip_key(&payload, "session_key");
        let rows: Vec<(usize, Value)> =
            if let Some(rows) = sanitized.get("results").and_then(Value::as_array) {
                rows.iter().cloned().enumerate().collect()
            } else if let Some(row) = sanitized.get("result").cloned() {
                vec![(usize::MAX, row)]
            } else {
                vec![(usize::MAX, sanitized.clone())]
            };
        // Evidentiary raw per row: the whole alert-action context minus the
        // sibling rows, with this row re-attached as `result`. Investigators
        // keep sid/search_name linkage without duplicating every sibling row
        // into every expanded alert.
        let row_raw = |row: &Value| -> Value {
            let mut context = sanitized.clone();
            if let Some(obj) = context.as_object_mut() {
                obj.remove("results");
                obj.remove("rows");
                obj.remove("result");
                obj.insert("result".into(), row.clone());
            }
            context
        };
        let sid = sanitized
            .get("sid")
            .and_then(value_to_string)
            .unwrap_or_else(|| stable_id(&sanitized));
        let search_name = sanitized
            .get("search_name")
            .or_else(|| sanitized.get("savedsearch_name"))
            .and_then(value_to_string)
            .unwrap_or_else(|| "Splunk alert".into());
        let multi = rows.len() > 1;
        let mut out = Vec::new();
        for (index, row) in rows {
            let mut warnings = Vec::new();
            let time = timed(
                row.get("_time").or_else(|| row.get("time")),
                received_at,
                &mut warnings,
            );
            let id = if multi {
                format!("{sid}/{index}")
            } else {
                sid.clone()
            };
            let mut entities = EntitySet::new();
            add_field_entities(
                &mut entities,
                &row,
                EntityType::Host,
                &["host", "dest_host", "dhost"],
            );
            add_field_entities(
                &mut entities,
                &row,
                EntityType::User,
                &["user", "src_user", "account"],
            );
            add_field_entities(
                &mut entities,
                &row,
                EntityType::Ip,
                &["src_ip", "src", "dest_ip", "dest", "ip"],
            );
            add_field_entities(
                &mut entities,
                &row,
                EntityType::Process,
                &["process", "process_name", "Image"],
            );
            add_field_entities(
                &mut entities,
                &row,
                EntityType::Hash,
                &["file_hash", "hash", "sha256"],
            );
            add_field_entities(&mut entities, &row, EntityType::Url, &["url"]);
            scan_text_entities(&mut entities, &row, &["_raw", "message", "command_line"]);
            let mut metadata = serde_json::Map::new();
            metadata.insert("normalizer".into(), Value::String("splunk".into()));
            for key in ["app", "owner"] {
                if let Some(value) = sanitized.get(key).and_then(value_to_string) {
                    metadata.insert(format!("splunk.{key}"), Value::String(value));
                }
            }
            if had_session_key {
                metadata.insert("splunk.session_key_stripped".into(), Value::Bool(true));
            }
            warning_metadata(&mut warnings, &mut metadata);
            let severity = row
                .get("severity")
                .or_else(|| row.get("urgency"))
                .and_then(value_to_string)
                .map(|s| s.to_lowercase());
            let mut alert = base_alert(
                tenant_id,
                "splunk",
                id,
                search_name.clone(),
                search_name.clone(),
                severity,
                time,
                entities.into_vec(),
                row_raw(&row),
                metadata,
            );
            alert.source.instance = sanitized.get("server_host").and_then(value_to_string);
            alert.source.url = sanitized.get("results_link").and_then(value_to_string);
            out.push(alert);
        }
        Ok(out)
    }
}

fn contains_key(value: &Value, key: &str) -> bool {
    match value {
        Value::Object(map) => map.contains_key(key) || map.values().any(|v| contains_key(v, key)),
        Value::Array(items) => items.iter().any(|v| contains_key(v, key)),
        _ => false,
    }
}

fn strip_key(value: &Value, key: &str) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(k, _)| k.as_str() != key)
                .map(|(k, v)| (k.clone(), strip_key(v, key)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(|v| strip_key(v, key)).collect()),
        other => other.clone(),
    }
}

// ---------------------------------------------------------------------------
// OpenSearch Security Analytics

impl Normalizer for OpenSearchNormalizer {
    fn source(&self) -> &'static str {
        "opensearch"
    }

    /// Deterministically normalize an OpenSearch detector/trigger notification.
    fn normalize_at(
        &self,
        tenant_id: &str,
        payload: Value,
        received_at: DateTime<Utc>,
    ) -> Result<Vec<Alert>> {
        if !payload.is_object() {
            return Err(IngestError::InvalidPayload(
                "opensearch payload must be an object".into(),
            ));
        }
        let detector = payload
            .get("detector")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let trigger = payload.get("trigger").cloned().unwrap_or_else(|| json!({}));
        let detector_name = detector
            .get("name")
            .and_then(value_to_string)
            .unwrap_or_else(|| "OpenSearch detector".into());
        let trigger_band = trigger.get("severity").and_then(value_to_string);
        let trigger_severity = trigger_band.as_deref().map(opensearch_severity);
        let empty = Vec::new();
        let findings = payload
            .get("findings")
            .and_then(Value::as_array)
            .unwrap_or(&empty);
        let items: Vec<Value> = if findings.is_empty() {
            vec![json!({})]
        } else {
            findings.clone()
        };
        let mut out = Vec::new();
        for finding in items {
            let mut warnings = Vec::new();
            let query = finding
                .get("queries")
                .and_then(Value::as_array)
                .and_then(|q| q.first())
                .cloned()
                .unwrap_or_else(|| json!({}));
            let document = finding
                .get("document")
                .cloned()
                .filter(|d| d.is_object())
                .or_else(|| {
                    finding
                        .get("documents")
                        .and_then(Value::as_array)
                        .and_then(|docs| docs.first())
                        .and_then(|doc| doc.get("_source").cloned().or_else(|| Some(doc.clone())))
                        .filter(|d| d.is_object())
                })
                .unwrap_or_else(|| json!({}));
            let id = finding
                .get("id")
                .and_then(value_to_string)
                .unwrap_or_else(|| stable_id(&payload));
            let rule_id = query
                .get("id")
                .and_then(value_to_string)
                .unwrap_or_else(|| {
                    detector
                        .get("id")
                        .and_then(value_to_string)
                        .unwrap_or_else(|| "unknown".into())
                });
            let rule_name = query
                .get("name")
                .and_then(value_to_string)
                .unwrap_or_else(|| detector_name.clone());
            let severity = severity_lower(query.get("severity"))
                .or_else(|| trigger_severity.map(str::to_string));
            let time = timed(
                finding
                    .get("timestamp")
                    .or_else(|| payload.get("period_end")),
                received_at,
                &mut warnings,
            );
            let mut entities = EntitySet::new();
            add_field_entities(
                &mut entities,
                &document,
                EntityType::Host,
                &["host", "host.name", "computer"],
            );
            add_field_entities(
                &mut entities,
                &document,
                EntityType::User,
                &["user", "user.name"],
            );
            add_field_entities(
                &mut entities,
                &document,
                EntityType::Ip,
                &["src_ip", "source.ip", "dest_ip", "destination.ip"],
            );
            add_field_entities(
                &mut entities,
                &document,
                EntityType::Process,
                &["process", "process.executable", "Image"],
            );
            add_field_entities(
                &mut entities,
                &document,
                EntityType::Hash,
                &["file_hash", "file.hash.sha256", "hash"],
            );
            scan_text_entities(
                &mut entities,
                &document,
                &["message", "_raw", "CommandLine"],
            );
            let mut mitre = Vec::new();
            if let Some(tags) = query.get("tags").and_then(Value::as_array) {
                for tag in tags.iter().filter_map(Value::as_str) {
                    if let Some(rest) = tag.strip_prefix("attack.t") {
                        mitre.push(format!("T{}", rest.to_uppercase()));
                    }
                }
            }
            mitre.sort();
            mitre.dedup();
            let mut metadata = serde_json::Map::new();
            metadata.insert("normalizer".into(), Value::String("opensearch".into()));
            metadata.insert(
                "opensearch.detector".into(),
                Value::String(detector_name.clone()),
            );
            if let Some(value) = detector.get("id").and_then(value_to_string) {
                metadata.insert("opensearch.detector_id".into(), Value::String(value));
            }
            if let Some(value) = trigger.get("name").and_then(value_to_string) {
                metadata.insert("opensearch.trigger".into(), Value::String(value));
            }
            warning_metadata(&mut warnings, &mut metadata);
            let mut alert = base_alert(
                tenant_id,
                "opensearch",
                id,
                rule_id,
                rule_name,
                severity,
                time,
                entities.into_vec(),
                finding.clone(),
                metadata,
            );
            alert.mitre = mitre;
            out.push(alert);
        }
        Ok(out)
    }
}

fn opensearch_severity(band: &str) -> &'static str {
    match band {
        "1" => "critical",
        "2" => "high",
        "3" => "medium",
        "4" => "low",
        _ => "informational",
    }
}

// ---------------------------------------------------------------------------
// Graylog

impl Normalizer for GraylogNormalizer {
    fn source(&self) -> &'static str {
        "graylog"
    }

    /// Deterministically normalize a Graylog HTTP event notification.
    fn normalize_at(
        &self,
        tenant_id: &str,
        payload: Value,
        received_at: DateTime<Utc>,
    ) -> Result<Vec<Alert>> {
        if !payload.is_object() {
            return Err(IngestError::InvalidPayload(
                "graylog payload must be an object".into(),
            ));
        }
        let Some(event) = payload.get("event").filter(|v| v.is_object()) else {
            return Err(IngestError::InvalidPayload(
                "graylog payload missing event object".into(),
            ));
        };
        let mut warnings = Vec::new();
        let id = event
            .get("id")
            .and_then(value_to_string)
            .unwrap_or_else(|| stable_id(&payload));
        let rule_id = payload
            .get("event_definition_id")
            .and_then(value_to_string)
            .unwrap_or_else(|| "unknown".into());
        let rule_name = payload
            .get("event_definition_title")
            .and_then(value_to_string)
            .unwrap_or_else(|| rule_id.clone());
        let priority = event.get("priority").and_then(Value::as_i64).unwrap_or(2);
        let severity = Some(
            match priority {
                1 => "low",
                2 => "medium",
                3 => "high",
                _ => "critical",
            }
            .to_string(),
        );
        let time = timed(event.get("timestamp"), received_at, &mut warnings);
        let fields = event.get("fields").cloned().unwrap_or_else(|| json!({}));
        let mut entities = EntitySet::new();
        add_field_entities(
            &mut entities,
            &fields,
            EntityType::Host,
            &["host", "source", "computer"],
        );
        add_field_entities(
            &mut entities,
            &fields,
            EntityType::User,
            &["user", "username", "account"],
        );
        add_field_entities(
            &mut entities,
            &fields,
            EntityType::Ip,
            &["src_ip", "source.ip", "dest_ip", "ip"],
        );
        add_field_entities(
            &mut entities,
            &fields,
            EntityType::Process,
            &["process", "process_name"],
        );
        add_field_entities(&mut entities, &fields, EntityType::Url, &["url"]);
        if let Some(key_host) = event.get("key").and_then(Value::as_str) {
            set_push_host_if_not_server(
                &mut entities,
                key_host,
                event.get("source").and_then(Value::as_str),
            );
        }
        scan_text_entities(&mut entities, event, &["message"]);
        scan_text_entities(&mut entities, &payload, &["backlog.0.message"]);
        let graylog_server = event.get("source").and_then(Value::as_str);
        let server_normalized =
            graylog_server.and_then(|s| crate::normalize_entity_value(EntityType::Host, s));
        let entities_vec = entities
            .into_vec()
            .into_iter()
            .filter(|entity| {
                !(entity.kind == EntityType::Host
                    && Some(entity.value.as_str()) == server_normalized.as_deref())
            })
            .collect();
        let mut metadata = serde_json::Map::new();
        metadata.insert("normalizer".into(), Value::String("graylog".into()));
        if let Some(value) = payload
            .get("event_definition_type")
            .and_then(value_to_string)
        {
            metadata.insert("graylog.event_definition_type".into(), Value::String(value));
        }
        let backlog_count = payload
            .get("backlog")
            .and_then(Value::as_array)
            .map(|a| a.len() as i64)
            .unwrap_or(0);
        metadata.insert("graylog.backlog_count".into(), Value::from(backlog_count));
        warning_metadata(&mut warnings, &mut metadata);
        let mut alert = base_alert(
            tenant_id,
            "graylog",
            id,
            rule_id,
            rule_name,
            severity,
            time,
            entities_vec,
            payload.clone(),
            metadata,
        );
        alert.rule.description = payload
            .get("event_definition_description")
            .and_then(value_to_string);
        alert.source.instance = graylog_server.map(str::to_string);
        Ok(vec![alert])
    }
}

fn set_push_host_if_not_server(set: &mut EntitySet, host: &str, server: Option<&str>) {
    if Some(host) != server {
        set.push(EntityType::Host, host);
    }
}
