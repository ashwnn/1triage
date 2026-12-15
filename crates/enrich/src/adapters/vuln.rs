use crate::{EgressClass, Enricher, EnrichmentTier, Result};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::Path;
use triage_core::{Entity, EntityType, Fact};

/// Tier-0 local CISA Known Exploited Vulnerabilities catalog enricher.
///
/// Use [`KevEnricher::from_path`] with a downloaded/cached CISA KEV JSON file.
/// The adapter never downloads the catalog itself.
pub struct KevEnricher {
    entries: HashMap<String, KevVulnerability>,
    name: String,
}

#[derive(Debug, Clone, Deserialize)]
struct KevCatalog {
    #[serde(default)]
    vulnerabilities: Vec<KevVulnerability>,
}

#[derive(Debug, Clone, Deserialize)]
struct KevVulnerability {
    #[serde(rename = "cveID")]
    cve_id: String,
    #[serde(default, rename = "vendorProject")]
    vendor_project: Option<String>,
    #[serde(default)]
    product: Option<String>,
    #[serde(default, rename = "vulnerabilityName")]
    vulnerability_name: Option<String>,
    #[serde(default, rename = "dateAdded")]
    date_added: Option<String>,
    #[serde(default, rename = "shortDescription")]
    short_description: Option<String>,
    #[serde(default, rename = "requiredAction")]
    required_action: Option<String>,
    #[serde(default, rename = "dueDate")]
    due_date: Option<String>,
    #[serde(default, rename = "knownRansomwareCampaignUse")]
    known_ransomware_campaign_use: Option<String>,
}

impl KevEnricher {
    /// Parse a local CISA KEV JSON catalog.
    pub fn from_json_str(input: &str) -> Result<Self> {
        let catalog: KevCatalog = serde_json::from_str(input)?;
        let entries = catalog
            .vulnerabilities
            .into_iter()
            .map(|entry| (normalize_cve(&entry.cve_id), entry))
            .collect();
        Ok(Self {
            entries,
            name: "kev".to_string(),
        })
    }

    /// Load a local CISA KEV JSON catalog.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_json_str(&std::fs::read_to_string(path)?)
    }

    /// Use a non-default source name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }
}

#[async_trait]
impl Enricher for KevEnricher {
    fn name(&self) -> &str {
        &self.name
    }

    fn supports(&self, entity_type: EntityType) -> bool {
        entity_type == EntityType::Cve
    }

    fn tier(&self) -> EnrichmentTier {
        EnrichmentTier::Tier0
    }

    fn egress_class(&self) -> EgressClass {
        EgressClass::Local
    }

    async fn enrich(&self, entity: &Entity) -> Result<Vec<Fact>> {
        let cve = normalize_cve(&entity.value);
        let Some(entry) = self.entries.get(&cve) else {
            return Ok(Vec::new());
        };
        let mut facts = Vec::new();
        push(
            &mut facts,
            &self.name,
            entity,
            "kev_listed",
            true.into(),
            1.0,
        );
        if let Some(date_added) = &entry.date_added {
            push(
                &mut facts,
                &self.name,
                entity,
                "kev_date_added",
                date_added.clone().into(),
                1.0,
            );
        }
        if let Some(due_date) = &entry.due_date {
            push(
                &mut facts,
                &self.name,
                entity,
                "kev_due_date",
                due_date.clone().into(),
                1.0,
            );
        }
        if let Some(ransomware) = &entry.known_ransomware_campaign_use {
            push(
                &mut facts,
                &self.name,
                entity,
                "kev_known_ransomware",
                (ransomware.eq_ignore_ascii_case("known")).into(),
                1.0,
            );
        }
        if let Some(name) = &entry.vulnerability_name {
            push(
                &mut facts,
                &self.name,
                entity,
                "vulnerability_name",
                name.clone().into(),
                1.0,
            );
        }
        let vendor_product = match (&entry.vendor_project, &entry.product) {
            (Some(vendor), Some(product)) => Some(format!("{vendor} {product}")),
            (Some(vendor), None) => Some(vendor.clone()),
            (None, Some(product)) => Some(product.clone()),
            (None, None) => None,
        };
        if let Some(vendor_product) = vendor_product {
            push(
                &mut facts,
                &self.name,
                entity,
                "vendor_product",
                vendor_product.into(),
                1.0,
            );
        }
        if let Some(description) = &entry.short_description {
            push(
                &mut facts,
                &self.name,
                entity,
                "kev_description",
                description.clone().into(),
                1.0,
            );
        }
        if let Some(action) = &entry.required_action {
            push(
                &mut facts,
                &self.name,
                entity,
                "kev_required_action",
                action.clone().into(),
                1.0,
            );
        }
        Ok(facts)
    }
}

/// Tier-0 local EPSS score enricher.
///
/// Supports the common `cve,epss,percentile` CSV shape and practical JSON
/// shapes: an array of objects, `{ "data": [...] }`, or an object keyed by CVE.
/// Scores are loaded only from configured local files; no live EPSS calls are
/// made.
pub struct EpssEnricher {
    entries: HashMap<String, EpssRecord>,
    name: String,
}

#[derive(Debug, Clone, Copy)]
struct EpssRecord {
    epss: f64,
    percentile: Option<f64>,
}

impl EpssEnricher {
    /// Parse EPSS CSV with `cve,epss,percentile` headers. Lines beginning with `#` are ignored.
    pub fn from_csv_str(input: &str) -> Result<Self> {
        let mut lines = input
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'));
        let Some(header) = lines.next() else {
            return Err(crate::EnrichError::config("EPSS CSV is empty"));
        };
        let columns: Vec<&str> = header.split(',').map(str::trim).collect();
        let cve_index = columns
            .iter()
            .position(|column| column.eq_ignore_ascii_case("cve"));
        let epss_index = columns
            .iter()
            .position(|column| column.eq_ignore_ascii_case("epss"));
        let percentile_index = columns
            .iter()
            .position(|column| column.eq_ignore_ascii_case("percentile"));
        let (Some(cve_index), Some(epss_index)) = (cve_index, epss_index) else {
            return Err(crate::EnrichError::config(
                "EPSS CSV must contain cve and epss columns",
            ));
        };
        let mut entries = HashMap::new();
        for (index, line) in lines.enumerate() {
            let fields: Vec<&str> = line.split(',').map(str::trim).collect();
            let cve = fields.get(cve_index).copied().unwrap_or_default();
            let epss_text = fields.get(epss_index).copied().unwrap_or_default();
            let epss = epss_text.parse::<f64>().map_err(|_| {
                crate::EnrichError::config(format!(
                    "EPSS CSV line {} has invalid score `{epss_text}`",
                    index + 2
                ))
            })?;
            let percentile = percentile_index
                .and_then(|index| fields.get(index))
                .and_then(|value| value.parse::<f64>().ok());
            entries.insert(normalize_cve(cve), EpssRecord { epss, percentile });
        }
        Ok(Self {
            entries,
            name: "epss".to_string(),
        })
    }

    /// Parse a practical local EPSS JSON representation.
    pub fn from_json_str(input: &str) -> Result<Self> {
        let value: Value = serde_json::from_str(input)?;
        let mut entries = HashMap::new();
        if let Some(array) = value
            .as_array()
            .or_else(|| value.get("data").and_then(Value::as_array))
        {
            for item in array {
                if let Some((cve, record)) = parse_epss_object(item) {
                    entries.insert(normalize_cve(&cve), record);
                }
            }
        } else if let Some(object) = value.as_object() {
            for (cve, item) in object {
                if let Some(record) = parse_epss_value(item) {
                    entries.insert(normalize_cve(cve), record);
                }
            }
        }
        if entries.is_empty() {
            return Err(crate::EnrichError::config(
                "EPSS JSON did not contain any parseable entries",
            ));
        }
        Ok(Self {
            entries,
            name: "epss".to_string(),
        })
    }

    /// Load either JSON or CSV based on the first non-whitespace character.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_str_auto(&std::fs::read_to_string(path)?)
    }

    /// Load either JSON or CSV from text.
    pub fn from_str_auto(content: &str) -> Result<Self> {
        let trimmed = content.trim_start();
        if trimmed.starts_with('[') || trimmed.starts_with('{') {
            Self::from_json_str(content)
        } else {
            Self::from_csv_str(content)
        }
    }

    /// Use a non-default source name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }
}

#[async_trait]
impl Enricher for EpssEnricher {
    fn name(&self) -> &str {
        &self.name
    }

    fn supports(&self, entity_type: EntityType) -> bool {
        entity_type == EntityType::Cve
    }

    fn tier(&self) -> EnrichmentTier {
        EnrichmentTier::Tier0
    }

    fn egress_class(&self) -> EgressClass {
        EgressClass::Local
    }

    async fn enrich(&self, entity: &Entity) -> Result<Vec<Fact>> {
        let Some(record) = self.entries.get(&normalize_cve(&entity.value)) else {
            return Ok(Vec::new());
        };
        let mut facts = Vec::new();
        if let Some(score) = serde_json::Number::from_f64(record.epss) {
            push(
                &mut facts,
                &self.name,
                entity,
                "epss_score",
                Value::Number(score),
                0.9,
            );
        }
        if let Some(percentile) = record.percentile.and_then(serde_json::Number::from_f64) {
            push(
                &mut facts,
                &self.name,
                entity,
                "epss_percentile",
                Value::Number(percentile),
                0.9,
            );
        }
        Ok(facts)
    }
}

fn parse_epss_object(value: &Value) -> Option<(String, EpssRecord)> {
    let object = value.as_object()?;
    let cve = object
        .get("cve")
        .or_else(|| object.get("cve_id"))?
        .as_str()?
        .to_string();
    let record = parse_epss_value(value)?;
    Some((cve, record))
}

fn parse_epss_value(value: &Value) -> Option<EpssRecord> {
    let object: &Map<String, Value> = value.as_object()?;
    let epss = numeric_field(object.get("epss")?)?;
    let percentile = object.get("percentile").and_then(numeric_field);
    Some(EpssRecord { epss, percentile })
}

fn numeric_field(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str().and_then(|text| text.parse::<f64>().ok()))
        .filter(|number| number.is_finite())
}

fn normalize_cve(value: &str) -> String {
    value.trim().to_ascii_uppercase()
}

fn push(
    facts: &mut Vec<Fact>,
    source: &str,
    entity: &Entity,
    key: &str,
    value: Value,
    confidence: f64,
) {
    let mut fact = Fact::new(source, entity.value.clone(), key, value);
    fact.confidence = Some(confidence);
    facts.push(fact);
}
