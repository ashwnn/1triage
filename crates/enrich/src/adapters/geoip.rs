use crate::{EgressClass, Enricher, EnrichmentTier, Result};
use async_trait::async_trait;
use maxminddb::{MaxMindDBError, Reader};
use serde_json::{json, Value};
use std::net::IpAddr;
use std::path::Path;
use triage_core::{Entity, EntityType, Fact};

/// Tier-0 local GeoIP/ASN enricher backed by a MaxMind DB file.
///
/// The database is loaded into memory once when configured. This adapter makes
/// no network requests. Depending on the MMDB type, it emits country/city and/or
/// ASN facts; absent fields are simply omitted.
pub struct GeoIpEnricher {
    reader: Reader<Vec<u8>>,
    name: String,
}

impl GeoIpEnricher {
    /// Open a local MMDB path.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_bytes(std::fs::read(path)?)
    }

    /// Open a local MMDB from its bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        Ok(Self {
            reader: Reader::from_source(bytes)?,
            name: "geoip".to_string(),
        })
    }

    /// Open an optional local MMDB path, returning `None` when not configured.
    pub fn open_optional<P: AsRef<Path>>(path: Option<P>) -> Result<Option<Self>> {
        path.map(Self::open).transpose()
    }

    /// Use a non-default source name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }
}

#[async_trait]
impl Enricher for GeoIpEnricher {
    fn name(&self) -> &str {
        &self.name
    }

    fn supports(&self, entity_type: EntityType) -> bool {
        entity_type == EntityType::Ip
    }

    fn tier(&self) -> EnrichmentTier {
        EnrichmentTier::Tier0
    }

    fn egress_class(&self) -> EgressClass {
        EgressClass::Local
    }

    async fn enrich(&self, entity: &Entity) -> Result<Vec<Fact>> {
        let ip: IpAddr = entity.value.trim().parse().map_err(|_| {
            crate::EnrichError::provider(format!("invalid IP entity `{}`", entity.value))
        })?;
        let record: Value = match self.reader.lookup(ip) {
            Ok(record) => record,
            Err(MaxMindDBError::AddressNotFoundError(_)) => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };

        let mut facts = Vec::new();
        for (path, key) in [
            ("country.iso_code", "geo_country"),
            ("country.names.en", "geo_country_name"),
            ("registered_country.iso_code", "geo_registered_country"),
            ("city.names.en", "geo_city"),
            ("autonomous_system_number", "asn"),
            ("autonomous_system_organization", "asn_org"),
        ] {
            if let Some(value) = dot_path(&record, path).filter(|value| !value.is_null()) {
                push_fact(&self.name, entity, key, value.clone(), &mut facts);
            }
        }
        let latitude = dot_path(&record, "location.latitude").and_then(Value::as_f64);
        let longitude = dot_path(&record, "location.longitude").and_then(Value::as_f64);
        if let (Some(latitude), Some(longitude)) = (latitude, longitude) {
            push_fact(
                &self.name,
                entity,
                "geo_location",
                json!({"latitude": latitude, "longitude": longitude}),
                &mut facts,
            );
        }
        for (path, key) in [
            ("traits.is_anonymous_proxy", "anonymous_proxy"),
            ("traits.is_anonymous_vpn", "anonymous_vpn"),
            ("traits.is_hosting_provider", "hosting_provider"),
            ("traits.is_tor_exit_node", "tor_exit_node"),
        ] {
            if let Some(value) = dot_path(&record, path).and_then(Value::as_bool) {
                push_fact(&self.name, entity, key, value.into(), &mut facts);
            }
        }
        Ok(facts)
    }
}

fn push_fact(source: &str, entity: &Entity, key: &str, value: Value, facts: &mut Vec<Fact>) {
    let mut fact = Fact::new(source, entity.value.clone(), key, value);
    fact.confidence = Some(0.8);
    facts.push(fact);
}

fn dot_path<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = value;
    for part in path.split('.') {
        current = current.get(part)?;
    }
    Some(current)
}
