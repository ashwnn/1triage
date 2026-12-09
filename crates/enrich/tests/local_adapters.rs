use async_trait::async_trait;
use serde_json::json;
use std::sync::Arc;
use triage_core::{Entity, EntityType, Fact};
use triage_enrich::adapters::{AllowlistEnricher, EpssEnricher, KevEnricher, OwnHistoryEnricher};
use triage_enrich::{Enricher, OwnHistoryProvider};

#[tokio::test]
async fn allowlist_csv_marks_vip_crown_jewel_maintenance_and_internal_entities() {
    let csv = "entity_type,value,classification,label\n\
               user,alice@example.com,vip,Chief financial officer\n\
               asset,db01,crown_jewel,Primary customer database\n\
               host,web01,maintenance,Patch window\n\
               domain,corp.example.com,internal,Internal domain\n";
    let enricher = AllowlistEnricher::from_csv_str(csv).unwrap();

    let user = Entity::new(EntityType::User, "alice@example.com");
    let facts = enricher.enrich(&user).await.unwrap();
    assert!(facts
        .iter()
        .any(|fact| fact.key == "vip" && fact.value == json!(true)));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "classification" && fact.value == json!("vip")));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "label" && fact.value == json!("Chief financial officer")));
    assert!(facts.iter().all(|fact| fact.confidence == Some(1.0)));

    let asset = Entity::new(EntityType::Asset, "db01");
    let facts = enricher.enrich(&asset).await.unwrap();
    assert!(facts
        .iter()
        .any(|fact| fact.key == "crown_jewel" && fact.value == json!(true)));

    let host = Entity::new(EntityType::Host, "web01");
    let facts = enricher.enrich(&host).await.unwrap();
    assert!(facts
        .iter()
        .any(|fact| fact.key == "in_maintenance_window" && fact.value == json!(true)));

    let domain = Entity::new(EntityType::Domain, "corp.example.com");
    let facts = enricher.enrich(&domain).await.unwrap();
    assert!(facts
        .iter()
        .any(|fact| fact.key == "internal" && fact.value == json!(true)));
}

#[tokio::test]
async fn allowlist_json_supports_custom_fact_payloads() {
    let json_config = r#"{
        "entities": [
            {
                "entity_type": "ip",
                "value": "8.8.8.8",
                "classification": "internal",
                "label": "Owned egress address",
                "facts": {"owner": "network team", "criticality": "high"}
            }
        ]
    }"#;
    let enricher = AllowlistEnricher::from_json_str(json_config).unwrap();
    let facts = enricher
        .enrich(&Entity::new(EntityType::Ip, "8.8.8.8"))
        .await
        .unwrap();
    assert!(facts
        .iter()
        .any(|fact| fact.key == "owner" && fact.value == json!("network team")));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "criticality" && fact.value == json!("high")));
}

#[tokio::test]
async fn kev_enricher_reads_local_cisa_catalog_json() {
    let catalog = r#"{
        "title": "CISA Known Exploited Vulnerabilities Catalog",
        "catalogVersion": "2024.01.01",
        "dateReleased": "2024-01-01T00:00:00Z",
        "count": 1,
        "vulnerabilities": [
            {
                "cveID": "CVE-2021-44228",
                "vendorProject": "Apache",
                "product": "Log4j2",
                "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
                "dateAdded": "2021-12-10",
                "shortDescription": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP and other JNDI related endpoints.",
                "requiredAction": "Apply updates per vendor instructions.",
                "dueDate": "2021-12-24",
                "knownRansomwareCampaignUse": "Known",
                "notes": ""
            }
        ]
    }"#;
    let enricher = KevEnricher::from_json_str(catalog).unwrap();
    let entity = Entity::new(EntityType::Cve, "cve-2021-44228");
    let facts = enricher.enrich(&entity).await.unwrap();

    assert!(facts
        .iter()
        .any(|fact| fact.key == "kev_listed" && fact.value == json!(true)));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "kev_date_added" && fact.value == json!("2021-12-10")));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "kev_due_date" && fact.value == json!("2021-12-24")));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "kev_known_ransomware" && fact.value == json!(true)));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "vendor_product" && fact.value == json!("Apache Log4j2")));

    let missing = enricher
        .enrich(&Entity::new(EntityType::Cve, "CVE-2999-0001"))
        .await
        .unwrap();
    assert!(missing.is_empty());
}

#[tokio::test]
async fn epss_enricher_reads_local_csv() {
    let csv = "cve,epss,percentile\nCVE-2021-44228,0.975,0.999\nCVE-2023-0001,0.01,0.5\n";
    let enricher = EpssEnricher::from_csv_str(csv).unwrap();
    let facts = enricher
        .enrich(&Entity::new(EntityType::Cve, "cve-2021-44228"))
        .await
        .unwrap();
    assert!(facts
        .iter()
        .any(|fact| fact.key == "epss_score" && fact.value == json!(0.975)));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "epss_percentile" && fact.value == json!(0.999)));
}

struct FakeHistory;

#[async_trait]
impl OwnHistoryProvider for FakeHistory {
    async fn prior_verdict_facts(
        &self,
        tenant_id: &str,
        entity: &Entity,
    ) -> triage_enrich::Result<Vec<Fact>> {
        assert_eq!(tenant_id, "tenant-a");
        Ok(vec![Fact::new(
            "1triage",
            entity.value.clone(),
            "prior_verdict",
            json!({"verdict": "false_positive", "count_30d": 14}),
        )])
    }

    async fn prevalence_facts(
        &self,
        tenant_id: &str,
        entity: &Entity,
    ) -> triage_enrich::Result<Vec<Fact>> {
        assert_eq!(tenant_id, "tenant-a");
        Ok(vec![Fact::new(
            "1triage",
            entity.value.clone(),
            "prevalence",
            json!({"org_count_30d": 2, "first_seen": false}),
        )])
    }
}

#[tokio::test]
async fn own_history_adapter_uses_server_supplied_hook_without_server_dependency() {
    let enricher = OwnHistoryEnricher::new(Arc::new(FakeHistory), "tenant-a");
    let facts = enricher
        .enrich(&Entity::new(EntityType::Hash, "abc123"))
        .await
        .unwrap();
    assert!(facts
        .iter()
        .any(|fact| fact.key == "prior_verdict" && fact.value["count_30d"] == json!(14)));
    assert!(facts
        .iter()
        .any(|fact| fact.key == "prevalence" && fact.value["org_count_30d"] == json!(2)));
}
