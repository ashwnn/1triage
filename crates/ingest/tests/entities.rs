//! Tests for entity normalization and extraction helpers.
//!
//! Contract: network indicators (IPs, domains, hosts, URLs) are lowercased and
//! canonicalized, hashes are lowercased hex, CVEs uppercased, emails lowercased.
//! Invalid values are dropped rather than passed through. Extraction never
//! mutates the raw payload — it only reads.

use triage_core::EntityType;
use triage_ingest::{
    classify_value, extract_entities_from_text, normalize_entity_value, EntitySet,
};

#[test]
fn ipv4_is_canonicalized_and_validated() {
    assert_eq!(
        normalize_entity_value(EntityType::Ip, "203.0.113.7"),
        Some("203.0.113.7".to_string())
    );
    assert_eq!(
        normalize_entity_value(EntityType::Ip, "  10.0.0.1  "),
        Some("10.0.0.1".to_string())
    );
    // leading zeros are rejected (ambiguous octal-ish forms)
    assert_eq!(normalize_entity_value(EntityType::Ip, "010.0.0.1"), None);
    assert_eq!(normalize_entity_value(EntityType::Ip, "999.1.1.1"), None);
    assert_eq!(normalize_entity_value(EntityType::Ip, "not-an-ip"), None);
}

#[test]
fn ipv6_is_lowercased_and_compressed() {
    assert_eq!(
        normalize_entity_value(EntityType::Ip, "2001:0DB8:0000:0000:0000:FF00:0042:8329"),
        Some("2001:db8::ff00:42:8329".to_string())
    );
    assert_eq!(
        normalize_entity_value(EntityType::Ip, "::1"),
        Some("::1".to_string())
    );
}

#[test]
fn domains_are_lowercased_and_trailing_dot_stripped() {
    assert_eq!(
        normalize_entity_value(EntityType::Domain, "EXAMPLE.com."),
        Some("example.com".to_string())
    );
    assert_eq!(
        normalize_entity_value(EntityType::Domain, "  CDN.Sub.Example.ORG "),
        Some("cdn.sub.example.org".to_string())
    );
    assert_eq!(
        normalize_entity_value(EntityType::Domain, "-bad-.com"),
        None
    );
    assert_eq!(
        normalize_entity_value(EntityType::Domain, "no spaces.com"),
        None
    );
}

#[test]
fn hosts_are_lowercased_like_domains() {
    assert_eq!(
        normalize_entity_value(EntityType::Host, "WEB-Server1"),
        Some("web-server1".to_string())
    );
    assert_eq!(
        normalize_entity_value(EntityType::Host, "web1.example.com."),
        Some("web1.example.com".to_string())
    );
}

#[test]
fn urls_lowercase_scheme_and_host_but_keep_path() {
    assert_eq!(
        normalize_entity_value(EntityType::Url, "HTTP://EXAMPLE.COM/Some/Path?q=Yes"),
        Some("http://example.com/Some/Path?q=Yes".to_string())
    );
    assert_eq!(
        normalize_entity_value(EntityType::Url, "https://example.com"),
        Some("https://example.com".to_string())
    );
    assert_eq!(
        normalize_entity_value(EntityType::Url, "HTTPS://User:Pass@EXAMPLE.com:8443/x"),
        Some("https://user:pass@example.com:8443/x".to_string())
    );
}

#[test]
fn emails_are_lowercased_users_are_not() {
    assert_eq!(
        normalize_entity_value(EntityType::Email, "John.Doe@EXAMPLE.COM"),
        Some("john.doe@example.com".to_string())
    );
    // user case is preserved (Windows vs Unix account semantics differ)
    assert_eq!(
        normalize_entity_value(EntityType::User, "  ACME\\JDoe  "),
        Some("ACME\\JDoe".to_string())
    );
    assert_eq!(
        normalize_entity_value(EntityType::Email, "not-an-email"),
        None
    );
}

#[test]
fn hashes_are_validated_and_lowercased() {
    let sha256_upper = "A591A6D40BF420404A011733CFB7B190D62C65BF0BCDA32B57B277D9AD9F146E";
    assert_eq!(
        normalize_entity_value(EntityType::Hash, sha256_upper),
        Some(sha256_upper.to_lowercase())
    );
    assert_eq!(
        normalize_entity_value(EntityType::Hash, "D41D8CD98F00B204E9800998ECF8427E"),
        Some("d41d8cd98f00b204e9800998ecf8427e".to_string())
    );
    assert_eq!(
        normalize_entity_value(EntityType::Hash, "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        Some("da39a3ee5e6b4b0d3255bfef95601890afd80709".to_string())
    );
    // wrong length or non-hex rejected
    assert_eq!(
        normalize_entity_value(EntityType::Hash, "zz41d8cd98f00b204e9800998ecf8427e"),
        None
    );
    assert_eq!(normalize_entity_value(EntityType::Hash, "abc123"), None);
}

#[test]
fn cves_are_uppercased() {
    assert_eq!(
        normalize_entity_value(EntityType::Cve, "cve-2024-3094"),
        Some("CVE-2024-3094".to_string())
    );
    assert_eq!(
        normalize_entity_value(EntityType::Cve, "CVE-2021-44228"),
        Some("CVE-2021-44228".to_string())
    );
    assert_eq!(normalize_entity_value(EntityType::Cve, "CVE-99-1"), None);
}

#[test]
fn process_and_other_values_are_trimmed_only() {
    assert_eq!(
        normalize_entity_value(EntityType::Process, "  /usr/bin/sshd  "),
        Some("/usr/bin/sshd".to_string())
    );
    assert_eq!(normalize_entity_value(EntityType::Process, "   "), None);
    assert_eq!(normalize_entity_value(EntityType::Ip, "  "), None);
}

#[test]
fn classify_value_detects_types_by_shape() {
    assert_eq!(
        classify_value("192.0.2.55"),
        Some((EntityType::Ip, "192.0.2.55".to_string()))
    );
    assert_eq!(
        classify_value("2001:db8::1"),
        Some((EntityType::Ip, "2001:db8::1".to_string()))
    );
    assert_eq!(
        classify_value("user@example.org"),
        Some((EntityType::Email, "user@example.org".to_string()))
    );
    assert_eq!(
        classify_value("https://evil.example.net/x"),
        Some((EntityType::Url, "https://evil.example.net/x".to_string()))
    );
    assert_eq!(
        classify_value("d41d8cd98f00b204e9800998ecf8427e"),
        Some((
            EntityType::Hash,
            "d41d8cd98f00b204e9800998ecf8427e".to_string()
        ))
    );
    assert_eq!(
        classify_value("cve-2023-34362"),
        Some((EntityType::Cve, "CVE-2023-34362".to_string()))
    );
    assert_eq!(
        classify_value("cdn.example.com"),
        Some((EntityType::Domain, "cdn.example.com".to_string()))
    );
}

#[test]
fn classify_value_rejects_non_indicators() {
    assert_eq!(
        classify_value("hello"),
        None,
        "single-label words are not domains"
    );
    assert_eq!(
        classify_value("12345"),
        None,
        "pure numbers are not indicators"
    );
    assert_eq!(
        classify_value("1.2.3"),
        None,
        "version-like numeric dotted strings rejected"
    );
    assert_eq!(classify_value("sshd"), None);
    assert_eq!(classify_value(""), None);
    assert_eq!(classify_value("   "), None);
}

#[test]
fn extraction_scans_free_text_and_dedupes() {
    let text = "Failed password for invalid user admin from 203.0.113.7 port 52100 ssh2; \
                repeat hits from 203.0.113.7 and ref https://evil.example.com/payload.sh \
                hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 cve-2021-44228";
    let entities = extract_entities_from_text(text);
    let kinds: Vec<(EntityType, &str)> = entities
        .iter()
        .map(|e| (e.kind, e.value.as_str()))
        .collect();
    assert!(
        kinds.contains(&(EntityType::Ip, "203.0.113.7")),
        "got {kinds:?}"
    );
    assert!(kinds.contains(&(EntityType::Url, "https://evil.example.com/payload.sh")));
    assert!(kinds.contains(&(
        EntityType::Hash,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )));
    assert!(kinds.contains(&(EntityType::Cve, "CVE-2021-44228")));
    // duplicate occurrences collapse to one entity
    assert_eq!(
        entities
            .iter()
            .filter(|e| e.kind == EntityType::Ip && e.value == "203.0.113.7")
            .count(),
        1
    );
}

#[test]
fn extraction_includes_emails_and_domains() {
    let text = "user bob.smith@example.com connected from host vpn.example.org";
    let entities = extract_entities_from_text(text);
    assert!(entities
        .iter()
        .any(|e| e.kind == EntityType::Email && e.value == "bob.smith@example.com"));
    assert!(entities
        .iter()
        .any(|e| e.kind == EntityType::Domain && e.value == "vpn.example.org"));
}

#[test]
fn extraction_is_bounded_on_pathological_input() {
    let text = "10.0.0.1 ".repeat(5000);
    let entities = extract_entities_from_text(&text);
    assert!(
        entities.len() <= 256,
        "extraction must be capped, got {}",
        entities.len()
    );
}

#[test]
fn entity_set_dedupes_and_preserves_insertion_order() {
    let mut set = EntitySet::new();
    set.push(EntityType::Ip, "203.0.113.7");
    set.push(EntityType::Domain, "EXAMPLE.com");
    set.push(EntityType::Ip, "203.0.113.7"); // duplicate ignored
    set.push(EntityType::Domain, "example.com"); // duplicate after normalization
    set.push(EntityType::Ip, "garbage"); // invalid dropped
    let entities = set.into_vec();
    assert_eq!(entities.len(), 2);
    assert_eq!(entities[0].kind, EntityType::Ip);
    assert_eq!(entities[0].value, "203.0.113.7");
    assert_eq!(entities[1].kind, EntityType::Domain);
    assert_eq!(entities[1].value, "example.com");
}

#[test]
fn entity_set_push_entity_normalizes() {
    let mut set = EntitySet::new();
    set.push_entity(triage_core::Entity::new(EntityType::Domain, "EXAMPLE.COM"));
    let entities = set.into_vec();
    assert_eq!(entities[0].value, "example.com");
}
