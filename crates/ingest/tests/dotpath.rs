//! Tests for the safe dot-path resolver used by the generic normalizer.
//!
//! The resolver is deliberately a *subset* of path expression languages: object
//! keys, numeric array indices, and the `@` root designator. There are no
//! wildcards, projections, filters, or arithmetic, so a mapping can never
//! execute or meaningfully transform attacker-controlled data.

use serde_json::{json, Value};
use triage_ingest::{resolve_path, DotPath};

#[test]
fn resolves_nested_object_keys() {
    let doc = json!({"a": {"b": {"c": 42}}});
    assert_eq!(resolve_path(&doc, "a.b.c"), Some(&json!(42)));
}

#[test]
fn resolves_numeric_array_indices() {
    let doc = json!({"results": [{"host": "web-1"}, {"host": "web-2"}]});
    assert_eq!(resolve_path(&doc, "results.0.host"), Some(&json!("web-1")));
    assert_eq!(resolve_path(&doc, "results.1.host"), Some(&json!("web-2")));
    assert_eq!(resolve_path(&doc, "results.2.host"), None);
}

#[test]
fn at_sign_resolves_whole_document() {
    let doc = json!({"a": 1});
    assert_eq!(resolve_path(&doc, "@"), Some(&doc));
}

#[test]
fn resolves_flattened_dotted_keys_like_ecs() {
    // Elasticsearch flattened documents carry literal keys containing dots.
    let doc = json!({
        "kibana.alert.rule.name": "My rule",
        "kibana.alert.rule.severity": "high"
    });
    assert_eq!(
        resolve_path(&doc, "kibana.alert.rule.name"),
        Some(&json!("My rule"))
    );
}

#[test]
fn resolves_mixed_nested_and_flattened_keys_greedily() {
    let doc = json!({
        "kibana.alert": {
            "rule.name": "Nested rule",
            "rule": {"severity": "low"}
        }
    });
    assert_eq!(
        resolve_path(&doc, "kibana.alert.rule.name"),
        Some(&json!("Nested rule"))
    );
    assert_eq!(
        resolve_path(&doc, "kibana.alert.rule.severity"),
        Some(&json!("low"))
    );
}

#[test]
fn literal_dotted_key_wins_over_nested_path() {
    // Deterministic tie-break: the literal key match has priority.
    let doc = json!({"a": {"b": "nested"}, "a.b": "flat"});
    assert_eq!(resolve_path(&doc, "a.b"), Some(&json!("flat")));
}

#[test]
fn missing_paths_resolve_to_none() {
    let doc = json!({"a": {"b": 1}});
    assert_eq!(resolve_path(&doc, "a.x"), None);
    assert_eq!(resolve_path(&doc, "x"), None);
    assert_eq!(resolve_path(&doc, "a.b.c"), None);
    // indexing into non-arrays and non-numeric indices fail cleanly
    assert_eq!(resolve_path(&doc, "a.b.0"), None);
}

#[test]
fn numeric_keys_in_objects_are_resolvable() {
    let doc = json!({"a": {"0": "zero"}});
    assert_eq!(resolve_path(&doc, "a.0"), Some(&json!("zero")));
}

#[test]
fn parse_rejects_empty_and_malformed_paths() {
    assert!(DotPath::parse("").is_err());
    assert!(DotPath::parse("   ").is_err());
    assert!(DotPath::parse("a..b").is_err());
    assert!(DotPath::parse(".a").is_err());
    assert!(DotPath::parse("a.").is_err());
    assert!(DotPath::parse("@.a").is_err(), "@ must stand alone");
    assert!(DotPath::parse("a.b").is_ok());
}

#[test]
fn parse_rejects_overlong_paths() {
    let long = "a.".repeat(200) + "b";
    assert!(DotPath::parse(&long).is_err());
}

#[test]
fn resolution_never_panics_on_hostile_documents() {
    let doc = json!({
        "": {"": 1},
        "a": [null, {"b": [1, 2, {"c": null}]}],
        "0": [{"x": "y"}]
    });
    assert_eq!(resolve_path(&doc, "a.1.b.2.c"), Some(&Value::Null));
    assert_eq!(resolve_path(&doc, "0.0.x"), Some(&json!("y")));
    assert_eq!(resolve_path(&doc, "a.99.b"), None);
    assert_eq!(resolve_path(&doc, "a.x.b"), None);
    assert_eq!(resolve_path(&doc, "a.1.b.c.d"), None);
}
