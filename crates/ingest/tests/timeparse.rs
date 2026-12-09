//! Tests for tolerant SIEM time parsing.
//!
//! Parsing must be deterministic: invalid or missing times fall back to the
//! ingest time passed in (tests inject the Unix epoch as fallback), never to
//! a wall clock read deep inside the library, and always record a warning.

use chrono::{DateTime, TimeZone, Utc};
use serde_json::json;
use triage_ingest::{parse_time_str, parse_time_value, TimeWarning};

fn epoch() -> DateTime<Utc> {
    DateTime::from_timestamp(0, 0).unwrap()
}

fn utc(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, mo, d, h, mi, s).unwrap()
}

#[test]
fn parses_rfc3339_with_z_and_fractional_seconds() {
    let t = parse_time_str("2026-01-01T12:30:45Z").unwrap();
    assert_eq!(t, utc(2026, 1, 1, 12, 30, 45));
    let t = parse_time_str("2026-01-01T12:30:45.123Z").unwrap();
    assert_eq!(
        t.timestamp_millis(),
        utc(2026, 1, 1, 12, 30, 45).timestamp_millis() + 123
    );
    // Sentinel emits seven fractional digits.
    let t = parse_time_str("2026-01-01T12:30:45.0000000Z").unwrap();
    assert_eq!(t, utc(2026, 1, 1, 12, 30, 45));
}

#[test]
fn parses_rfc3339_offsets_and_converts_to_utc() {
    let t = parse_time_str("2026-01-01T14:30:45+02:00").unwrap();
    assert_eq!(t, utc(2026, 1, 1, 12, 30, 45));
    let t = parse_time_str("2026-01-01T07:30:45-05:00").unwrap();
    assert_eq!(t, utc(2026, 1, 1, 12, 30, 45));
}

#[test]
fn parses_wazuh_timestamp_with_unpunctuated_offset() {
    // Wazuh alert files use e.g. 2026-01-01T12:30:45.123+0000
    let t = parse_time_str("2026-01-01T12:30:45.123+0000").unwrap();
    assert_eq!(
        t.timestamp_millis(),
        utc(2026, 1, 1, 12, 30, 45).timestamp_millis() + 123
    );
    let t = parse_time_str("2026-01-01T14:30:45+0200").unwrap();
    assert_eq!(t, utc(2026, 1, 1, 12, 30, 45));
}

#[test]
fn parses_space_separated_datetimes_assuming_utc() {
    let t = parse_time_str("2026-01-01 12:30:45").unwrap();
    assert_eq!(t, utc(2026, 1, 1, 12, 30, 45));
    let t = parse_time_str("2026-01-01 12:30:45.5").unwrap();
    assert_eq!(
        t.timestamp_millis(),
        utc(2026, 1, 1, 12, 30, 45).timestamp_millis() + 500
    );
    // missing timezone with T separator also assumes UTC
    let t = parse_time_str("2026-01-01T12:30:45").unwrap();
    assert_eq!(t, utc(2026, 1, 1, 12, 30, 45));
}

#[test]
fn parses_epoch_seconds_millis_and_numeric_strings() {
    let t = parse_time_str("1767225600").unwrap();
    assert_eq!(t, utc(2026, 1, 1, 0, 0, 0));
    let t = parse_time_str("1767225600000").unwrap();
    assert_eq!(t, utc(2026, 1, 1, 0, 0, 0));
    let t = parse_time_str("1767225600000000").unwrap();
    assert_eq!(t, utc(2026, 1, 1, 0, 0, 0));
    // Splunk-style epoch floats in strings
    let t = parse_time_str("1767225600.250").unwrap();
    assert_eq!(t.timestamp_millis(), 1767225600250);
}

#[test]
fn parses_json_numbers_as_epoch() {
    let fallback = epoch();
    let (t, warn) = parse_time_value(&json!(1767225600), fallback);
    assert_eq!(t, utc(2026, 1, 1, 0, 0, 0));
    assert!(warn.is_none());
    let (t, warn) = parse_time_value(&json!(1767225600000i64), fallback);
    assert_eq!(t, utc(2026, 1, 1, 0, 0, 0));
    assert!(warn.is_none());
    let (t, warn) = parse_time_value(&json!(1767225600.5), fallback);
    assert_eq!(t.timestamp_millis(), 1767225600500);
    assert!(warn.is_none());
}

#[test]
fn missing_time_falls_back_with_missing_warning() {
    let fallback = epoch();
    let (t, warn) = parse_time_value(&serde_json::Value::Null, fallback);
    assert_eq!(t, fallback);
    assert_eq!(warn, Some(TimeWarning::Missing));
}

#[test]
fn invalid_time_falls_back_with_unparseable_warning() {
    let fallback = epoch();
    let (t, warn) = parse_time_value(&json!("not a timestamp at all"), fallback);
    assert_eq!(t, fallback, "deterministic fallback to the passed-in time");
    match warn {
        Some(TimeWarning::Unparseable(excerpt)) => {
            assert!(excerpt.contains("not a timestamp"));
        }
        other => panic!("expected unparseable warning, got {other:?}"),
    }
}

#[test]
fn absurd_epoch_values_are_rejected() {
    // A tiny number like 5 is more likely a sequence id than a real epoch time
    // for a modern SIEM; huge numbers overflow. Both must be rejected rather
    // than producing nonsense dates.
    assert!(parse_time_str("5").is_none());
    assert!(parse_time_str("99999999999999999999").is_none());
}

#[test]
fn garbage_and_partial_dates_rejected() {
    assert!(parse_time_str("").is_none());
    assert!(
        parse_time_str("2026-01-01").is_none(),
        "date-only is ambiguous"
    );
    assert!(parse_time_str("hello world").is_none());
    assert!(parse_time_str("2026-13-45T99:99:99Z").is_none());
}

#[test]
fn non_scalar_json_values_fall_back() {
    let fallback = epoch();
    let (t, warn) = parse_time_value(&json!({"time": "x"}), fallback);
    assert_eq!(t, fallback);
    assert!(matches!(warn, Some(TimeWarning::Unparseable(_))));
    let (t, warn) = parse_time_value(&json!([1, 2]), fallback);
    assert_eq!(t, fallback);
    assert!(matches!(warn, Some(TimeWarning::Unparseable(_))));
}

#[test]
fn whitespace_padded_values_are_trimmed() {
    let t = parse_time_str("  2026-01-01T12:30:45Z  ").unwrap();
    assert_eq!(t, utc(2026, 1, 1, 12, 30, 45));
}
