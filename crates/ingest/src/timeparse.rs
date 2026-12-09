//! Tolerant, deterministic timestamp parsing for heterogeneous SIEM formats.
//!
//! Accepted inputs:
//!
//! - RFC 3339 / ISO 8601 (`2026-01-01T12:30:45Z`, offsets with or without a
//!   colon, arbitrary fractional-second precision up to nanoseconds)
//! - space-separated datetimes (`2026-01-01 12:30:45[.fff]`), with an optional
//!   numeric offset or trailing `Z`; a missing timezone means UTC
//! - `T`-separated datetimes without a timezone (assumed UTC)
//! - epoch seconds, milliseconds, or microseconds as JSON numbers or numeric
//!   strings, including fractional epoch seconds (`1767225600.25`)
//!
//! Epoch disambiguation is by magnitude: below 1e11 is seconds, below 1e14 is
//! milliseconds, below 1e17 is microseconds. Numeric times must land in a
//! plausibility window of 1995-01-01 to 2100-01-01 UTC; SIEM payloads often
//! carry small sequence numbers in time fields, and treating those as 1970
//! timestamps would silently corrupt alert ordering.
//!
//! Everything invalid or missing falls back deterministically to the ingest
//! time passed in by the caller (often the receipt time at the HTTP edge) and
//! records a [`TimeWarning`] the caller should surface in alert metadata. No
//! wall clock is read inside this module, which keeps normalization testable
//! and reproducible.

use chrono::{DateTime, NaiveDateTime, Utc};
use serde_json::Value;

/// Lower plausibility bound for epoch interpretation: 1995-01-01T00:00:00Z.
const MIN_PLAUSIBLE_EPOCH_SECONDS: i64 = 788_918_400;
/// Upper plausibility bound for epoch interpretation: 2100-01-01T00:00:00Z.
const MAX_PLAUSIBLE_EPOCH_SECONDS: i64 = 4_102_444_800;

/// Why a timestamp could not be used as-is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimeWarning {
    /// No time value was present at the expected location.
    Missing,
    /// A value was present but could not be parsed. Carries a bounded excerpt
    /// of the offending representation; it is data, never interpreted.
    Unparseable(String),
}

impl TimeWarning {
    /// Short stable machine-readable reason string for metadata.
    pub fn reason(&self) -> String {
        match self {
            Self::Missing => "time_missing".to_string(),
            Self::Unparseable(excerpt) => format!("time_unparseable:{excerpt}"),
        }
    }
}

/// Parse a JSON value as a timestamp, falling back deterministically.
///
/// `Value::Null` counts as missing. Any other unparsable value yields an
/// [`TimeWarning::Unparseable`] with a length-capped excerpt.
pub fn parse_time_value(
    value: &Value,
    fallback: DateTime<Utc>,
) -> (DateTime<Utc>, Option<TimeWarning>) {
    match value {
        Value::Null => (fallback, Some(TimeWarning::Missing)),
        Value::Number(number) => match parse_epoch_number(number) {
            Some(t) => (t, None),
            None => (fallback, Some(TimeWarning::Unparseable(number.to_string()))),
        },
        Value::String(text) => match parse_time_str(text) {
            Some(t) => (t, None),
            None => (
                fallback,
                Some(TimeWarning::Unparseable(bounded_excerpt(text))),
            ),
        },
        other => (
            fallback,
            Some(TimeWarning::Unparseable(bounded_excerpt(
                &other.to_string(),
            ))),
        ),
    }
}

/// Parse a string timestamp using the tolerant format cascade. Returns `None`
/// when nothing matches.
pub fn parse_time_str(input: &str) -> Option<DateTime<Utc>> {
    let text = input.trim();
    if text.is_empty() {
        return None;
    }
    if looks_like_epoch(text) {
        return parse_epoch_str(text);
    }
    if let Ok(t) = DateTime::parse_from_rfc3339(text) {
        return Some(t.with_timezone(&Utc));
    }

    // Offset-bearing formats without colons in the zone (Wazuh) or with a
    // space separator. `%z` accepts `+0000`/`+00:00` in chrono parsing.
    const OFFSET_FORMATS: &[&str] = &[
        "%Y-%m-%dT%H:%M:%S%.f%z",
        "%Y-%m-%d %H:%M:%S%.f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S%z",
    ];
    for format in OFFSET_FORMATS {
        if let Ok(t) = DateTime::parse_from_str(text, format) {
            return Some(t.with_timezone(&Utc));
        }
    }

    // Timezone-less formats are assumed UTC, documented ingest behavior.
    const NAIVE_FORMATS: &[&str] = &[
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.fZ",
        "%Y-%m-%d %H:%M:%S%.fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%SZ",
    ];
    for format in NAIVE_FORMATS {
        if let Ok(t) = NaiveDateTime::parse_from_str(text, format) {
            return Some(t.and_utc());
        }
    }
    None
}

fn looks_like_epoch(text: &str) -> bool {
    let body = text.strip_prefix('-').unwrap_or(text);
    !body.is_empty()
        && body.chars().all(|c| c.is_ascii_digit() || c == '.')
        && body.chars().any(|c| c.is_ascii_digit())
}

fn parse_epoch_str(text: &str) -> Option<DateTime<Utc>> {
    let value: f64 = text.parse().ok()?;
    epoch_from_f64(value)
}

fn parse_epoch_number(number: &serde_json::Number) -> Option<DateTime<Utc>> {
    if let Some(v) = number.as_i64() {
        return epoch_from_f64(v as f64);
    }
    if let Some(v) = number.as_u64() {
        return epoch_from_f64(v as f64);
    }
    number.as_f64().and_then(epoch_from_f64)
}

fn epoch_from_f64(value: f64) -> Option<DateTime<Utc>> {
    if !value.is_finite() {
        return None;
    }
    let abs = value.abs();
    let seconds = if abs < 1e11 {
        value
    } else if abs < 1e14 {
        value / 1e3
    } else if abs < 1e17 {
        value / 1e6
    } else {
        return None;
    };
    let whole = seconds.trunc() as i64;
    let nanos = ((seconds - whole as f64) * 1e9).round() as i64;
    if !(MIN_PLAUSIBLE_EPOCH_SECONDS..=MAX_PLAUSIBLE_EPOCH_SECONDS).contains(&whole) {
        return None;
    }
    DateTime::from_timestamp(whole, nanos.rem_euclid(1_000_000_000) as u32)
}

fn bounded_excerpt(text: &str) -> String {
    const MAX: usize = 80;
    if text.chars().count() <= MAX {
        return text.to_string();
    };
    let mut out: String = text.chars().take(MAX).collect();
    out.push('…');
    out
}
