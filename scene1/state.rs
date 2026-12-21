use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use triage_core::{assess_prompt_injection, Fact, StateBuilder};
use triage_ingest::normalize_source;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut output = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let row: Value = serde_json::from_str(&line?)?;
        let source = row["source"].as_str().ok_or("missing source")?;
        let alerts = normalize_source(
            "scene1",
            source,
            row["payload"].clone(),
            DateTime::<Utc>::UNIX_EPOCH,
        )?;
        let [alert] = alerts.as_slice() else {
            return Err("expected exactly one normalized alert".into());
        };
        let mut facts: Vec<Fact> = serde_json::from_value(row["facts"].clone())?;
        let guard = assess_prompt_injection(&alerts);
        let mut guard_fact = Fact::new(
            "1triage_guard",
            alert.fingerprint(),
            "prompt_injection",
            json!({
                "detected": guard.detected,
                "score": guard.score,
                "hits": guard.hits,
                "scanned_strings": guard.scanned_strings,
                "truncated": guard.truncated,
                "guardrail": "deterministic_floor_v1"
            }),
        );
        guard_fact.confidence = Some(if guard.detected { 0.95 } else { 0.80 });
        guard_fact.observed_at = alert.time;
        facts.push(guard_fact);
        for fact in &facts {
            fact.validate()?;
            if fact.observed_at > alert.time {
                return Err("future enrichment".into());
            }
        }
        let state = StateBuilder::default().build(&alerts, &facts)?;
        writeln!(
            output,
            "{}",
            json!({"state": state, "guard": guard.detected})
        )?;
    }
    output.flush()?;
    Ok(())
}
