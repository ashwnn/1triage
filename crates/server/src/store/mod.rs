//! Durable SQLite storage for alerts, cases, delivery state, verdicts, and audit events.

mod enrichment_cache;
mod enrichment_context;
mod schema;

pub use enrichment_context::StoreContextEnricher;

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use thiserror::Error;
use uuid::Uuid;

/// Errors returned by durable storage operations.
#[derive(Debug, Error)]
pub enum StoreError {
    /// SQLite returned an error.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// JSON serialization failed.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// The requested record was not found.
    #[error("record not found: {0}")]
    NotFound(String),
    /// The database schema or row contents are invalid.
    #[error("invalid stored data: {0}")]
    InvalidData(String),
    /// A mutation violated a uniqueness or state constraint.
    #[error("constraint violation: {0}")]
    Constraint(String),
}

/// Convenient result alias for store operations.
pub type Result<T> = std::result::Result<T, StoreError>;

/// State of an outbox message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxStatus {
    /// Ready for a delivery attempt when due.
    Pending,
    /// Currently being delivered by a worker.
    InFlight,
    /// Successfully delivered at least once.
    Delivered,
    /// Permanently failed after retry budget.
    DeadLettered,
}

impl OutboxStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InFlight => "in_flight",
            Self::Delivered => "delivered",
            Self::DeadLettered => "dead_lettered",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "pending" => Ok(Self::Pending),
            "in_flight" => Ok(Self::InFlight),
            "delivered" => Ok(Self::Delivered),
            "dead_lettered" => Ok(Self::DeadLettered),
            other => Err(StoreError::InvalidData(format!(
                "unknown outbox status {other}"
            ))),
        }
    }
}

/// A tenant API key represented only by its hash outside creation time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyRecord {
    /// Stable key id.
    pub id: String,
    /// Tenant id.
    pub tenant_id: String,
    /// SHA-256 hash of the bearer token, hex encoded.
    pub key_hash: String,
    /// Comma-separated scopes.
    pub scopes: Vec<String>,
    /// Optional operator label.
    pub label: Option<String>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Revocation timestamp when revoked.
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Stored ingest alert metadata and original normalized JSON.
#[derive(Debug, Clone, PartialEq)]
pub struct AlertRecord {
    /// Internal alert id.
    pub id: String,
    /// Tenant id.
    pub tenant_id: String,
    /// SIEM/source name.
    pub source: String,
    /// Dedupe fingerprint.
    pub fingerprint: String,
    /// Time received by 1triage.
    pub received_at: DateTime<Utc>,
    /// Normalized alert JSON.
    pub alert: Value,
    /// Processing status.
    pub status: String,
}

/// Stored security case assembled from one or more alerts.
#[derive(Debug, Clone, PartialEq)]
pub struct CaseRecord {
    /// Public case id.
    pub id: String,
    /// Tenant id.
    pub tenant_id: String,
    /// Correlation fingerprint.
    pub fingerprint: String,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
    /// Lifecycle status such as open, delivered, or closed.
    pub status: String,
    /// Decision JSON including policy outcome and answers.
    pub decision: Option<Value>,
    /// Compact state JSON supplied to the model.
    pub state: Option<Value>,
    /// Outbound case payload JSON.
    pub payload: Option<Value>,
    /// Hash of the one-time callback token.
    pub callback_token_hash: Option<String>,
    /// Callback token expiry.
    pub callback_token_expires_at: Option<DateTime<Utc>>,
}

/// A durable outbox row.
#[derive(Debug, Clone, PartialEq)]
pub struct OutboxRecord {
    /// Message id.
    pub id: String,
    /// Tenant id.
    pub tenant_id: String,
    /// Associated case id.
    pub case_id: String,
    /// Logical sink name.
    pub sink: String,
    /// Delivery payload.
    pub payload: Value,
    /// Larger values deliver first.
    pub priority: i64,
    /// State machine status.
    pub status: OutboxStatus,
    /// Number of attempted deliveries.
    pub attempts: i64,
    /// Maximum attempts before dead-letter.
    pub max_attempts: i64,
    /// Earliest next attempt.
    pub next_attempt_at: DateTime<Utc>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
    /// Last error text, if any.
    pub last_error: Option<String>,
    /// Idempotency key sent to webhook receivers.
    pub idempotency_key: String,
}

/// Structured agent/analyst verdict.
#[derive(Debug, Clone, PartialEq)]
pub struct VerdictRecord {
    /// Verdict id.
    pub id: String,
    /// Tenant id.
    pub tenant_id: String,
    /// Case id.
    pub case_id: String,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Verdict label.
    pub verdict: String,
    /// Confidence in range 0.0 through 1.0 when provided.
    pub confidence: Option<f64>,
    /// Short machine-generated or analyst summary.
    pub summary: String,
    /// Recommended non-automatic actions.
    pub recommended_actions: Vec<String>,
    /// Actor identity from the callback/MCP credential.
    pub actor: Option<String>,
}

/// Input for creating a verdict.
#[derive(Debug, Clone, PartialEq)]
pub struct NewVerdict {
    /// Tenant id.
    pub tenant_id: String,
    /// Case id.
    pub case_id: String,
    /// Verdict label.
    pub verdict: String,
    /// Optional confidence.
    pub confidence: Option<f64>,
    /// Verdict summary.
    pub summary: String,
    /// Recommended actions; never executed by 1triage.
    pub recommended_actions: Vec<String>,
    /// Actor identity.
    pub actor: Option<String>,
}

/// A contextual signal pushed by another system.
#[derive(Debug, Clone, PartialEq)]
pub struct SignalRecord {
    /// Signal id.
    pub id: String,
    /// Tenant id.
    pub tenant_id: String,
    /// Entity type.
    pub entity_type: String,
    /// Entity value.
    pub entity: String,
    /// Signal key.
    pub key: String,
    /// Typed signal value.
    pub value: Value,
    /// Signal source.
    pub source: String,
    /// Optional validity start.
    pub starts_at: Option<DateTime<Utc>>,
    /// Optional validity end.
    pub ends_at: Option<DateTime<Utc>>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Audit event metadata. Payload is JSON but the hash chain is opaque to callers.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEvent {
    /// Audit id.
    pub id: String,
    /// Tenant id.
    pub tenant_id: String,
    /// Event type.
    pub event_type: String,
    /// Entity type the event concerns.
    pub entity_type: String,
    /// Entity id the event concerns.
    pub entity_id: String,
    /// Event details.
    pub payload: Value,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Hash of previous audit row.
    pub previous_hash: String,
    /// Hash of this row.
    pub hash: String,
}

/// SQLite-backed store safe to share across async tasks.
///
/// Internally operations are serialized because SQLite permits one writer at a
/// time. Network/async code must never hold the lock across `.await`.
type CachedFactRow = (Value, Option<f64>, DateTime<Utc>);

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

impl Store {
    /// Open or create a SQLite database at `path` and run migrations.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::initialize(conn)
    }

    /// Open an in-memory database, primarily for tests.
    pub fn open_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::initialize(conn)
    }

    fn initialize(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000_i64)?;
        schema::migrate(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|err| err.into_inner())
    }

    /// Create a tenant if absent and return whether it was newly inserted.
    pub fn create_tenant(&self, tenant_id: &str, name: &str) -> Result<bool> {
        let conn = self.lock();
        let changed = conn.execute(
            "INSERT OR IGNORE INTO tenants (id, name, created_at, active) VALUES (?1, ?2, ?3, 1)",
            params![tenant_id, name, Utc::now().to_rfc3339()],
        )?;
        Ok(changed == 1)
    }

    /// Store a new tenant API key hash.
    pub fn create_api_key(
        &self,
        tenant_id: &str,
        key_hash: &str,
        scopes: &[String],
        label: Option<&str>,
    ) -> Result<ApiKeyRecord> {
        let id = format!("k_{}", Uuid::new_v4().simple());
        let created_at = Utc::now();
        let scope_csv = scopes.join(",");
        let conn = self.lock();
        conn.execute(
            "INSERT INTO api_keys (id, tenant_id, key_hash, scopes, label, created_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
            params![
                id,
                tenant_id,
                key_hash,
                scope_csv,
                label,
                created_at.to_rfc3339()
            ],
        )?;
        drop(conn);
        self.audit(
            tenant_id,
            "api_key.created",
            "api_key",
            &id,
            serde_json::json!({"label": label, "scopes": scopes}),
        )?;
        Ok(ApiKeyRecord {
            id,
            tenant_id: tenant_id.to_string(),
            key_hash: key_hash.to_string(),
            scopes: scopes.to_vec(),
            label: label.map(str::to_string),
            created_at,
            revoked_at: None,
        })
    }

    /// Find an active API key by its hash.
    pub fn find_active_api_key(&self, key_hash: &str) -> Result<Option<ApiKeyRecord>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, tenant_id, key_hash, scopes, label, created_at, revoked_at
             FROM api_keys WHERE key_hash = ?1 AND revoked_at IS NULL",
            params![key_hash],
            |row| {
                let scopes_csv: String = row.get(3)?;
                let created: String = row.get(5)?;
                let revoked: Option<String> = row.get(6)?;
                Ok(ApiKeyRecord {
                    id: row.get(0)?,
                    tenant_id: row.get(1)?,
                    key_hash: row.get(2)?,
                    scopes: parse_scopes(&scopes_csv),
                    label: row.get(4)?,
                    created_at: parse_time(&created)?,
                    revoked_at: revoked.as_deref().map(parse_time).transpose()?,
                })
            },
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Revoke a key by id.
    pub fn revoke_api_key(&self, tenant_id: &str, key_id: &str) -> Result<bool> {
        let conn = self.lock();
        let changed = conn.execute(
            "UPDATE api_keys SET revoked_at = ?3 WHERE tenant_id = ?1 AND id = ?2 AND revoked_at IS NULL",
            params![tenant_id, key_id, Utc::now().to_rfc3339()],
        )?;
        Ok(changed == 1)
    }

    /// Insert or update an alert by internal id.
    pub fn upsert_alert(&self, record: &AlertRecord) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO alerts (id, tenant_id, source, fingerprint, received_at, alert_json, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET status = excluded.status, alert_json = excluded.alert_json",
            params![
                record.id,
                record.tenant_id,
                record.source,
                record.fingerprint,
                record.received_at.to_rfc3339(),
                serde_json::to_string(&record.alert)?,
                record.status,
            ],
        )?;
        Ok(())
    }

    /// Fetch an alert by id and tenant.
    pub fn get_alert(&self, tenant_id: &str, alert_id: &str) -> Result<Option<AlertRecord>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, tenant_id, source, fingerprint, received_at, alert_json, status
             FROM alerts WHERE tenant_id = ?1 AND id = ?2",
            params![tenant_id, alert_id],
            alert_from_row,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// List recent alerts for a tenant.
    pub fn list_recent_alerts(&self, tenant_id: &str, limit: usize) -> Result<Vec<AlertRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, tenant_id, source, fingerprint, received_at, alert_json, status
             FROM alerts WHERE tenant_id = ?1 ORDER BY received_at DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![tenant_id, limit as i64], alert_from_row)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Create or update a case.
    pub fn upsert_case(&self, case: &CaseRecord) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO cases (
                id, tenant_id, fingerprint, created_at, updated_at, status, decision_json,
                state_json, payload_json, callback_token_hash, callback_token_expires_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(id) DO UPDATE SET
                updated_at = excluded.updated_at,
                status = excluded.status,
                decision_json = excluded.decision_json,
                state_json = excluded.state_json,
                payload_json = excluded.payload_json,
                callback_token_hash = excluded.callback_token_hash,
                callback_token_expires_at = excluded.callback_token_expires_at",
            params![
                case.id,
                case.tenant_id,
                case.fingerprint,
                case.created_at.to_rfc3339(),
                case.updated_at.to_rfc3339(),
                case.status,
                optional_json(case.decision.as_ref())?,
                optional_json(case.state.as_ref())?,
                optional_json(case.payload.as_ref())?,
                case.callback_token_hash,
                case.callback_token_expires_at.map(|t| t.to_rfc3339()),
            ],
        )?;
        Ok(())
    }

    /// Fetch a case by tenant and id.
    pub fn get_case(&self, tenant_id: &str, case_id: &str) -> Result<Option<CaseRecord>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, tenant_id, fingerprint, created_at, updated_at, status, decision_json,
                    state_json, payload_json, callback_token_hash, callback_token_expires_at
             FROM cases WHERE tenant_id = ?1 AND id = ?2",
            params![tenant_id, case_id],
            case_from_row,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// List open cases with optional limit.
    pub fn list_open_cases(&self, tenant_id: &str, limit: usize) -> Result<Vec<CaseRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, tenant_id, fingerprint, created_at, updated_at, status, decision_json,
                    state_json, payload_json, callback_token_hash, callback_token_expires_at
             FROM cases WHERE tenant_id = ?1 AND status != 'closed' ORDER BY updated_at DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![tenant_id, limit as i64], case_from_row)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Associate an alert with a case idempotently.
    pub fn attach_alert_to_case(&self, case_id: &str, alert_id: &str) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT OR IGNORE INTO case_alerts (case_id, alert_id) VALUES (?1, ?2)",
            params![case_id, alert_id],
        )?;
        Ok(())
    }

    /// Find a case already associated with a tenant's alert, including closed cases.
    pub fn case_id_for_alert(&self, tenant_id: &str, alert_id: &str) -> Result<Option<String>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT c.id FROM cases c
             JOIN case_alerts ca ON ca.case_id = c.id
             JOIN alerts a ON a.id = ca.alert_id
             WHERE c.tenant_id = ?1 AND a.tenant_id = ?1 AND a.id = ?2
             ORDER BY c.created_at, c.id LIMIT 1",
            params![tenant_id, alert_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// List alerts attached to a case.
    pub fn alerts_for_case(&self, tenant_id: &str, case_id: &str) -> Result<Vec<AlertRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT a.id, a.tenant_id, a.source, a.fingerprint, a.received_at, a.alert_json, a.status
             FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.id
             WHERE a.tenant_id = ?1 AND ca.case_id = ?2 ORDER BY a.received_at ASC",
        )?;
        let rows = stmt.query_map(params![tenant_id, case_id], alert_from_row)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Enqueue a durable outbox message.
    pub fn enqueue_outbox(
        &self,
        tenant_id: &str,
        case_id: &str,
        sink: &str,
        payload: &Value,
        priority: i64,
        max_attempts: i64,
    ) -> Result<OutboxRecord> {
        let now = Utc::now();
        let record = OutboxRecord {
            id: format!("o_{}", Uuid::new_v4().simple()),
            tenant_id: tenant_id.to_string(),
            case_id: case_id.to_string(),
            sink: sink.to_string(),
            payload: payload.clone(),
            priority,
            status: OutboxStatus::Pending,
            attempts: 0,
            max_attempts: max_attempts.max(1),
            next_attempt_at: now,
            created_at: now,
            updated_at: now,
            last_error: None,
            idempotency_key: format!("itg-{}", Uuid::new_v4()),
        };
        let conn = self.lock();
        conn.execute(
            "INSERT INTO outbox (
                id, tenant_id, case_id, sink, payload_json, priority, status, attempts,
                max_attempts, next_attempt_at, created_at, updated_at, last_error, idempotency_key
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?10, ?11, NULL, ?12)",
            params![
                record.id,
                record.tenant_id,
                record.case_id,
                record.sink,
                serde_json::to_string(&record.payload)?,
                record.priority,
                record.status.as_str(),
                record.max_attempts,
                record.next_attempt_at.to_rfc3339(),
                record.created_at.to_rfc3339(),
                record.updated_at.to_rfc3339(),
                record.idempotency_key,
            ],
        )?;
        Ok(record)
    }

    /// Atomically claim up to `limit` due messages for one worker.
    ///
    /// Rows are selected by due time then descending priority and marked
    /// in-flight in one transaction, preventing duplicate claims by workers.
    pub fn claim_due_outbox(&self, limit: usize, worker: &str) -> Result<Vec<OutboxRecord>> {
        let now = Utc::now().to_rfc3339();
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let ids = {
            let mut stmt = tx.prepare(
                "SELECT id FROM outbox
                 WHERE status = 'pending' AND next_attempt_at <= ?1
                 ORDER BY priority DESC, next_attempt_at ASC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![now, limit as i64], |row| row.get::<_, String>(0))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        for id in &ids {
            tx.execute(
                "UPDATE outbox SET status = 'in_flight', updated_at = ?2, last_error = ?3 WHERE id = ?1 AND status = 'pending'",
                params![id, Utc::now().to_rfc3339(), format!("claimed_by:{worker}")],
            )?;
        }
        tx.commit()?;
        drop(conn);
        ids.into_iter()
            .filter_map(|id| match self.get_outbox(&id) {
                Ok(Some(record)) => Some(Ok(record)),
                Ok(None) => None,
                Err(err) => Some(Err(err)),
            })
            .collect()
    }

    /// Fetch an outbox row by id.
    pub fn get_outbox(&self, id: &str) -> Result<Option<OutboxRecord>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, tenant_id, case_id, sink, payload_json, priority, status, attempts,
                    max_attempts, next_attempt_at, created_at, updated_at, last_error, idempotency_key
             FROM outbox WHERE id = ?1",
            params![id],
            outbox_from_row,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Mark a claimed outbox message delivered.
    pub fn complete_outbox(&self, id: &str) -> Result<()> {
        let conn = self.lock();
        let changed = conn.execute(
            "UPDATE outbox SET status = 'delivered', attempts = attempts + 1, updated_at = ?2, last_error = NULL WHERE id = ?1 AND status = 'in_flight'",
            params![id, Utc::now().to_rfc3339()],
        )?;
        if changed == 1 {
            Ok(())
        } else {
            Err(StoreError::Constraint(format!(
                "outbox row {id} was not in flight"
            )))
        }
    }

    /// Permanently dead-letter a claimed outbox message without further attempts.
    pub fn deadletter_outbox(&self, id: &str, error: &str) -> Result<()> {
        let conn = self.lock();
        let changed = conn.execute(
            "UPDATE outbox SET status = 'dead_lettered', attempts = attempts + 1, updated_at = ?2, last_error = ?3 WHERE id = ?1 AND status = 'in_flight'",
            params![id, Utc::now().to_rfc3339(), error],
        )?;
        if changed == 1 {
            Ok(())
        } else {
            Err(StoreError::Constraint(format!(
                "outbox row {id} was not in flight"
            )))
        }
    }

    /// Mark a claimed outbox message failed, using exponential backoff or dead-letter.
    pub fn fail_outbox(&self, id: &str, error: &str) -> Result<OutboxStatus> {
        let conn = self.lock();
        let (attempts, max_attempts): (i64, i64) = conn.query_row(
            "SELECT attempts, max_attempts FROM outbox WHERE id = ?1 AND status = 'in_flight'",
            params![id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let next_attempts = attempts + 1;
        let final_failure = next_attempts >= max_attempts;
        let backoff_secs = 30_i64.saturating_mul(1_i64 << next_attempts.min(6) as u32);
        let next_time = Utc::now() + chrono::Duration::seconds(backoff_secs);
        let status = if final_failure {
            OutboxStatus::DeadLettered
        } else {
            OutboxStatus::Pending
        };
        conn.execute(
            "UPDATE outbox SET status = ?2, attempts = ?3, next_attempt_at = ?4, updated_at = ?5, last_error = ?6 WHERE id = ?1",
            params![
                id,
                status.as_str(),
                next_attempts,
                next_time.to_rfc3339(),
                Utc::now().to_rfc3339(),
                error,
            ],
        )?;
        Ok(status)
    }

    /// Store a verdict and close the corresponding case as responded.
    pub fn add_verdict(&self, input: &NewVerdict) -> Result<VerdictRecord> {
        if let Some(confidence) = input.confidence {
            if !(0.0..=1.0).contains(&confidence) {
                return Err(StoreError::Constraint(
                    "confidence must be between 0 and 1".to_string(),
                ));
            }
        }
        let record = VerdictRecord {
            id: format!("v_{}", Uuid::new_v4().simple()),
            tenant_id: input.tenant_id.clone(),
            case_id: input.case_id.clone(),
            created_at: Utc::now(),
            verdict: input.verdict.clone(),
            confidence: input.confidence,
            summary: input.summary.clone(),
            recommended_actions: input.recommended_actions.clone(),
            actor: input.actor.clone(),
        };
        let conn = self.lock();
        let tx_result = conn.execute(
            "INSERT INTO verdicts (id, tenant_id, case_id, created_at, verdict, confidence, summary, recommended_actions_json, actor)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                record.id,
                record.tenant_id,
                record.case_id,
                record.created_at.to_rfc3339(),
                record.verdict,
                record.confidence,
                record.summary,
                serde_json::to_string(&record.recommended_actions)?,
                record.actor,
            ],
        );
        tx_result?;
        conn.execute(
            "UPDATE cases SET status = 'responded', updated_at = ?3 WHERE tenant_id = ?1 AND id = ?2",
            params![record.tenant_id, record.case_id, Utc::now().to_rfc3339()],
        )?;
        drop(conn);
        self.audit(
            &record.tenant_id,
            "verdict.created",
            "case",
            &record.case_id,
            serde_json::json!({"verdict": record.verdict, "confidence": record.confidence}),
        )?;
        Ok(record)
    }

    /// Consume a case callback token without overwriting any other case state.
    ///
    /// This deliberately performs a narrow SQL update: verdict creation already
    /// changes the case status, and upserting a stale in-memory case here would
    /// regress it back to open.
    pub fn consume_callback_token(&self, tenant_id: &str, case_id: &str) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "UPDATE cases SET callback_token_hash = NULL, callback_token_expires_at = NULL, updated_at = ?3 WHERE tenant_id = ?1 AND id = ?2",
            params![tenant_id, case_id, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    /// List verdicts for a case.
    pub fn verdicts_for_case(&self, tenant_id: &str, case_id: &str) -> Result<Vec<VerdictRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, tenant_id, case_id, created_at, verdict, confidence, summary, recommended_actions_json, actor
             FROM verdicts WHERE tenant_id = ?1 AND case_id = ?2 ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map(params![tenant_id, case_id], |row| {
            let created: String = row.get(3)?;
            let actions_json: String = row.get(7)?;
            let actions: Vec<String> = serde_json::from_str(&actions_json).map_err(json_row_err)?;
            Ok(VerdictRecord {
                id: row.get(0)?,
                tenant_id: row.get(1)?,
                case_id: row.get(2)?,
                created_at: parse_time(&created)?,
                verdict: row.get(4)?,
                confidence: row.get(5)?,
                summary: row.get(6)?,
                recommended_actions: actions,
                actor: row.get(8)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Insert a contextual signal.
    pub fn add_signal(&self, signal: &SignalRecord) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO signals (id, tenant_id, entity_type, entity, key, value_json, source, starts_at, ends_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                signal.id,
                signal.tenant_id,
                signal.entity_type,
                signal_entity_value(&signal.entity_type, &signal.entity),
                signal.key,
                serde_json::to_string(&signal.value)?,
                signal.source,
                signal.starts_at.map(|t| t.to_rfc3339()),
                signal.ends_at.map(|t| t.to_rfc3339()),
                signal.created_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    /// List currently active signals for an entity.
    pub fn active_signals(
        &self,
        tenant_id: &str,
        entity_type: &str,
        entity: &str,
    ) -> Result<Vec<SignalRecord>> {
        let now = Utc::now().to_rfc3339();
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, tenant_id, entity_type, entity, key, value_json, source, starts_at, ends_at, created_at
             FROM signals
             WHERE tenant_id = ?1 AND entity_type = ?2
               AND (entity = ?3 OR (?2 IN ('host', 'domain') AND lower(rtrim(trim(entity), '.')) = ?3))
               AND (starts_at IS NULL OR starts_at <= ?4)
               AND (ends_at IS NULL OR ends_at >= ?4)
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(
            params![
                tenant_id,
                entity_type,
                signal_entity_value(entity_type, entity),
                now
            ],
            signal_from_row,
        )?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// List tenant ids. Intended for bounded callback resolution and operations.
    pub fn list_tenants(&self) -> Result<Vec<String>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT id FROM tenants WHERE active = 1 ORDER BY id")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Upsert an enrichment cache fact.
    #[allow(clippy::too_many_arguments)]
    pub fn cache_fact(
        &self,
        tenant_id: &str,
        entity_type: &str,
        entity: &str,
        source: &str,
        key: &str,
        value: &Value,
        confidence: Option<f64>,
        ttl_seconds: i64,
    ) -> Result<()> {
        let observed = Utc::now();
        let expires = observed + chrono::Duration::seconds(ttl_seconds.max(1));
        let conn = self.lock();
        conn.execute(
            "INSERT INTO enrichment_cache (tenant_id, entity_type, entity, source, key, value_json, confidence, observed_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(tenant_id, entity_type, entity, source, key) DO UPDATE SET
               value_json = excluded.value_json,
               confidence = excluded.confidence,
               observed_at = excluded.observed_at,
               expires_at = excluded.expires_at",
            params![
                tenant_id,
                entity_type,
                entity,
                source,
                key,
                serde_json::to_string(value)?,
                confidence,
                observed.to_rfc3339(),
                expires.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    /// Read a non-expired cached fact.
    pub fn cached_fact(
        &self,
        tenant_id: &str,
        entity_type: &str,
        entity: &str,
        source: &str,
        key: &str,
    ) -> Result<Option<CachedFactRow>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT value_json, confidence, observed_at FROM enrichment_cache
             WHERE tenant_id = ?1 AND entity_type = ?2 AND entity = ?3 AND source = ?4 AND key = ?5 AND julianday(expires_at) > julianday(?6)",
            params![
                tenant_id,
                entity_type,
                entity,
                source,
                key,
                Utc::now().to_rfc3339(),
            ],
            |row| {
                let value_json: String = row.get(0)?;
                let observed: String = row.get(2)?;
                match serde_json::from_str::<triage_enrich::CacheEntry>(&value_json) {
                    Ok(triage_enrich::CacheEntry::Positive { fact, .. }) =>
                        Ok(Some((fact.value, fact.confidence, fact.observed_at))),
                    Ok(triage_enrich::CacheEntry::Negative { .. }) => Ok(None),
                    Err(_) => Ok(Some((
                        serde_json::from_str(&value_json).map_err(json_row_err)?,
                        row.get(1)?,
                        parse_time(&observed)?,
                    ))),
                }
            },
        )
        .optional()
        .map(Option::flatten)
        .map_err(StoreError::from)
    }

    /// Append a hash-chained audit event.
    pub fn audit(
        &self,
        tenant_id: &str,
        event_type: &str,
        entity_type: &str,
        entity_id: &str,
        payload: Value,
    ) -> Result<AuditEvent> {
        let conn = self.lock();
        let previous_hash: String = conn
            .query_row(
                "SELECT hash FROM audit_events WHERE tenant_id = ?1 ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params![tenant_id],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "0".repeat(64));
        let id = format!("a_{}", Uuid::new_v4().simple());
        let created_at = Utc::now();
        let payload_json = serde_json::to_string(&payload)?;
        let hash = audit_hash(
            &previous_hash,
            &id,
            tenant_id,
            event_type,
            entity_type,
            entity_id,
            &payload_json,
            &created_at.to_rfc3339(),
        );
        conn.execute(
            "INSERT INTO audit_events (id, tenant_id, event_type, entity_type, entity_id, payload_json, created_at, previous_hash, hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                id,
                tenant_id,
                event_type,
                entity_type,
                entity_id,
                payload_json,
                created_at.to_rfc3339(),
                previous_hash,
                hash,
            ],
        )?;
        Ok(AuditEvent {
            id,
            tenant_id: tenant_id.to_string(),
            event_type: event_type.to_string(),
            entity_type: entity_type.to_string(),
            entity_id: entity_id.to_string(),
            payload,
            created_at,
            previous_hash,
            hash,
        })
    }

    /// Verify the tenant audit hash chain. Returns the first broken id when invalid.
    pub fn verify_audit_chain(&self, tenant_id: &str) -> Result<bool> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, event_type, entity_type, entity_id, payload_json, created_at, previous_hash, hash
             FROM audit_events WHERE tenant_id = ?1 ORDER BY rowid ASC",
        )?;
        let rows = stmt.query_map(params![tenant_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
            ))
        })?;
        let mut expected_previous = "0".repeat(64);
        for row in rows {
            let (
                id,
                event_type,
                entity_type,
                entity_id,
                payload_json,
                created_at,
                previous_hash,
                hash,
            ) = row?;
            if previous_hash != expected_previous {
                return Ok(false);
            }
            let expected = audit_hash(
                &previous_hash,
                &id,
                tenant_id,
                &event_type,
                &entity_type,
                &entity_id,
                &payload_json,
                &created_at,
            );
            if expected != hash {
                return Ok(false);
            }
            expected_previous = hash;
        }
        Ok(true)
    }
}

fn parse_scopes(scopes: &str) -> Vec<String> {
    scopes
        .split(',')
        .filter(|scope| !scope.is_empty())
        .map(str::to_string)
        .collect()
}

fn signal_entity_value<'a>(kind: &str, value: &'a str) -> std::borrow::Cow<'a, str> {
    if matches!(kind, "host" | "domain") {
        value
            .trim_matches(' ')
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .into()
    } else {
        value.into()
    }
}

fn parse_time(value: &str) -> std::result::Result<DateTime<Utc>, rusqlite::Error> {
    DateTime::parse_from_rfc3339(value)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(err))
        })
}

fn json_row_err(err: serde_json::Error) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(err))
}

fn optional_json(value: Option<&Value>) -> Result<Option<String>> {
    value
        .map(serde_json::to_string)
        .transpose()
        .map_err(Into::into)
}

fn value_from_text(text: Option<String>) -> std::result::Result<Option<Value>, rusqlite::Error> {
    text.map(|json| serde_json::from_str(&json).map_err(json_row_err))
        .transpose()
}

fn alert_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AlertRecord> {
    let received: String = row.get(4)?;
    let alert_json: String = row.get(5)?;
    Ok(AlertRecord {
        id: row.get(0)?,
        tenant_id: row.get(1)?,
        source: row.get(2)?,
        fingerprint: row.get(3)?,
        received_at: parse_time(&received)?,
        alert: serde_json::from_str(&alert_json).map_err(json_row_err)?,
        status: row.get(6)?,
    })
}

fn case_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CaseRecord> {
    let created: String = row.get(3)?;
    let updated: String = row.get(4)?;
    let decision_json: Option<String> = row.get(6)?;
    let state_json: Option<String> = row.get(7)?;
    let payload_json: Option<String> = row.get(8)?;
    let callback_expiry: Option<String> = row.get(10)?;
    Ok(CaseRecord {
        id: row.get(0)?,
        tenant_id: row.get(1)?,
        fingerprint: row.get(2)?,
        created_at: parse_time(&created)?,
        updated_at: parse_time(&updated)?,
        status: row.get(5)?,
        decision: value_from_text(decision_json)?,
        state: value_from_text(state_json)?,
        payload: value_from_text(payload_json)?,
        callback_token_hash: row.get(9)?,
        callback_token_expires_at: callback_expiry.as_deref().map(parse_time).transpose()?,
    })
}

fn outbox_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<OutboxRecord> {
    let payload_json: String = row.get(4)?;
    let next_attempt: String = row.get(9)?;
    let created: String = row.get(10)?;
    let updated: String = row.get(11)?;
    let status: String = row.get(6)?;
    Ok(OutboxRecord {
        id: row.get(0)?,
        tenant_id: row.get(1)?,
        case_id: row.get(2)?,
        sink: row.get(3)?,
        payload: serde_json::from_str(&payload_json).map_err(json_row_err)?,
        priority: row.get(5)?,
        status: OutboxStatus::parse(&status).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(err))
        })?,
        attempts: row.get(7)?,
        max_attempts: row.get(8)?,
        next_attempt_at: parse_time(&next_attempt)?,
        created_at: parse_time(&created)?,
        updated_at: parse_time(&updated)?,
        last_error: row.get(12)?,
        idempotency_key: row.get(13)?,
    })
}

fn signal_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SignalRecord> {
    let value_json: String = row.get(5)?;
    let starts: Option<String> = row.get(7)?;
    let ends: Option<String> = row.get(8)?;
    let created: String = row.get(9)?;
    Ok(SignalRecord {
        id: row.get(0)?,
        tenant_id: row.get(1)?,
        entity_type: row.get(2)?,
        entity: row.get(3)?,
        key: row.get(4)?,
        value: serde_json::from_str(&value_json).map_err(json_row_err)?,
        source: row.get(6)?,
        starts_at: starts.as_deref().map(parse_time).transpose()?,
        ends_at: ends.as_deref().map(parse_time).transpose()?,
        created_at: parse_time(&created)?,
    })
}

#[allow(clippy::too_many_arguments)]
fn audit_hash(
    previous_hash: &str,
    id: &str,
    tenant_id: &str,
    event_type: &str,
    entity_type: &str,
    entity_id: &str,
    payload_json: &str,
    created_at: &str,
) -> String {
    let mut hasher = Sha256::new();
    for field in [
        previous_hash,
        id,
        tenant_id,
        event_type,
        entity_type,
        entity_id,
        payload_json,
        created_at,
    ] {
        hasher.update(field.len().to_be_bytes());
        hasher.update(field.as_bytes());
    }
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests;
