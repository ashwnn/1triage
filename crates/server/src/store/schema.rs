use rusqlite::Connection;

pub(super) fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS tenants (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS api_keys (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            key_hash TEXT NOT NULL UNIQUE,
            scopes TEXT NOT NULL,
            label TEXT,
            created_at TEXT NOT NULL,
            revoked_at TEXT
        );

        CREATE TABLE IF NOT EXISTS alerts (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            source TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            received_at TEXT NOT NULL,
            alert_json TEXT NOT NULL,
            status TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_alerts_tenant_time ON alerts(tenant_id, received_at DESC);
        CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint ON alerts(tenant_id, fingerprint, received_at DESC);

        CREATE TABLE IF NOT EXISTS cases (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            fingerprint TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            status TEXT NOT NULL,
            decision_json TEXT,
            state_json TEXT,
            payload_json TEXT,
            callback_token_hash TEXT,
            callback_token_expires_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_cases_tenant_status ON cases(tenant_id, status, updated_at DESC);

        CREATE TABLE IF NOT EXISTS case_alerts (
            case_id TEXT NOT NULL REFERENCES cases(id),
            alert_id TEXT NOT NULL REFERENCES alerts(id),
            PRIMARY KEY(case_id, alert_id)
        );

        CREATE TABLE IF NOT EXISTS outbox (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            case_id TEXT NOT NULL REFERENCES cases(id),
            sink TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            priority INTEGER NOT NULL,
            status TEXT NOT NULL,
            attempts INTEGER NOT NULL,
            max_attempts INTEGER NOT NULL,
            next_attempt_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            last_error TEXT,
            idempotency_key TEXT NOT NULL UNIQUE
        );
        CREATE INDEX IF NOT EXISTS idx_outbox_due ON outbox(status, next_attempt_at, priority DESC);

        CREATE TABLE IF NOT EXISTS deliveries (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            case_id TEXT NOT NULL,
            sink TEXT NOT NULL,
            outbox_id TEXT NOT NULL,
            attempt INTEGER NOT NULL,
            started_at TEXT NOT NULL,
            completed_at TEXT,
            status TEXT NOT NULL,
            response_code INTEGER,
            error TEXT,
            receipt_json TEXT
        );

        CREATE TABLE IF NOT EXISTS verdicts (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            case_id TEXT NOT NULL REFERENCES cases(id),
            created_at TEXT NOT NULL,
            verdict TEXT NOT NULL,
            confidence REAL,
            summary TEXT NOT NULL,
            recommended_actions_json TEXT NOT NULL,
            actor TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_verdicts_case ON verdicts(tenant_id, case_id, created_at);

        CREATE TABLE IF NOT EXISTS signals (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            entity_type TEXT NOT NULL,
            entity TEXT NOT NULL,
            key TEXT NOT NULL,
            value_json TEXT NOT NULL,
            source TEXT NOT NULL,
            starts_at TEXT,
            ends_at TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_signals_entity ON signals(tenant_id, entity_type, entity, created_at DESC);

        CREATE TABLE IF NOT EXISTS enrichment_cache (
            tenant_id TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity TEXT NOT NULL,
            source TEXT NOT NULL,
            key TEXT NOT NULL,
            value_json TEXT NOT NULL,
            confidence REAL,
            observed_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            PRIMARY KEY(tenant_id, entity_type, entity, source, key)
        );
        CREATE INDEX IF NOT EXISTS idx_enrichment_cache_expiry ON enrichment_cache(expires_at);

        CREATE TABLE IF NOT EXISTS audit_events (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            previous_hash TEXT NOT NULL,
            hash TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_events(tenant_id, created_at);
        "#,
    )
}
