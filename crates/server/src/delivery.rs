//! Durable outbox delivery workers.

use crate::store::{OutboxRecord, Store};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use triage_sinks::{DeliveryContext, Sink};

/// A bounded asynchronous worker that claims due outbox rows and delegates
/// each one to a configured sink. Retry/backoff state remains in the store;
/// sinks perform exactly one transmission per attempt.
pub struct OutboxWorker {
    store: Store,
    sinks: BTreeMap<String, Arc<dyn Sink>>,
    worker_id: String,
    batch_size: usize,
    poll_interval: Duration,
}

impl OutboxWorker {
    /// Construct a worker.
    pub fn new(
        store: Store,
        sinks: BTreeMap<String, Arc<dyn Sink>>,
        worker_id: impl Into<String>,
    ) -> Self {
        Self {
            store,
            sinks,
            worker_id: worker_id.into(),
            batch_size: 4,
            poll_interval: Duration::from_millis(500),
        }
    }

    /// Override the due-row batch size.
    pub fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = batch_size.max(1);
        self
    }

    /// Override the idle polling interval.
    pub fn with_poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = poll_interval;
        self
    }

    /// Run forever. Intended for a tokio task owned by the server process.
    pub async fn run(self) {
        loop {
            let delivered = self.run_once().await.unwrap_or(0);
            if delivered == 0 {
                tokio::time::sleep(self.poll_interval).await;
            }
        }
    }

    /// Process one due batch. Returns the number of rows claimed. This is
    /// public so tests and operators can drive deterministic one-shot delivery.
    pub async fn run_once(&self) -> crate::store::Result<usize> {
        let rows = self
            .store
            .claim_due_outbox(self.batch_size, &self.worker_id)?;
        let count = rows.len();
        for row in rows {
            self.deliver(row).await;
        }
        Ok(count)
    }

    async fn deliver(&self, row: OutboxRecord) {
        let Some(sink) = self.sinks.get(&row.sink) else {
            let _ = self
                .store
                .deadletter_outbox(&row.id, &format!("no configured sink named `{}`", row.sink));
            tracing::warn!(
                outbox_id = row.id,
                sink = row.sink,
                "outbox dead-lettered: unknown sink"
            );
            return;
        };
        let mut context = DeliveryContext::new(row.id.clone(), row.idempotency_key.clone())
            .with_case_id(row.case_id.clone())
            .with_tenant_id(row.tenant_id.clone());
        context.attempt = row.attempts.max(0) as u32;
        context.enqueued_at = row.created_at;
        match sink.deliver(row.payload.clone(), context).await {
            Ok(receipt) => {
                if let Err(err) = self.store.complete_outbox(&row.id) {
                    tracing::error!(outbox_id = row.id, error = %err, "failed to mark outbox delivered");
                } else {
                    tracing::info!(outbox_id = row.id, sink = row.sink, receipt_status = ?receipt.status, "outbox delivered");
                }
                // Transition the case to delivered only if it is still open; never
                // reopen or overwrite a responded/closed lifecycle state.
                if let Ok(Some(mut case)) = self.store.get_case(&row.tenant_id, &row.case_id) {
                    if case.status == "open" {
                        case.status = "delivered".into();
                        case.updated_at = chrono::Utc::now();
                        let _ = self.store.upsert_case(&case);
                    }
                }
            }
            Err(err) if err.is_retryable() => {
                let message = err.to_string();
                match self.store.fail_outbox(&row.id, &message) {
                    Ok(status) => {
                        tracing::warn!(outbox_id = row.id, sink = row.sink, status = ?status, error = message, "retryable outbox delivery failure")
                    }
                    Err(store_err) => {
                        tracing::error!(outbox_id = row.id, error = %store_err, "failed to record retryable outbox failure")
                    }
                }
            }
            Err(err) => {
                let message = err.to_string();
                if let Err(store_err) = self.store.deadletter_outbox(&row.id, &message) {
                    tracing::error!(outbox_id = row.id, error = %store_err, "failed to dead-letter outbox row");
                }
                tracing::warn!(
                    outbox_id = row.id,
                    sink = row.sink,
                    error = message,
                    "permanent outbox delivery failure"
                );
            }
        }
    }
}
