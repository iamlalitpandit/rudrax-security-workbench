//! WebSocket event service.
//!
//! A single broadcast channel fans out typed events to authenticated
//! subscribers. Bounded capacity: slow clients lose old events rather than
//! growing the server's memory.

use serde::Serialize;
use tokio::sync::broadcast;

const CAPACITY: usize = 256;

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    RunQueued { run_id: i64, project_id: i64, tool: String },
    RunStarted { run_id: i64, project_id: i64, tool: String },
    RunOutput { run_id: i64, line: String },
    RunFinished { run_id: i64, project_id: i64, status: String, findings_imported: i64 },
    FindingCreated { finding_id: i64, project_id: i64, severity: String, title: String },
    FindingUpdated { finding_id: i64, project_id: i64 },
    HealthChanged { tool: String, status: String },
    SessionRevoked { session_id: String },
    Heartbeat { uptime_secs: u64 },
}

#[derive(Clone)]
pub struct EventBus {
    tx: broadcast::Sender<Event>,
}

impl EventBus {
    pub fn new() -> Self {
        let (tx, _rx) = broadcast::channel(CAPACITY);
        Self { tx }
    }

    pub fn publish(&self, ev: Event) {
        // Err only means "no subscribers"; that is not a failure.
        let _ = self.tx.send(ev);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.tx.subscribe()
    }

    pub fn subscriber_count(&self) -> usize {
        self.tx.receiver_count()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}
