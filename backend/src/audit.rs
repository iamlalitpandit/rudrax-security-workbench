//! Administrative audit trail.
//!
//! Every privileged action records who did what, to which object, from which
//! IP, and whether it was allowed. Detail payloads pass through the redactor
//! so credentials never reach the audit table.

use serde_json::Value;

use crate::db::{now, Pool};
use crate::redact;

pub struct AuditEntry<'a> {
    pub actor_id: Option<i64>,
    pub actor_name: &'a str,
    pub action: &'a str,
    pub object_type: &'a str,
    pub object_id: String,
    pub project_id: Option<i64>,
    pub ip: &'a str,
    pub result: &'a str,
    pub detail: Value,
}

impl<'a> AuditEntry<'a> {
    pub fn new(action: &'a str) -> Self {
        Self {
            actor_id: None,
            actor_name: "anonymous",
            action,
            object_type: "",
            object_id: String::new(),
            project_id: None,
            ip: "",
            result: "ok",
            detail: Value::Object(Default::default()),
        }
    }
    pub fn actor(mut self, id: Option<i64>, name: &'a str) -> Self {
        self.actor_id = id;
        self.actor_name = name;
        self
    }
    pub fn object(mut self, kind: &'a str, id: impl std::fmt::Display) -> Self {
        self.object_type = kind;
        self.object_id = id.to_string();
        self
    }
    pub fn project(mut self, id: i64) -> Self {
        self.project_id = Some(id);
        self
    }
    pub fn ip(mut self, ip: &'a str) -> Self {
        self.ip = ip;
        self
    }
    pub fn denied(mut self) -> Self {
        self.result = "denied";
        self
    }
    pub fn failed(mut self) -> Self {
        self.result = "error";
        self
    }
    pub fn detail(mut self, detail: Value) -> Self {
        self.detail = detail;
        self
    }
}

/// Write one audit row. Audit failures are logged but never block the action's
/// response, otherwise a full disk would make the product unusable.
pub async fn record(pool: &Pool, entry: AuditEntry<'_>) {
    let detail = redact::redact_json(&entry.detail).to_string();
    let res = sqlx::query(
        "INSERT INTO audit_log (at, actor_id, actor_name, action, object_type, object_id, project_id, ip, result, detail)
         VALUES (?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(now())
    .bind(entry.actor_id)
    .bind(entry.actor_name)
    .bind(entry.action)
    .bind(entry.object_type)
    .bind(&entry.object_id)
    .bind(entry.project_id)
    .bind(entry.ip)
    .bind(entry.result)
    .bind(detail)
    .execute(pool)
    .await;

    match res {
        Ok(_) => tracing::debug!(action = entry.action, result = entry.result, "audit"),
        Err(e) => tracing::error!(error = %e, action = entry.action, "audit write failed"),
    }
}
