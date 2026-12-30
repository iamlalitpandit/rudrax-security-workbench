//! Tool inventory, health, managed runs and system status.

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::Json;
use serde_json::json;

use crate::auth::{Auth, CsrfAuth};
use crate::error::{AppError, AppResult};
use crate::models::{PaginationQuery, RunRequest};
use crate::runner;
use crate::state::AppState;
use crate::tools::{self, Registry};

/// What each tool's workspace is, in plain words, so the dashboard never
/// implies RudraX does more than it does.
fn integration_note(id: &str) -> &'static str {
    match id {
        "burp" => "Burp's own desktop UI, streamed from an isolated X session. RudraX does not \
                   drive Burp and cannot read its project state; findings are entered by hand. \
                   Traffic Burp proxies is not filtered by RudraX scope rules.",
        "zap" => "ZAP's own Webswing UI, proxied behind this session. RudraX reports container \
                  health and imports ZAP reports; it does not start ZAP scans. Traffic ZAP \
                  proxies is not filtered by RudraX scope rules.",
        "caido" => "Caido's own web UI behind this session gate, in addition to Caido's own \
                    sign-in. RudraX does not bypass Caido's authentication or licensing, and \
                    traffic Caido intercepts is not filtered by RudraX scope rules.",
        "nuclei" => "Run by RudraX in a resource-limited container with a fixed template profile. \
                     Target, scope and authorization are enforced before launch; results are \
                     imported as unverified findings.",
        "schemathesis" => "Run by RudraX against an imported API document. Covers schema \
                           conformance and input handling only — not authorization or business \
                           logic. Results are imported as unverified findings.",
        "interactsh" => "Out-of-band listener, disabled by default because interaction data goes \
                         to a public interactsh server. Recorded interactions are observations, \
                         not findings.",
        _ => "",
    }
}

pub async fn list_tools(
    State(state): State<AppState>,
    Auth(_id): Auth,
) -> AppResult<impl IntoResponse> {
    let registry = Registry::new();
    let health = registry.health_all(&state.cfg).await;

    let tools: Vec<_> = health
        .into_iter()
        .map(|h| {
            json!({
                "id": h.id,
                "name": h.name,
                "ui_provider": h.ui_provider,
                "installed": h.installed,
                "version": h.version,
                "state": h.state,
                "detail": h.detail,
                "endpoint": h.endpoint,
                "capabilities": h.capabilities,
                "checked_at": h.checked_at,
                "runnable": Registry::runnable_ids().contains(&h.id),
                "integration_note": integration_note(h.id),
            })
        })
        .collect();

    Ok(Json(json!({
        "tools": tools,
        "oast_enabled": state.cfg.oast_enabled,
    })))
}

pub async fn tool_health(
    State(state): State<AppState>,
    Auth(_id): Auth,
    Path(tool): Path<String>,
) -> AppResult<impl IntoResponse> {
    let registry = Registry::new();
    let h = registry
        .health_one(&state.cfg, &tool)
        .await
        .ok_or(AppError::NotFound)?;

    state.bus.publish(crate::events::Event::HealthChanged {
        tool: h.id.to_string(),
        status: format!("{:?}", h.state).to_lowercase(),
    });

    Ok(Json(json!({
        "id": h.id, "name": h.name, "ui_provider": h.ui_provider,
        "installed": h.installed, "version": h.version, "state": h.state,
        "detail": h.detail, "endpoint": h.endpoint,
        "capabilities": h.capabilities, "checked_at": h.checked_at,
        "integration_note": integration_note(h.id),
    })))
}

/// The run profiles each runnable adapter offers, with what each one does.
pub async fn list_profiles(Auth(_id): Auth) -> AppResult<impl IntoResponse> {
    let to_json = |items: Vec<(&'static str, &'static str)>| {
        items
            .into_iter()
            .map(|(id, desc)| json!({ "id": id, "description": desc }))
            .collect::<Vec<_>>()
    };

    Ok(Json(json!({
        "nuclei": {
            "method": "active_scan",
            "profiles": to_json(tools::nuclei::profiles()),
        },
        "schemathesis": {
            "method": "varies by profile",
            "profiles": to_json(tools::schemathesis::profiles()),
            "requires_collection": true,
        },
        "interactsh": {
            "method": "oast",
            "profiles": [
                { "id": "short", "description": "5-minute listener, 5 s poll interval." },
                { "id": "standard", "description": "15-minute listener, 10 s poll interval." },
                { "id": "extended", "description": "30-minute listener, 15 s poll interval." }
            ],
        },
    })))
}

// ------------------------------------------------------------------ runs --

pub async fn start_run(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path(project_id): Path<i64>,
    Json(req): Json<RunRequest>,
) -> AppResult<impl IntoResponse> {
    let queued = runner::queue(
        &state,
        &id,
        project_id,
        req.tool.trim(),
        req.target.trim(),
        req.profile.trim(),
        req.collection_id,
        req.credential_id,
        req.confirm_authorized,
    )
    .await?;

    Ok(Json(json!({
        "ok": true,
        "run_id": queued.run_id,
        "description": queued.description,
        "notice": "Subscribe to /api/events for live output. Only one run executes at a time; \
                   additional runs wait in the queue."
    })))
}

pub async fn list_runs(
    State(state): State<AppState>,
    Auth(_id): Auth,
    Path(project_id): Path<i64>,
    Query(q): Query<PaginationQuery>,
) -> AppResult<impl IntoResponse> {
    let rows: Vec<(i64, String, String, String, String, Option<i64>, i64, String, Option<String>, Option<String>, String)> =
        sqlx::query_as(
            "SELECT r.id, r.tool, r.profile, r.target, r.status, r.exit_code,
                    r.findings_imported, r.queued_at, r.started_at, r.finished_at, u.username
             FROM tool_runs r JOIN users u ON u.id = r.requested_by
             WHERE r.project_id = ? ORDER BY r.id DESC LIMIT ? OFFSET ?",
        )
        .bind(project_id)
        .bind(q.limit())
        .bind(q.offset())
        .fetch_all(&state.pool)
        .await?;

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tool_runs WHERE project_id = ?")
        .bind(project_id)
        .fetch_one(&state.pool)
        .await?;

    Ok(Json(json!({
        "runs": rows.into_iter().map(
            |(id, tool, profile, target, status, code, imported, queued, started, finished, who)| json!({
                "id": id, "tool": tool, "profile": profile, "target": target,
                "status": status, "exit_code": code, "findings_imported": imported,
                "queued_at": queued, "started_at": started, "finished_at": finished,
                "requested_by": who,
            })
        ).collect::<Vec<_>>(),
        "total": total,
        "slots_available": state.run_slots.available_permits(),
    })))
}

pub async fn run_detail(
    State(state): State<AppState>,
    Auth(_id): Auth,
    Path((project_id, run_id)): Path<(i64, i64)>,
) -> AppResult<impl IntoResponse> {
    let row: Option<(String, String, String, String, String, Option<i64>, String, i64, String, Option<String>, Option<String>, String)> =
        sqlx::query_as(
            "SELECT tool, profile, target, status, args, exit_code, error, findings_imported,
                    queued_at, started_at, finished_at, COALESCE(report_path, '')
             FROM tool_runs WHERE id = ? AND project_id = ?",
        )
        .bind(run_id)
        .bind(project_id)
        .fetch_optional(&state.pool)
        .await?;

    let (tool, profile, target, status, args, exit_code, error, imported, queued, started, finished, report) =
        row.ok_or(AppError::NotFound)?;

    Ok(Json(json!({
        "id": run_id, "tool": tool, "profile": profile, "target": target,
        "status": status, "exit_code": exit_code, "error": error,
        "findings_imported": imported, "queued_at": queued,
        "started_at": started, "finished_at": finished,
        "has_report": !report.is_empty(),
        // The exact argv is shown so an operator can see precisely what ran.
        // Secrets are passed by environment, so argv is safe to display.
        "argv": serde_json::from_str::<Vec<String>>(&args).unwrap_or_default(),
    })))
}

pub async fn cancel_run(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path((project_id, run_id)): Path<(i64, i64)>,
) -> AppResult<impl IntoResponse> {
    // Confirm the run belongs to this project before acting on it.
    let owner: Option<i64> = sqlx::query_scalar("SELECT project_id FROM tool_runs WHERE id = ?")
        .bind(run_id)
        .fetch_optional(&state.pool)
        .await?;
    if owner != Some(project_id) {
        return Err(AppError::NotFound);
    }

    runner::cancel(&state, &id, run_id).await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(serde::Deserialize)]
pub struct LogQuery {
    /// Return only the last N lines; the default keeps the response small.
    pub tail: Option<usize>,
}

pub async fn run_log(
    State(state): State<AppState>,
    Auth(_id): Auth,
    Path((project_id, run_id)): Path<(i64, i64)>,
    Query(q): Query<LogQuery>,
) -> AppResult<impl IntoResponse> {
    let row: Option<(i64, String)> =
        sqlx::query_as("SELECT project_id, COALESCE(log_path, '') FROM tool_runs WHERE id = ?")
            .bind(run_id)
            .fetch_optional(&state.pool)
            .await?;
    let (owner, log_path) = row.ok_or(AppError::NotFound)?;
    if owner != project_id {
        return Err(AppError::NotFound);
    }
    if log_path.is_empty() {
        return Ok(Json(json!({ "lines": [], "note": "this run produced no log" })));
    }

    // Confine reads to the runs directory: the stored path is server-generated,
    // and this check keeps it that way even if a row is tampered with.
    let runs_root = state.cfg.runs_dir();
    let path = std::path::Path::new(&log_path);
    if !path.starts_with(&runs_root) {
        return Err(AppError::Forbidden(
            "this run's log path is outside the runs directory".into(),
        ));
    }

    let text = tokio::fs::read_to_string(path).await.unwrap_or_default();
    let tail = q.tail.unwrap_or(500).clamp(1, 5000);
    let all: Vec<&str> = text.lines().collect();
    let start = all.len().saturating_sub(tail);

    // Logs are already redacted when streamed, but a log written before a
    // redaction fix should not leak either, so it is filtered on read too.
    let lines: Vec<String> = all[start..]
        .iter()
        .map(|l| crate::redact::redact_text(l))
        .collect();

    Ok(Json(json!({
        "lines": lines,
        "total_lines": all.len(),
        "truncated": start > 0,
    })))
}

// ---------------------------------------------------------------- system --

pub async fn system_status(
    State(state): State<AppState>,
    Auth(id): Auth,
) -> AppResult<impl IntoResponse> {
    let projects: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE status = 'active'")
        .fetch_one(&state.pool)
        .await?;
    let findings: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM findings WHERE status = 'open' AND severity IN ('critical','high')",
    )
    .fetch_one(&state.pool)
    .await?;
    let active_runs: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM tool_runs WHERE status IN ('queued','running')")
            .fetch_one(&state.pool)
            .await?;
    let db_bytes = tokio::fs::metadata(state.cfg.db_path())
        .await
        .map(|m| m.len() as i64)
        .unwrap_or(0);

    let mut body = json!({
        "uptime_secs": state.uptime_secs(),
        "active_projects": projects,
        "open_high_or_critical": findings,
        "active_runs": active_runs,
        "run_slots_total": state.cfg.max_concurrent_runs,
        "run_slots_available": state.run_slots.available_permits(),
        "event_subscribers": state.bus.subscriber_count(),
        "oast_enabled": state.cfg.oast_enabled,
        "database_bytes": db_bytes,
    });

    // Operational detail that is only useful to an administrator.
    if id.role.is_admin() {
        let sessions: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL")
                .fetch_one(&state.pool)
                .await?;
        let audit_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log")
            .fetch_one(&state.pool)
            .await?;
        body["active_sessions"] = json!(sessions);
        body["audit_entries"] = json!(audit_rows);
        body["data_dir"] = json!(state.cfg.data_dir.to_string_lossy());
        body["run_limits"] = json!({
            "memory": state.cfg.run_memory_limit,
            "cpus": state.cfg.run_cpu_limit,
            "timeout_secs": state.cfg.run_timeout_secs,
        });
    }

    Ok(Json(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tool_has_an_honest_integration_note() {
        for id in Registry::ids() {
            let note = integration_note(id);
            assert!(!note.is_empty(), "{id} has no integration note");
        }
    }

    #[test]
    fn vendor_ui_notes_state_the_scope_limitation() {
        // The proxy tools must say plainly that RudraX scope does not filter
        // the traffic they intercept, because that is the key boundary.
        for id in ["burp", "zap", "caido"] {
            assert!(
                integration_note(id).contains("not filtered by RudraX scope rules"),
                "{id} must state the scope boundary"
            );
        }
    }
}
