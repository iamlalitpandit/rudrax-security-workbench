//! Run orchestration: queue a tool run, enforce policy, execute, ingest.
//!
//! The full gate sequence before anything touches the network:
//!
//! 1. Role check (operator or admin).
//! 2. The tool must support RudraX-managed runs.
//! 3. The project must carry a valid authorization record covering the testing
//!    method the adapter declares.
//! 4. The target must pass the scope policy, including the permanent denials.
//! 5. The operator must have confirmed the run explicitly.
//! 6. A concurrency slot must be free (one heavy job at a time).
//!
//! Every decision is written to the audit log, allowed or denied.

use std::sync::Arc;

use crate::audit::{self, AuditEntry};
use crate::auth::Identity;
use crate::db::now;
use crate::error::{AppError, AppResult};
use crate::events::Event;
use crate::ingest;
use crate::state::AppState;
use crate::tools::{exec, Registry, RunPlanRequest};

pub struct QueuedRun {
    pub run_id: i64,
    pub description: String,
}

/// Validate and queue a run, then drive it on a background task.
pub async fn queue(
    state: &AppState,
    who: &Identity,
    project_id: i64,
    tool: &str,
    target: &str,
    profile: &str,
    collection_id: Option<i64>,
    credential_id: Option<i64>,
    confirm_authorized: bool,
) -> AppResult<QueuedRun> {
    who.require_operator()?;

    if !Registry::runnable_ids().contains(&tool) {
        return Err(AppError::BadRequest(format!(
            "'{tool}' does not support RudraX-managed runs. Runnable tools: {}",
            Registry::runnable_ids().join(", ")
        )));
    }

    if !confirm_authorized {
        return Err(AppError::BadRequest(
            "this run needs an explicit authorization confirmation".into(),
        ));
    }

    // The project must exist and be active.
    let status: Option<String> = sqlx::query_scalar("SELECT status FROM projects WHERE id = ?")
        .bind(project_id)
        .fetch_optional(&state.pool)
        .await?;
    match status.as_deref() {
        None => return Err(AppError::NotFound),
        Some("archived") => {
            return Err(AppError::Forbidden(
                "this project is archived; unarchive it before running tools".into(),
            ))
        }
        _ => {}
    }

    // Build the plan first: the adapter decides which testing method the run
    // needs, and scope is checked against that, not against a client claim.
    let runs_root = state.cfg.runs_dir();
    tokio::fs::create_dir_all(&runs_root).await?;

    // Reserve the row so the run id is available for the container name.
    let run_id: i64 = sqlx::query_scalar(
        "INSERT INTO tool_runs (project_id, tool, profile, target, args, status, requested_by, queued_at)
         VALUES (?,?,?,?,'[]','queued',?,?) RETURNING id",
    )
    .bind(project_id)
    .bind(tool)
    .bind(profile)
    .bind(target)
    .bind(who.user_id)
    .bind(now())
    .fetch_one(&state.pool)
    .await?;

    let work_dir = runs_root.join(run_id.to_string());
    tokio::fs::create_dir_all(&work_dir).await?;
    // Tool containers run as their own uid with `--cap-drop ALL`, so the
    // container process has no CAP_DAC_OVERRIDE and cannot write into a
    // directory owned by the rudrax service account under its default 0755
    // mode — nuclei fails with "open /out/nuclei.jsonl: permission denied".
    // Make just this per-run leaf group/other-writable so the bind-mounted
    // /out is writable regardless of the container uid. The parent runs/ and
    // the data dir stay 0700/rudrax, so nothing here is reachable by other
    // host users: 0700 on the parent blocks traversal into this leaf.
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&work_dir, std::fs::Permissions::from_mode(0o0777)).await?;
    }

    // Materialise the API document for tools that need one on disk.
    let spec_file = match collection_id {
        Some(cid) => Some(stage_spec(state, project_id, cid, &work_dir).await?),
        None => None,
    };

    // Resolve the credential server-side; the plaintext never leaves this scope
    // except into the plan's env map.
    let auth_header = match credential_id {
        Some(id) => Some(resolve_credential(state, project_id, id).await?),
        None => None,
    };

    let registry = Registry::new();
    let plan = registry.plan(
        &state.cfg,
        tool,
        &RunPlanRequest {
            run_id,
            project_id,
            target,
            profile,
            work_dir: &work_dir,
            spec_file: spec_file.as_deref(),
            auth_header,
        },
    );

    let plan = match plan {
        Ok(p) => p,
        Err(e) => {
            fail_run(state, run_id, &format!("{e}")).await;
            return Err(e);
        }
    };

    // Scope policy, evaluated for the method the adapter actually requires.
    // Interactsh has no target of its own, so the check applies only when one
    // was supplied.
    if !target.trim().is_empty() {
        let decision = crate::scope::check(&state.pool, project_id, target, plan.method).await?;
        if !decision.allowed {
            fail_run(state, run_id, &decision.reason).await;
            audit::record(
                &state.pool,
                AuditEntry::new("run.denied")
                    .actor(Some(who.user_id), &who.username)
                    .object("tool_run", run_id)
                    .project(project_id)
                    .ip(&who.ip)
                    .denied()
                    .detail(serde_json::json!({
                        "tool": tool, "target": target,
                        "method": plan.method, "reason": decision.reason
                    })),
            )
            .await;
            return Err(AppError::ScopeViolation(decision.reason));
        }
    }

    // Record the validated argv (secret-free: values live in env, not argv).
    let args_json = serde_json::to_string(&plan.argv).unwrap_or_else(|_| "[]".into());
    sqlx::query("UPDATE tool_runs SET args = ?, log_path = ? WHERE id = ?")
        .bind(&args_json)
        .bind(work_dir.join("run.log").to_string_lossy().to_string())
        .bind(run_id)
        .execute(&state.pool)
        .await?;

    audit::record(
        &state.pool,
        AuditEntry::new("run.queued")
            .actor(Some(who.user_id), &who.username)
            .object("tool_run", run_id)
            .project(project_id)
            .ip(&who.ip)
            .detail(serde_json::json!({
                "tool": tool, "profile": profile, "target": target,
                "method": plan.method, "argv": plan.argv
            })),
    )
    .await;

    state.bus.publish(Event::RunQueued {
        run_id,
        project_id,
        tool: tool.to_string(),
    });

    // Drive the run on a background task so the request returns immediately.
    let st = state.clone();
    let desc = plan.description.clone();
    let plan = Arc::new(plan);
    tokio::spawn(async move {
        if let Err(e) = drive(st.clone(), run_id, project_id, plan, work_dir).await {
            tracing::error!(run_id, error = %e, "run failed to execute");
            fail_run(&st, run_id, &format!("{e}")).await;
        }
    });

    Ok(QueuedRun {
        run_id,
        description: desc,
    })
}

/// Hold a concurrency slot, write the plan's files, execute, then ingest.
async fn drive(
    state: AppState,
    run_id: i64,
    project_id: i64,
    plan: Arc<crate::tools::RunPlan>,
    work_dir: std::path::PathBuf,
) -> AppResult<()> {
    // One heavy job at a time. Queued runs wait here rather than being rejected.
    let _permit = state
        .run_slots
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| AppError::Internal("run scheduler stopped".into()))?;

    // A cancel requested while queued is honoured before anything starts.
    let cancelled: i64 =
        sqlx::query_scalar("SELECT cancel_requested FROM tool_runs WHERE id = ?")
            .bind(run_id)
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    if cancelled != 0 {
        finish_run(&state, run_id, project_id, "cancelled", None, "cancelled before start", 0).await;
        return Ok(());
    }

    // Plan-supplied files (auth header file, tool config) are written 0600.
    for (name, contents) in &plan.files {
        let safe = crate::tools::validate_token("plan file name", name, 96)?;
        write_private(&work_dir.join(safe), contents).await?;
    }

    let outcome = exec::execute(
        &state.cfg,
        &state.pool,
        &state.bus,
        run_id,
        project_id,
        &plan,
        &work_dir,
    )
    .await?;

    // Ingest the report when the tool produced one.
    let mut imported = 0i64;
    if let Some(report_name) = &plan.report_file {
        let path = work_dir.join(report_name);
        match tokio::fs::read_to_string(&path).await {
            Ok(raw) if !raw.trim().is_empty() => {
                match ingest::parse_report(plan.tool, &raw) {
                    Ok(result) => {
                        imported = store_findings(&state, project_id, run_id, &result).await?;
                        sqlx::query("UPDATE tool_runs SET report_path = ? WHERE id = ?")
                            .bind(path.to_string_lossy().to_string())
                            .bind(run_id)
                            .execute(&state.pool)
                            .await?;
                    }
                    Err(e) => {
                        tracing::warn!(run_id, error = %e, "report could not be parsed");
                    }
                }
            }
            Ok(_) => tracing::info!(run_id, "tool produced an empty report (no findings)"),
            Err(e) => tracing::info!(run_id, error = %e, "no report file was written"),
        }
    }

    finish_run(
        &state,
        run_id,
        project_id,
        outcome.status,
        outcome.exit_code,
        &outcome.error,
        imported,
    )
    .await;

    Ok(())
}

/// Insert findings, skipping ones already present for the same project.
async fn store_findings(
    state: &AppState,
    project_id: i64,
    run_id: i64,
    result: &ingest::IngestResult,
) -> AppResult<i64> {
    let mut inserted = 0i64;
    for f in &result.findings {
        let existing: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM findings WHERE project_id = ? AND dedupe_hash = ? LIMIT 1",
        )
        .bind(project_id)
        .bind(&f.dedupe_hash)
        .fetch_optional(&state.pool)
        .await?;

        if let Some(id) = existing {
            // Re-seeing a finding is itself information: record it on the
            // timeline instead of creating a duplicate row.
            sqlx::query(
                "INSERT INTO finding_events (finding_id, user_id, kind, detail, created_at)
                 VALUES (?, NULL, 'reobserved', ?, ?)",
            )
            .bind(id)
            .bind(format!("seen again by {} in run {run_id}", f.source_tool))
            .bind(now())
            .execute(&state.pool)
            .await?;
            continue;
        }

        let fid: i64 = sqlx::query_scalar(
            "INSERT INTO findings (project_id, title, description, severity, confidence, cwe,
                cvss_vector, cvss_score, affected_endpoint, evidence, remediation, source_tool,
                source_run_id, verification, status, dedupe_hash, created_at, updated_at)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'unverified','open',?,?,?) RETURNING id",
        )
        .bind(project_id)
        .bind(&f.title)
        .bind(&f.description)
        .bind(&f.severity)
        .bind(&f.confidence)
        .bind(&f.cwe)
        .bind(&f.cvss_vector)
        .bind(f.cvss_score)
        .bind(&f.affected_endpoint)
        .bind(&f.evidence)
        .bind(&f.remediation)
        .bind(&f.source_tool)
        .bind(run_id)
        .bind(&f.dedupe_hash)
        .bind(now())
        .bind(now())
        .fetch_one(&state.pool)
        .await?;

        sqlx::query(
            "INSERT INTO finding_events (finding_id, user_id, kind, detail, created_at)
             VALUES (?, NULL, 'imported', ?, ?)",
        )
        .bind(fid)
        .bind(format!("imported from {} run {run_id}", f.source_tool))
        .bind(now())
        .execute(&state.pool)
        .await?;

        state.bus.publish(Event::FindingCreated {
            finding_id: fid,
            project_id,
            severity: f.severity.clone(),
            title: f.title.clone(),
        });
        inserted += 1;
    }
    Ok(inserted)
}

async fn finish_run(
    state: &AppState,
    run_id: i64,
    project_id: i64,
    status: &str,
    exit_code: Option<i32>,
    error: &str,
    imported: i64,
) {
    let _ = sqlx::query(
        "UPDATE tool_runs SET status = ?, exit_code = ?, error = ?, findings_imported = ?,
            finished_at = ? WHERE id = ?",
    )
    .bind(status)
    .bind(exit_code)
    .bind(crate::redact::redact_text(error))
    .bind(imported)
    .bind(now())
    .bind(run_id)
    .execute(&state.pool)
    .await;

    state.bus.publish(Event::RunFinished {
        run_id,
        project_id,
        status: status.to_string(),
        findings_imported: imported,
    });
    tracing::info!(run_id, status, imported, "run finished");
}

async fn fail_run(state: &AppState, run_id: i64, error: &str) {
    let _ = sqlx::query(
        "UPDATE tool_runs SET status = 'failed', error = ?, finished_at = ? WHERE id = ?",
    )
    .bind(crate::redact::redact_text(error))
    .bind(now())
    .bind(run_id)
    .execute(&state.pool)
    .await;
}

/// Request cancellation. A queued run is dropped before it starts; a running one
/// has its container stopped by the name RudraX assigned.
pub async fn cancel(state: &AppState, who: &Identity, run_id: i64) -> AppResult<()> {
    who.require_operator()?;

    let row: Option<(String, String, i64)> =
        sqlx::query_as("SELECT status, container_id, project_id FROM tool_runs WHERE id = ?")
            .bind(run_id)
            .fetch_optional(&state.pool)
            .await?;
    let (status, container, project_id) = row.ok_or(AppError::NotFound)?;

    if matches!(status.as_str(), "succeeded" | "failed" | "cancelled" | "timeout") {
        return Err(AppError::Conflict(format!(
            "run {run_id} has already finished ({status})"
        )));
    }

    sqlx::query("UPDATE tool_runs SET cancel_requested = 1 WHERE id = ?")
        .bind(run_id)
        .execute(&state.pool)
        .await?;

    if status == "running" && !container.is_empty() {
        exec::stop_container(&state.cfg, &container).await;
    }

    finish_run(state, run_id, project_id, "cancelled", None, "cancelled by operator", 0).await;

    audit::record(
        &state.pool,
        AuditEntry::new("run.cancelled")
            .actor(Some(who.user_id), &who.username)
            .object("tool_run", run_id)
            .project(project_id)
            .ip(&who.ip),
    )
    .await;

    Ok(())
}

// ------------------------------------------------------------- helpers --

/// Write the stored API document into the run directory under a safe name.
async fn stage_spec(
    state: &AppState,
    project_id: i64,
    collection_id: i64,
    work_dir: &std::path::Path,
) -> AppResult<String> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT kind, raw_path FROM api_collections WHERE id = ? AND project_id = ?",
    )
    .bind(collection_id)
    .bind(project_id)
    .fetch_optional(&state.pool)
    .await?;
    let (kind, raw_path) = row.ok_or_else(|| {
        AppError::BadRequest("that API collection does not belong to this project".into())
    })?;

    let contents = tokio::fs::read_to_string(&raw_path).await.map_err(|e| {
        AppError::Internal(format!("stored API document is unreadable: {e}"))
    })?;

    let name = match kind.as_str() {
        "graphql" => "schema.graphql",
        "grpc" => "service.proto",
        _ => "openapi.json",
    };
    write_private(&work_dir.join(name), &contents).await?;
    Ok(name.to_string())
}

/// Resolve a stored credential into a header pair.
async fn resolve_credential(
    state: &AppState,
    project_id: i64,
    credential_id: i64,
) -> AppResult<(String, String)> {
    let row: Option<(String, String, String)> = sqlx::query_as(
        "SELECT kind, header_name, value_enc FROM credentials WHERE id = ? AND project_id = ?",
    )
    .bind(credential_id)
    .bind(project_id)
    .fetch_optional(&state.pool)
    .await?;
    let (kind, header_name, sealed) = row.ok_or_else(|| {
        AppError::BadRequest("that credential does not belong to this project".into())
    })?;

    let plain = state
        .sealer
        .unseal_str(&sealed, &format!("credential:{credential_id}"))?;

    let value = match kind.as_str() {
        "bearer" => format!("Bearer {}", &*plain),
        "basic" => format!("Basic {}", &*plain),
        _ => plain.to_string(),
    };
    Ok((header_name, value))
}

async fn write_private(path: &std::path::Path, contents: &str) -> AppResult<()> {
    tokio::fs::write(path, contents).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::tools::Registry;

    #[test]
    fn only_adapters_with_run_support_are_queueable() {
        for id in ["burp", "zap", "caido"] {
            assert!(
                !Registry::runnable_ids().contains(&id),
                "{id} must not be queueable: RudraX does not drive it"
            );
        }
        for id in ["nuclei", "schemathesis", "interactsh"] {
            assert!(Registry::runnable_ids().contains(&id));
        }
    }
}
