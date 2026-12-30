//! Evidence (managed sends, request history), findings and report export.

use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde_json::json;

use crate::audit::{self, AuditEntry};
use crate::auth::{Auth, CsrfAuth};
use crate::db::now;
use crate::error::{AppError, AppResult};
use crate::models::*;
use crate::state::AppState;
use crate::{httpsend, ingest, redact, reports};

async fn require_project(state: &AppState, project_id: i64) -> AppResult<()> {
    let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM projects WHERE id = ?")
        .bind(project_id)
        .fetch_optional(&state.pool)
        .await?;
    exists.map(|_| ()).ok_or(AppError::NotFound)
}

// ----------------------------------------------------------- managed send --

/// Perform a request on the operator's behalf, with scope enforced server-side.
pub async fn send_request(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path(project_id): Path<i64>,
    Json(req): Json<SendRequest>,
) -> AppResult<impl IntoResponse> {
    require_project(&state, project_id).await?;

    let outcome = httpsend::send(
        &state,
        &id,
        project_id,
        &req.method,
        &req.url,
        &req.headers,
        &req.body,
        req.operation_id,
        req.credential_id,
        &req.label,
    )
    .await?;

    Ok(Json(outcome))
}

#[derive(serde::Deserialize)]
pub struct HistoryQuery {
    pub q: Option<String>,
    pub method: Option<String>,
    pub status: Option<i64>,
    pub operation_id: Option<i64>,
    #[serde(default)]
    pub offset: i64,
    pub limit: Option<i64>,
}

pub async fn list_history(
    State(state): State<AppState>,
    Auth(_id): Auth,
    Path(project_id): Path<i64>,
    Query(q): Query<HistoryQuery>,
) -> AppResult<impl IntoResponse> {
    require_project(&state, project_id).await?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = q.offset.max(0);
    let search = q.q.unwrap_or_default();
    let like = format!("%{}%", search.replace('%', "\\%").replace('_', "\\_"));
    let method = q.method.unwrap_or_default().to_uppercase();

    let rows: Vec<(i64, Option<i64>, String, String, String, String, i64, i64, i64, String, String)> =
        sqlx::query_as(
            "SELECT id, operation_id, source, method, url, host, status, duration_ms, size_bytes,
                    label, created_at
             FROM http_entries
             WHERE project_id = ?1
               AND (?2 = '' OR method = ?2)
               AND (?3 = 0 OR status = ?3)
               AND (?4 = 0 OR operation_id = ?4)
               AND (?5 = '' OR url LIKE ?6 ESCAPE '\\' OR label LIKE ?6 ESCAPE '\\')
             ORDER BY id DESC
             LIMIT ?7 OFFSET ?8",
        )
        .bind(project_id)
        .bind(&method)
        .bind(q.status.unwrap_or(0))
        .bind(q.operation_id.unwrap_or(0))
        .bind(&search)
        .bind(&like)
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.pool)
        .await?;

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM http_entries WHERE project_id = ?")
        .bind(project_id)
        .fetch_one(&state.pool)
        .await?;

    Ok(Json(json!({
        "entries": rows.into_iter().map(
            |(id, opid, source, method, url, host, status, dur, size, label, created)| json!({
                "id": id, "operation_id": opid, "source": source, "method": method,
                "url": url, "host": host, "status": status, "duration_ms": dur,
                "size_bytes": size, "label": label, "created_at": created,
            })
        ).collect::<Vec<_>>(),
        "total": total, "limit": limit, "offset": offset,
    })))
}

/// Full request/response pair.
///
/// This is the one place that returns unredacted evidence, because reproducing
/// a finding needs the exact bytes that were sent. It requires an authenticated
/// session, it is never included in an export, and the UI labels it clearly.
pub async fn history_detail(
    State(state): State<AppState>,
    Auth(id): Auth,
    Path((project_id, entry_id)): Path<(i64, i64)>,
) -> AppResult<impl IntoResponse> {
    let row: Option<(String, String, i64, String, String, String, String, String, i64, i64, String, String)> =
        sqlx::query_as(
            "SELECT method, url, status, req_headers, req_body, res_headers, res_body, res_mime,
                    duration_ms, size_bytes, label, created_at
             FROM http_entries WHERE id = ? AND project_id = ?",
        )
        .bind(entry_id)
        .bind(project_id)
        .fetch_optional(&state.pool)
        .await?;

    let (method, url, status, req_h, req_b, res_h, res_b, mime, dur, size, label, created) =
        row.ok_or(AppError::NotFound)?;

    // Viewers see evidence with secrets masked; operators get the raw bytes
    // they need to reproduce the issue.
    let raw_allowed = id.role.can_operate();
    let parse = |s: &str| serde_json::from_str::<serde_json::Value>(s).unwrap_or(json!({}));

    Ok(Json(json!({
        "id": entry_id, "method": method, "url": url, "status": status,
        "duration_ms": dur, "size_bytes": size, "label": label, "created_at": created,
        "res_mime": mime,
        "request": {
            "headers": if raw_allowed { parse(&req_h) } else { redact::redact_headers(&parse(&req_h)) },
            "body": if raw_allowed { req_b } else { redact::redact_text(&req_b) },
        },
        "response": {
            "headers": if raw_allowed { parse(&res_h) } else { redact::redact_headers(&parse(&res_h)) },
            "body": if raw_allowed { res_b } else { redact::redact_text(&res_b) },
        },
        "redacted": !raw_allowed,
        "notice": if raw_allowed {
            "Raw evidence: this may contain live credentials. Reports and exports are redacted."
        } else {
            "Secrets are masked for the viewer role."
        },
    })))
}

// --------------------------------------------------------------- findings --

#[derive(serde::Deserialize)]
pub struct FindingQuery {
    pub severity: Option<String>,
    pub status: Option<String>,
    pub verification: Option<String>,
    pub source_tool: Option<String>,
    pub q: Option<String>,
    #[serde(default)]
    pub offset: i64,
    pub limit: Option<i64>,
}

pub async fn list_findings(
    State(state): State<AppState>,
    Auth(_id): Auth,
    Path(project_id): Path<i64>,
    Query(q): Query<FindingQuery>,
) -> AppResult<impl IntoResponse> {
    require_project(&state, project_id).await?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = q.offset.max(0);
    let search = q.q.unwrap_or_default();
    let like = format!("%{}%", search.replace('%', "\\%").replace('_', "\\_"));

    let rows: Vec<(i64, String, String, String, String, String, String, Option<f64>, String, String, String, i64)> =
        sqlx::query_as(
            "SELECT id, title, severity, confidence, status, verification, affected_endpoint,
                    cvss_score, cwe, source_tool, created_at, COALESCE(assignee_id, 0)
             FROM findings
             WHERE project_id = ?1
               AND (?2 = '' OR severity = ?2)
               AND (?3 = '' OR status = ?3)
               AND (?4 = '' OR verification = ?4)
               AND (?5 = '' OR source_tool = ?5)
               AND (?6 = '' OR title LIKE ?7 ESCAPE '\\' OR affected_endpoint LIKE ?7 ESCAPE '\\')
             ORDER BY CASE severity
                WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                WHEN 'low' THEN 3 ELSE 4 END, id DESC
             LIMIT ?8 OFFSET ?9",
        )
        .bind(project_id)
        .bind(q.severity.unwrap_or_default())
        .bind(q.status.unwrap_or_default())
        .bind(q.verification.unwrap_or_default())
        .bind(q.source_tool.unwrap_or_default())
        .bind(&search)
        .bind(&like)
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.pool)
        .await?;

    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM findings WHERE project_id = ? AND status != 'duplicate'",
    )
    .bind(project_id)
    .fetch_one(&state.pool)
    .await?;

    Ok(Json(json!({
        "findings": rows.into_iter().map(
            |(id, title, sev, conf, status, verif, endpoint, score, cwe, tool, created, assignee)| json!({
                "id": id, "title": title, "severity": sev, "confidence": conf,
                "status": status, "verification": verif, "affected_endpoint": endpoint,
                "cvss_score": score, "cwe": cwe, "source_tool": tool,
                "created_at": created,
                "assignee_id": if assignee == 0 { None } else { Some(assignee) },
            })
        ).collect::<Vec<_>>(),
        "total": total, "limit": limit, "offset": offset,
    })))
}

pub async fn create_finding(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path(project_id): Path<i64>,
    Json(req): Json<FindingRequest>,
) -> AppResult<impl IntoResponse> {
    id.require_operator()?;
    require_project(&state, project_id).await?;

    let title = req.title.trim();
    if title.is_empty() || title.chars().count() > 300 {
        return Err(AppError::BadRequest(
            "finding title must be between 1 and 300 characters".into(),
        ));
    }
    let severity = Severity::parse(&req.severity);
    let confidence = match req.confidence.trim() {
        c @ ("certain" | "firm" | "tentative") => c,
        _ => "tentative",
    };
    if let Some(score) = req.cvss_score {
        if !(0.0..=10.0).contains(&score) {
            return Err(AppError::BadRequest(
                "CVSS score must be between 0.0 and 10.0".into(),
            ));
        }
    }

    // A manually-entered finding is attributed to the person who entered it and
    // starts as verified: a human asserted it directly.
    let fid: i64 = sqlx::query_scalar(
        "INSERT INTO findings (project_id, title, description, severity, confidence, cwe,
            cvss_vector, cvss_score, affected_endpoint, evidence, remediation, source_tool,
            source_run_id, http_entry_id, operation_id, verification, status, created_by,
            dedupe_hash, created_at, updated_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,'manual',NULL,?,?,'verified','open',?,?,?,?) RETURNING id",
    )
    .bind(project_id)
    .bind(title)
    .bind(req.description.trim())
    .bind(severity.as_str())
    .bind(confidence)
    .bind(req.cwe.trim())
    .bind(req.cvss_vector.trim())
    .bind(req.cvss_score)
    .bind(req.affected_endpoint.trim())
    .bind(req.evidence.trim())
    .bind(req.remediation.trim())
    .bind(req.http_entry_id)
    .bind(req.operation_id)
    .bind(id.user_id)
    .bind(ingest::dedupe_hash("manual", title, req.affected_endpoint.trim()))
    .bind(now())
    .bind(now())
    .fetch_one(&state.pool)
    .await?;

    sqlx::query(
        "INSERT INTO finding_events (finding_id, user_id, kind, detail, created_at)
         VALUES (?,?,'created',?,?)",
    )
    .bind(fid)
    .bind(id.user_id)
    .bind(format!("created by {}", id.username))
    .bind(now())
    .execute(&state.pool)
    .await?;

    state.bus.publish(crate::events::Event::FindingCreated {
        finding_id: fid,
        project_id,
        severity: severity.as_str().to_string(),
        title: title.to_string(),
    });

    audit::record(
        &state.pool,
        AuditEntry::new("finding.created")
            .actor(Some(id.user_id), &id.username)
            .object("finding", fid)
            .project(project_id)
            .ip(&id.ip)
            .detail(json!({ "title": title, "severity": severity.as_str() })),
    )
    .await;

    Ok(Json(json!({ "ok": true, "finding_id": fid })))
}

pub async fn finding_detail(
    State(state): State<AppState>,
    Auth(_id): Auth,
    Path((project_id, finding_id)): Path<(i64, i64)>,
) -> AppResult<impl IntoResponse> {
    // sqlx implements FromRow for tuples only up to arity 16, and this row has
    // more columns than that, so it is deserialized into a named struct.
    #[derive(sqlx::FromRow, serde::Serialize)]
    struct FindingDetail {
        id: i64,
        title: String,
        description: String,
        severity: String,
        confidence: String,
        status: String,
        verification: String,
        cwe: String,
        cvss_score: Option<f64>,
        cvss_vector: String,
        affected_endpoint: String,
        evidence: String,
        remediation: String,
        source_tool: String,
        source_run_id: Option<i64>,
        http_entry_id: Option<i64>,
        operation_id: Option<i64>,
        assignee_id: Option<i64>,
        duplicate_of: Option<i64>,
        created_at: String,
        updated_at: String,
    }

    let row: Option<FindingDetail> = sqlx::query_as(
        "SELECT id, title, description, severity, confidence, status, verification, cwe,
                cvss_score, cvss_vector, affected_endpoint, evidence, remediation, source_tool,
                source_run_id, http_entry_id, operation_id, assignee_id, duplicate_of,
                created_at, updated_at
         FROM findings WHERE id = ? AND project_id = ?",
    )
    .bind(finding_id)
    .bind(project_id)
    .fetch_optional(&state.pool)
    .await?;

    let finding = row.ok_or(AppError::NotFound)?;
    let unverified = finding.verification == "unverified";

    let mut body = serde_json::to_value(&finding).unwrap_or_else(|_| json!({}));
    if unverified {
        body["notice"] = json!(
            "This finding came from an automated tool and has not been reviewed. \
             Confirm it by hand before it reaches a report."
        );
    }
    Ok(Json(body))
}

pub async fn update_finding(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path((project_id, finding_id)): Path<(i64, i64)>,
    Json(req): Json<FindingUpdate>,
) -> AppResult<impl IntoResponse> {
    id.require_operator()?;

    let exists: Option<i64> =
        sqlx::query_scalar("SELECT id FROM findings WHERE id = ? AND project_id = ?")
            .bind(finding_id)
            .bind(project_id)
            .fetch_optional(&state.pool)
            .await?;
    exists.ok_or(AppError::NotFound)?;

    let mut changes = Vec::new();

    if let Some(sev) = &req.severity {
        let s = Severity::parse(sev);
        sqlx::query("UPDATE findings SET severity = ?, updated_at = ? WHERE id = ?")
            .bind(s.as_str())
            .bind(now())
            .bind(finding_id)
            .execute(&state.pool)
            .await?;
        changes.push(format!("severity → {}", s.as_str()));
    }
    if let Some(conf) = &req.confidence {
        let c = match conf.trim() {
            c @ ("certain" | "firm" | "tentative") => c,
            _ => return Err(AppError::BadRequest("confidence must be certain, firm or tentative".into())),
        };
        sqlx::query("UPDATE findings SET confidence = ?, updated_at = ? WHERE id = ?")
            .bind(c)
            .bind(now())
            .bind(finding_id)
            .execute(&state.pool)
            .await?;
        changes.push(format!("confidence → {c}"));
    }
    if let Some(status) = &req.status {
        let s = match status.trim() {
            s @ ("open" | "triaged" | "fixed" | "accepted_risk" | "false_positive" | "duplicate") => s,
            _ => {
                return Err(AppError::BadRequest(
                    "status must be one of: open, triaged, fixed, accepted_risk, false_positive, duplicate".into(),
                ))
            }
        };
        sqlx::query("UPDATE findings SET status = ?, updated_at = ? WHERE id = ?")
            .bind(s)
            .bind(now())
            .bind(finding_id)
            .execute(&state.pool)
            .await?;
        changes.push(format!("status → {s}"));
    }
    if let Some(verification) = &req.verification {
        let v = match verification.trim() {
            v @ ("verified" | "unverified" | "not_reproducible") => v,
            _ => {
                return Err(AppError::BadRequest(
                    "verification must be verified, unverified or not_reproducible".into(),
                ))
            }
        };
        // Who verified a finding and when is recorded in finding_events below,
        // which already carries the actor and timestamp for every change. The
        // findings row deliberately does not duplicate that provenance.
        sqlx::query("UPDATE findings SET verification = ?, updated_at = ? WHERE id = ?")
            .bind(v)
            .bind(now())
            .bind(finding_id)
            .execute(&state.pool)
            .await?;
        changes.push(format!("verification → {v}"));
    }
    if let Some(assignee) = req.assignee_id {
        let valid: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE id = ? AND status = 'active'")
            .bind(assignee)
            .fetch_optional(&state.pool)
            .await?;
        valid.ok_or_else(|| AppError::BadRequest("assignee is not an active user".into()))?;
        sqlx::query("UPDATE findings SET assignee_id = ?, updated_at = ? WHERE id = ?")
            .bind(assignee)
            .bind(now())
            .bind(finding_id)
            .execute(&state.pool)
            .await?;
        changes.push(format!("assigned to user {assignee}"));
    }
    if let Some(rem) = &req.remediation {
        sqlx::query("UPDATE findings SET remediation = ?, updated_at = ? WHERE id = ?")
            .bind(rem.trim())
            .bind(now())
            .bind(finding_id)
            .execute(&state.pool)
            .await?;
        changes.push("remediation updated".into());
    }
    if let Some(desc) = &req.description {
        sqlx::query("UPDATE findings SET description = ?, updated_at = ? WHERE id = ?")
            .bind(desc.trim())
            .bind(now())
            .bind(finding_id)
            .execute(&state.pool)
            .await?;
        changes.push("description updated".into());
    }
    if let Some(dup) = req.duplicate_of {
        let other: Option<i64> =
            sqlx::query_scalar("SELECT id FROM findings WHERE id = ? AND project_id = ?")
                .bind(dup)
                .bind(project_id)
                .fetch_optional(&state.pool)
                .await?;
        other.ok_or_else(|| {
            AppError::BadRequest("the duplicate target is not a finding in this project".into())
        })?;
        if dup == finding_id {
            return Err(AppError::BadRequest(
                "a finding cannot be a duplicate of itself".into(),
            ));
        }
        sqlx::query("UPDATE findings SET duplicate_of = ?, status = 'duplicate', updated_at = ? WHERE id = ?")
            .bind(dup)
            .bind(now())
            .bind(finding_id)
            .execute(&state.pool)
            .await?;
        changes.push(format!("marked duplicate of #{dup}"));
    }

    if changes.is_empty() {
        return Err(AppError::BadRequest("no changes were supplied".into()));
    }

    let detail = changes.join("; ");
    sqlx::query(
        "INSERT INTO finding_events (finding_id, user_id, kind, detail, created_at)
         VALUES (?,?,'updated',?,?)",
    )
    .bind(finding_id)
    .bind(id.user_id)
    .bind(&detail)
    .bind(now())
    .execute(&state.pool)
    .await?;

    state.bus.publish(crate::events::Event::FindingUpdated {
        finding_id,
        project_id,
    });

    audit::record(
        &state.pool,
        AuditEntry::new("finding.updated")
            .actor(Some(id.user_id), &id.username)
            .object("finding", finding_id)
            .project(project_id)
            .ip(&id.ip)
            .detail(json!({ "changes": changes })),
    )
    .await;

    Ok(Json(json!({ "ok": true, "changes": changes })))
}

pub async fn finding_events(
    State(state): State<AppState>,
    Auth(_id): Auth,
    Path((project_id, finding_id)): Path<(i64, i64)>,
) -> AppResult<impl IntoResponse> {
    let exists: Option<i64> =
        sqlx::query_scalar("SELECT id FROM findings WHERE id = ? AND project_id = ?")
            .bind(finding_id)
            .bind(project_id)
            .fetch_optional(&state.pool)
            .await?;
    exists.ok_or(AppError::NotFound)?;

    let rows: Vec<(i64, Option<String>, String, String, String)> = sqlx::query_as(
        "SELECT e.id, u.username, e.kind, e.detail, e.created_at
         FROM finding_events e LEFT JOIN users u ON u.id = e.user_id
         WHERE e.finding_id = ? ORDER BY e.id",
    )
    .bind(finding_id)
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(json!({
        "events": rows.into_iter().map(|(id, who, kind, detail, at)| json!({
            "id": id, "actor": who.unwrap_or_else(|| "system".into()),
            "kind": kind, "detail": detail, "at": at,
        })).collect::<Vec<_>>()
    })))
}

// ----------------------------------------------------------- report import --

#[derive(serde::Deserialize)]
pub struct ImportReportRequest {
    pub tool: String,
    pub content: String,
}

/// Import a report produced outside a RudraX-managed run (a ZAP export, a Burp
/// Professional XML, a Nuclei JSONL from the CLI).
pub async fn import_report(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path(project_id): Path<i64>,
    Json(req): Json<ImportReportRequest>,
) -> AppResult<impl IntoResponse> {
    id.require_operator()?;
    require_project(&state, project_id).await?;

    if req.content.len() > state.cfg.max_upload_bytes {
        return Err(AppError::TooLarge);
    }

    let result = ingest::parse_report(req.tool.trim(), &req.content)?;

    let mut inserted = 0i64;
    let mut duplicates = 0i64;
    for f in &result.findings {
        let existing: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM findings WHERE project_id = ? AND dedupe_hash = ? LIMIT 1",
        )
        .bind(project_id)
        .bind(&f.dedupe_hash)
        .fetch_optional(&state.pool)
        .await?;
        if existing.is_some() {
            duplicates += 1;
            continue;
        }

        let fid: i64 = sqlx::query_scalar(
            "INSERT INTO findings (project_id, title, description, severity, confidence, cwe,
                cvss_vector, cvss_score, affected_endpoint, evidence, remediation, source_tool,
                verification, status, created_by, dedupe_hash, created_at, updated_at)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'unverified','open',?,?,?,?) RETURNING id",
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
        .bind(id.user_id)
        .bind(&f.dedupe_hash)
        .bind(now())
        .bind(now())
        .fetch_one(&state.pool)
        .await?;

        sqlx::query(
            "INSERT INTO finding_events (finding_id, user_id, kind, detail, created_at)
             VALUES (?,?,'imported',?,?)",
        )
        .bind(fid)
        .bind(id.user_id)
        .bind(format!("imported from a {} report", f.source_tool))
        .bind(now())
        .execute(&state.pool)
        .await?;

        inserted += 1;
    }

    audit::record(
        &state.pool,
        AuditEntry::new("findings.imported")
            .actor(Some(id.user_id), &id.username)
            .object("project", project_id)
            .project(project_id)
            .ip(&id.ip)
            .detail(json!({
                "tool": result.tool, "imported": inserted, "duplicates": duplicates
            })),
    )
    .await;

    Ok(Json(json!({
        "ok": true,
        "tool": result.tool,
        "imported": inserted,
        "duplicates_skipped": duplicates,
        "non_findings": result.non_findings,
        "warnings": result.warnings,
        "notice": "Imported findings are marked unverified. Review each one before it reaches a report."
    })))
}

// ---------------------------------------------------------------- report --

#[derive(serde::Deserialize)]
pub struct ReportQuery {
    #[serde(default = "default_format")]
    pub format: String,
    pub min_severity: Option<String>,
    #[serde(default)]
    pub include_info: bool,
}
fn default_format() -> String {
    "json".into()
}

pub async fn generate_report(
    State(state): State<AppState>,
    Auth(id): Auth,
    Path(project_id): Path<i64>,
    Query(q): Query<ReportQuery>,
) -> AppResult<axum::response::Response> {
    require_project(&state, project_id).await?;

    let min = q.min_severity.as_deref().map(Severity::parse);
    let report = reports::build(
        &state.pool,
        project_id,
        &id.username,
        min,
        q.include_info,
    )
    .await?;

    let key = report.context.project_key.clone();
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();

    audit::record(
        &state.pool,
        AuditEntry::new("report.generated")
            .actor(Some(id.user_id), &id.username)
            .object("project", project_id)
            .project(project_id)
            .ip(&id.ip)
            .detail(json!({
                "format": q.format, "findings": report.findings.len(),
                "min_severity": q.min_severity, "include_info": q.include_info
            })),
    )
    .await;

    let (body, mime, filename) = match q.format.trim() {
        "html" => (
            reports::to_html(&report),
            "text/html; charset=utf-8",
            format!("rudrax-{key}-{stamp}.html"),
        ),
        "csv" => (
            reports::to_csv(&report)?,
            "text/csv; charset=utf-8",
            format!("rudrax-{key}-{stamp}.csv"),
        ),
        "json" => (
            reports::to_json(&report)?,
            "application/json; charset=utf-8",
            format!("rudrax-{key}-{stamp}.json"),
        ),
        other => {
            return Err(AppError::BadRequest(format!(
                "unknown report format '{other}'; use json, csv or html"
            )))
        }
    };

    let mut res = (StatusCode::OK, body).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_str(mime).expect("static mime"),
    );
    res.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        header::HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            .unwrap_or_else(|_| header::HeaderValue::from_static("attachment")),
    );
    Ok(res)
}
