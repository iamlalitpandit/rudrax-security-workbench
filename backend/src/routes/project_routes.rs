//! Projects, engagement authorization, scope rules, credentials and the API
//! inventory.
//!
//! Scope and authorization are the product's safety rails, so the endpoints
//! that change them are admin/operator-only, CSRF-protected and fully audited.

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::Json;
use serde_json::json;

use crate::apispec;
use crate::audit::{self, AuditEntry};
use crate::auth::{Auth, CsrfAuth};
use crate::db::{now, parse_ts};
use crate::error::{AppError, AppResult};
use crate::models::*;
use crate::state::AppState;

/// Testing methods an authorization record may grant. A method outside this set
/// is rejected: an engagement letter cannot authorize something the product
/// does not model.
const KNOWN_METHODS: &[&str] = &[
    "passive",
    "manual_testing",
    "active_scan",
    "fuzzing",
    "oast",
];

fn validate_project_key(key: &str) -> AppResult<String> {
    let k = key.trim().to_ascii_lowercase();
    if k.len() < 2 || k.len() > 32 {
        return Err(AppError::BadRequest(
            "project key must be between 2 and 32 characters".into(),
        ));
    }
    if !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(AppError::BadRequest(
            "project key may contain lowercase letters, digits and dashes only".into(),
        ));
    }
    Ok(k)
}

/// Confirm the caller may act on this project and that it exists.
async fn require_project(state: &AppState, project_id: i64) -> AppResult<()> {
    let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM projects WHERE id = ?")
        .bind(project_id)
        .fetch_optional(&state.pool)
        .await?;
    exists.map(|_| ()).ok_or(AppError::NotFound)
}

// --------------------------------------------------------------- projects --

pub async fn list(
    State(state): State<AppState>,
    Auth(_id): Auth,
) -> AppResult<impl IntoResponse> {
    let rows: Vec<(i64, String, String, String, String, String, String)> = sqlx::query_as(
        "SELECT p.id, p.key, p.name, p.client, p.status, p.created_at, u.username
         FROM projects p JOIN users u ON u.id = p.owner_id
         ORDER BY p.status = 'archived', p.id DESC",
    )
    .fetch_all(&state.pool)
    .await?;

    let mut projects = Vec::with_capacity(rows.len());
    for (id, key, name, client, status, created, owner) in rows {
        // The dashboard needs to show at a glance whether a project can
        // actually be tested, so authorization validity is resolved here.
        let auth = crate::scope::authorization_state(&state.pool, id).await?;
        let findings: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM findings WHERE project_id = ? AND status != 'duplicate'")
                .bind(id)
                .fetch_one(&state.pool)
                .await?;
        let open_critical: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM findings WHERE project_id = ? AND status = 'open'
             AND severity IN ('critical','high')",
        )
        .bind(id)
        .fetch_one(&state.pool)
        .await?;

        projects.push(json!({
            "id": id, "key": key, "name": name, "client": client,
            "status": status, "created_at": created, "owner": owner,
            "authorization": {
                "present": auth.present,
                "valid": auth.valid,
                "reference": auth.reference,
                "valid_until": auth.valid_until,
                "methods": auth.methods,
            },
            "findings": findings,
            "open_high_or_critical": open_critical,
        }));
    }

    Ok(Json(json!({ "projects": projects })))
}

pub async fn create(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Json(req): Json<ProjectRequest>,
) -> AppResult<impl IntoResponse> {
    id.require_operator()?;
    let key = validate_project_key(&req.key)?;
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(AppError::BadRequest(
            "project name must be between 1 and 120 characters".into(),
        ));
    }

    let existing: Option<i64> = sqlx::query_scalar("SELECT id FROM projects WHERE key = ?")
        .bind(&key)
        .fetch_optional(&state.pool)
        .await?;
    if existing.is_some() {
        return Err(AppError::Conflict(format!(
            "project key '{key}' is already in use"
        )));
    }

    let pid: i64 = sqlx::query_scalar(
        "INSERT INTO projects (key, name, description, owner_id, client, status, retention_days,
            created_at, updated_at)
         VALUES (?,?,?,?,?,'active',?,?,?) RETURNING id",
    )
    .bind(&key)
    .bind(name)
    .bind(req.description.trim())
    .bind(id.user_id)
    .bind(req.client.trim())
    .bind(req.retention_days.clamp(1, 3650))
    .bind(now())
    .bind(now())
    .fetch_one(&state.pool)
    .await?;

    audit::record(
        &state.pool,
        AuditEntry::new("project.created")
            .actor(Some(id.user_id), &id.username)
            .object("project", pid)
            .project(pid)
            .ip(&id.ip)
            .detail(json!({ "key": key, "name": name })),
    )
    .await;

    Ok(Json(json!({
        "ok": true,
        "project_id": pid,
        "notice": "Add an authorization record and at least one scope include rule before any \
                   managed request or tool run. Until then every operation fails closed."
    })))
}

pub async fn detail(
    State(state): State<AppState>,
    Auth(_id): Auth,
    Path(project_id): Path<i64>,
) -> AppResult<impl IntoResponse> {
    let row: Option<(i64, String, String, String, String, String, i64, String, String)> =
        sqlx::query_as(
            "SELECT p.id, p.key, p.name, p.description, p.client, p.status, p.retention_days,
                    p.created_at, u.username
             FROM projects p JOIN users u ON u.id = p.owner_id WHERE p.id = ?",
        )
        .bind(project_id)
        .fetch_optional(&state.pool)
        .await?;
    let (id_, key, name, description, client, status, retention, created, owner) =
        row.ok_or(AppError::NotFound)?;

    let auth = crate::scope::authorization_state(&state.pool, project_id).await?;
    let rules = crate::scope::rules(&state.pool, project_id).await?;

    let counts: Vec<(String, i64)> = sqlx::query_as(
        "SELECT severity, COUNT(*) FROM findings WHERE project_id = ? AND status != 'duplicate'
         GROUP BY severity",
    )
    .bind(project_id)
    .fetch_all(&state.pool)
    .await?;

    let collections: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM api_collections WHERE project_id = ?")
            .bind(project_id)
            .fetch_one(&state.pool)
            .await?;
    let operations: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM api_operations WHERE project_id = ?")
            .bind(project_id)
            .fetch_one(&state.pool)
            .await?;
    let requests: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM http_entries WHERE project_id = ?")
            .bind(project_id)
            .fetch_one(&state.pool)
            .await?;

    Ok(Json(json!({
        "id": id_, "key": key, "name": name, "description": description,
        "client": client, "status": status, "retention_days": retention,
        "created_at": created, "owner": owner,
        "authorization": {
            "present": auth.present, "valid": auth.valid, "reference": auth.reference,
            "valid_until": auth.valid_until, "methods": auth.methods,
        },
        "scope": {
            "include": rules.iter().filter(|r| r.effect == "include")
                .map(|r| json!({"id": r.id, "kind": r.kind, "value": r.value}))
                .collect::<Vec<_>>(),
            "exclude": rules.iter().filter(|r| r.effect == "exclude")
                .map(|r| json!({"id": r.id, "kind": r.kind, "value": r.value}))
                .collect::<Vec<_>>(),
        },
        "severity_counts": counts.into_iter().collect::<std::collections::HashMap<_,_>>(),
        "stats": {
            "collections": collections, "operations": operations, "requests": requests,
        },
        "testing_ready": auth.valid && rules.iter().any(|r| r.effect == "include"),
    })))
}

pub async fn update(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path(project_id): Path<i64>,
    Json(req): Json<serde_json::Value>,
) -> AppResult<impl IntoResponse> {
    id.require_operator()?;
    require_project(&state, project_id).await?;

    if let Some(name) = req.get("name").and_then(|v| v.as_str()) {
        sqlx::query("UPDATE projects SET name = ?, updated_at = ? WHERE id = ?")
            .bind(name.trim())
            .bind(now())
            .bind(project_id)
            .execute(&state.pool)
            .await?;
    }
    if let Some(desc) = req.get("description").and_then(|v| v.as_str()) {
        sqlx::query("UPDATE projects SET description = ?, updated_at = ? WHERE id = ?")
            .bind(desc.trim())
            .bind(now())
            .bind(project_id)
            .execute(&state.pool)
            .await?;
    }
    if let Some(status) = req.get("status").and_then(|v| v.as_str()) {
        let s = if status == "archived" { "archived" } else { "active" };
        sqlx::query("UPDATE projects SET status = ?, updated_at = ? WHERE id = ?")
            .bind(s)
            .bind(now())
            .bind(project_id)
            .execute(&state.pool)
            .await?;
    }

    audit::record(
        &state.pool,
        AuditEntry::new("project.updated")
            .actor(Some(id.user_id), &id.username)
            .object("project", project_id)
            .project(project_id)
            .ip(&id.ip)
            .detail(req.clone()),
    )
    .await;

    Ok(Json(json!({ "ok": true })))
}

// --------------------------------------------------------- authorizations --

pub async fn list_authorizations(
    State(state): State<AppState>,
    Auth(_id): Auth,
    Path(project_id): Path<i64>,
) -> AppResult<impl IntoResponse> {
    require_project(&state, project_id).await?;
    let rows: Vec<(i64, String, String, String, String, String, String, String, String)> =
        sqlx::query_as(
            "SELECT a.id, a.reference, a.authorized_by, a.contact, a.valid_from, a.valid_until,
                    a.methods, a.notes, u.username
             FROM authorizations a JOIN users u ON u.id = a.created_by
             WHERE a.project_id = ? ORDER BY a.id DESC",
        )
        .bind(project_id)
        .fetch_all(&state.pool)
        .await?;

    let now_dt = chrono::Utc::now();
    let items: Vec<_> = rows
        .into_iter()
        .map(|(id, reference, by, contact, from, until, methods, notes, creator)| {
            let active = parse_ts(&from).map(|t| t <= now_dt).unwrap_or(false)
                && parse_ts(&until).map(|t| t >= now_dt).unwrap_or(false);
            json!({
                "id": id, "reference": reference, "authorized_by": by, "contact": contact,
                "valid_from": from, "valid_until": until,
                "methods": serde_json::from_str::<Vec<String>>(&methods).unwrap_or_default(),
                "notes": notes, "recorded_by": creator, "active": active,
            })
        })
        .collect();

    Ok(Json(json!({ "authorizations": items })))
}

pub async fn create_authorization(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path(project_id): Path<i64>,
    Json(req): Json<AuthorizationRequest>,
) -> AppResult<impl IntoResponse> {
    id.require_operator()?;
    require_project(&state, project_id).await?;

    if req.reference.trim().is_empty() {
        return Err(AppError::BadRequest(
            "an engagement or purchase-order reference is required".into(),
        ));
    }
    if req.authorized_by.trim().is_empty() {
        return Err(AppError::BadRequest(
            "record who authorized this engagement".into(),
        ));
    }

    let from = parse_ts(&req.valid_from)
        .ok_or_else(|| AppError::BadRequest("valid_from must be an RFC3339 timestamp".into()))?;
    let until = parse_ts(&req.valid_until)
        .ok_or_else(|| AppError::BadRequest("valid_until must be an RFC3339 timestamp".into()))?;
    if until <= from {
        return Err(AppError::BadRequest(
            "valid_until must be after valid_from".into(),
        ));
    }
    // An open-ended authorization is not an authorization. Two years is already
    // generous for a pentest engagement.
    if (until - from).num_days() > 730 {
        return Err(AppError::BadRequest(
            "authorization window may not exceed 730 days; re-record it when it is renewed".into(),
        ));
    }

    let mut methods: Vec<String> = Vec::new();
    for m in &req.methods {
        let m = m.trim().to_ascii_lowercase();
        if !KNOWN_METHODS.contains(&m.as_str()) {
            return Err(AppError::BadRequest(format!(
                "'{m}' is not a testing method RudraX models. Known methods: {}",
                KNOWN_METHODS.join(", ")
            )));
        }
        if !methods.contains(&m) {
            methods.push(m);
        }
    }
    if methods.is_empty() {
        return Err(AppError::BadRequest(
            "list at least one authorized testing method".into(),
        ));
    }

    let aid: i64 = sqlx::query_scalar(
        "INSERT INTO authorizations (project_id, reference, authorized_by, contact, valid_from,
            valid_until, methods, notes, created_at, created_by)
         VALUES (?,?,?,?,?,?,?,?,?,?) RETURNING id",
    )
    .bind(project_id)
    .bind(req.reference.trim())
    .bind(req.authorized_by.trim())
    .bind(req.contact.trim())
    .bind(crate::db::ts(from))
    .bind(crate::db::ts(until))
    .bind(serde_json::to_string(&methods).unwrap_or_else(|_| "[]".into()))
    .bind(req.notes.trim())
    .bind(now())
    .bind(id.user_id)
    .fetch_one(&state.pool)
    .await?;

    audit::record(
        &state.pool,
        AuditEntry::new("authorization.recorded")
            .actor(Some(id.user_id), &id.username)
            .object("authorization", aid)
            .project(project_id)
            .ip(&id.ip)
            .detail(json!({
                "reference": req.reference.trim(),
                "methods": methods,
                "valid_until": crate::db::ts(until)
            })),
    )
    .await;

    Ok(Json(json!({ "ok": true, "authorization_id": aid })))
}

// ------------------------------------------------------------------ scope --

pub async fn list_scope(
    State(state): State<AppState>,
    Auth(_id): Auth,
    Path(project_id): Path<i64>,
) -> AppResult<impl IntoResponse> {
    require_project(&state, project_id).await?;
    let rules = crate::scope::rules(&state.pool, project_id).await?;
    Ok(Json(json!({
        "rules": rules.iter().map(|r| json!({
            "id": r.id, "effect": r.effect, "kind": r.kind, "value": r.value
        })).collect::<Vec<_>>(),
        "notice": "Scope is enforced for operations RudraX performs: managed sends and tool runs. \
                   Traffic you generate inside Burp, ZAP or Caido is not filtered by these rules."
    })))
}

pub async fn add_scope_rule(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path(project_id): Path<i64>,
    Json(req): Json<ScopeRuleRequest>,
) -> AppResult<impl IntoResponse> {
    id.require_operator()?;
    require_project(&state, project_id).await?;

    let effect = match req.effect.trim() {
        "include" => "include",
        "exclude" => "exclude",
        _ => return Err(AppError::BadRequest("effect must be include or exclude".into())),
    };
    let kind = match req.kind.trim() {
        k @ ("domain" | "wildcard" | "ip" | "cidr" | "url") => k,
        _ => {
            return Err(AppError::BadRequest(
                "kind must be one of: domain, wildcard, ip, cidr, url".into(),
            ))
        }
    };

    let value = req.value.trim().to_ascii_lowercase();
    if value.is_empty() || value.chars().count() > 253 {
        return Err(AppError::BadRequest("rule value is empty or too long".into()));
    }
    validate_rule_value(kind, &value)?;

    // An include rule that names a permanently-denied host is refused at entry
    // rather than silently never matching.
    if effect == "include" {
        let probe = if kind == "url" {
            value.clone()
        } else {
            format!("https://{}", value.trim_start_matches("*."))
        };
        if let Some(host) = crate::scope::extract_host(&probe) {
            if let Some(reason) = crate::scope::hard_deny_host(&host, &probe) {
                return Err(AppError::BadRequest(format!(
                    "this target can never be in scope: {reason}"
                )));
            }
        }
    }

    let rid: i64 = sqlx::query_scalar(
        "INSERT INTO scope_rules (project_id, effect, kind, value, note, created_at)
         VALUES (?,?,?,?,?,?) RETURNING id",
    )
    .bind(project_id)
    .bind(effect)
    .bind(kind)
    .bind(&value)
    .bind(req.note.trim())
    .bind(now())
    .fetch_one(&state.pool)
    .await?;

    audit::record(
        &state.pool,
        AuditEntry::new("scope.rule_added")
            .actor(Some(id.user_id), &id.username)
            .object("scope_rule", rid)
            .project(project_id)
            .ip(&id.ip)
            .detail(json!({ "effect": effect, "kind": kind, "value": value })),
    )
    .await;

    Ok(Json(json!({ "ok": true, "rule_id": rid })))
}

fn validate_rule_value(kind: &str, value: &str) -> AppResult<()> {
    match kind {
        "ip" => value
            .parse::<std::net::IpAddr>()
            .map(|_| ())
            .map_err(|_| AppError::BadRequest(format!("'{value}' is not a valid IP address"))),
        "cidr" => {
            let (addr, bits) = value
                .split_once('/')
                .ok_or_else(|| AppError::BadRequest("CIDR must look like 10.0.0.0/8".into()))?;
            let ip: std::net::IpAddr = addr
                .parse()
                .map_err(|_| AppError::BadRequest(format!("'{addr}' is not a valid IP address")))?;
            let bits: u8 = bits
                .parse()
                .map_err(|_| AppError::BadRequest("CIDR prefix must be a number".into()))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            if bits > max {
                return Err(AppError::BadRequest(format!(
                    "prefix /{bits} is out of range for this address family"
                )));
            }
            Ok(())
        }
        "url" => crate::scope::validate_managed_url(value).map(|_| ()),
        "wildcard" => {
            let base = value.strip_prefix("*.").unwrap_or(value);
            if base.is_empty() || !base.contains('.') {
                return Err(AppError::BadRequest(
                    "a wildcard rule looks like *.example.com".into(),
                ));
            }
            Ok(())
        }
        _ => {
            if !value.contains('.') {
                return Err(AppError::BadRequest(
                    "a domain rule looks like api.example.com".into(),
                ));
            }
            Ok(())
        }
    }
}

pub async fn delete_scope_rule(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path((project_id, rule_id)): Path<(i64, i64)>,
) -> AppResult<impl IntoResponse> {
    id.require_operator()?;
    let affected = sqlx::query("DELETE FROM scope_rules WHERE id = ? AND project_id = ?")
        .bind(rule_id)
        .bind(project_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::NotFound);
    }

    audit::record(
        &state.pool,
        AuditEntry::new("scope.rule_removed")
            .actor(Some(id.user_id), &id.username)
            .object("scope_rule", rule_id)
            .project(project_id)
            .ip(&id.ip),
    )
    .await;

    Ok(Json(json!({ "ok": true })))
}

#[derive(serde::Deserialize)]
pub struct ScopeCheckRequest {
    pub target: String,
    #[serde(default = "default_method")]
    pub method: String,
}
fn default_method() -> String {
    "manual_testing".into()
}

/// Dry-run the scope policy. Read-only, so viewers may use it to understand why
/// something is refused without being able to change anything.
pub async fn check_scope(
    State(state): State<AppState>,
    Auth(_id): Auth,
    Path(project_id): Path<i64>,
    Json(req): Json<ScopeCheckRequest>,
) -> AppResult<impl IntoResponse> {
    require_project(&state, project_id).await?;
    let decision = crate::scope::check(&state.pool, project_id, &req.target, &req.method).await?;
    Ok(Json(json!({
        "target": req.target,
        "method": req.method,
        "allowed": decision.allowed,
        "reason": decision.reason,
        "matched_rule": decision.matched_rule,
    })))
}

// ------------------------------------------------------------ credentials --

pub async fn list_credentials(
    State(state): State<AppState>,
    Auth(_id): Auth,
    Path(project_id): Path<i64>,
) -> AppResult<impl IntoResponse> {
    require_project(&state, project_id).await?;
    let rows: Vec<(i64, String, String, String, String, String)> = sqlx::query_as(
        "SELECT c.id, c.name, c.kind, c.header_name, c.hint, c.created_at
         FROM credentials c WHERE c.project_id = ? ORDER BY c.id",
    )
    .bind(project_id)
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(json!({
        "credentials": rows.into_iter().map(|(id, name, kind, header, hint, created)| json!({
            "id": id, "name": name, "kind": kind, "header_name": header,
            "hint": hint, "created_at": created,
        })).collect::<Vec<_>>(),
        "notice": "Credential values are sealed with the server master key and are never returned \
                   by the API. They are injected server-side when you send a request or start a run."
    })))
}

pub async fn create_credential(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path(project_id): Path<i64>,
    Json(req): Json<CredentialRequest>,
) -> AppResult<impl IntoResponse> {
    id.require_operator()?;
    require_project(&state, project_id).await?;

    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(AppError::BadRequest(
            "credential name must be between 1 and 64 characters".into(),
        ));
    }
    if req.value.trim().is_empty() {
        return Err(AppError::BadRequest("credential value is empty".into()));
    }
    if req.value.len() > 8192 {
        return Err(AppError::BadRequest("credential value is too long".into()));
    }
    let kind = match req.kind.trim() {
        k @ ("bearer" | "header" | "basic" | "cookie" | "apikey") => k,
        _ => {
            return Err(AppError::BadRequest(
                "kind must be one of: bearer, header, basic, cookie, apikey".into(),
            ))
        }
    };
    let header_name = crate::tools::validate_token("header name", &req.header_name, 64)?;

    // Insert first to obtain the id, then seal bound to that id so a ciphertext
    // cannot be moved between credential rows.
    let hint = {
        let v = req.value.trim();
        let tail: String = v.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
        format!("…{tail}")
    };

    let cid: i64 = sqlx::query_scalar(
        "INSERT INTO credentials (project_id, name, kind, header_name, value_enc, hint,
            created_at, created_by)
         VALUES (?,?,?,?,'',?,?,?) RETURNING id",
    )
    .bind(project_id)
    .bind(name)
    .bind(kind)
    .bind(&header_name)
    .bind(&hint)
    .bind(now())
    .bind(id.user_id)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db) if db.message().contains("UNIQUE") => {
            AppError::Conflict("a credential with that name already exists in this project".into())
        }
        other => AppError::from(other),
    })?;

    let sealed = state
        .sealer
        .seal_str(req.value.trim(), &format!("credential:{cid}"))?;
    sqlx::query("UPDATE credentials SET value_enc = ? WHERE id = ?")
        .bind(sealed)
        .bind(cid)
        .execute(&state.pool)
        .await?;

    audit::record(
        &state.pool,
        AuditEntry::new("credential.created")
            .actor(Some(id.user_id), &id.username)
            .object("credential", cid)
            .project(project_id)
            .ip(&id.ip)
            .detail(json!({ "name": name, "kind": kind, "header_name": header_name })),
    )
    .await;

    Ok(Json(json!({ "ok": true, "credential_id": cid, "hint": hint })))
}

pub async fn delete_credential(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path((project_id, cred_id)): Path<(i64, i64)>,
) -> AppResult<impl IntoResponse> {
    id.require_operator()?;
    let affected = sqlx::query("DELETE FROM credentials WHERE id = ? AND project_id = ?")
        .bind(cred_id)
        .bind(project_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::NotFound);
    }

    audit::record(
        &state.pool,
        AuditEntry::new("credential.deleted")
            .actor(Some(id.user_id), &id.username)
            .object("credential", cred_id)
            .project(project_id)
            .ip(&id.ip),
    )
    .await;

    Ok(Json(json!({ "ok": true })))
}

// ------------------------------------------------------- API collections --

#[derive(serde::Deserialize)]
pub struct ImportCollectionRequest {
    pub name: Option<String>,
    /// The document itself. Fetching a spec by URL is a server-side request, so
    /// it is deliberately not offered here: it would be an SSRF primitive.
    pub content: String,
    #[serde(default)]
    pub filename: String,
    #[serde(default)]
    pub base_url: String,
}

pub async fn import_collection(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path(project_id): Path<i64>,
    Json(req): Json<ImportCollectionRequest>,
) -> AppResult<impl IntoResponse> {
    id.require_operator()?;
    require_project(&state, project_id).await?;

    if req.content.len() > state.cfg.max_upload_bytes {
        return Err(AppError::TooLarge);
    }

    let parsed = apispec::parse(&req.content, &req.filename)?;

    // Persist the original document so a run can mount exactly what was imported.
    let uploads = state.cfg.uploads_dir().join(project_id.to_string());
    tokio::fs::create_dir_all(&uploads).await?;
    let stored_name = format!(
        "{}-{}.{}",
        parsed.kind,
        crate::crypto::random_token(8),
        match parsed.kind {
            "graphql" => "graphql",
            "grpc" => "proto",
            _ => "json",
        }
    );
    let raw_path = uploads.join(&stored_name);
    tokio::fs::write(&raw_path, req.content.as_bytes()).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&raw_path, std::fs::Permissions::from_mode(0o600));
    }

    let base_url = if req.base_url.trim().is_empty() {
        parsed.base_url.clone()
    } else {
        crate::scope::validate_managed_url(req.base_url.trim())?.to_string()
    };

    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&parsed.title)
        .chars()
        .take(120)
        .collect::<String>();

    let cid: i64 = sqlx::query_scalar(
        "INSERT INTO api_collections (project_id, name, kind, spec_version, base_url, source_name,
            raw_path, op_count, meta, created_at, created_by)
         VALUES (?,?,?,?,?,?,?,?,?,?,?) RETURNING id",
    )
    .bind(project_id)
    .bind(&name)
    .bind(parsed.kind)
    .bind(&parsed.spec_version)
    .bind(&base_url)
    .bind(req.filename.chars().take(120).collect::<String>())
    .bind(raw_path.to_string_lossy().to_string())
    .bind(parsed.operations.len() as i64)
    .bind(json!({ "warnings": parsed.warnings }).to_string())
    .bind(now())
    .bind(id.user_id)
    .fetch_one(&state.pool)
    .await?;

    // Bulk-insert operations in one transaction: 2 000 individual inserts on
    // this disk would take seconds.
    let mut tx = state.pool.begin().await?;
    for op in &parsed.operations {
        sqlx::query(
            "INSERT INTO api_operations (collection_id, project_id, method, path, operation_id,
                summary, description, tags, parameters, request_body, responses, security,
                deprecated, created_at)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(cid)
        .bind(project_id)
        .bind(&op.method)
        .bind(&op.path)
        .bind(&op.operation_id)
        .bind(&op.summary)
        .bind(&op.description)
        .bind(serde_json::to_string(&op.tags).unwrap_or_else(|_| "[]".into()))
        .bind(op.parameters.to_string())
        .bind(op.request_body.to_string())
        .bind(op.responses.to_string())
        .bind(op.security.to_string())
        .bind(i64::from(op.deprecated))
        .bind(now())
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    audit::record(
        &state.pool,
        AuditEntry::new("collection.imported")
            .actor(Some(id.user_id), &id.username)
            .object("api_collection", cid)
            .project(project_id)
            .ip(&id.ip)
            .detail(json!({
                "kind": parsed.kind, "operations": parsed.operations.len(), "name": name
            })),
    )
    .await;

    Ok(Json(json!({
        "ok": true,
        "collection_id": cid,
        "kind": parsed.kind,
        "operations": parsed.operations.len(),
        "base_url": base_url,
        "warnings": parsed.warnings,
    })))
}

pub async fn list_collections(
    State(state): State<AppState>,
    Auth(_id): Auth,
    Path(project_id): Path<i64>,
) -> AppResult<impl IntoResponse> {
    require_project(&state, project_id).await?;
    let rows: Vec<(i64, String, String, String, String, i64, String, String)> = sqlx::query_as(
        "SELECT id, name, kind, spec_version, base_url, op_count, meta, created_at
         FROM api_collections WHERE project_id = ? ORDER BY id DESC",
    )
    .bind(project_id)
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(json!({
        "collections": rows.into_iter().map(|(id, name, kind, ver, base, ops, meta, created)| json!({
            "id": id, "name": name, "kind": kind, "spec_version": ver,
            "base_url": base, "operations": ops, "created_at": created,
            "warnings": serde_json::from_str::<serde_json::Value>(&meta)
                .ok().and_then(|m| m.get("warnings").cloned())
                .unwrap_or(serde_json::Value::Array(vec![])),
        })).collect::<Vec<_>>()
    })))
}

pub async fn collection_detail(
    State(state): State<AppState>,
    Auth(_id): Auth,
    Path((project_id, collection_id)): Path<(i64, i64)>,
) -> AppResult<impl IntoResponse> {
    let row: Option<(String, String, String, String, i64, String, String)> = sqlx::query_as(
        "SELECT name, kind, spec_version, base_url, op_count, meta, created_at
         FROM api_collections WHERE id = ? AND project_id = ?",
    )
    .bind(collection_id)
    .bind(project_id)
    .fetch_optional(&state.pool)
    .await?;
    let (name, kind, version, base_url, op_count, meta, created) = row.ok_or(AppError::NotFound)?;

    Ok(Json(json!({
        "id": collection_id, "name": name, "kind": kind, "spec_version": version,
        "base_url": base_url, "operations": op_count, "created_at": created,
        "warnings": serde_json::from_str::<serde_json::Value>(&meta)
            .ok().and_then(|m| m.get("warnings").cloned())
            .unwrap_or(serde_json::Value::Array(vec![])),
    })))
}

pub async fn delete_collection(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path((project_id, collection_id)): Path<(i64, i64)>,
) -> AppResult<impl IntoResponse> {
    id.require_operator()?;

    let raw_path: Option<String> =
        sqlx::query_scalar("SELECT raw_path FROM api_collections WHERE id = ? AND project_id = ?")
            .bind(collection_id)
            .bind(project_id)
            .fetch_optional(&state.pool)
            .await?;
    let raw_path = raw_path.ok_or(AppError::NotFound)?;

    // Cascade removes the operations; findings keep a null operation reference
    // so evidence is not destroyed along with the inventory.
    sqlx::query("DELETE FROM api_collections WHERE id = ? AND project_id = ?")
        .bind(collection_id)
        .bind(project_id)
        .execute(&state.pool)
        .await?;

    // Only remove the stored document if it really sits under our uploads root.
    let uploads_root = state.cfg.uploads_dir();
    if std::path::Path::new(&raw_path).starts_with(&uploads_root) {
        let _ = tokio::fs::remove_file(&raw_path).await;
    }

    audit::record(
        &state.pool,
        AuditEntry::new("collection.deleted")
            .actor(Some(id.user_id), &id.username)
            .object("api_collection", collection_id)
            .project(project_id)
            .ip(&id.ip),
    )
    .await;

    Ok(Json(json!({ "ok": true })))
}

#[derive(serde::Deserialize)]
pub struct OperationQuery {
    pub collection_id: Option<i64>,
    pub method: Option<String>,
    pub q: Option<String>,
    #[serde(default)]
    pub offset: i64,
    pub limit: Option<i64>,
}

pub async fn list_operations(
    State(state): State<AppState>,
    Auth(_id): Auth,
    Path(project_id): Path<i64>,
    Query(q): Query<OperationQuery>,
) -> AppResult<impl IntoResponse> {
    require_project(&state, project_id).await?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let offset = q.offset.max(0);
    let search = q.q.unwrap_or_default();
    let like = format!("%{}%", search.replace('%', "\\%").replace('_', "\\_"));
    let method = q.method.unwrap_or_default().to_uppercase();

    let rows: Vec<(i64, i64, String, String, String, String, String, i64)> = sqlx::query_as(
        "SELECT id, collection_id, method, path, operation_id, summary, tags, deprecated
         FROM api_operations
         WHERE project_id = ?1
           AND (?2 = 0 OR collection_id = ?2)
           AND (?3 = '' OR method = ?3)
           AND (?4 = '' OR path LIKE ?5 ESCAPE '\\' OR summary LIKE ?5 ESCAPE '\\'
                OR operation_id LIKE ?5 ESCAPE '\\')
         ORDER BY path, method
         LIMIT ?6 OFFSET ?7",
    )
    .bind(project_id)
    .bind(q.collection_id.unwrap_or(0))
    .bind(&method)
    .bind(&search)
    .bind(&like)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.pool)
    .await?;

    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM api_operations WHERE project_id = ?1 AND (?2 = 0 OR collection_id = ?2)",
    )
    .bind(project_id)
    .bind(q.collection_id.unwrap_or(0))
    .fetch_one(&state.pool)
    .await?;

    Ok(Json(json!({
        "operations": rows.into_iter().map(|(id, cid, method, path, opid, summary, tags, dep)| json!({
            "id": id, "collection_id": cid, "method": method, "path": path,
            "operation_id": opid, "summary": summary, "deprecated": dep != 0,
            "tags": serde_json::from_str::<Vec<String>>(&tags).unwrap_or_default(),
        })).collect::<Vec<_>>(),
        "total": total,
        "limit": limit,
        "offset": offset,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_keys_are_slug_shaped() {
        assert_eq!(validate_project_key(" ACME-Api ").unwrap(), "acme-api");
        assert!(validate_project_key("a").is_err());
        assert!(validate_project_key("has space").is_err());
        assert!(validate_project_key("../etc").is_err());
        assert!(validate_project_key("drop;table").is_err());
    }

    #[test]
    fn rule_values_are_validated_per_kind() {
        assert!(validate_rule_value("ip", "10.0.0.1").is_ok());
        assert!(validate_rule_value("ip", "not-an-ip").is_err());
        assert!(validate_rule_value("cidr", "10.0.0.0/8").is_ok());
        assert!(validate_rule_value("cidr", "10.0.0.0/64").is_err());
        assert!(validate_rule_value("cidr", "10.0.0.0").is_err());
        assert!(validate_rule_value("wildcard", "*.example.com").is_ok());
        assert!(validate_rule_value("wildcard", "*.localhost").is_err());
        assert!(validate_rule_value("domain", "api.example.com").is_ok());
        assert!(validate_rule_value("domain", "localhost").is_err());
        assert!(validate_rule_value("url", "https://api.example.com/v1").is_ok());
        assert!(validate_rule_value("url", "file:///etc/passwd").is_err());
    }

    #[test]
    fn known_methods_cover_every_adapter_method() {
        // Every method an adapter can declare must be grantable in an
        // authorization record, or that tool could never be authorized.
        for m in ["passive", "active_scan", "fuzzing", "oast", "manual_testing"] {
            assert!(KNOWN_METHODS.contains(&m), "{m} is not grantable");
        }
    }
}
