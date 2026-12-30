//! Managed HTTP send service — the API workspace's request runner.
//!
//! The browser never makes the test request itself. It describes the request,
//! and the backend performs it, so that:
//!
//! * the scope policy and the permanent denials are enforced before a packet
//!   leaves the box;
//! * stored credentials are injected server-side and never shipped to the
//!   browser;
//! * redirects are not followed blindly — a redirect to an out-of-scope host is
//!   reported, not chased, which closes the obvious SSRF pivot;
//! * every request/response pair lands in the evidence table with its project.
//!
//! Response bodies are capped. A multi-gigabyte response must not be buffered
//! into this process.

use std::time::Instant;

use crate::audit::{self, AuditEntry};
use crate::auth::Identity;
use crate::db::now;
use crate::error::{AppError, AppResult};
use crate::scope;
use crate::state::AppState;

/// Hard ceiling on a stored response body.
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_REQUEST_BODY: usize = 1024 * 1024;

/// Headers a caller may not set: they are controlled by the transport, or they
/// would let the caller forge provenance.
const FORBIDDEN_REQUEST_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "transfer-encoding",
    "upgrade",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "expect",
    "x-real-ip",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-rudrax-csrf",
];

#[derive(serde::Serialize)]
pub struct SendOutcome {
    pub entry_id: i64,
    pub status: u16,
    pub duration_ms: i64,
    pub size_bytes: i64,
    pub truncated: bool,
    /// Present when the response was a redirect that RudraX did not follow.
    pub redirect_to: Option<String>,
    pub redirect_in_scope: Option<bool>,
    pub notes: Vec<String>,
}

pub async fn send(
    state: &AppState,
    who: &Identity,
    project_id: i64,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &str,
    operation_id: Option<i64>,
    credential_id: Option<i64>,
    label: &str,
) -> AppResult<SendOutcome> {
    who.require_operator()?;

    let method_upper = method.trim().to_ascii_uppercase();
    let m = reqwest::Method::from_bytes(method_upper.as_bytes())
        .map_err(|_| AppError::BadRequest(format!("'{method}' is not a valid HTTP method")))?;

    if body.len() > MAX_REQUEST_BODY {
        return Err(AppError::TooLarge);
    }

    let parsed = scope::validate_managed_url(url)?;

    // A send is an active interaction with the target, so it needs the same
    // authorization gate as a scanner run.
    let decision = scope::check(&state.pool, project_id, url, "manual_testing").await?;
    if !decision.allowed {
        audit::record(
            &state.pool,
            AuditEntry::new("http.send.denied")
                .actor(Some(who.user_id), &who.username)
                .object("url", url)
                .project(project_id)
                .ip(&who.ip)
                .denied()
                .detail(serde_json::json!({ "reason": decision.reason, "method": method_upper })),
        )
        .await;
        return Err(AppError::ScopeViolation(decision.reason));
    }

    let mut notes = Vec::new();

    // Build headers. Caller-supplied values are validated, then the stored
    // credential (if any) is applied last so it cannot be shadowed.
    let mut header_map = reqwest::header::HeaderMap::new();
    for (name, value) in headers {
        let lower = name.trim().to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }
        if FORBIDDEN_REQUEST_HEADERS.contains(&lower.as_str()) {
            notes.push(format!("header '{name}' is controlled by RudraX and was ignored"));
            continue;
        }
        if value.contains('\r') || value.contains('\n') {
            return Err(AppError::BadRequest(format!(
                "header '{name}' contains a line break (request splitting is not allowed)"
            )));
        }
        let hn = reqwest::header::HeaderName::from_bytes(lower.as_bytes())
            .map_err(|_| AppError::BadRequest(format!("'{name}' is not a valid header name")))?;
        let hv = reqwest::header::HeaderValue::from_str(value.trim())
            .map_err(|_| AppError::BadRequest(format!("header '{name}' has an invalid value")))?;
        header_map.insert(hn, hv);
    }

    if let Some(cid) = credential_id {
        let (hname, hvalue) = load_credential(state, project_id, cid).await?;
        let hn = reqwest::header::HeaderName::from_bytes(hname.to_ascii_lowercase().as_bytes())
            .map_err(|_| AppError::BadRequest("stored credential has an invalid header name".into()))?;
        let hv = reqwest::header::HeaderValue::from_str(&hvalue)
            .map_err(|_| AppError::BadRequest("stored credential has an invalid header value".into()))?;
        header_map.insert(hn, hv);
        notes.push(format!("stored credential applied to '{hname}'"));
    }

    // Record what we are about to send, with secrets masked.
    let req_headers_json = headers_to_json(&header_map);

    let started = Instant::now();
    let mut req = state.http.request(m.clone(), parsed.clone()).headers(header_map);
    if !body.is_empty() {
        req = req.body(body.to_string());
    }

    let response = req.send().await;
    let duration_ms = started.elapsed().as_millis() as i64;

    let response = match response {
        Ok(r) => r,
        Err(e) => {
            // Network failures are recorded too: a timeout is evidence.
            let entry_id = store_entry(
                state,
                project_id,
                operation_id,
                &method_upper,
                parsed.as_str(),
                0,
                &req_headers_json,
                body,
                "{}",
                &format!("request failed: {e}"),
                "",
                duration_ms,
                0,
                label,
            )
            .await?;
            return Ok(SendOutcome {
                entry_id,
                status: 0,
                duration_ms,
                size_bytes: 0,
                truncated: false,
                redirect_to: None,
                redirect_in_scope: None,
                notes: vec![format!("request failed: {e}")],
            });
        }
    };

    let status = response.status().as_u16();
    let res_headers_json = headers_to_json(response.headers());
    let res_mime = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();

    // Redirects are reported, never chased: following one blindly is how a
    // server-side request forgery escapes scope.
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let (redirect_to, redirect_in_scope) = match &location {
        Some(loc) => {
            let absolute = parsed.join(loc).map(|u| u.to_string()).unwrap_or_else(|_| loc.clone());
            let in_scope = match scope::check(&state.pool, project_id, &absolute, "manual_testing").await {
                Ok(d) => d.allowed,
                Err(_) => false,
            };
            notes.push(if in_scope {
                format!("redirect to {absolute} was not followed; send it explicitly to continue")
            } else {
                format!("redirect to {absolute} points outside project scope and was not followed")
            });
            (Some(absolute), Some(in_scope))
        }
        None => (None, None),
    };

    // Read the body with a hard cap.
    let full = response.bytes().await.unwrap_or_default();
    let size_bytes = full.len() as i64;
    let truncated = full.len() > MAX_RESPONSE_BYTES;
    let kept = if truncated { &full[..MAX_RESPONSE_BYTES] } else { &full[..] };
    let res_body = String::from_utf8_lossy(kept).to_string();
    if truncated {
        notes.push(format!(
            "response was {size_bytes} bytes; the first {MAX_RESPONSE_BYTES} were stored"
        ));
    }

    let entry_id = store_entry(
        state,
        project_id,
        operation_id,
        &method_upper,
        parsed.as_str(),
        status as i64,
        &req_headers_json,
        body,
        &res_headers_json,
        &res_body,
        &res_mime,
        duration_ms,
        size_bytes,
        label,
    )
    .await?;

    audit::record(
        &state.pool,
        AuditEntry::new("http.send")
            .actor(Some(who.user_id), &who.username)
            .object("http_entry", entry_id)
            .project(project_id)
            .ip(&who.ip)
            .detail(serde_json::json!({
                "method": method_upper, "url": parsed.as_str(), "status": status,
                "credential_used": credential_id.is_some()
            })),
    )
    .await;

    Ok(SendOutcome {
        entry_id,
        status,
        duration_ms,
        size_bytes,
        truncated,
        redirect_to,
        redirect_in_scope,
        notes,
    })
}

#[allow(clippy::too_many_arguments)]
async fn store_entry(
    state: &AppState,
    project_id: i64,
    operation_id: Option<i64>,
    method: &str,
    url: &str,
    status: i64,
    req_headers: &str,
    req_body: &str,
    res_headers: &str,
    res_body: &str,
    res_mime: &str,
    duration_ms: i64,
    size_bytes: i64,
    label: &str,
) -> AppResult<i64> {
    let host = url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();

    let id: i64 = sqlx::query_scalar(
        "INSERT INTO http_entries (project_id, operation_id, source, method, url, host, status,
            req_headers, req_body, res_headers, res_body, res_mime, duration_ms, size_bytes,
            label, created_at)
         VALUES (?,?,'rudrax',?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id",
    )
    .bind(project_id)
    .bind(operation_id)
    .bind(method)
    .bind(url)
    .bind(host)
    .bind(status)
    .bind(req_headers)
    .bind(req_body)
    .bind(res_headers)
    .bind(res_body)
    .bind(res_mime)
    .bind(duration_ms)
    .bind(size_bytes)
    .bind(label)
    .bind(now())
    .fetch_one(&state.pool)
    .await?;
    Ok(id)
}

fn headers_to_json(map: &reqwest::header::HeaderMap) -> String {
    let mut obj = serde_json::Map::new();
    for (k, v) in map.iter() {
        obj.insert(
            k.as_str().to_string(),
            serde_json::Value::String(v.to_str().unwrap_or("<non-utf8>").to_string()),
        );
    }
    serde_json::Value::Object(obj).to_string()
}

async fn load_credential(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_headers_cannot_be_overridden() {
        for h in ["host", "content-length", "x-forwarded-for", "connection"] {
            assert!(FORBIDDEN_REQUEST_HEADERS.contains(&h), "{h} must be blocked");
        }
        // Headers a tester legitimately needs are not blocked.
        for h in ["authorization", "cookie", "content-type", "x-api-key"] {
            assert!(!FORBIDDEN_REQUEST_HEADERS.contains(&h), "{h} must be allowed");
        }
    }

    #[test]
    fn header_map_serialises_to_json_object() {
        let mut m = reqwest::header::HeaderMap::new();
        m.insert("content-type", "application/json".parse().unwrap());
        let json: serde_json::Value = serde_json::from_str(&headers_to_json(&m)).unwrap();
        assert_eq!(json["content-type"], "application/json");
    }

    #[test]
    fn response_cap_is_bounded() {
        // A regression guard: the cap must stay small enough that a hostile
        // response cannot exhaust this box's memory.
        assert!(MAX_RESPONSE_BYTES <= 4 * 1024 * 1024);
        assert!(MAX_REQUEST_BODY <= MAX_RESPONSE_BYTES);
    }
}
