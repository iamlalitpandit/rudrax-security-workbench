//! Typed application errors mapped to HTTP responses.
//!
//! Error bodies are deliberately terse: internal details go to the structured
//! log, not to the client.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("unauthenticated")]
    Unauthenticated,
    #[error("mfa required")]
    MfaRequired,
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("not found")]
    NotFound,
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("scope violation: {0}")]
    ScopeViolation(String),
    #[error("rate limited")]
    RateLimited { retry_after_secs: u64 },
    #[error("payload too large")]
    TooLarge,
    #[error("resource busy: {0}")]
    Busy(String),
    #[error("database error")]
    Db(#[from] sqlx::Error),
    #[error("io error")]
    Io(#[from] std::io::Error),
    #[error("internal error: {0}")]
    Internal(String),
}

impl AppError {
    pub fn internal(e: impl std::fmt::Display) -> Self {
        AppError::Internal(e.to_string())
    }
    pub fn bad(e: impl std::fmt::Display) -> Self {
        AppError::BadRequest(e.to_string())
    }

    fn parts(&self) -> (StatusCode, &'static str, String) {
        use AppError::*;
        match self {
            Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated", "Authentication required.".into()),
            MfaRequired => (StatusCode::UNAUTHORIZED, "mfa_required", "Multi-factor authentication required.".into()),
            Forbidden(m) => (StatusCode::FORBIDDEN, "forbidden", m.clone()),
            NotFound => (StatusCode::NOT_FOUND, "not_found", "Resource not found.".into()),
            BadRequest(m) => (StatusCode::BAD_REQUEST, "bad_request", m.clone()),
            Conflict(m) => (StatusCode::CONFLICT, "conflict", m.clone()),
            ScopeViolation(m) => (StatusCode::FORBIDDEN, "scope_violation", m.clone()),
            RateLimited { .. } => (StatusCode::TOO_MANY_REQUESTS, "rate_limited", "Too many attempts. Try again later.".into()),
            TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "too_large", "Payload exceeds the configured limit.".into()),
            Busy(m) => (StatusCode::CONFLICT, "busy", m.clone()),
            Db(_) | Io(_) | Internal(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "Internal error. See server logs.".into(),
            ),
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, code, message) = self.parts();
        if status == StatusCode::INTERNAL_SERVER_ERROR {
            tracing::error!(error = %self, "request failed");
        } else {
            tracing::debug!(error = %self, "request rejected");
        }
        let mut res = (status, axum::Json(json!({ "error": code, "message": message }))).into_response();
        if let AppError::RateLimited { retry_after_secs } = self {
            if let Ok(v) = axum::http::HeaderValue::from_str(&retry_after_secs.to_string()) {
                res.headers_mut().insert(axum::http::header::RETRY_AFTER, v);
            }
        }
        res
    }
}

pub type AppResult<T> = Result<T, AppError>;
