//! HTTP router assembly and transport-level hardening.
//!
//! Route groups map onto the extractor that guards them:
//! * `/api/auth/login`, `/api/setup` — unauthenticated, rate limited.
//! * `/api/auth/mfa` — [`crate::auth::PartialAuth`] (password done, MFA pending).
//! * `GET /api/...` — [`crate::auth::Auth`] (password + MFA).
//! * mutating `/api/...` — [`crate::auth::CsrfAuth`] (adds the CSRF header check).
//!
//! Security headers are applied to every response, including error responses,
//! because an error page is still a page.

pub mod auth_routes;
pub mod finding_routes;
pub mod project_routes;
pub mod tool_routes;
pub mod ws_routes;

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, patch, post};
use axum::Router;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::compression::CompressionLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::trace::TraceLayer;

use crate::state::AppState;

/// Content Security Policy for the dashboard.
///
/// No `unsafe-eval`, no remote origins, no framing. `style-src` allows inline
/// styles because the dashboard ships a single inline stylesheet; scripts are
/// served as files and carry no inline handlers, so `script-src` stays strict.
const CSP: &str = "default-src 'none'; \
     script-src 'self'; \
     style-src 'self' 'unsafe-inline'; \
     img-src 'self' data:; \
     font-src 'self'; \
     connect-src 'self'; \
     frame-src 'self'; \
     form-action 'self'; \
     frame-ancestors 'none'; \
     base-uri 'none'; \
     object-src 'none'";

pub fn build(state: AppState) -> Router {
    let max_body = state.cfg.max_upload_bytes;

    let api = Router::new()
        // --- bootstrap and session ---
        .route("/setup/status", get(auth_routes::setup_status))
        .route("/setup", post(auth_routes::setup))
        .route("/auth/login", post(auth_routes::login))
        .route("/auth/mfa", post(auth_routes::mfa_verify))
        .route("/auth/mfa/recovery", post(auth_routes::mfa_recovery))
        .route("/auth/logout", post(auth_routes::logout))
        .route("/auth/me", get(auth_routes::me))
        .route("/auth/password", post(auth_routes::change_password))
        .route("/auth/mfa/enroll", post(auth_routes::mfa_enroll))
        .route("/auth/mfa/confirm", post(auth_routes::mfa_confirm))
        .route("/auth/sessions", get(auth_routes::list_sessions))
        .route("/auth/sessions/{id}", delete(auth_routes::revoke_session))
        // --- users (admin) ---
        .route("/users", get(auth_routes::list_users).post(auth_routes::create_user))
        .route("/users/{id}", patch(auth_routes::update_user).delete(auth_routes::delete_user))
        .route("/users/{id}/mfa", delete(auth_routes::admin_reset_mfa))
        // --- projects and engagement governance ---
        .route("/projects", get(project_routes::list).post(project_routes::create))
        .route("/projects/{id}", get(project_routes::detail).patch(project_routes::update))
        .route(
            "/projects/{id}/authorizations",
            get(project_routes::list_authorizations).post(project_routes::create_authorization),
        )
        .route(
            "/projects/{id}/scope",
            get(project_routes::list_scope).post(project_routes::add_scope_rule),
        )
        .route("/projects/{id}/scope/{rule_id}", delete(project_routes::delete_scope_rule))
        .route("/projects/{id}/scope/check", post(project_routes::check_scope))
        .route(
            "/projects/{id}/credentials",
            get(project_routes::list_credentials).post(project_routes::create_credential),
        )
        .route(
            "/projects/{id}/credentials/{cred_id}",
            delete(project_routes::delete_credential),
        )
        // --- API inventory ---
        .route(
            "/projects/{id}/collections",
            get(project_routes::list_collections).post(project_routes::import_collection),
        )
        .route(
            "/projects/{id}/collections/{collection_id}",
            get(project_routes::collection_detail).delete(project_routes::delete_collection),
        )
        .route(
            "/projects/{id}/operations",
            get(project_routes::list_operations),
        )
        // --- evidence and findings ---
        .route("/projects/{id}/send", post(finding_routes::send_request))
        .route("/projects/{id}/history", get(finding_routes::list_history))
        .route("/projects/{id}/history/{entry_id}", get(finding_routes::history_detail))
        .route(
            "/projects/{id}/findings",
            get(finding_routes::list_findings).post(finding_routes::create_finding),
        )
        .route(
            "/projects/{id}/findings/{finding_id}",
            get(finding_routes::finding_detail).patch(finding_routes::update_finding),
        )
        .route(
            "/projects/{id}/findings/{finding_id}/events",
            get(finding_routes::finding_events),
        )
        .route("/projects/{id}/findings/import", post(finding_routes::import_report))
        // --- reports ---
        .route("/projects/{id}/report", get(finding_routes::generate_report))
        // --- tools and runs ---
        .route("/tools", get(tool_routes::list_tools))
        .route("/tools/{tool}/health", get(tool_routes::tool_health))
        .route("/tools/profiles", get(tool_routes::list_profiles))
        .route("/projects/{id}/runs", get(tool_routes::list_runs).post(tool_routes::start_run))
        .route("/projects/{id}/runs/{run_id}", get(tool_routes::run_detail))
        .route("/projects/{id}/runs/{run_id}/cancel", post(tool_routes::cancel_run))
        .route("/projects/{id}/runs/{run_id}/log", get(tool_routes::run_log))
        // --- audit and system ---
        .route("/audit", get(auth_routes::list_audit))
        .route("/system/status", get(tool_routes::system_status))
        .with_state(state.clone());

    Router::new()
        .nest("/api", api)
        .route("/api/events", get(ws_routes::events).with_state(state.clone()))
        .route("/healthz", get(healthz))
        .fallback(not_found)
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(CSP),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderValue::from_static("permissions-policy").into_header_name(),
            HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        // Strip credentials from trace output.
        .layer(tower_http::sensitive_headers::SetSensitiveHeadersLayer::new([
            header::AUTHORIZATION,
            header::COOKIE,
            header::SET_COOKIE,
        ]))
        .layer(CompressionLayer::new())
        .layer(RequestBodyLimitLayer::new(max_body))
        .layer(CatchPanicLayer::new())
        .layer(TraceLayer::new_for_http())
}

/// Helper so the permissions-policy header name can be written inline.
trait IntoHeaderName {
    fn into_header_name(self) -> header::HeaderName;
}
impl IntoHeaderName for HeaderValue {
    fn into_header_name(self) -> header::HeaderName {
        header::HeaderName::from_bytes(self.as_bytes()).expect("static header name")
    }
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn not_found() -> impl IntoResponse {
    crate::error::AppError::NotFound
}
