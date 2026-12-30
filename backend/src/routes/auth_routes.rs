//! Authentication, user administration and audit endpoints.

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::Json;
use axum_extra::extract::cookie::CookieJar;
use serde_json::json;

use crate::audit::{self, AuditEntry};
use crate::auth::{self, Auth, ClientIp, CsrfAuth, PartialAuth};
use crate::crypto::{hash_password, verify_password};
use crate::db::{now, parse_ts};
use crate::error::{AppError, AppResult};
use crate::mfa;
use crate::models::*;
use crate::state::AppState;

/// Minimum password length. Long passphrases beat complexity rules, so length
/// is the only hard requirement and the UI says so.
const MIN_PASSWORD_LEN: usize = 12;

fn check_password_strength(pw: &str) -> AppResult<()> {
    if pw.chars().count() < MIN_PASSWORD_LEN {
        return Err(AppError::BadRequest(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    if pw.chars().count() > 512 {
        return Err(AppError::BadRequest("password is too long".into()));
    }
    const WORST: &[&str] = &[
        "password1234",
        "administrator",
        "changeme1234",
        "rudraxrudrax",
        "qwertyuiop12",
    ];
    let lower = pw.to_ascii_lowercase();
    if WORST.iter().any(|w| lower.contains(w)) {
        return Err(AppError::BadRequest(
            "that password is too predictable; choose a passphrase".into(),
        ));
    }
    Ok(())
}

fn validate_username(name: &str) -> AppResult<String> {
    let n = name.trim().to_ascii_lowercase();
    if n.len() < 3 || n.len() > 32 {
        return Err(AppError::BadRequest(
            "username must be between 3 and 32 characters".into(),
        ));
    }
    if !n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) {
        return Err(AppError::BadRequest(
            "username may contain letters, digits, dot, dash and underscore only".into(),
        ));
    }
    Ok(n)
}

// ------------------------------------------------------------- bootstrap --

/// Whether first-run setup is still pending. Safe to call unauthenticated: it
/// reveals only whether an account exists, which the login page shows anyway.
pub async fn setup_status(State(state): State<AppState>) -> AppResult<impl IntoResponse> {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&state.pool)
        .await?;
    Ok(Json(json!({
        "setup_required": count == 0,
        "users": count,
    })))
}

/// Create the first administrator.
///
/// Guarded three ways: it only works while the users table is empty, it demands
/// the one-time token written to `RUDRAX_SECRETS_DIR/setup.token` at startup
/// (so filesystem access to the host is required), and the token is consumed on
/// success.
pub async fn setup(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(req): Json<SetupRequest>,
) -> AppResult<impl IntoResponse> {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&state.pool)
        .await?;
    if count > 0 {
        return Err(AppError::Conflict(
            "setup has already been completed".into(),
        ));
    }

    let token_path = state.cfg.setup_token_path();
    let expected = tokio::fs::read_to_string(&token_path)
        .await
        .map_err(|_| AppError::Internal("setup token file is missing".into()))?;
    if !crate::crypto::ct_eq(req.setup_token.trim(), expected.trim()) {
        audit::record(
            &state.pool,
            AuditEntry::new("setup.denied").ip(&ip).denied().detail(json!({
                "reason": "bad setup token"
            })),
        )
        .await;
        return Err(AppError::Forbidden("setup token does not match".into()));
    }

    let username = validate_username(&req.username)?;
    check_password_strength(&req.password)?;
    let hash = hash_password(&req.password)?;

    let id: i64 = sqlx::query_scalar(
        "INSERT INTO users (username, display_name, email, password_hash, role, status,
            created_at, updated_at)
         VALUES (?,?,?,?,'admin','active',?,?) RETURNING id",
    )
    .bind(&username)
    .bind(req.display_name.unwrap_or_else(|| username.clone()))
    .bind(req.email.unwrap_or_default())
    .bind(&hash)
    .bind(now())
    .bind(now())
    .fetch_one(&state.pool)
    .await?;

    // Consume the token so the endpoint cannot be replayed.
    let _ = tokio::fs::remove_file(&token_path).await;

    audit::record(
        &state.pool,
        AuditEntry::new("setup.completed")
            .actor(Some(id), &username)
            .object("user", id)
            .ip(&ip),
    )
    .await;

    Ok(Json(json!({
        "ok": true,
        "user_id": id,
        "next": "Sign in, then enrol multi-factor authentication before adding projects."
    })))
}

// ----------------------------------------------------------------- login --

pub async fn login(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    jar: CookieJar,
    Json(req): Json<LoginRequest>,
) -> AppResult<impl IntoResponse> {
    let username = req.username.trim().to_ascii_lowercase();

    // Throttle on username *and* IP before touching the password hash.
    let failures = auth::recent_failures(
        &state.pool,
        &username,
        &ip,
        state.cfg.login_window_minutes,
    )
    .await;
    if failures >= state.cfg.login_max_attempts {
        audit::record(
            &state.pool,
            AuditEntry::new("auth.login.throttled")
                .ip(&ip)
                .denied()
                .detail(json!({ "username": username, "recent_failures": failures })),
        )
        .await;
        return Err(AppError::RateLimited {
            retry_after_secs: (state.cfg.login_lock_minutes * 60) as u64,
        });
    }

    let user: Option<UserRow> = sqlx::query_as(
        "SELECT id, username, display_name, email, password_hash, role, status, totp_secret_enc,
                totp_enabled, failed_attempts, locked_until, must_change_pw
         FROM users WHERE username = ?",
    )
    .bind(&username)
    .fetch_optional(&state.pool)
    .await?;

    // Always spend comparable time so a missing account is not distinguishable
    // from a wrong password by timing.
    let (ok, user) = match user {
        Some(u) => {
            let ok = verify_password(&req.password, &u.password_hash);
            (ok, Some(u))
        }
        None => {
            let _ = verify_password(
                &req.password,
                "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$Q2hlY2tEdW1teUhhc2hWYWx1ZQ",
            );
            (false, None)
        }
    };

    let Some(user) = user.filter(|_| ok) else {
        auth::record_attempt(&state.pool, &username, &ip, false).await;
        audit::record(
            &state.pool,
            AuditEntry::new("auth.login.failed")
                .ip(&ip)
                .denied()
                .detail(json!({ "username": username })),
        )
        .await;
        return Err(AppError::Unauthenticated);
    };

    if user.status != "active" {
        auth::record_attempt(&state.pool, &username, &ip, false).await;
        return Err(AppError::Forbidden("this account is disabled".into()));
    }
    if let Some(until) = user.locked_until.as_deref().and_then(parse_ts) {
        if until > chrono::Utc::now() {
            return Err(AppError::RateLimited {
                retry_after_secs: (until - chrono::Utc::now()).num_seconds().max(1) as u64,
            });
        }
    }

    auth::record_attempt(&state.pool, &username, &ip, true).await;

    // MFA-enrolled users get a session that cannot reach anything until the
    // second factor is presented.
    let mfa_required = user.totp_enabled != 0;
    let session = auth::create_session(
        &state.pool,
        user.id,
        !mfa_required,
        state.cfg.session_idle_minutes,
        state.cfg.session_absolute_hours,
        &ip,
        "",
    )
    .await?;

    sqlx::query("UPDATE users SET last_login_at = ?, failed_attempts = 0 WHERE id = ?")
        .bind(now())
        .bind(user.id)
        .execute(&state.pool)
        .await?;

    audit::record(
        &state.pool,
        AuditEntry::new("auth.login")
            .actor(Some(user.id), &user.username)
            .object("session", &session.session_id)
            .ip(&ip)
            .detail(json!({ "mfa_required": mfa_required })),
    )
    .await;

    let jar = jar.add(auth::build_cookie(
        session.cookie_value,
        state.cfg.secure_cookies,
        state.cfg.session_absolute_hours,
    ));

    Ok((
        jar,
        Json(json!({
            "ok": true,
            "mfa_required": mfa_required,
            "must_change_password": user.must_change_pw != 0,
            "csrf_token": if mfa_required { String::new() } else { session.csrf_secret },
            "user": { "id": user.id, "username": user.username, "role": user.role },
        })),
    ))
}

pub async fn mfa_verify(
    State(state): State<AppState>,
    PartialAuth(id): PartialAuth,
    Json(req): Json<MfaRequest>,
) -> AppResult<impl IntoResponse> {
    if id.mfa_satisfied {
        return Ok(Json(json!({ "ok": true, "csrf_token": id.csrf_secret })));
    }

    let failures = auth::recent_failures(&state.pool, &id.username, &id.ip, 15).await;
    if failures >= state.cfg.login_max_attempts {
        return Err(AppError::RateLimited { retry_after_secs: 900 });
    }

    let ok = mfa::verify_code(
        &state.pool,
        &state.sealer,
        id.user_id,
        &id.username,
        &req.code,
    )
    .await?;

    if !ok {
        auth::record_attempt(&state.pool, &id.username, &id.ip, false).await;
        audit::record(
            &state.pool,
            AuditEntry::new("auth.mfa.failed")
                .actor(Some(id.user_id), &id.username)
                .ip(&id.ip)
                .denied(),
        )
        .await;
        return Err(AppError::Unauthenticated);
    }

    auth::mark_mfa_satisfied(&state.pool, &id.session_id).await?;
    audit::record(
        &state.pool,
        AuditEntry::new("auth.mfa")
            .actor(Some(id.user_id), &id.username)
            .object("session", &id.session_id)
            .ip(&id.ip),
    )
    .await;

    Ok(Json(json!({ "ok": true, "csrf_token": id.csrf_secret })))
}

/// Consume a recovery code when the authenticator is unavailable.
pub async fn mfa_recovery(
    State(state): State<AppState>,
    PartialAuth(id): PartialAuth,
    Json(req): Json<MfaRequest>,
) -> AppResult<impl IntoResponse> {
    let ok = mfa::consume_recovery_code(&state.pool, &state.sealer, id.user_id, &req.code).await?;
    if !ok {
        auth::record_attempt(&state.pool, &id.username, &id.ip, false).await;
        audit::record(
            &state.pool,
            AuditEntry::new("auth.recovery.failed")
                .actor(Some(id.user_id), &id.username)
                .ip(&id.ip)
                .denied(),
        )
        .await;
        return Err(AppError::Unauthenticated);
    }

    auth::mark_mfa_satisfied(&state.pool, &id.session_id).await?;
    let remaining = mfa::remaining_recovery_codes(&state.pool, &state.sealer, id.user_id).await?;

    audit::record(
        &state.pool,
        AuditEntry::new("auth.recovery.used")
            .actor(Some(id.user_id), &id.username)
            .ip(&id.ip)
            .detail(json!({ "remaining_codes": remaining })),
    )
    .await;

    Ok(Json(json!({
        "ok": true,
        "csrf_token": id.csrf_secret,
        "remaining_recovery_codes": remaining,
        "notice": if remaining <= 2 {
            "Few recovery codes remain. Re-enrol MFA to generate a new set."
        } else { "" }
    })))
}

pub async fn logout(
    State(state): State<AppState>,
    PartialAuth(id): PartialAuth,
    jar: CookieJar,
) -> AppResult<impl IntoResponse> {
    auth::revoke_session(&state.pool, &id.session_id).await?;
    state.bus.publish(crate::events::Event::SessionRevoked {
        session_id: id.session_id.clone(),
    });
    audit::record(
        &state.pool,
        AuditEntry::new("auth.logout")
            .actor(Some(id.user_id), &id.username)
            .object("session", &id.session_id)
            .ip(&id.ip),
    )
    .await;
    let jar = jar.add(auth::clear_cookie(state.cfg.secure_cookies));
    Ok((jar, Json(json!({ "ok": true }))))
}

pub async fn me(
    State(state): State<AppState>,
    Auth(id): Auth,
) -> AppResult<impl IntoResponse> {
    let row: Option<(String, String, String, i64, i64, Option<String>, String)> = sqlx::query_as(
        "SELECT display_name, email, role, totp_enabled, must_change_pw, last_login_at, created_at
         FROM users WHERE id = ?",
    )
    .bind(id.user_id)
    .fetch_optional(&state.pool)
    .await?;
    let (display_name, email, role, totp, must_change, last_login, created) =
        row.ok_or(AppError::NotFound)?;

    let recovery_left = if totp != 0 {
        mfa::remaining_recovery_codes(&state.pool, &state.sealer, id.user_id)
            .await
            .unwrap_or(0)
    } else {
        0
    };

    Ok(Json(json!({
        "id": id.user_id,
        "username": id.username,
        "display_name": display_name,
        "email": email,
        "role": role,
        "totp_enabled": totp != 0,
        "must_change_password": must_change != 0,
        "last_login_at": last_login,
        "created_at": created,
        "remaining_recovery_codes": recovery_left,
        "csrf_token": id.csrf_secret,
        "session_id": id.session_id,
    })))
}

pub async fn change_password(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Json(req): Json<ChangePasswordRequest>,
) -> AppResult<impl IntoResponse> {
    let current: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = ?")
        .bind(id.user_id)
        .fetch_one(&state.pool)
        .await?;

    if !verify_password(&req.current_password, &current) {
        audit::record(
            &state.pool,
            AuditEntry::new("auth.password.failed")
                .actor(Some(id.user_id), &id.username)
                .ip(&id.ip)
                .denied(),
        )
        .await;
        return Err(AppError::Unauthenticated);
    }
    check_password_strength(&req.new_password)?;
    if verify_password(&req.new_password, &current) {
        return Err(AppError::BadRequest(
            "the new password must differ from the current one".into(),
        ));
    }

    let hash = hash_password(&req.new_password)?;
    sqlx::query("UPDATE users SET password_hash = ?, must_change_pw = 0, updated_at = ? WHERE id = ?")
        .bind(hash)
        .bind(now())
        .bind(id.user_id)
        .execute(&state.pool)
        .await?;

    // Every other session for this user is dropped: a password change must
    // invalidate anything an attacker already holds.
    let revoked = sqlx::query(
        "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL",
    )
    .bind(now())
    .bind(id.user_id)
    .bind(&id.session_id)
    .execute(&state.pool)
    .await?
    .rows_affected();

    audit::record(
        &state.pool,
        AuditEntry::new("auth.password.changed")
            .actor(Some(id.user_id), &id.username)
            .ip(&id.ip)
            .detail(json!({ "other_sessions_revoked": revoked })),
    )
    .await;

    Ok(Json(json!({ "ok": true, "other_sessions_revoked": revoked })))
}

// ------------------------------------------------------------------- MFA --

pub async fn mfa_enroll(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
) -> AppResult<impl IntoResponse> {
    let enrollment = mfa::new_enrollment(&id.username)?;
    mfa::stage_secret(&state.pool, &state.sealer, id.user_id, &enrollment.secret_b32).await?;

    audit::record(
        &state.pool,
        AuditEntry::new("auth.mfa.enroll_started")
            .actor(Some(id.user_id), &id.username)
            .ip(&id.ip),
    )
    .await;

    Ok(Json(json!({
        "otpauth_url": enrollment.otpauth_url,
        "qr_png_base64": enrollment.qr_png_base64,
        "secret": enrollment.secret_b32,
        "notice": "Scan the QR code, then confirm with a generated code. The secret is shown only during enrolment."
    })))
}

pub async fn mfa_confirm(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Json(req): Json<MfaRequest>,
) -> AppResult<impl IntoResponse> {
    let codes = mfa::confirm(&state.pool, &state.sealer, id.user_id, &id.username, &req.code).await?;
    auth::mark_mfa_satisfied(&state.pool, &id.session_id).await?;

    audit::record(
        &state.pool,
        AuditEntry::new("auth.mfa.enabled")
            .actor(Some(id.user_id), &id.username)
            .ip(&id.ip),
    )
    .await;

    Ok(Json(json!({
        "ok": true,
        "recovery_codes": codes,
        "notice": "Store these recovery codes now. Each works once and they are not shown again."
    })))
}

pub async fn admin_reset_mfa(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path(user_id): Path<i64>,
) -> AppResult<impl IntoResponse> {
    id.require_admin()?;
    mfa::disable(&state.pool, user_id).await?;
    let revoked = auth::revoke_all_for_user(&state.pool, user_id).await?;

    audit::record(
        &state.pool,
        AuditEntry::new("user.mfa_reset")
            .actor(Some(id.user_id), &id.username)
            .object("user", user_id)
            .ip(&id.ip)
            .detail(json!({ "sessions_revoked": revoked })),
    )
    .await;

    Ok(Json(json!({
        "ok": true,
        "sessions_revoked": revoked,
        "notice": "MFA was cleared for this user. They must enrol again at next sign-in."
    })))
}

// ---------------------------------------------------------------- sessions --

pub async fn list_sessions(
    State(state): State<AppState>,
    Auth(id): Auth,
) -> AppResult<impl IntoResponse> {
    let rows: Vec<(String, String, String, String, String, Option<String>, i64)> = sqlx::query_as(
        "SELECT id, created_at, last_seen_at, absolute_expires_at, ip, revoked_at, mfa_satisfied
         FROM sessions WHERE user_id = ? ORDER BY last_seen_at DESC LIMIT 50",
    )
    .bind(id.user_id)
    .fetch_all(&state.pool)
    .await?;

    let sessions: Vec<_> = rows
        .into_iter()
        .map(|(sid, created, seen, expires, ip, revoked, mfa_ok)| {
            json!({
                "id": sid,
                "created_at": created,
                "last_seen_at": seen,
                "expires_at": expires,
                "ip": ip,
                "active": revoked.is_none(),
                "mfa_satisfied": mfa_ok != 0,
                "current": sid == id.session_id,
            })
        })
        .collect();

    Ok(Json(json!({ "sessions": sessions })))
}

pub async fn revoke_session(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path(session_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    // A user may revoke only their own sessions; an admin may revoke any.
    let owner: Option<i64> = sqlx::query_scalar("SELECT user_id FROM sessions WHERE id = ?")
        .bind(&session_id)
        .fetch_optional(&state.pool)
        .await?;
    let owner = owner.ok_or(AppError::NotFound)?;
    if owner != id.user_id && !id.role.is_admin() {
        return Err(AppError::Forbidden(
            "you can only revoke your own sessions".into(),
        ));
    }

    auth::revoke_session(&state.pool, &session_id).await?;
    state.bus.publish(crate::events::Event::SessionRevoked {
        session_id: session_id.clone(),
    });

    audit::record(
        &state.pool,
        AuditEntry::new("session.revoked")
            .actor(Some(id.user_id), &id.username)
            .object("session", &session_id)
            .ip(&id.ip),
    )
    .await;

    Ok(Json(json!({ "ok": true })))
}

// ------------------------------------------------------------------ users --

pub async fn list_users(
    State(state): State<AppState>,
    Auth(id): Auth,
) -> AppResult<impl IntoResponse> {
    id.require_admin()?;
    let rows: Vec<(i64, String, String, String, String, String, i64, i64, Option<String>, String)> =
        sqlx::query_as(
            "SELECT id, username, display_name, email, role, status, totp_enabled, must_change_pw,
                    last_login_at, created_at
             FROM users ORDER BY id",
        )
        .fetch_all(&state.pool)
        .await?;

    let users: Vec<UserPublic> = rows
        .into_iter()
        .map(|(id, username, display_name, email, role, status, totp, must, last, created)| {
            UserPublic {
                id,
                username,
                display_name,
                email,
                role,
                status,
                totp_enabled: totp != 0,
                must_change_pw: must != 0,
                last_login_at: last,
                created_at: created,
            }
        })
        .collect();

    Ok(Json(json!({ "users": users })))
}

#[derive(serde::Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default = "default_role")]
    pub role: String,
}
fn default_role() -> String {
    "viewer".into()
}

pub async fn create_user(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Json(req): Json<CreateUserRequest>,
) -> AppResult<impl IntoResponse> {
    id.require_admin()?;
    let username = validate_username(&req.username)?;
    check_password_strength(&req.password)?;

    let role = Role::parse(&req.role);
    let hash = hash_password(&req.password)?;

    let existing: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
        .bind(&username)
        .fetch_optional(&state.pool)
        .await?;
    if existing.is_some() {
        return Err(AppError::Conflict("that username is taken".into()));
    }

    let new_id: i64 = sqlx::query_scalar(
        "INSERT INTO users (username, display_name, email, password_hash, role, status,
            must_change_pw, created_at, updated_at)
         VALUES (?,?,?,?,?,'active',1,?,?) RETURNING id",
    )
    .bind(&username)
    .bind(if req.display_name.trim().is_empty() {
        username.clone()
    } else {
        req.display_name.trim().to_string()
    })
    .bind(req.email.trim())
    .bind(hash)
    .bind(role.as_str())
    .bind(now())
    .bind(now())
    .fetch_one(&state.pool)
    .await?;

    audit::record(
        &state.pool,
        AuditEntry::new("user.created")
            .actor(Some(id.user_id), &id.username)
            .object("user", new_id)
            .ip(&id.ip)
            .detail(json!({ "username": username, "role": role.as_str() })),
    )
    .await;

    Ok(Json(json!({
        "ok": true,
        "user_id": new_id,
        "notice": "The user must change this password at first sign-in and enrol MFA."
    })))
}

#[derive(serde::Deserialize)]
pub struct UpdateUserRequest {
    pub role: Option<String>,
    pub status: Option<String>,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub reset_password: Option<String>,
}

pub async fn update_user(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path(user_id): Path<i64>,
    Json(req): Json<UpdateUserRequest>,
) -> AppResult<impl IntoResponse> {
    id.require_admin()?;

    let target_role: Option<String> = sqlx::query_scalar("SELECT role FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_optional(&state.pool)
        .await?;
    let target_role = target_role.ok_or(AppError::NotFound)?;

    // The last administrator cannot be demoted or disabled: that would lock
    // everyone out of user management permanently.
    let demoting = req.role.as_deref().map(|r| r != "admin").unwrap_or(false);
    let disabling = req.status.as_deref() == Some("disabled");
    if target_role == "admin" && (demoting || disabling) {
        let admins: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active'")
                .fetch_one(&state.pool)
                .await?;
        if admins <= 1 {
            return Err(AppError::Conflict(
                "this is the last active administrator; promote another admin first".into(),
            ));
        }
    }

    if let Some(role) = &req.role {
        let r = Role::parse(role);
        sqlx::query("UPDATE users SET role = ?, updated_at = ? WHERE id = ?")
            .bind(r.as_str())
            .bind(now())
            .bind(user_id)
            .execute(&state.pool)
            .await?;
    }
    if let Some(status) = &req.status {
        let s = if status == "disabled" { "disabled" } else { "active" };
        sqlx::query("UPDATE users SET status = ?, updated_at = ? WHERE id = ?")
            .bind(s)
            .bind(now())
            .bind(user_id)
            .execute(&state.pool)
            .await?;
        if s == "disabled" {
            auth::revoke_all_for_user(&state.pool, user_id).await?;
        }
    }
    if let Some(name) = &req.display_name {
        sqlx::query("UPDATE users SET display_name = ?, updated_at = ? WHERE id = ?")
            .bind(name.trim())
            .bind(now())
            .bind(user_id)
            .execute(&state.pool)
            .await?;
    }
    if let Some(email) = &req.email {
        sqlx::query("UPDATE users SET email = ?, updated_at = ? WHERE id = ?")
            .bind(email.trim())
            .bind(now())
            .bind(user_id)
            .execute(&state.pool)
            .await?;
    }
    if let Some(new_pw) = &req.reset_password {
        check_password_strength(new_pw)?;
        let hash = hash_password(new_pw)?;
        sqlx::query(
            "UPDATE users SET password_hash = ?, must_change_pw = 1, updated_at = ? WHERE id = ?",
        )
        .bind(hash)
        .bind(now())
        .bind(user_id)
        .execute(&state.pool)
        .await?;
        auth::revoke_all_for_user(&state.pool, user_id).await?;
    }

    audit::record(
        &state.pool,
        AuditEntry::new("user.updated")
            .actor(Some(id.user_id), &id.username)
            .object("user", user_id)
            .ip(&id.ip)
            .detail(json!({
                "role": req.role, "status": req.status,
                "password_reset": req.reset_password.is_some()
            })),
    )
    .await;

    Ok(Json(json!({ "ok": true })))
}

pub async fn delete_user(
    State(state): State<AppState>,
    CsrfAuth(id): CsrfAuth,
    Path(user_id): Path<i64>,
) -> AppResult<impl IntoResponse> {
    id.require_admin()?;
    if user_id == id.user_id {
        return Err(AppError::BadRequest(
            "you cannot delete the account you are signed in with".into(),
        ));
    }

    let admins: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active'")
            .fetch_one(&state.pool)
            .await?;
    let target_is_admin: Option<String> = sqlx::query_scalar("SELECT role FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_optional(&state.pool)
        .await?;
    if target_is_admin.as_deref() == Some("admin") && admins <= 1 {
        return Err(AppError::Conflict(
            "this is the last active administrator".into(),
        ));
    }

    // Projects reference their owner, so a user who owns work is disabled
    // rather than deleted. Losing the ownership trail would damage the audit
    // record of who authorised what.
    let owned: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE owner_id = ?")
        .bind(user_id)
        .fetch_one(&state.pool)
        .await?;
    if owned > 0 {
        sqlx::query("UPDATE users SET status = 'disabled', updated_at = ? WHERE id = ?")
            .bind(now())
            .bind(user_id)
            .execute(&state.pool)
            .await?;
        auth::revoke_all_for_user(&state.pool, user_id).await?;
        audit::record(
            &state.pool,
            AuditEntry::new("user.disabled")
                .actor(Some(id.user_id), &id.username)
                .object("user", user_id)
                .ip(&id.ip)
                .detail(json!({ "reason": "owns projects", "projects": owned })),
        )
        .await;
        return Ok(Json(json!({
            "ok": true,
            "deleted": false,
            "notice": format!(
                "This user owns {owned} project(s), so the account was disabled instead of deleted. \
                 Deleting it would remove the record of who authorised that work."
            )
        })));
    }

    sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(user_id)
        .execute(&state.pool)
        .await?;

    audit::record(
        &state.pool,
        AuditEntry::new("user.deleted")
            .actor(Some(id.user_id), &id.username)
            .object("user", user_id)
            .ip(&id.ip),
    )
    .await;

    Ok(Json(json!({ "ok": true, "deleted": true })))
}

// ------------------------------------------------------------------ audit --

pub async fn list_audit(
    State(state): State<AppState>,
    Auth(id): Auth,
    Query(q): Query<PaginationQuery>,
) -> AppResult<impl IntoResponse> {
    id.require_admin()?;

    let search = q.q.clone().unwrap_or_default();
    let like = format!("%{}%", search.replace('%', "\\%").replace('_', "\\_"));

    let rows: Vec<(i64, String, Option<i64>, String, String, String, String, Option<i64>, String, String, String)> =
        sqlx::query_as(
            "SELECT id, at, actor_id, actor_name, action, object_type, object_id, project_id, ip, result, detail
             FROM audit_log
             WHERE (?1 = '' OR action LIKE ?2 ESCAPE '\\' OR actor_name LIKE ?2 ESCAPE '\\'
                    OR object_type LIKE ?2 ESCAPE '\\')
             ORDER BY id DESC LIMIT ?3 OFFSET ?4",
        )
        .bind(&search)
        .bind(&like)
        .bind(q.limit())
        .bind(q.offset())
        .fetch_all(&state.pool)
        .await?;

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log")
        .fetch_one(&state.pool)
        .await?;

    let entries: Vec<_> = rows
        .into_iter()
        .map(|(id, at, actor_id, actor, action, otype, oid, pid, ip, result, detail)| {
            json!({
                "id": id, "at": at, "actor_id": actor_id, "actor": actor,
                "action": action, "object_type": otype, "object_id": oid,
                "project_id": pid, "ip": ip, "result": result,
                "detail": serde_json::from_str::<serde_json::Value>(&detail)
                    .unwrap_or(serde_json::Value::Null),
            })
        })
        .collect();

    Ok(Json(json!({ "entries": entries, "total": total })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_policy_requires_length_not_symbol_soup() {
        assert!(check_password_strength("correct horse battery staple").is_ok());
        assert!(check_password_strength("short").is_err());
        assert!(check_password_strength(&"x".repeat(600)).is_err());
        assert!(check_password_strength("password1234").is_err());
    }

    #[test]
    fn usernames_are_restricted() {
        assert_eq!(validate_username("  Admin ").unwrap(), "admin");
        assert!(validate_username("ab").is_err());
        assert!(validate_username("has space").is_err());
        assert!(validate_username("robert');DROP TABLE users;--").is_err());
        assert!(validate_username("ops.lead-1_x").is_ok());
    }
}
