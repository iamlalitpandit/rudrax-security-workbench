//! Authentication and authorization module.
//!
//! Design notes:
//! * The session cookie carries `<session id>.<secret>`. Only `sha256(secret)`
//!   is stored, so a database read does not yield usable cookies.
//! * A session is only `mfa_satisfied` after the TOTP step; every protected
//!   route requires that flag, so a stolen password alone reaches nothing but
//!   the MFA endpoint.
//! * CSRF uses the double-submit pattern bound to the session row: the
//!   `X-RudraX-CSRF` header must equal the session's `csrf_secret`, which is
//!   served only to an authenticated caller over the JSON API.
//! * Idle and absolute expiry are both enforced on every request, and a
//!   revoked session is rejected immediately (WebSockets re-check too).

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum_extra::extract::cookie::{Cookie, SameSite};
use chrono::{Duration, Utc};

use crate::crypto::{ct_eq, random_token, sha256_hex};
use crate::db::{now, parse_ts, ts, Pool};
use crate::error::{AppError, AppResult};
use crate::models::Role;
use crate::state::AppState;

pub const SESSION_COOKIE: &str = "rudrax_session";
pub const CSRF_HEADER: &str = "x-rudrax-csrf";

/// The authenticated principal attached to a request.
#[derive(Clone, Debug)]
pub struct Identity {
    pub user_id: i64,
    pub username: String,
    pub role: Role,
    pub session_id: String,
    pub csrf_secret: String,
    pub mfa_satisfied: bool,
    pub ip: String,
}

impl Identity {
    pub fn require_operator(&self) -> AppResult<()> {
        if self.role.can_operate() {
            Ok(())
        } else {
            Err(AppError::Forbidden(
                "this action requires the operator or admin role".into(),
            ))
        }
    }
    pub fn require_admin(&self) -> AppResult<()> {
        if self.role.is_admin() {
            Ok(())
        } else {
            Err(AppError::Forbidden("this action requires the admin role".into()))
        }
    }
}

// ------------------------------------------------------------- session i/o --

pub struct NewSession {
    pub cookie_value: String,
    pub session_id: String,
    pub csrf_secret: String,
}

pub async fn create_session(
    pool: &Pool,
    user_id: i64,
    mfa_satisfied: bool,
    idle_minutes: i64,
    absolute_hours: i64,
    ip: &str,
    user_agent: &str,
) -> AppResult<NewSession> {
    let session_id = random_token(18);
    let secret = random_token(32);
    let csrf_secret = random_token(24);
    let now_dt = Utc::now();

    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, csrf_secret, mfa_satisfied,
            created_at, last_seen_at, idle_expires_at, absolute_expires_at, ip, user_agent)
         VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(&session_id)
    .bind(user_id)
    .bind(sha256_hex(&secret))
    .bind(&csrf_secret)
    .bind(i64::from(mfa_satisfied))
    .bind(ts(now_dt))
    .bind(ts(now_dt))
    .bind(ts(now_dt + Duration::minutes(idle_minutes)))
    .bind(ts(now_dt + Duration::hours(absolute_hours)))
    .bind(ip)
    .bind(truncate(user_agent, 240))
    .execute(pool)
    .await?;

    Ok(NewSession {
        cookie_value: format!("{session_id}.{secret}"),
        session_id,
        csrf_secret,
    })
}

pub fn build_cookie(value: String, secure: bool, max_age_hours: i64) -> Cookie<'static> {
    let mut c = Cookie::new(SESSION_COOKIE, value);
    c.set_http_only(true);
    c.set_secure(secure);
    // Lax keeps the cookie on top-level navigation (report download links)
    // while blocking cross-site POSTs; CSRF tokens cover the rest.
    c.set_same_site(SameSite::Lax);
    c.set_path("/");
    c.set_max_age(time::Duration::hours(max_age_hours));
    c
}

pub fn clear_cookie(secure: bool) -> Cookie<'static> {
    let mut c = Cookie::new(SESSION_COOKIE, "");
    c.set_http_only(true);
    c.set_secure(secure);
    c.set_same_site(SameSite::Lax);
    c.set_path("/");
    c.set_max_age(time::Duration::seconds(0));
    c
}

pub async fn mark_mfa_satisfied(pool: &Pool, session_id: &str) -> AppResult<()> {
    sqlx::query("UPDATE sessions SET mfa_satisfied = 1, last_seen_at = ? WHERE id = ?")
        .bind(now())
        .bind(session_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn revoke_session(pool: &Pool, session_id: &str) -> AppResult<()> {
    sqlx::query("UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
        .bind(now())
        .bind(session_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn revoke_all_for_user(pool: &Pool, user_id: i64) -> AppResult<u64> {
    let r = sqlx::query("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
        .bind(now())
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(r.rows_affected())
}

/// Delete sessions that expired more than a day ago. Called by the janitor task.
pub async fn purge_expired(pool: &Pool) -> AppResult<u64> {
    let cutoff = ts(Utc::now() - Duration::days(1));
    let r = sqlx::query("DELETE FROM sessions WHERE absolute_expires_at < ?")
        .bind(cutoff)
        .execute(pool)
        .await?;
    Ok(r.rows_affected())
}

// ------------------------------------------------------------ resolution --

#[derive(sqlx::FromRow)]
struct SessionRow {
    user_id: i64,
    token_hash: String,
    csrf_secret: String,
    mfa_satisfied: i64,
    idle_expires_at: String,
    absolute_expires_at: String,
    revoked_at: Option<String>,
    username: String,
    role: String,
    status: String,
}

/// Resolve a raw cookie value into an identity, enforcing revocation and both
/// expiry clocks. Returns `Unauthenticated` for anything that does not hold up.
pub async fn resolve(state: &AppState, cookie_value: &str, ip: &str) -> AppResult<Identity> {
    let (session_id, secret) = cookie_value
        .split_once('.')
        .ok_or(AppError::Unauthenticated)?;
    if session_id.is_empty() || secret.is_empty() {
        return Err(AppError::Unauthenticated);
    }

    let row: Option<SessionRow> = sqlx::query_as(
        "SELECT s.user_id, s.token_hash, s.csrf_secret, s.mfa_satisfied, s.idle_expires_at,
                s.absolute_expires_at, s.revoked_at, u.username, u.role, u.status
         FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.id = ?",
    )
    .bind(session_id)
    .fetch_optional(&state.pool)
    .await?;

    let row = row.ok_or(AppError::Unauthenticated)?;

    if !ct_eq(&row.token_hash, &sha256_hex(secret)) {
        return Err(AppError::Unauthenticated);
    }
    if row.revoked_at.is_some() {
        return Err(AppError::Unauthenticated);
    }
    if row.status != "active" {
        return Err(AppError::Forbidden("account is disabled".into()));
    }

    let now_dt = Utc::now();
    let idle_ok = parse_ts(&row.idle_expires_at).map(|t| t > now_dt).unwrap_or(false);
    let abs_ok = parse_ts(&row.absolute_expires_at).map(|t| t > now_dt).unwrap_or(false);
    if !idle_ok || !abs_ok {
        // Expired sessions are revoked so a live WebSocket is dropped too.
        let _ = revoke_session(&state.pool, session_id).await;
        return Err(AppError::Unauthenticated);
    }

    // Slide the idle window.
    let new_idle = ts(now_dt + Duration::minutes(state.cfg.session_idle_minutes));
    let _ = sqlx::query("UPDATE sessions SET last_seen_at = ?, idle_expires_at = ? WHERE id = ?")
        .bind(ts(now_dt))
        .bind(new_idle)
        .bind(session_id)
        .execute(&state.pool)
        .await;

    Ok(Identity {
        user_id: row.user_id,
        username: row.username,
        role: Role::parse(&row.role),
        session_id: session_id.to_string(),
        csrf_secret: row.csrf_secret,
        mfa_satisfied: row.mfa_satisfied != 0,
        ip: ip.to_string(),
    })
}

/// Confirm a session is still live. Used by long-lived WebSocket connections,
/// which must terminate when the session expires or is revoked.
pub async fn session_is_live(pool: &Pool, session_id: &str) -> bool {
    let row: Option<(Option<String>, String, String)> = sqlx::query_as(
        "SELECT revoked_at, idle_expires_at, absolute_expires_at FROM sessions WHERE id = ?",
    )
    .bind(session_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    match row {
        Some((revoked, idle, abs)) => {
            let now_dt = Utc::now();
            revoked.is_none()
                && parse_ts(&idle).map(|t| t > now_dt).unwrap_or(false)
                && parse_ts(&abs).map(|t| t > now_dt).unwrap_or(false)
        }
        None => false,
    }
}

// --------------------------------------------------------- login throttling --

pub async fn record_attempt(pool: &Pool, username: &str, ip: &str, ok: bool) {
    let _ = sqlx::query("INSERT INTO login_attempts (username, ip, ok, at) VALUES (?,?,?,?)")
        .bind(username)
        .bind(ip)
        .bind(i64::from(ok))
        .bind(now())
        .execute(pool)
        .await;
}

/// Count recent failures for this username *or* this IP, so neither axis can be
/// used to brute force the other.
pub async fn recent_failures(pool: &Pool, username: &str, ip: &str, window_minutes: i64) -> i64 {
    let since = ts(Utc::now() - Duration::minutes(window_minutes));
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM login_attempts
         WHERE ok = 0 AND at >= ? AND (username = ? OR ip = ?)",
    )
    .bind(since)
    .bind(username)
    .bind(ip)
    .fetch_one(pool)
    .await
    .unwrap_or(0)
}

pub async fn purge_old_attempts(pool: &Pool) -> AppResult<u64> {
    let cutoff = ts(Utc::now() - Duration::days(14));
    let r = sqlx::query("DELETE FROM login_attempts WHERE at < ?")
        .bind(cutoff)
        .execute(pool)
        .await?;
    Ok(r.rows_affected())
}

// -------------------------------------------------------------- extractors --

fn client_ip(parts: &Parts) -> String {
    // nginx sets X-Real-IP; we are bound to loopback so the socket peer is
    // always 127.0.0.1 and useless for rate limiting.
    parts
        .headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1")
        .to_string()
}

fn cookie_from(parts: &Parts) -> Option<String> {
    let raw = parts.headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix(&format!("{SESSION_COOKIE}=")) {
            return Some(v.to_string());
        }
    }
    None
}

/// A session that has passed password auth but not necessarily MFA.
/// Only the MFA and logout endpoints accept this.
pub struct PartialAuth(pub Identity);

impl FromRequestParts<AppState> for PartialAuth {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let ip = client_ip(parts);
        let cookie = cookie_from(parts).ok_or(AppError::Unauthenticated)?;
        let id = resolve(state, &cookie, &ip).await?;
        Ok(PartialAuth(id))
    }
}

/// A fully authenticated identity: password + MFA, unexpired, not revoked.
/// Safe `GET` requests only need this.
pub struct Auth(pub Identity);

impl FromRequestParts<AppState> for Auth {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let PartialAuth(id) = PartialAuth::from_request_parts(parts, state).await?;
        if !id.mfa_satisfied {
            return Err(AppError::MfaRequired);
        }
        Ok(Auth(id))
    }
}

/// A state-changing request: full auth **plus** a matching CSRF header.
pub struct CsrfAuth(pub Identity);

impl FromRequestParts<AppState> for CsrfAuth {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let Auth(id) = Auth::from_request_parts(parts, state).await?;
        let presented = parts
            .headers
            .get(CSRF_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if presented.is_empty() || !ct_eq(presented, &id.csrf_secret) {
            return Err(AppError::Forbidden("missing or invalid CSRF token".into()));
        }
        Ok(CsrfAuth(id))
    }
}

/// Extracts only the client IP, for unauthenticated endpoints that rate limit.
pub struct ClientIp(pub String);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(parts: &mut Parts, _: &AppState) -> Result<Self, Self::Rejection> {
        Ok(ClientIp(client_ip(parts)))
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_flags_are_hardened() {
        let c = build_cookie("abc.def".into(), true, 12);
        assert!(c.http_only().unwrap());
        assert!(c.secure().unwrap());
        assert_eq!(c.same_site(), Some(SameSite::Lax));
        assert_eq!(c.path(), Some("/"));
    }

    #[test]
    fn clear_cookie_expires_immediately() {
        let c = clear_cookie(true);
        assert_eq!(c.value(), "");
        assert_eq!(c.max_age(), Some(time::Duration::seconds(0)));
    }

    #[test]
    fn truncate_respects_char_boundaries() {
        assert_eq!(truncate("abcdef", 3), "abc");
        assert_eq!(truncate("héllo", 2), "hé");
        assert_eq!(truncate("ab", 10), "ab");
    }
}
