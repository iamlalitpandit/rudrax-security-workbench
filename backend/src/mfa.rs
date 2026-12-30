//! TOTP multi-factor authentication and recovery codes.
//!
//! Secrets are generated server-side, sealed with the master key (AAD bound to
//! the user id) and never returned again after enrollment is confirmed.
//! Recovery codes are stored as Argon2id hashes and are single-use.

use totp_rs::{Algorithm, Builder, Secret, Totp};
use zeroize::Zeroizing;

use crate::crypto::{hash_password, random_bytes, verify_password, Sealer};
use crate::db::{now, Pool};
use crate::error::{AppError, AppResult};

const ISSUER: &str = "RudraX Security Workbench";
const DIGITS: u8 = 6;
const STEP_SECS: u64 = 30;
/// One step of skew either side: tolerates ~30 s of clock drift, no more.
const SKEW: u16 = 1;
const RECOVERY_CODE_COUNT: usize = 10;

pub fn aad(user_id: i64) -> String {
    format!("totp:{user_id}")
}

fn recovery_aad(user_id: i64) -> String {
    format!("recovery:{user_id}")
}

fn build_totp(secret_b32: &str, account: &str) -> AppResult<Totp> {
    let secret = Secret::try_from_base32(secret_b32)
        .map_err(|e| AppError::Internal(format!("stored TOTP secret is invalid: {e}")))?;
    Builder::new()
        .with_algorithm(Algorithm::SHA1) // widest authenticator-app support
        .with_digits(DIGITS)
        .with_step_duration(STEP_SECS)
        .with_skew(SKEW)
        .with_secret(secret)
        .with_issuer(Some(ISSUER))
        .with_account_name(account)
        .build()
        .map_err(|e| AppError::Internal(format!("totp build: {e}")))
}

pub struct Enrollment {
    pub secret_b32: String,
    pub otpauth_url: String,
    pub qr_png_base64: String,
}

/// Generate a fresh (unconfirmed) enrollment for a user.
pub fn new_enrollment(account: &str) -> AppResult<Enrollment> {
    let secret = Secret::generate();
    let secret_b32 = secret.to_base32();
    let totp = build_totp(&secret_b32, account)?;
    let qr = totp
        .to_qr_base64()
        .map_err(|e| AppError::Internal(format!("totp qr: {e}")))?;
    let otpauth_url = totp
        .to_url()
        .map_err(|e| AppError::Internal(format!("totp url: {e}")))?;
    Ok(Enrollment {
        otpauth_url,
        qr_png_base64: qr,
        secret_b32,
    })
}

/// Store the pending secret. `totp_enabled` stays 0 until the user proves they
/// can generate a code.
pub async fn stage_secret(
    pool: &Pool,
    sealer: &Sealer,
    user_id: i64,
    secret_b32: &str,
) -> AppResult<()> {
    let sealed = sealer.seal_str(secret_b32, &aad(user_id))?;
    sqlx::query(
        "UPDATE users SET totp_secret_enc = ?, totp_enabled = 0, totp_confirmed_at = NULL, updated_at = ? WHERE id = ?",
    )
    .bind(sealed)
    .bind(now())
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(())
}

async fn load_secret(
    pool: &Pool,
    sealer: &Sealer,
    user_id: i64,
) -> AppResult<Zeroizing<String>> {
    let sealed: Option<String> =
        sqlx::query_scalar("SELECT totp_secret_enc FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(pool)
            .await?
            .flatten();
    let sealed = sealed.ok_or_else(|| AppError::BadRequest("no TOTP secret enrolled".into()))?;
    sealer.unseal_str(&sealed, &aad(user_id))
}

/// Verify a code against the stored secret. Does not consume anything.
pub async fn verify_code(
    pool: &Pool,
    sealer: &Sealer,
    user_id: i64,
    account: &str,
    code: &str,
) -> AppResult<bool> {
    let code = code.trim().replace([' ', '-'], "");
    if code.len() != DIGITS as usize || !code.chars().all(|c| c.is_ascii_digit()) {
        return Ok(false);
    }
    let secret = load_secret(pool, sealer, user_id).await?;
    let totp = build_totp(&secret, account)?;
    Ok(totp.check_current(&code).is_some())
}

/// Confirm enrollment: the user supplied a valid code for the staged secret.
pub async fn confirm(
    pool: &Pool,
    sealer: &Sealer,
    user_id: i64,
    account: &str,
    code: &str,
) -> AppResult<Vec<String>> {
    if !verify_code(pool, sealer, user_id, account, code).await? {
        return Err(AppError::BadRequest("that code is not valid".into()));
    }
    let codes = generate_recovery_codes();
    let hashes: Vec<String> = codes
        .iter()
        .map(|c| hash_password(c))
        .collect::<AppResult<Vec<_>>>()?;
    let sealed = sealer.seal_str(
        &serde_json::to_string(&hashes).map_err(AppError::internal)?,
        &recovery_aad(user_id),
    )?;

    sqlx::query(
        "UPDATE users SET totp_enabled = 1, totp_confirmed_at = ?, recovery_codes_enc = ?, updated_at = ? WHERE id = ?",
    )
    .bind(now())
    .bind(sealed)
    .bind(now())
    .bind(user_id)
    .execute(pool)
    .await?;

    Ok(codes)
}

/// Disable MFA (admin-initiated recovery). Clears the secret and codes.
pub async fn disable(pool: &Pool, user_id: i64) -> AppResult<()> {
    sqlx::query(
        "UPDATE users SET totp_enabled = 0, totp_secret_enc = NULL, totp_confirmed_at = NULL,
            recovery_codes_enc = NULL, updated_at = ? WHERE id = ?",
    )
    .bind(now())
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(())
}

// ------------------------------------------------------- recovery codes --

fn generate_recovery_codes() -> Vec<String> {
    // 10 codes of the form xxxxx-xxxxx using an unambiguous alphabet.
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut out = Vec::with_capacity(RECOVERY_CODE_COUNT);
    for _ in 0..RECOVERY_CODE_COUNT {
        let bytes = random_bytes(10);
        let mut s = String::with_capacity(11);
        for (i, b) in bytes.iter().enumerate() {
            if i == 5 {
                s.push('-');
            }
            s.push(ALPHABET[*b as usize % ALPHABET.len()] as char);
        }
        out.push(s);
    }
    out
}

/// Consume one recovery code. Returns true if it matched; the code is then
/// removed so it cannot be reused.
pub async fn consume_recovery_code(
    pool: &Pool,
    sealer: &Sealer,
    user_id: i64,
    presented: &str,
) -> AppResult<bool> {
    let sealed: Option<String> =
        sqlx::query_scalar("SELECT recovery_codes_enc FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(pool)
            .await?
            .flatten();
    let Some(sealed) = sealed else {
        return Ok(false);
    };
    let json = sealer.unseal_str(&sealed, &recovery_aad(user_id))?;
    let mut hashes: Vec<String> = serde_json::from_str(&json).unwrap_or_default();

    let candidate = presented.trim().to_ascii_lowercase();
    let Some(pos) = hashes.iter().position(|h| verify_password(&candidate, h)) else {
        return Ok(false);
    };
    hashes.remove(pos);

    let resealed = sealer.seal_str(
        &serde_json::to_string(&hashes).map_err(AppError::internal)?,
        &recovery_aad(user_id),
    )?;
    sqlx::query("UPDATE users SET recovery_codes_enc = ?, updated_at = ? WHERE id = ?")
        .bind(resealed)
        .bind(now())
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(true)
}

pub async fn remaining_recovery_codes(
    pool: &Pool,
    sealer: &Sealer,
    user_id: i64,
) -> AppResult<usize> {
    let sealed: Option<String> =
        sqlx::query_scalar("SELECT recovery_codes_enc FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(pool)
            .await?
            .flatten();
    let Some(sealed) = sealed else { return Ok(0) };
    let json = sealer.unseal_str(&sealed, &recovery_aad(user_id))?;
    let hashes: Vec<String> = serde_json::from_str(&json).unwrap_or_default();
    Ok(hashes.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_produces_usable_secret_and_url() {
        let e = new_enrollment("admin").unwrap();
        assert!(!e.secret_b32.is_empty());
        assert!(e.otpauth_url.starts_with("otpauth://totp/"));
        assert!(e.otpauth_url.contains("RudraX"));
        assert!(!e.qr_png_base64.is_empty());
    }

    #[test]
    fn generated_code_validates_against_same_secret() {
        let e = new_enrollment("admin").unwrap();
        let totp = build_totp(&e.secret_b32, "admin").unwrap();
        let code = totp.generate_current().to_string();
        assert_eq!(code.len(), DIGITS as usize);
        assert!(totp.check_current(&code).is_some());
    }

    #[test]
    fn code_from_a_different_secret_is_rejected() {
        let a = new_enrollment("admin").unwrap();
        let b = new_enrollment("admin").unwrap();
        let ta = build_totp(&a.secret_b32, "admin").unwrap();
        let tb = build_totp(&b.secret_b32, "admin").unwrap();
        let code_b = tb.generate_current().to_string();
        assert!(ta.check_current(&code_b).is_none());
    }

    #[test]
    fn recovery_codes_are_distinct_and_shaped() {
        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        for c in &codes {
            assert_eq!(c.len(), 11);
            assert_eq!(c.chars().nth(5), Some('-'));
        }
        let unique: std::collections::HashSet<_> = codes.iter().collect();
        assert_eq!(unique.len(), RECOVERY_CODE_COUNT);
    }
}
