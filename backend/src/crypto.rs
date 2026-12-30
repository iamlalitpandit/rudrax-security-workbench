//! Secret sealing, password hashing and token helpers.
//!
//! * Passwords  -> Argon2id (PHC string, per-password random salt).
//! * Stored secrets (TOTP seeds, project credentials) -> AES-256-GCM with a
//!   master key held outside the source tree (`RUDRAX_SECRETS_DIR/master.key`,
//!   mode 0600).
//! * Session cookies carry an opaque random secret; only its SHA-256 is stored.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use rand::TryRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};

const NONCE_LEN: usize = 12;

/// Argon2id parameters. 19 MiB / t=2 / p=1 is the OWASP baseline and keeps a
/// login under ~60 ms on this 2-OCPU ARM box (measured, see docs/PERFORMANCE.md).
fn argon2() -> Argon2<'static> {
    let params = Params::new(19 * 1024, 2, 1, None).expect("static argon2 params are valid");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn random_bytes(n: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(vec![0u8; n]);
    rand::rngs::SysRng
        .try_fill_bytes(out.as_mut_slice())
        .expect("OS RNG must be available");
    out
}

/// URL-safe random token (no padding), used for session secrets and setup tokens.
pub fn random_token(bytes: usize) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_bytes(bytes).as_slice())
}

pub fn sha256_hex(input: &str) -> String {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    hex::encode(h.finalize())
}

/// Constant-time comparison of two hex digests / tokens.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

// --------------------------------------------------------------- passwords --

pub fn hash_password(password: &str) -> AppResult<String> {
    let hash = argon2()
        .hash_password(password.as_bytes())
        .map_err(|e| AppError::Internal(format!("argon2 hash: {e}")))?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, phc: &str) -> bool {
    let parsed = match PasswordHash::new(phc) {
        Ok(p) => p,
        Err(_) => return false,
    };
    argon2().verify_password(password.as_bytes(), &parsed).is_ok()
}

// ----------------------------------------------------------- sealed secrets --

/// Master key wrapper. Cloned cheaply; the key material is zeroized on drop.
#[derive(Clone)]
pub struct Sealer {
    key: std::sync::Arc<Zeroizing<[u8; 32]>>,
}

impl Sealer {
    pub fn from_key_bytes(bytes: &[u8]) -> AppResult<Self> {
        if bytes.len() != 32 {
            return Err(AppError::Internal(
                "master key must be exactly 32 bytes".into(),
            ));
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(bytes);
        Ok(Self {
            key: std::sync::Arc::new(Zeroizing::new(k)),
        })
    }

    /// Load the master key, creating it on first run with mode 0600.
    pub fn load_or_create(path: &std::path::Path) -> AppResult<Self> {
        use std::io::Write;
        if path.exists() {
            let raw = std::fs::read(path)?;
            let decoded = match std::str::from_utf8(&raw) {
                Ok(txt) if txt.trim().len() == 64 => {
                    hex::decode(txt.trim()).map_err(|e| AppError::Internal(format!("master key: {e}")))?
                }
                _ => raw.clone(),
            };
            return Self::from_key_bytes(&decoded);
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let key = random_bytes(32);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(path)?;
        f.write_all(hex::encode(key.as_slice()).as_bytes())?;
        f.sync_all()?;
        tracing::info!(path = %path.display(), "generated new master key");
        Self::from_key_bytes(key.as_slice())
    }

    fn cipher(&self) -> Aes256Gcm {
        let key = Key::<Aes256Gcm>::try_from(self.key.as_slice()).expect("32-byte key");
        Aes256Gcm::new(&key)
    }

    /// Seal plaintext, binding it to `aad` (e.g. `"totp:<user id>"`) so a
    /// ciphertext cannot be transplanted between rows.
    pub fn seal(&self, plaintext: &[u8], aad: &str) -> AppResult<String> {
        use base64::Engine;
        let nonce_bytes = random_bytes(NONCE_LEN);
        let nonce = Nonce::<aes_gcm::aead::consts::U12>::try_from(nonce_bytes.as_slice())
            .map_err(|_| AppError::Internal("nonce length".into()))?;
        let ct = self
            .cipher()
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| AppError::Internal("seal failed".into()))?;
        let mut blob = Vec::with_capacity(NONCE_LEN + ct.len());
        blob.extend_from_slice(nonce_bytes.as_slice());
        blob.extend_from_slice(&ct);
        Ok(base64::engine::general_purpose::STANDARD.encode(blob))
    }

    pub fn unseal(&self, sealed: &str, aad: &str) -> AppResult<Zeroizing<Vec<u8>>> {
        use base64::Engine;
        let blob = base64::engine::general_purpose::STANDARD
            .decode(sealed.trim())
            .map_err(|_| AppError::Internal("sealed value is not valid base64".into()))?;
        if blob.len() <= NONCE_LEN {
            return Err(AppError::Internal("sealed value truncated".into()));
        }
        let (nonce_bytes, ct) = blob.split_at(NONCE_LEN);
        let nonce = Nonce::<aes_gcm::aead::consts::U12>::try_from(nonce_bytes)
            .map_err(|_| AppError::Internal("nonce length".into()))?;
        let pt = self
            .cipher()
            .decrypt(
                &nonce,
                Payload {
                    msg: ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                AppError::Internal("unseal failed (wrong master key or altered value)".into())
            })?;
        Ok(Zeroizing::new(pt))
    }

    pub fn seal_str(&self, plaintext: &str, aad: &str) -> AppResult<String> {
        self.seal(plaintext.as_bytes(), aad)
    }

    pub fn unseal_str(&self, sealed: &str, aad: &str) -> AppResult<Zeroizing<String>> {
        let bytes = self.unseal(sealed, aad)?;
        Ok(Zeroizing::new(
            String::from_utf8(bytes.to_vec())
                .map_err(|_| AppError::Internal("sealed value is not utf-8".into()))?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_roundtrip() {
        let phc = hash_password("correct horse battery staple").unwrap();
        assert!(phc.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery staple", &phc));
        assert!(!verify_password("wrong", &phc));
    }

    #[test]
    fn seal_roundtrip_and_aad_binding() {
        let sealer = Sealer::from_key_bytes(&[7u8; 32]).unwrap();
        let sealed = sealer.seal_str("JBSWY3DPEHPK3PXP", "totp:1").unwrap();
        assert_eq!(&*sealer.unseal_str(&sealed, "totp:1").unwrap(), "JBSWY3DPEHPK3PXP");
        // Same ciphertext under a different AAD must fail (no row transplant).
        assert!(sealer.unseal_str(&sealed, "totp:2").is_err());
    }

    #[test]
    fn wrong_key_fails() {
        let a = Sealer::from_key_bytes(&[1u8; 32]).unwrap();
        let b = Sealer::from_key_bytes(&[2u8; 32]).unwrap();
        let sealed = a.seal_str("secret", "x").unwrap();
        assert!(b.unseal_str(&sealed, "x").is_err());
    }

    #[test]
    fn nonce_is_unique_per_seal() {
        let s = Sealer::from_key_bytes(&[3u8; 32]).unwrap();
        assert_ne!(s.seal_str("v", "a").unwrap(), s.seal_str("v", "a").unwrap());
    }
}
