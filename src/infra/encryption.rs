//! Application-level encryption for sensitive user data stored in PostgreSQL.
//!
//! Fields are encrypted with AES-256-GCM using a random 96-bit nonce per write
//! and stored as `enc:v1:<base64url(nonce || ciphertext || tag)>`. Exact-match
//! lookups (email, IP, image URL, Stripe customer ID) use domain-separated
//! HMAC-SHA256 blind indexes derived from a separate subkey.
//!
//! # Key rotation
//! Set `ENCRYPTION_KEY_PREVIOUS` to the old key and `ENCRYPTION_KEY` to the new
//! key, then restart. On startup, `AppState::new` runs `encrypt_unencrypted_rows`
//! across core auth tables (`users`, `user_sign_ins`, `one_time_passcodes`,
//! `user_notes`, `app_secrets`) and `encryption_rotation::encrypt_and_rotate_all`
//! across all 17 auxiliary encrypted tables (VAPID keys, push subscriptions,
//! team memberships, provider credentials, service env vars, webhook secrets,
//! notification channels/events, Cloudflare/Connect/GitHub/Builds/Backups
//! secrets, and feature toggle values) to decrypt rows still under the previous
//! key, re-encrypt them under `ENCRYPTION_KEY`, and refresh every blind index
//! (idempotent across restarts). Once deployed, remove `ENCRYPTION_KEY_PREVIOUS`
//! and restart.

use crate::prelude::*;
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use rand::RngExt;
use sha2::Sha256;
use std::sync::OnceLock;

type HmacSha256 = Hmac<Sha256>;

/// Version prefix on every encrypted column value. Lets startup backfill and
/// `decrypt` distinguish encrypted values from legacy plaintext rows.
pub const CIPHERTEXT_PREFIX: &str = "enc:v1:";

/// The shortest `ENCRYPTION_KEY` accepted when supplied via environment variable.
pub const MIN_KEY_LEN: usize = 32;

const NONCE_LEN: usize = 12;
const BINARY_MAGIC: &[u8; 5] = b"HBBK\x01";
const CIPHER_KEY_CONTEXT: &[u8] = b"homebody:user-encryption:v1";
const INDEX_KEY_CONTEXT: &[u8] = b"homebody:user-blind-index:v1";

struct DerivedKeys {
    cipher: Aes256Gcm,
    index_key: [u8; 32],
}

impl DerivedKeys {
    fn from_master(master: &[u8]) -> Self {
        let cipher_key = derive_subkey(master, CIPHER_KEY_CONTEXT);
        Self {
            cipher: Aes256Gcm::new(&cipher_key.into()),
            index_key: derive_subkey(master, INDEX_KEY_CONTEXT),
        }
    }
}

fn derive_subkey(master: &[u8], context: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(master).expect("HMAC accepts any key length");
    mac.update(context);
    mac.finalize().into_bytes().into()
}

pub(crate) struct KeyRing {
    primary: DerivedKeys,
    previous: Option<DerivedKeys>,
}

impl KeyRing {
    pub(crate) fn from_masters(primary: &[u8], previous: Option<&[u8]>) -> Self {
        Self {
            primary: DerivedKeys::from_master(primary),
            previous: previous.map(DerivedKeys::from_master),
        }
    }

    pub(crate) fn has_previous_key(&self) -> bool {
        self.previous.is_some()
    }

    pub(crate) fn encrypt(&self, plaintext: &str) -> Result<String> {
        encrypt_with(&self.primary, plaintext)
    }

    pub(crate) fn decrypt(&self, stored: &str) -> Result<String> {
        match decrypt_with(&self.primary, stored) {
            Ok(plain) => Ok(plain),
            Err(primary_err) => {
                if let Some(prev) = &self.previous {
                    decrypt_with(prev, stored)
                } else {
                    Err(primary_err)
                }
            }
        }
    }

    pub(crate) fn encrypt_bytes(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        encrypt_bytes_with(&self.primary, plaintext)
    }

    pub(crate) fn decrypt_bytes(&self, stored: &[u8]) -> Result<Vec<u8>> {
        match decrypt_bytes_with(&self.primary, stored) {
            Ok(plain) => Ok(plain),
            Err(primary_err) => {
                if let Some(prev) = &self.previous {
                    decrypt_bytes_with(prev, stored)
                } else {
                    Err(primary_err)
                }
            }
        }
    }

    pub(crate) fn decrypt_opt(&self, stored: Option<&str>) -> Result<Option<String>> {
        stored.map(|s| self.decrypt(s)).transpose()
    }

    /// Decrypts `stored` and reports whether it was already encrypted under the
    /// primary key (`false` for legacy plaintext or values under `previous`).
    pub(crate) fn decrypt_with_status(&self, stored: &str) -> Result<(String, bool)> {
        if !is_encrypted(stored) {
            return Ok((stored.to_string(), false));
        }
        match decrypt_with(&self.primary, stored) {
            Ok(plain) => Ok((plain, true)),
            Err(primary_err) => {
                if let Some(prev) = &self.previous {
                    Ok((decrypt_with(prev, stored)?, false))
                } else {
                    Err(primary_err)
                }
            }
        }
    }

    pub(crate) fn decrypt_opt_with_status(
        &self,
        stored: Option<&str>,
    ) -> Result<(Option<String>, bool)> {
        match stored {
            Some(s) => {
                let (plain, current) = self.decrypt_with_status(s)?;
                Ok((Some(plain), current))
            }
            None => Ok((None, true)),
        }
    }

    pub(crate) fn email_hash(&self, email: &str) -> String {
        let normalized = email.trim().to_ascii_lowercase();
        blind_index_with(&self.primary, "email", &normalized)
    }

    pub(crate) fn ip_hash(&self, ip: &str) -> String {
        blind_index_with(&self.primary, "ip", ip)
    }

    pub(crate) fn image_url_hash(&self, url: &str) -> String {
        blind_index_with(&self.primary, "image_url", url)
    }

    pub(crate) fn stripe_customer_id_hash(&self, customer_id: &str) -> String {
        blind_index_with(&self.primary, "stripe_customer_id", customer_id)
    }

    pub(crate) fn push_endpoint_hash(&self, endpoint: &str) -> String {
        blind_index_with(&self.primary, "push_endpoint", endpoint.trim())
    }

    pub(crate) fn worm_seal(&self, entry_hash: &str) -> String {
        hmac_hex_with(&self.primary, "worm-seal-v1", entry_hash)
    }

    pub(crate) fn verify_worm_seal(&self, entry_hash: &str, seal: &str) -> bool {
        let primary = hmac_hex_with(&self.primary, "worm-seal-v1", entry_hash);
        if constant_time_eq_bytes(primary.as_bytes(), seal.as_bytes()) {
            return true;
        }
        if let Some(prev) = &self.previous {
            let previous = hmac_hex_with(prev, "worm-seal-v1", entry_hash);
            return constant_time_eq_bytes(previous.as_bytes(), seal.as_bytes());
        }
        false
    }
}

static KEYS: OnceLock<KeyRing> = OnceLock::new();

fn load_previous_key() -> Option<String> {
    let raw = env::var("ENCRYPTION_KEY_PREVIOUS").ok()?;
    if raw.is_empty() {
        return None;
    }
    if let Err(problem) = check_key(&raw) {
        panic!("ENCRYPTION_KEY_PREVIOUS {problem}.");
    }
    Some(raw)
}

pub(crate) fn key_ring() -> &'static KeyRing {
    KEYS.get_or_init(|| {
        let previous = load_previous_key();
        if let Ok(env_key) = env::var("ENCRYPTION_KEY")
            && !env_key.is_empty()
        {
            if let Err(problem) = check_key(&env_key) {
                panic!("ENCRYPTION_KEY {problem}. Generate one with `openssl rand -hex 32`.");
            }
            return KeyRing::from_masters(
                env_key.as_bytes(),
                previous.as_deref().map(str::as_bytes),
            );
        }

        #[cfg(test)]
        {
            KeyRing::from_masters(
                b"test-only-user-encryption-master-key-32-bytes",
                previous.as_deref().map(str::as_bytes),
            )
        }

        #[cfg(not(test))]
        {
            panic!(
                "Encryption::init must be called at startup before reading or writing user data"
            );
        }
    })
}

pub struct Encryption;

impl Encryption {
    /// Initializes the encryption and blind-index subkeys at startup from
    /// `ENCRYPTION_KEY` (and optional `ENCRYPTION_KEY_PREVIOUS` during key
    /// rotation). Panics if `ENCRYPTION_KEY` is missing, a placeholder, or
    /// shorter than 32 characters.
    pub fn init() {
        let env_key = env::var("ENCRYPTION_KEY").unwrap_or_default();
        if let Err(problem) = check_key(&env_key) {
            panic!("ENCRYPTION_KEY {problem}. Generate one with `openssl rand -hex 32`.");
        }
        let previous = load_previous_key();
        let _ = KEYS.set(KeyRing::from_masters(
            env_key.as_bytes(),
            previous.as_deref().map(str::as_bytes),
        ));
    }
}

fn check_key(key: &str) -> std::result::Result<(), &'static str> {
    if key.is_empty() {
        Err("is not set")
    } else if key == "CHANGE_ME_IN_PROD" {
        Err("is still the placeholder value")
    } else if key.len() < MIN_KEY_LEN {
        Err("must be at least 32 characters")
    } else {
        Ok(())
    }
}

pub fn is_encrypted(value: &str) -> bool {
    value.starts_with(CIPHERTEXT_PREFIX)
}

pub fn encrypt(plaintext: &str) -> Result<String> {
    key_ring().encrypt(plaintext)
}

pub fn encrypt_opt(plaintext: Option<&str>) -> Result<Option<String>> {
    plaintext.map(encrypt).transpose()
}

pub fn decrypt(stored: &str) -> Result<String> {
    key_ring().decrypt(stored)
}

pub fn decrypt_opt(stored: Option<&str>) -> Result<Option<String>> {
    key_ring().decrypt_opt(stored)
}

/// Encrypts arbitrary binary bytes (such as database backups) with AES-256-GCM
/// using a random 96-bit nonce and binary magic prefix.
pub fn encrypt_bytes(plaintext: &[u8]) -> Result<Vec<u8>> {
    key_ring().encrypt_bytes(plaintext)
}

/// Decrypts binary bytes produced by `encrypt_bytes`, trying `ENCRYPTION_KEY_PREVIOUS`
/// if key rotation is in progress.
pub fn decrypt_bytes(stored: &[u8]) -> Result<Vec<u8>> {
    key_ring().decrypt_bytes(stored)
}

fn encrypt_bytes_with(keys: &DerivedKeys, plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rng().fill(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);

    let ciphertext = keys
        .cipher
        .encrypt(&nonce, plaintext)
        .map_err(|e| AppError::Internal(format!("Failed to encrypt binary payload: {e}")))?;

    let mut out = Vec::with_capacity(BINARY_MAGIC.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(BINARY_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn decrypt_bytes_with(keys: &DerivedKeys, stored: &[u8]) -> Result<Vec<u8>> {
    let Some(rest) = stored.strip_prefix(BINARY_MAGIC) else {
        return Err(AppError::Internal(
            "Corrupt encrypted backup payload: invalid header".to_string(),
        ));
    };
    if rest.len() <= NONCE_LEN {
        return Err(AppError::Internal(
            "Corrupt encrypted backup payload: truncated data".to_string(),
        ));
    }
    let (nonce_slice, ciphertext) = rest.split_at(NONCE_LEN);
    let nonce_bytes: [u8; NONCE_LEN] = nonce_slice
        .try_into()
        .expect("split_at(NONCE_LEN) produces NONCE_LEN bytes");
    let nonce = Nonce::from(nonce_bytes);
    keys.cipher.decrypt(&nonce, ciphertext).map_err(|_| {
        AppError::Internal("Failed to decrypt backup payload (wrong ENCRYPTION_KEY?)".to_string())
    })
}

fn encrypt_with(keys: &DerivedKeys, plaintext: &str) -> Result<String> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rng().fill(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);

    let ciphertext = keys
        .cipher
        .encrypt(&nonce, plaintext.as_bytes())
        .map_err(|e| AppError::Internal(format!("Failed to encrypt user data: {e}")))?;

    let mut payload = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    payload.extend_from_slice(&nonce_bytes);
    payload.extend_from_slice(&ciphertext);

    Ok(format!(
        "{CIPHERTEXT_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(payload)
    ))
}

fn decrypt_with(keys: &DerivedKeys, stored: &str) -> Result<String> {
    let Some(encoded) = stored.strip_prefix(CIPHERTEXT_PREFIX) else {
        // Legacy pre-encryption plaintext before startup backfill completes.
        return Ok(stored.to_string());
    };

    let payload = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| AppError::Internal(format!("Corrupt encrypted user data: {e}")))?;

    if payload.len() <= NONCE_LEN {
        return Err(AppError::Internal(
            "Corrupt encrypted user data: truncated payload".to_string(),
        ));
    }

    let (nonce_slice, ciphertext) = payload.split_at(NONCE_LEN);
    let nonce_bytes: [u8; NONCE_LEN] = nonce_slice
        .try_into()
        .expect("split_at(NONCE_LEN) produces NONCE_LEN bytes");
    let nonce = Nonce::from(nonce_bytes);
    let plaintext = keys.cipher.decrypt(&nonce, ciphertext).map_err(|_| {
        AppError::Internal("Failed to decrypt user data (wrong ENCRYPTION_KEY?)".to_string())
    })?;

    String::from_utf8(plaintext)
        .map_err(|e| AppError::Internal(format!("Decrypted user data is not valid UTF-8: {e}")))
}

/// Deterministic, domain-separated HMAC-SHA256 blind index for exact-match SQL
/// lookups and uniqueness checks on encrypted columns.
fn blind_index_with(keys: &DerivedKeys, domain: &str, value: &str) -> String {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(&keys.index_key).expect("HMAC accepts any key length");
    mac.update(domain.as_bytes());
    mac.update(&[0u8]);
    mac.update(value.as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

fn hmac_hex_with(keys: &DerivedKeys, domain: &str, value: &str) -> String {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(&keys.index_key).expect("HMAC accepts any key length");
    mac.update(domain.as_bytes());
    mac.update(&[0u8]);
    mac.update(value.as_bytes());
    let bytes = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Computes a server-keyed HMAC-SHA256 tamper-evident seal over a WORM audit
/// event's `entry_hash`.
pub fn worm_seal(entry_hash: &str) -> String {
    key_ring().worm_seal(entry_hash)
}

/// Verifies a WORM audit event's server-keyed HMAC-SHA256 seal against the
/// active `ENCRYPTION_KEY` (and `ENCRYPTION_KEY_PREVIOUS` during key rotation).
pub fn verify_worm_seal(entry_hash: &str, seal: &str) -> bool {
    key_ring().verify_worm_seal(entry_hash, seal)
}

pub fn email_hash(email: &str) -> String {
    key_ring().email_hash(email)
}

pub fn ip_hash(ip: &str) -> String {
    key_ring().ip_hash(ip)
}

pub fn image_url_hash(url: &str) -> String {
    key_ring().image_url_hash(url)
}

pub fn stripe_customer_id_hash(customer_id: &str) -> String {
    key_ring().stripe_customer_id_hash(customer_id)
}

pub fn push_endpoint_hash(endpoint: &str) -> String {
    key_ring().push_endpoint_hash(endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keys() -> DerivedKeys {
        DerivedKeys::from_master(b"unit-test-master-key-that-is-32-bytes-long")
    }

    #[test]
    fn round_trips_plaintext_and_uses_fresh_nonces() {
        let keys = test_keys();
        let first = encrypt_with(&keys, "ada@example.com").unwrap();
        let second = encrypt_with(&keys, "ada@example.com").unwrap();

        assert!(is_encrypted(&first));
        assert!(is_encrypted(&second));
        assert_ne!(first, second, "each write must use a fresh random nonce");
        assert!(!first.contains("ada@example.com"));
        assert_eq!(decrypt_with(&keys, &first).unwrap(), "ada@example.com");
        assert_eq!(decrypt_with(&keys, &second).unwrap(), "ada@example.com");
    }

    #[test]
    fn rejects_tampered_ciphertext_and_wrong_key() {
        let keys = test_keys();
        let other = DerivedKeys::from_master(b"different-master-key-also-32-bytes-long!!");
        let encrypted = encrypt_with(&keys, "secret").unwrap();

        assert!(decrypt_with(&other, &encrypted).is_err());

        let mut tampered = encrypted.clone();
        let replacement = if tampered.ends_with('A') { 'B' } else { 'A' };
        tampered.pop();
        tampered.push(replacement);
        assert!(decrypt_with(&keys, &tampered).is_err());
    }

    #[test]
    fn passes_through_legacy_unencrypted_values() {
        let keys = test_keys();
        assert_eq!(
            decrypt_with(&keys, "legacy@example.com").unwrap(),
            "legacy@example.com"
        );
        assert_eq!(decrypt_with(&keys, "").unwrap(), "");
    }

    #[test]
    fn blind_indexes_are_deterministic_and_domain_separated() {
        let keys = test_keys();
        assert_eq!(
            blind_index_with(&keys, "email", "ada@example.com"),
            blind_index_with(&keys, "email", "ada@example.com")
        );
        assert_ne!(
            blind_index_with(&keys, "email", "same"),
            blind_index_with(&keys, "ip", "same")
        );
        assert_eq!(
            email_hash("Ada@Example.COM "),
            email_hash("ada@example.com")
        );
    }

    #[test]
    fn rejects_missing_short_and_placeholder_keys() {
        assert!(check_key("").is_err());
        assert!(check_key("CHANGE_ME_IN_PROD").is_err());
        assert!(check_key("too-short").is_err());
        assert!(check_key(&"k".repeat(32)).is_ok());
    }
}
