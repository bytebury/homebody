use crate::infra::db::DbPool;
use crate::infra::encryption;
use crate::prelude::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use rand::RngExt;
use sha2::Sha256;
use std::sync::OnceLock;

pub mod user_claims;

pub use user_claims::{SESSION_DAYS, UserClaims};

type HmacSha256 = Hmac<Sha256>;

/// Base64url-encoded `{"typ":"JWT","alg":"HS256"}` header (wire-compatible with
/// existing `jsonwebtoken` HS256 session cookies).
const HS256_HEADER_B64: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9";
const EXP_LEEWAY_SECS: i64 = 60;

#[derive(Debug)]
pub struct TokenData<T> {
    pub claims: T,
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
}

#[derive(Deserialize)]
struct ExpClaim {
    exp: i64,
}

pub struct Jwt {}

struct JwtKeys {
    secret: String,
}

impl JwtKeys {
    fn new(secret: String) -> Self {
        Self { secret }
    }
}

/// Process-wide signing keys. Initialized at startup by [`Jwt::init`] from
/// `JWT_SECRET` (if set) or an auto-generated secret persisted in `app_secrets`.
static KEYS: OnceLock<JwtKeys> = OnceLock::new();

fn keys() -> &'static JwtKeys {
    KEYS.get_or_init(|| {
        if let Ok(env_secret) = env::var("JWT_SECRET")
            && !env_secret.is_empty()
        {
            if let Err(problem) = check_secret(&env_secret) {
                panic!("JWT_SECRET {problem}. Generate one with `openssl rand -hex 32`.");
            }
            return JwtKeys::new(env_secret);
        }

        #[cfg(test)]
        {
            JwtKeys::new("test-only-jwt-signing-secret-at-least-32-bytes".to_string())
        }

        #[cfg(not(test))]
        {
            panic!("Jwt::init must be called at startup before signing or verifying tokens");
        }
    })
}

/// Raw signing key bytes, shared with one-time passcodes so both use the same
/// secret whether it came from `JWT_SECRET` or `app_secrets`.
pub fn secret_bytes() -> &'static [u8] {
    keys().secret.as_bytes()
}

impl Jwt {
    /// Initializes the signing secret at startup.
    ///
    /// - If `JWT_SECRET` is set in the environment, validates it and uses it.
    /// - Otherwise loads (or generates and persists) a random secret in
    ///   `app_secrets` so fresh deployments don't need a manual `JWT_SECRET`.
    pub async fn init(db: &DbPool) {
        let resolved = match env::var("JWT_SECRET") {
            Ok(env_secret) if !env_secret.is_empty() => {
                if let Err(problem) = check_secret(&env_secret) {
                    panic!("JWT_SECRET {problem}. Generate one with `openssl rand -hex 32`.");
                }
                env_secret
            }
            _ => load_or_create_db_secret(db).await,
        };
        let _ = KEYS.set(JwtKeys::new(resolved));
    }

    pub fn generate<T: Serialize>(claims: &T) -> Result<String> {
        let payload_json = serde_json::to_vec(claims)
            .map_err(|e| AppError::Internal(format!("Unable to generate JWT: {e}")))?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
        let signing_input = format!("{HS256_HEADER_B64}.{payload_b64}");

        let mut mac = HmacSha256::new_from_slice(keys().secret.as_bytes())
            .map_err(|e| AppError::Internal(format!("Unable to generate JWT: {e}")))?;
        mac.update(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    pub fn verify<T: DeserializeOwned>(token: &str) -> Result<TokenData<T>> {
        let mut parts = token.split('.');
        let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AppError::Internal(
                "Unable to authenticate user: malformed token".into(),
            ));
        };

        let header_bytes = URL_SAFE_NO_PAD.decode(header_b64).map_err(|_| {
            AppError::Internal("Unable to authenticate user: invalid header".into())
        })?;
        let header: JwtHeader = serde_json::from_slice(&header_bytes).map_err(|_| {
            AppError::Internal("Unable to authenticate user: invalid header".into())
        })?;
        if header.alg != "HS256" {
            return Err(AppError::Internal(
                "Unable to authenticate user: unsupported algorithm".into(),
            ));
        }

        let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64).map_err(|_| {
            AppError::Internal("Unable to authenticate user: invalid signature".into())
        })?;
        let signing_input = format!("{header_b64}.{payload_b64}");
        let mut mac = HmacSha256::new_from_slice(keys().secret.as_bytes())
            .map_err(|e| AppError::Internal(format!("Unable to authenticate user: {e}")))?;
        mac.update(signing_input.as_bytes());
        mac.verify_slice(&sig_bytes).map_err(|_| {
            AppError::Internal("Unable to authenticate user: signature mismatch".into())
        })?;

        let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).map_err(|_| {
            AppError::Internal("Unable to authenticate user: invalid payload".into())
        })?;
        let exp_claim: ExpClaim = serde_json::from_slice(&payload_bytes).map_err(|_| {
            AppError::Internal("Unable to authenticate user: missing exp claim".into())
        })?;
        let now = Utc::now().timestamp();
        if exp_claim.exp.saturating_add(EXP_LEEWAY_SECS) < now {
            return Err(AppError::Internal(
                "Unable to authenticate user: token expired".into(),
            ));
        }

        let claims: T = serde_json::from_slice(&payload_bytes)
            .map_err(|e| AppError::Internal(format!("Unable to authenticate user: {e}")))?;
        Ok(TokenData { claims })
    }

    /// Encrypts any legacy plaintext `jwt_secret` in `app_secrets` and, when
    /// `ENCRYPTION_KEY_PREVIOUS` is set, re-encrypts it under `ENCRYPTION_KEY`.
    /// Idempotent across restarts.
    pub async fn encrypt_unencrypted_rows(db: &DbPool) -> Result<usize> {
        Self::encrypt_unencrypted_rows_with(db, encryption::key_ring()).await
    }

    async fn encrypt_unencrypted_rows_with(
        db: &DbPool,
        ring: &encryption::KeyRing,
    ) -> Result<usize> {
        let rotating = ring.has_previous_key();
        let mut tx = db.begin().await?;
        let rows = sqlx::query!(
            r#"
            SELECT id, jwt_secret
              FROM app_secrets
             WHERE $1
                OR jwt_secret NOT LIKE 'enc:v1:%'
             ORDER BY id
               FOR UPDATE
            "#,
            rotating,
        )
        .fetch_all(&mut *tx)
        .await?;

        let mut updated = 0;
        for row in rows {
            let (plain, current) = ring.decrypt_with_status(&row.jwt_secret)?;
            if current {
                continue;
            }
            let encrypted = ring.encrypt(&plain)?;
            sqlx::query!(
                "UPDATE app_secrets SET jwt_secret = $1 WHERE id = $2",
                encrypted,
                row.id,
            )
            .execute(&mut *tx)
            .await?;
            updated += 1;
        }

        tx.commit().await?;
        if updated > 0 {
            info!(updated, "encrypted/rotated rows in app_secrets table");
        }
        Ok(updated)
    }
}

async fn load_or_create_db_secret(db: &DbPool) -> String {
    if let Some(existing) = sqlx::query_scalar!("SELECT jwt_secret FROM app_secrets WHERE id = 1")
        .fetch_optional(db)
        .await
        .expect("Failed to read app_secrets.jwt_secret")
    {
        return encryption::decrypt(&existing).expect("Failed to decrypt app_secrets.jwt_secret");
    }

    let mut bytes = [0u8; 32];
    rand::rng().fill(&mut bytes);
    let generated = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let encrypted =
        encryption::encrypt(&generated).expect("Failed to encrypt app_secrets.jwt_secret");

    sqlx::query!(
        "INSERT INTO app_secrets (id, jwt_secret) VALUES (1, $1) ON CONFLICT (id) DO NOTHING",
        encrypted
    )
    .execute(db)
    .await
    .expect("Failed to persist app_secrets.jwt_secret");

    let stored = sqlx::query_scalar!("SELECT jwt_secret FROM app_secrets WHERE id = 1")
        .fetch_one(db)
        .await
        .expect("Failed to load persisted app_secrets.jwt_secret");

    encryption::decrypt(&stored).expect("Failed to decrypt app_secrets.jwt_secret")
}

/// The shortest `JWT_SECRET` accepted when supplied via environment variable.
pub const MIN_SECRET_LEN: usize = 32;

fn check_secret(secret: &str) -> std::result::Result<(), &'static str> {
    if secret.is_empty() {
        Err("is not set")
    } else if secret == "CHANGE_ME_IN_PROD" {
        Err("is still the placeholder value")
    } else if secret.len() < MIN_SECRET_LEN {
        Err("must be at least 32 characters")
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct TestClaims {
        sub: String,
        exp: usize,
    }

    #[test]
    fn rejects_missing_short_and_placeholder_secrets() {
        assert!(check_secret("").is_err());
        assert!(check_secret("CHANGE_ME_IN_PROD").is_err());
        assert!(check_secret("too-short").is_err());
        assert!(check_secret(&"a".repeat(32)).is_ok());
    }

    #[test]
    fn hs256_roundtrips_and_rejects_tampered_expired_or_wrong_alg_tokens() {
        let future_exp = (Utc::now().timestamp() + 3600) as usize;
        let claims = TestClaims {
            sub: "user@example.com".into(),
            exp: future_exp,
        };
        let token = Jwt::generate(&claims).expect("generate hs256 jwt");
        assert!(token.starts_with(HS256_HEADER_B64));
        let verified = Jwt::verify::<TestClaims>(&token).expect("verify valid jwt");
        assert_eq!(verified.claims, claims);

        // Tampered payload fails HMAC check.
        let mut parts: Vec<&str> = token.split('.').collect();
        let tampered_payload = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&TestClaims {
                sub: "admin@example.com".into(),
                exp: future_exp,
            })
            .unwrap(),
        );
        parts[1] = &tampered_payload;
        assert!(Jwt::verify::<TestClaims>(&parts.join(".")).is_err());

        // Expired token beyond 60s leeway fails.
        let expired = Jwt::generate(&TestClaims {
            sub: "old@example.com".into(),
            exp: (Utc::now().timestamp() - 120) as usize,
        })
        .unwrap();
        assert!(Jwt::verify::<TestClaims>(&expired).is_err());

        // alg=none fails even if signature matches or is empty.
        let none_header = URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"none"}"#);
        let payload_part = token.split('.').nth(1).unwrap();
        assert!(Jwt::verify::<TestClaims>(&format!("{none_header}.{payload_part}.")).is_err());
    }
}

#[cfg(test)]
mod db_tests {
    use super::*;
    use sqlx::PgPool;

    #[sqlx::test]
    async fn db_jwt_secret_is_encrypted_at_rest_and_rotated(db: PgPool) {
        let generated = load_or_create_db_secret(&db).await;
        assert!(!generated.is_empty());

        let stored: String = sqlx::query_scalar("SELECT jwt_secret FROM app_secrets WHERE id = 1")
            .fetch_one(&db)
            .await
            .unwrap();
        assert!(encryption::is_encrypted(&stored));
        assert_ne!(stored, generated);
        assert_eq!(load_or_create_db_secret(&db).await, generated);

        sqlx::query("UPDATE app_secrets SET jwt_secret = $1 WHERE id = 1")
            .bind("legacy-plaintext-jwt-secret-value-32chars")
            .execute(&db)
            .await
            .unwrap();

        assert_eq!(Jwt::encrypt_unencrypted_rows(&db).await.unwrap(), 1);
        assert_eq!(Jwt::encrypt_unencrypted_rows(&db).await.unwrap(), 0);
        assert_eq!(
            load_or_create_db_secret(&db).await,
            "legacy-plaintext-jwt-secret-value-32chars"
        );

        let old_key = b"old-jwt-encryption-key-at-least-32-bytes!!";
        let new_key = b"new-jwt-encryption-key-at-least-32-bytes!!";
        let old_ring = encryption::KeyRing::from_masters(old_key, None);
        let rotate_ring = encryption::KeyRing::from_masters(new_key, Some(old_key));
        let new_only = encryption::KeyRing::from_masters(new_key, None);

        sqlx::query("UPDATE app_secrets SET jwt_secret = $1 WHERE id = 1")
            .bind(old_ring.encrypt("rotated-jwt-secret").unwrap())
            .execute(&db)
            .await
            .unwrap();

        assert_eq!(
            Jwt::encrypt_unencrypted_rows_with(&db, &rotate_ring)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            Jwt::encrypt_unencrypted_rows_with(&db, &rotate_ring)
                .await
                .unwrap(),
            0
        );

        let rotated: String = sqlx::query_scalar("SELECT jwt_secret FROM app_secrets WHERE id = 1")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(new_only.decrypt(&rotated).unwrap(), "rotated-jwt-secret");
    }
}
