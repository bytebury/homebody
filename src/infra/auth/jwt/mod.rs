use crate::infra::db::DbPool;
use crate::infra::encryption;
use crate::prelude::*;
use base64::Engine;
use jsonwebtoken::*;
use rand::RngExt;
use std::sync::OnceLock;

pub mod user_claims;

pub use user_claims::{SESSION_DAYS, UserClaims};

pub struct Jwt {}

struct JwtKeys {
    secret: String,
    encoding: EncodingKey,
    decoding: DecodingKey,
    validation: Validation,
}

impl JwtKeys {
    fn new(secret: String) -> Self {
        let encoding = EncodingKey::from_secret(secret.as_bytes());
        let decoding = DecodingKey::from_secret(secret.as_bytes());
        let validation = Validation::new(Algorithm::HS256);
        Self {
            secret,
            encoding,
            decoding,
            validation,
        }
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
        encode(&Header::new(Algorithm::HS256), claims, &keys().encoding)
            .map_err(|e| AppError::Internal(format!("Unable to generate JWT: {}", e)))
    }

    pub fn verify<T: DeserializeOwned>(token: &str) -> Result<TokenData<T>> {
        let k = keys();
        decode::<T>(token, &k.decoding, &k.validation)
            .map_err(|e| AppError::Internal(format!("Unable to authenticate user: {}", e)))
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
    use super::check_secret;

    #[test]
    fn rejects_missing_short_and_placeholder_secrets() {
        assert!(check_secret("").is_err());
        assert!(check_secret("CHANGE_ME_IN_PROD").is_err());
        assert!(check_secret("too-short").is_err());
        assert!(check_secret(&"a".repeat(32)).is_ok());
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
