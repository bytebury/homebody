use crate::domain::user::User;
use crate::infra::db::DbPool;
use crate::prelude::*;
use rand::RngExt;
use sha2::{Digest, Sha256};

const TOKEN_PREFIX: &str = "hb_pat_";
const MAX_ACTIVE_TOKENS_PER_USER: i64 = 25;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiToken {
    pub id: PrimaryKey,
    pub user_id: PrimaryKey,
    pub name: String,
    pub token_prefix: String,
    pub scopes: String,
    pub last_used_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl ApiToken {
    pub fn can_write(&self) -> bool {
        self.scopes
            .split(',')
            .any(|s| s.trim().eq_ignore_ascii_case("write"))
    }

    pub fn scope_label(&self) -> &'static str {
        if self.can_write() {
            "Read & Write"
        } else {
            "Read-only"
        }
    }

    pub fn scope_badge_class(&self) -> &'static str {
        if self.can_write() {
            "badge-success"
        } else {
            "badge-neutral"
        }
    }

    /// Generates a fresh Personal Access Token, stores only its SHA-256 digest
    /// and short display prefix, and returns `(ApiToken, raw_plaintext_token)`.
    pub async fn create(
        db: &DbPool,
        user_id: PrimaryKey,
        name: &str,
        scopes: &str,
    ) -> Result<(Self, String)> {
        let clean_name = name.trim();
        if clean_name.is_empty() || clean_name.chars().count() > 64 {
            return Err(AppError::BadRequest(
                "Token name must be between 1 and 64 characters.".to_string(),
            ));
        }

        let normalized_scopes = normalize_scopes(scopes);

        let active_count: i64 = sqlx::query_scalar!(
            "SELECT COUNT(*) FROM api_tokens WHERE user_id = $1 AND revoked_at IS NULL",
            user_id
        )
        .fetch_one(db)
        .await?
        .unwrap_or(0);
        if active_count >= MAX_ACTIVE_TOKENS_PER_USER {
            return Err(AppError::BadRequest(format!(
                "You can have at most {MAX_ACTIVE_TOKENS_PER_USER} active API tokens. Revoke an unused token first."
            )));
        }

        let raw_token = generate_raw_token();
        let display_prefix = display_prefix(&raw_token);
        let token_hash = hash_token(&raw_token);

        let token = sqlx::query_as!(
            ApiToken,
            r#"
            INSERT INTO api_tokens (user_id, name, token_prefix, token_hash, scopes)
            VALUES ($1, $2, $3, $4, $5)
            RETURNING id, user_id, name, token_prefix, scopes,
                      last_used_at, expires_at, created_at, revoked_at
            "#,
            user_id,
            clean_name,
            display_prefix,
            token_hash,
            normalized_scopes,
        )
        .fetch_one(db)
        .await?;

        Ok((token, raw_token))
    }

    pub async fn list_active_for_user(db: &DbPool, user_id: PrimaryKey) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            ApiToken,
            r#"
            SELECT id, user_id, name, token_prefix, scopes,
                   last_used_at, expires_at, created_at, revoked_at
              FROM api_tokens
             WHERE user_id = $1
               AND revoked_at IS NULL
             ORDER BY created_at DESC, id DESC
            "#,
            user_id
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn revoke(db: &DbPool, user_id: PrimaryKey, token_id: PrimaryKey) -> Result<bool> {
        let res = sqlx::query!(
            r#"
            UPDATE api_tokens
               SET revoked_at = NOW()
             WHERE id = $1
               AND user_id = $2
               AND revoked_at IS NULL
            "#,
            token_id,
            user_id
        )
        .execute(db)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Authenticates a `Bearer hb_pat_...` token, returning the token metadata
    /// and its owning `User`. Rejects revoked, expired, or locked accounts.
    pub async fn authenticate(db: &DbPool, raw_token: &str) -> Result<(Self, User)> {
        let trimmed = raw_token.trim();
        if !trimmed.starts_with(TOKEN_PREFIX) || trimmed.len() < TOKEN_PREFIX.len() + 32 {
            return Err(AppError::Unauthorized);
        }
        let digest = hash_token(trimmed);
        let token = sqlx::query_as!(
            ApiToken,
            r#"
            SELECT id, user_id, name, token_prefix, scopes,
                   last_used_at, expires_at, created_at, revoked_at
              FROM api_tokens
             WHERE token_hash = $1
               AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > NOW())
            "#,
            digest
        )
        .fetch_optional(db)
        .await?
        .ok_or(AppError::Unauthorized)?;

        let user = User::find_by_id(db, token.user_id)
            .await
            .map_err(|_| AppError::Unauthorized)?;
        if user.locked {
            return Err(AppError::Forbidden(
                "This account is currently locked.".to_string(),
            ));
        }
        if !user.verified {
            return Err(AppError::Unauthorized);
        }

        // Update last_used_at in the background at most once per minute (0ms MCP latency).
        let needs_touch = token
            .last_used_at
            .is_none_or(|ts| Utc::now().signed_duration_since(ts) > chrono::Duration::seconds(60));
        if needs_touch {
            let db_bg = db.clone();
            let token_id = token.id;
            tokio::spawn(async move {
                let _ = sqlx::query!(
                    "UPDATE api_tokens SET last_used_at = NOW() WHERE id = $1",
                    token_id
                )
                .execute(&db_bg)
                .await;
            });
        }

        Ok((token, user))
    }
}

pub fn normalize_scopes(raw: &str) -> &'static str {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "read,write" | "write" | "read_write" | "readwrite" => "read,write",
        _ => "read",
    }
}

fn generate_raw_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill(&mut bytes);
    let mut out = String::with_capacity(TOKEN_PREFIX.len() + 64);
    out.push_str(TOKEN_PREFIX);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn display_prefix(raw_token: &str) -> String {
    raw_token.chars().take(TOKEN_PREFIX.len() + 8).collect()
}

pub fn hash_token(raw_token: &str) -> String {
    let digest = Sha256::digest(raw_token.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_prefixed_tokens_and_deterministic_sha256_hashes() {
        let t1 = generate_raw_token();
        let t2 = generate_raw_token();
        assert!(t1.starts_with("hb_pat_"));
        assert_eq!(t1.len(), 7 + 64);
        assert_ne!(t1, t2);
        assert_eq!(display_prefix(&t1).len(), 15);
        assert_eq!(hash_token(&t1).len(), 64);
        assert_eq!(hash_token(&t1), hash_token(&t1));
        assert_ne!(hash_token(&t1), hash_token(&t2));
    }

    #[test]
    fn normalizes_read_and_write_scopes() {
        assert_eq!(normalize_scopes("read"), "read");
        assert_eq!(normalize_scopes("read_only"), "read");
        assert_eq!(normalize_scopes("read,write"), "read,write");
        assert_eq!(normalize_scopes("write"), "read,write");
        // Fail closed to read-only on empty or unrecognized scopes.
        assert_eq!(normalize_scopes(""), "read");
        assert_eq!(normalize_scopes("unknown"), "read");
    }
}
