use crate::domain::Access;
use crate::domain::user::User;
use crate::infra::db::DbPool;
use crate::infra::encryption;
use crate::prelude::*;

#[derive(Debug, Clone)]
pub struct PushSubscription {
    pub id: PrimaryKey,
    pub user_id: PrimaryKey,
    pub endpoint: String,
    pub p256dh: String,
    pub auth: String,
    pub device_label: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

impl Access<PushSubscription> for User {
    fn can_read(&self, sub: &PushSubscription) -> bool {
        self.id == sub.user_id || self.is_admin()
    }

    fn can_write(&self, sub: &PushSubscription) -> bool {
        self.id == sub.user_id || self.is_admin()
    }
}

struct PushSubscriptionRow {
    id: PrimaryKey,
    user_id: PrimaryKey,
    endpoint: String,
    p256dh: String,
    auth: String,
    device_label: String,
    created_at: DateTime<Utc>,
    last_used_at: Option<DateTime<Utc>>,
}

impl PushSubscriptionRow {
    fn decrypt(self) -> Result<PushSubscription> {
        Ok(PushSubscription {
            id: self.id,
            user_id: self.user_id,
            endpoint: encryption::decrypt(&self.endpoint)?,
            p256dh: encryption::decrypt(&self.p256dh)?,
            auth: encryption::decrypt(&self.auth)?,
            device_label: self.device_label,
            created_at: self.created_at,
            last_used_at: self.last_used_at,
        })
    }
}

fn hash_endpoint(endpoint: &str) -> String {
    encryption::push_endpoint_hash(endpoint)
}

impl PushSubscription {
    pub fn display_device(&self) -> &str {
        if self.device_label.trim().is_empty() {
            "Browser / Mobile PWA"
        } else {
            self.device_label.as_str()
        }
    }

    pub async fn upsert(
        db: &DbPool,
        user_id: PrimaryKey,
        endpoint: &str,
        p256dh: &str,
        auth: &str,
        device_label: &str,
    ) -> Result<Self> {
        let endpoint = endpoint.trim();
        let p256dh = p256dh.trim();
        let auth = auth.trim();
        let device_label: String = device_label.trim().chars().take(80).collect();

        if endpoint.is_empty()
            || endpoint.len() > 2048
            || crate::infra::plugins::hooks::validate_webhook_url(endpoint).is_err()
        {
            return Err(AppError::BadRequest(
                "Push endpoint must be a valid public HTTPS URL.".to_string(),
            ));
        }
        if p256dh.is_empty() || auth.is_empty() {
            return Err(AppError::BadRequest(
                "Push encryption keys (p256dh and auth) are required.".to_string(),
            ));
        }

        let endpoint_hash = hash_endpoint(endpoint);
        let encrypted_endpoint = encryption::encrypt(endpoint)?;
        let encrypted_p256dh = encryption::encrypt(p256dh)?;
        let encrypted_auth = encryption::encrypt(auth)?;

        let row = sqlx::query_as!(
            PushSubscriptionRow,
            r#"
            INSERT INTO push_subscriptions (user_id, endpoint_hash, endpoint, p256dh, auth, device_label)
            VALUES ($1, $2, $3, $4, $5, $6)
            ON CONFLICT (user_id, endpoint_hash)
            DO UPDATE SET
                endpoint = EXCLUDED.endpoint,
                p256dh = EXCLUDED.p256dh,
                auth = EXCLUDED.auth,
                device_label = EXCLUDED.device_label
            RETURNING id, user_id, endpoint, p256dh, auth, device_label, created_at, last_used_at
            "#,
            user_id,
            endpoint_hash,
            encrypted_endpoint,
            encrypted_p256dh,
            encrypted_auth,
            device_label,
        )
        .fetch_one(db)
        .await?;

        row.decrypt()
    }

    pub async fn exists_for_user(db: &DbPool, user_id: PrimaryKey) -> Result<bool> {
        let exists = sqlx::query_scalar!(
            r#"SELECT EXISTS(SELECT 1 FROM push_subscriptions WHERE user_id = $1) AS "exists!""#,
            user_id,
        )
        .fetch_one(db)
        .await?;
        Ok(exists)
    }

    pub async fn list_for_user(db: &DbPool, user_id: PrimaryKey) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            PushSubscriptionRow,
            r#"
            SELECT id, user_id, endpoint, p256dh, auth, device_label, created_at, last_used_at
              FROM push_subscriptions
             WHERE user_id = $1
             ORDER BY created_at DESC
            "#,
            user_id,
        )
        .fetch_all(db)
        .await?;

        rows.into_iter().map(PushSubscriptionRow::decrypt).collect()
    }

    pub async fn find_by_id(db: &DbPool, id: PrimaryKey) -> Result<Self> {
        let row = sqlx::query_as!(
            PushSubscriptionRow,
            r#"
            SELECT id, user_id, endpoint, p256dh, auth, device_label, created_at, last_used_at
              FROM push_subscriptions
             WHERE id = $1
            "#,
            id,
        )
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::NotFound("Push subscription not found.".to_string()))?;

        row.decrypt()
    }

    pub async fn delete_by_id(db: &DbPool, id: PrimaryKey) -> Result<()> {
        sqlx::query!("DELETE FROM push_subscriptions WHERE id = $1", id)
            .execute(db)
            .await?;
        Ok(())
    }

    pub async fn delete_by_endpoint(
        db: &DbPool,
        user_id: PrimaryKey,
        endpoint: &str,
    ) -> Result<()> {
        let endpoint_hash = hash_endpoint(endpoint.trim());
        sqlx::query!(
            "DELETE FROM push_subscriptions WHERE user_id = $1 AND endpoint_hash = $2",
            user_id,
            endpoint_hash,
        )
        .execute(db)
        .await?;
        Ok(())
    }

    pub async fn mark_used(db: &DbPool, id: PrimaryKey) -> Result<()> {
        sqlx::query!(
            "UPDATE push_subscriptions SET last_used_at = NOW() WHERE id = $1",
            id
        )
        .execute(db)
        .await?;
        Ok(())
    }
}
