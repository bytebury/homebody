use crate::domain::push_subscription::PushSubscription;
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::infra::push::{self, PushDeliveryReport, PushMessage};
use crate::infra::rate_limit::RateLimiter;
use crate::prelude::*;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

const MAX_PUSH_SUBSCRIPTIONS_PER_USER: i64 = 25;

static TEST_PUSH_LIMITER: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(5, Duration::from_secs(60)));

pub struct ManagePushSubscriptionsUseCase {
    db: SharedDatabase,
}

impl ManagePushSubscriptionsUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn subscribe(
        &self,
        user: &User,
        endpoint: &str,
        p256dh: &str,
        auth: &str,
        device_label: &str,
    ) -> Result<PushSubscription> {
        let endpoint_hash = crate::infra::encryption::push_endpoint_hash(endpoint.trim());
        let existing_count = sqlx::query_scalar!(
            "SELECT COUNT(*) FROM push_subscriptions WHERE user_id = $1 AND endpoint_hash <> $2",
            user.id,
            endpoint_hash
        )
        .fetch_one(self.db.as_ref())
        .await?
        .unwrap_or(0);
        if existing_count >= MAX_PUSH_SUBSCRIPTIONS_PER_USER {
            return Err(AppError::BadRequest(format!(
                "You can register at most {MAX_PUSH_SUBSCRIPTIONS_PER_USER} push devices. Remove an old device first."
            )));
        }
        PushSubscription::upsert(
            self.db.as_ref(),
            user.id,
            endpoint,
            p256dh,
            auth,
            device_label,
        )
        .await
    }

    pub async fn unsubscribe(&self, user: &User, endpoint: &str) -> Result<()> {
        PushSubscription::delete_by_endpoint(self.db.as_ref(), user.id, endpoint).await
    }

    pub async fn delete_device(&self, user: &User, subscription_id: PrimaryKey) -> Result<()> {
        let sub = PushSubscription::find_by_id(self.db.as_ref(), subscription_id).await?;
        user.ensure_can_write(&sub)?;
        PushSubscription::delete_by_id(self.db.as_ref(), sub.id).await
    }

    pub async fn send_test(&self, user: &User) -> Result<PushDeliveryReport> {
        let key = format!("push-test:{}", user.id);
        if !TEST_PUSH_LIMITER.allow(&key, Instant::now()) {
            return Err(AppError::TooManyRequests(
                "Too many test push requests. Wait a minute before testing again.".into(),
            ));
        }
        push::send_to_user(
            self.db.as_ref(),
            user.id,
            &PushMessage::info(
                "Homebody Server Buddy",
                "Push alerts are live! You'll get notified when deploys finish or services fail.",
                "/projects",
                "homebody-test",
            ),
        )
        .await
    }
}
