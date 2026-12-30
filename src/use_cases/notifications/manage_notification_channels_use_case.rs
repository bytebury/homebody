use crate::domain::notification_event::{self, ChannelKind, NotificationChannel};
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::infra::rate_limit::RateLimiter;
use crate::prelude::*;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

static TEST_CHANNEL_LIMITER: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(5, Duration::from_secs(60)));

pub struct ManageNotificationChannelsUseCase {
    db: SharedDatabase,
}

impl ManageNotificationChannelsUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn create(
        &self,
        user: &User,
        kind: ChannelKind,
        name: &str,
        url: &str,
        secret: &str,
    ) -> Result<NotificationChannel> {
        notification_event::create_channel(self.db.as_ref(), user.id, kind, name, url, secret).await
    }

    pub async fn toggle(&self, user: &User, channel_id: PrimaryKey) -> Result<bool> {
        notification_event::toggle_channel(self.db.as_ref(), user.id, channel_id).await
    }

    pub async fn delete(&self, user: &User, channel_id: PrimaryKey) -> Result<()> {
        notification_event::delete_channel(self.db.as_ref(), user.id, channel_id).await
    }

    pub async fn send_test(&self, user: &User, channel_id: PrimaryKey) -> Result<(bool, String)> {
        let key = format!("channel-test:{}", user.id);
        if !TEST_CHANNEL_LIMITER.allow(&key, Instant::now()) {
            return Err(AppError::TooManyRequests(
                "Too many channel test requests. Wait a minute before testing again.".into(),
            ));
        }
        crate::infra::alerts::send_test_to_channel(self.db.as_ref(), user.id, channel_id).await
    }
}
