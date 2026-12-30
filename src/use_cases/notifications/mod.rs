use crate::infra::db::SharedDatabase;
use crate::use_cases::notifications::manage_notification_channels_use_case::ManageNotificationChannelsUseCase;
use crate::use_cases::notifications::manage_push_subscriptions_use_case::ManagePushSubscriptionsUseCase;
use crate::use_cases::notifications::save_notification_preferences_use_case::SaveNotificationPreferencesUseCase;

pub mod manage_notification_channels_use_case;
pub mod manage_push_subscriptions_use_case;
pub mod save_notification_preferences_use_case;

pub struct NotificationUseCases {
    pub push: ManagePushSubscriptionsUseCase,
    pub channels: ManageNotificationChannelsUseCase,
    pub preferences: SaveNotificationPreferencesUseCase,
}

impl NotificationUseCases {
    pub fn new(db: SharedDatabase) -> Self {
        Self {
            push: ManagePushSubscriptionsUseCase::new(db.clone()),
            channels: ManageNotificationChannelsUseCase::new(db.clone()),
            preferences: SaveNotificationPreferencesUseCase::new(db),
        }
    }
}
