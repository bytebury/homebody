use crate::domain::notification_event::{self, ALERT_EVENT_SPECS};
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::prelude::*;
use std::collections::HashMap;

pub struct SaveNotificationPreferencesUseCase {
    db: SharedDatabase,
}

impl SaveNotificationPreferencesUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn execute(&self, user: &User, fields: &HashMap<String, String>) -> Result<()> {
        let mut updates = Vec::with_capacity(ALERT_EVENT_SPECS.len());
        for spec in &ALERT_EVENT_SPECS {
            let enabled_key = format!("ev_{}", spec.key);
            let threshold_key = format!("thr_{}", spec.key);
            let enabled = fields.contains_key(&enabled_key);
            let threshold = fields
                .get(&threshold_key)
                .and_then(|v| v.trim().parse::<i32>().ok());
            updates.push((spec.event, enabled, threshold));
        }
        notification_event::save_preferences(self.db.as_ref(), user.id, &updates).await
    }
}
