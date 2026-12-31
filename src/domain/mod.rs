pub mod announcement;
pub mod api_token;
pub mod avatar;
pub mod billing;
pub mod city;
pub mod country;
pub mod cron_job;
pub mod deployment;
pub mod environment;
pub mod failover;
pub mod feature_toggle;
pub mod fleet;
pub mod load_balancer;
pub mod notification_event;
pub mod one_time_passcode;
pub mod plugin;
pub mod project;
pub mod project_template;
pub mod push_subscription;
pub mod region;
pub mod release_note;
pub mod release_note_image;
pub mod service;
pub mod sign_in;
pub mod status_page;
pub mod system_status;
pub mod team;
pub mod upload;
pub mod usage;
pub mod user;
pub mod user_activity;
pub mod user_flag;
pub mod user_note;
pub mod value_objects;
pub mod worm_audit;

use crate::prelude::*;

/// Resource-level authorization. Implement `can_read` / `can_write` on the
/// principal type (e.g. `User`) for each entity it should be able to act on.
pub trait Access<T> {
    fn can_read(&self, _entity: &T) -> bool {
        true
    }
    fn can_write(&self, _entity: &T) -> bool {
        false
    }
}

/// Boundary validation for inbound form/request bodies. Return an
/// `AppError::BadRequest` describing the first problem; its message is what the
/// user sees (a 400 body the frontend surfaces as a toast). Prefer the
/// `ValidatedForm<T>` extractor over calling this by hand so a handler can't
/// forget to run it.
pub trait Validate {
    fn validate(&self) -> Result<()>;
}
