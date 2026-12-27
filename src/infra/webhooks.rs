//! Outgoing application events published through Bytebury Webhooks
//! (`bibby::Bibby::webhooks()`).
//!
//! Every event is namespaced under [`NAMESPACE`] (e.g.
//! `homebody.user.created`) and published asynchronously in the
//! background so webhook delivery never slows down or fails a user request.

use crate::domain::app_settings::AppSettings;
use crate::domain::blog::Blog;
use crate::domain::user::{AuthProvider, Role, User};
use crate::infra::bytebury;
use crate::prelude::*;
use bibby::webhooks::PublishEventRequest;
use serde_json::{Value, json};

pub const NAMESPACE: &str = "homebody";

/// Publishes `{NAMESPACE}.{event}` in the background via Bytebury Webhooks.
/// No-op in unit tests where `BYTEBURY_API_TOKEN` is unset.
pub fn emit(event: &str, payload: Value) {
    let Some(client) = bytebury::from_env() else {
        return;
    };
    let request = build_event(event, payload);
    let client = client.clone();
    tokio::spawn(async move {
        if let Err(error) = client.webhooks().publish_event(&request).await {
            warn!(
                %error,
                event = %request.event_type,
                "could not publish Bytebury webhook event"
            );
        }
    });
}

fn build_event(event: &str, payload: Value) -> PublishEventRequest {
    PublishEventRequest {
        event_type: format!("{NAMESPACE}.{event}"),
        payload,
        idempotency_key: None,
    }
}

fn user_created_event(
    user_id: PrimaryKey,
    auth_provider: &AuthProvider,
    role: &Role,
    verified: bool,
) -> PublishEventRequest {
    build_event(
        "user.created",
        json!({
            "user_id": user_id,
            "auth_provider": auth_provider,
            "role": role,
            "verified": verified,
        }),
    )
}

pub fn user_created(user: &User) {
    let request = user_created_event(user.id, &user.auth_provider, &user.role, user.verified);
    emit("user.created", request.payload);
}

fn user_verified_event(user_id: PrimaryKey) -> PublishEventRequest {
    build_event(
        "user.verified",
        json!({
            "user_id": user_id,
        }),
    )
}

pub fn user_verified(user: &User) {
    let request = user_verified_event(user.id);
    emit("user.verified", request.payload);
}

fn user_deleted_event(user_id: PrimaryKey) -> PublishEventRequest {
    build_event(
        "user.deleted",
        json!({
            "user_id": user_id,
        }),
    )
}

pub fn user_deleted(user: &User) {
    let request = user_deleted_event(user.id);
    emit("user.deleted", request.payload);
}

pub fn blog_published(blog: &Blog) {
    emit(
        "blog.published",
        json!({
            "blog_id": blog.id,
            "title": blog.title,
            "slug": blog.slug(),
            "author_id": blog.user_id,
        }),
    );
}

pub fn blog_deleted(blog: &Blog) {
    emit(
        "blog.deleted",
        json!({
            "blog_id": blog.id,
            "title": blog.title,
        }),
    );
}

fn settings_updated_event(
    settings: &AppSettings,
    updated_by_id: PrimaryKey,
) -> PublishEventRequest {
    build_event(
        "settings.updated",
        json!({
            "app_name": settings.app_name,
            "site_url": settings.site_url,
            "seo_default_title": settings.seo_default_title,
            "seo_default_description": settings.seo_default_description,
            "seo_default_image": settings.seo_default_image,
            "seo_twitter_handle": settings.seo_twitter_handle,
            "seo_robots": settings.seo_robots,
            "web_app_name": settings.web_app_name,
            "web_app_short_name": settings.web_app_short_name,
            "web_app_theme_color": settings.web_app_theme_color,
            "web_app_background_color": settings.web_app_background_color,
            "web_app_display": settings.web_app_display,
            "web_app_service_worker": settings.web_app_service_worker,
            "stripe_monthly_pro": settings.stripe_monthly_pro,
            "stripe_annual_pro": settings.stripe_annual_pro,
            "oauth_allowed_targets": settings.oauth_allowed_targets,
            "updated_by_id": updated_by_id,
        }),
    )
}

pub fn settings_updated(settings: &AppSettings, updated_by: &User) {
    let request = settings_updated_event(settings, updated_by.id);
    emit("settings.updated", request.payload);
}

#[cfg(test)]
mod tests {
    use super::*;

    const FORBIDDEN_PII_KEYS: &[&str] = &[
        "email",
        "full_name",
        "first_name",
        "last_name",
        "ip",
        "last_known_ip",
        "updated_by_email",
    ];

    fn assert_no_pii_keys(payload: &Value) {
        let obj = payload
            .as_object()
            .expect("event payload should be an object");
        for key in FORBIDDEN_PII_KEYS {
            assert!(
                !obj.contains_key(*key),
                "webhook payload must not contain PII key {key:?}: {payload}"
            );
        }
    }

    #[test]
    fn namespaces_every_event_under_homebody() {
        let req = build_event("user.created", json!({ "user_id": 1 }));
        assert_eq!(req.event_type, "homebody.user.created");
        assert_eq!(req.payload["user_id"], 1);
    }

    #[test]
    fn user_events_emit_ids_without_pii() {
        let created = user_created_event(42, &AuthProvider::Email, &Role::Free, false);
        assert_eq!(created.event_type, "homebody.user.created");
        assert_eq!(created.payload["user_id"], 42);
        assert_no_pii_keys(&created.payload);

        let verified = user_verified_event(42);
        assert_eq!(verified.event_type, "homebody.user.verified");
        assert_eq!(verified.payload["user_id"], 42);
        assert_no_pii_keys(&verified.payload);

        let deleted = user_deleted_event(42);
        assert_eq!(deleted.event_type, "homebody.user.deleted");
        assert_eq!(deleted.payload["user_id"], 42);
        assert_no_pii_keys(&deleted.payload);
    }

    #[test]
    fn builds_settings_updated_event_without_pii() {
        let settings = AppSettings {
            app_name: "Acme".to_string(),
            site_url: "https://acme.example.com".to_string(),
            ..AppSettings::default()
        };
        let req = settings_updated_event(&settings, 7);
        assert_eq!(req.event_type, "homebody.settings.updated");
        assert_eq!(req.payload["app_name"], "Acme");
        assert_eq!(req.payload["site_url"], "https://acme.example.com");
        assert_eq!(req.payload["updated_by_id"], 7);
        assert_no_pii_keys(&req.payload);
    }
}
