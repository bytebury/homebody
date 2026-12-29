//! Outgoing application events published through Bytebury Webhooks
//! (`bibby::Bibby::webhooks()`).
//!
//! Every event is namespaced under [`NAMESPACE`] (e.g.
//! `homebody.user.created`) and published asynchronously in the
//! background so webhook delivery never slows down or fails a user request.

use crate::domain::release_note::ReleaseNote;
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

pub fn release_note_published(blog: &ReleaseNote) {
    emit(
        "release.published",
        json!({
            "release_id": blog.id,
            "title": blog.title,
            "slug": blog.slug(),
            "author_id": blog.user_id,
        }),
    );
}

pub fn release_note_deleted(blog: &ReleaseNote) {
    emit(
        "release.deleted",
        json!({
            "release_id": blog.id,
            "title": blog.title,
        }),
    );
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
}
