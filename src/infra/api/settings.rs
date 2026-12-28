use crate::domain::avatar::{self, AvatarChoice, PIXEL_AVATARS};
use crate::domain::notification_event::{
    self, ALERT_EVENT_SPECS, ChannelKind, NotificationCategoryGroup, NotificationChannelView,
    NotificationEvent,
};
use crate::domain::push_subscription::PushSubscription;
use crate::domain::user::{NameForm, NameUpdate, User};
use crate::infra::alerts;
use crate::infra::api::SharedContext;
use crate::infra::api::auth::clear_auth_cookie;
use crate::infra::api::extract::current_user::CurrentUser;
use crate::infra::api::extract::image_upload::AvatarUpload;
use crate::infra::auth::local_auth;
use crate::infra::connect;
use crate::infra::images::MAX_IMAGE_BYTES;
use crate::infra::origin;
use crate::infra::push::{self, PushMessage};
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Form, Json, Router};
use axum_extra::extract::CookieJar;

// Settings only ever touch the caller's own rows (except delete_push_device,
// which explicitly enforces `Access<PushSubscription>`).
pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/settings", get(settings_page).patch(update_name))
        .route("/settings/avatar", post(choose_pixel_avatar))
        .route(
            "/settings/password",
            post(set_local_password).delete(remove_local_password),
        )
        .route("/settings/pair-phone", get(pair_phone_modal))
        .route("/settings/sessions", delete(sign_out_everywhere))
        .route(
            "/settings/photo",
            post(upload_photo)
                .delete(remove_photo)
                .layer(DefaultBodyLimit::max(MAX_IMAGE_BYTES + 64 * 1024)),
        )
        .route(
            "/settings/push/subscribe",
            post(subscribe_push).delete(unsubscribe_push),
        )
        .route("/settings/push/test", post(send_test_push))
        .route("/settings/push/{id}", delete(delete_push_device))
        .route(
            "/settings/notifications/preferences",
            post(save_notification_preferences),
        )
        .route(
            "/settings/notifications/bell-badge",
            get(notifications_bell_badge),
        )
        .route("/settings/notifications/feed", get(notifications_bell_feed))
        .route(
            "/settings/notifications/read-all",
            post(mark_notifications_read),
        )
        .route("/settings/notifications", delete(clear_notifications))
        .route(
            "/settings/notifications/channels",
            post(create_notification_channel),
        )
        .route(
            "/settings/notifications/channels/{id}/toggle",
            post(toggle_notification_channel),
        )
        .route(
            "/settings/notifications/channels/{id}/test",
            post(test_notification_channel),
        )
        .route(
            "/settings/notifications/channels/{id}",
            delete(delete_notification_channel),
        )
}

#[derive(Template, WebTemplate)]
#[template(path = "settings/settings.html")]
struct SettingsTemplate {
    shared: SharedContext,
    user: User,
    vapid_public_key: &'static str,
    push_subscriptions: Vec<PushSubscription>,
    notification_groups: Vec<NotificationCategoryGroup>,
    active_notification_count: usize,
    total_notification_count: usize,
    notification_channels: Vec<NotificationChannelView>,
    enabled_channel_count: usize,
    channel_notice: Option<String>,
    channel_error: Option<String>,
    recent_alerts: Vec<NotificationEvent>,
    unread_alert_count: usize,
    pixel_avatars: &'static [AvatarChoice],
}

async fn settings_page(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
) -> Result<impl IntoResponse> {
    let push_subscriptions = PushSubscription::list_for_user(state.db.as_ref(), user.id).await?;
    let (notification_groups, active_notification_count) =
        notification_event::list_preferences_grouped(state.db.as_ref(), user.id).await?;
    let notification_channels =
        notification_event::list_channel_views_for_user(state.db.as_ref(), user.id)
            .await
            .unwrap_or_default();
    let enabled_channel_count = notification_channels.iter().filter(|c| c.enabled).count();
    let recent_alerts = notification_event::list_recent_for_user(state.db.as_ref(), user.id, 25)
        .await
        .unwrap_or_default();
    let unread_alert_count = recent_alerts.iter().filter(|a| a.is_unread()).count();
    let shared = SharedContext::new(&state)
        .await
        .with_user(Some(user.clone()))
        .with_canonical_path("/settings")
        .with_meta(PageMeta::private("Settings"));
    Ok(SettingsTemplate {
        shared,
        user,
        vapid_public_key: push::public_vapid_key(),
        push_subscriptions,
        notification_groups,
        active_notification_count,
        total_notification_count: ALERT_EVENT_SPECS.len(),
        notification_channels,
        enabled_channel_count,
        channel_notice: None,
        channel_error: None,
        recent_alerts,
        unread_alert_count,
        pixel_avatars: &PIXEL_AVATARS,
    })
}

#[derive(Deserialize)]
struct LocalPasswordForm {
    password: String,
    #[serde(default)]
    confirm_password: String,
}

async fn set_local_password(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    Form(form): Form<LocalPasswordForm>,
) -> Result<impl IntoResponse> {
    if connect::is_relay_enabled() {
        return Err(AppError::Forbidden(
            "Local passwords are only used on self-hosted Homebody servers.".into(),
        ));
    }
    if !form.confirm_password.is_empty() && form.password != form.confirm_password {
        return Err(AppError::BadRequest("Passwords do not match.".into()));
    }
    local_auth::set_user_password(state.db.as_ref(), user.id, &form.password).await?;
    Ok(refresh!(&headers))
}

async fn remove_local_password(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    local_auth::clear_user_password(state.db.as_ref(), user.id).await?;
    Ok(refresh!(&headers))
}

#[derive(Template, WebTemplate)]
#[template(path = "settings/_pair_phone_modal.html")]
struct PairPhoneModal {
    pair_url: String,
    qr_svg: String,
    expires_minutes: i64,
    is_public_https: bool,
}

async fn pair_phone_modal(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let base_url = if let Some(cfg) = connect::load_client(state.db.as_ref()).await? {
        cfg.dashboard_url
    } else {
        origin::resolve(Some(&headers))
    };
    let is_public_https = base_url.starts_with("https://");
    let info = local_auth::create_pair_token(state.db.as_ref(), user.id, &base_url).await?;
    Ok(PairPhoneModal {
        pair_url: info.pair_url,
        qr_svg: info.qr_svg,
        expires_minutes: info.expires_minutes,
        is_public_https,
    })
}

#[derive(Deserialize)]
struct PixelAvatarForm {
    slug: String,
}

async fn choose_pixel_avatar(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    Form(form): Form<PixelAvatarForm>,
) -> Result<impl IntoResponse> {
    if !connect::is_relay_enabled() || !user.signs_in_with_email() {
        return Err(AppError::Forbidden(
            "Profile avatars are managed through your homebody.cloud / Google account.".into(),
        ));
    }
    let url = avatar::preset_url(&form.slug)
        .ok_or_else(|| AppError::BadRequest("Unknown pixel avatar.".into()))?;
    User::set_image_url(state.db.as_ref(), user.id, &url).await?;
    Ok(refresh!(&headers))
}

async fn update_name(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    Form(form): Form<NameForm>,
) -> Result<impl IntoResponse> {
    if !connect::is_relay_enabled() || !user.signs_in_with_email() {
        return Err(AppError::Forbidden(
            "Profile names are managed through your homebody.cloud / Google account.".into(),
        ));
    }
    let update = NameUpdate::try_from(form)?;
    User::update_name(state.db.as_ref(), user.id, &update).await?;
    Ok(refresh!(&headers))
}

/// Ends every session the account has, this one included, e.g. after a
/// lost device.
async fn sign_out_everywhere(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    cookies: CookieJar,
) -> Result<impl IntoResponse> {
    User::end_all_sessions(state.db.as_ref(), user.id).await?;
    let cookies = cookies.remove(clear_auth_cookie());
    Ok((cookies, redirect!("/", &headers)))
}

/// Uploads the caller's own profile photo. The use case refuses Google
/// accounts and a switched-off toggle.
async fn upload_photo(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    AvatarUpload(bytes): AvatarUpload,
) -> Result<impl IntoResponse> {
    state
        .user_use_cases
        .change_profile_photo
        .execute(&user, Some(bytes))
        .await?;
    Ok(refresh!(&headers))
}

/// Goes back to a farm-animal avatar.
async fn remove_photo(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    state
        .user_use_cases
        .change_profile_photo
        .execute(&user, None)
        .await?;
    Ok(refresh!(&headers))
}

#[derive(Deserialize)]
struct PushSubscribePayload {
    endpoint: String,
    p256dh: String,
    auth: String,
    #[serde(default)]
    device_label: String,
}

async fn subscribe_push(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    Json(payload): Json<PushSubscribePayload>,
) -> Result<impl IntoResponse> {
    let sub = PushSubscription::upsert(
        state.db.as_ref(),
        user.id,
        &payload.endpoint,
        &payload.p256dh,
        &payload.auth,
        &payload.device_label,
    )
    .await?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "id": sub.id,
    })))
}

#[derive(Deserialize)]
struct PushUnsubscribePayload {
    endpoint: String,
}

async fn unsubscribe_push(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    Json(payload): Json<PushUnsubscribePayload>,
) -> Result<impl IntoResponse> {
    PushSubscription::delete_by_endpoint(state.db.as_ref(), user.id, &payload.endpoint).await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn delete_push_device(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let sub = PushSubscription::find_by_id(state.db.as_ref(), id).await?;
    user.ensure_can_write(&sub)?;
    PushSubscription::delete_by_id(state.db.as_ref(), sub.id).await?;
    Ok(refresh!(&headers))
}

async fn send_test_push(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
) -> Result<impl IntoResponse> {
    let report = push::send_to_user(
        state.db.as_ref(),
        user.id,
        &PushMessage::info(
            "Homebody Server Buddy",
            "Push alerts are live! You'll get notified when deploys finish or services fail.",
            "/projects",
            "homebody-test",
        ),
    )
    .await?;

    Ok(Json(serde_json::json!({
        "ok": true,
        "attempted": report.attempted,
        "delivered": report.delivered,
        "pruned": report.pruned,
        "failed": report.failed,
    })))
}

async fn save_notification_preferences(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    Form(fields): Form<std::collections::HashMap<String, String>>,
) -> Result<impl IntoResponse> {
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
    notification_event::save_preferences(state.db.as_ref(), user.id, &updates).await?;
    Ok(refresh!(&headers))
}

#[derive(Template, WebTemplate)]
#[template(path = "_partials/_bell_badge.html")]
struct BellBadgeTemplate {
    unread_count: i64,
}

async fn notifications_bell_badge(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
) -> Result<impl IntoResponse> {
    let unread_count = notification_event::count_unread_for_user(state.db.as_ref(), user.id)
        .await
        .unwrap_or(0);
    Ok(BellBadgeTemplate { unread_count })
}

#[derive(Template, WebTemplate)]
#[template(path = "settings/_bell_feed.html")]
struct BellFeedTemplate {
    alerts: Vec<NotificationEvent>,
    unread_count: usize,
    clear_badge_oob: bool,
}

async fn notifications_bell_feed(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
) -> Result<impl IntoResponse> {
    let alerts = notification_event::list_recent_for_user(state.db.as_ref(), user.id, 10)
        .await
        .unwrap_or_default();
    let unread_count = alerts.iter().filter(|a| a.is_unread()).count();
    Ok(BellFeedTemplate {
        alerts,
        unread_count,
        clear_badge_oob: false,
    })
}

async fn mark_notifications_read(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
) -> Result<axum::response::Response> {
    notification_event::mark_all_read(state.db.as_ref(), user.id).await?;
    let is_bell = headers
        .get("HX-Target")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t == "nav-bell-feed");
    if is_bell {
        let alerts = notification_event::list_recent_for_user(state.db.as_ref(), user.id, 10)
            .await
            .unwrap_or_default();
        return Ok(BellFeedTemplate {
            alerts,
            unread_count: 0,
            clear_badge_oob: true,
        }
        .into_response());
    }
    Ok(refresh!(&headers).into_response())
}

async fn clear_notifications(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    notification_event::clear_all_for_user(state.db.as_ref(), user.id).await?;
    Ok(refresh!(&headers))
}

#[derive(Template, WebTemplate)]
#[template(path = "settings/_channels_card.html")]
struct ChannelsCardTemplate {
    notification_channels: Vec<NotificationChannelView>,
    enabled_channel_count: usize,
    channel_notice: Option<String>,
    channel_error: Option<String>,
}

async fn render_channels_card(
    db: &crate::infra::db::DbPool,
    user_id: PrimaryKey,
    channel_notice: Option<String>,
    channel_error: Option<String>,
) -> Result<ChannelsCardTemplate> {
    let notification_channels =
        notification_event::list_channel_views_for_user(db, user_id).await?;
    let enabled_channel_count = notification_channels.iter().filter(|c| c.enabled).count();
    Ok(ChannelsCardTemplate {
        notification_channels,
        enabled_channel_count,
        channel_notice,
        channel_error,
    })
}

#[derive(Deserialize)]
struct CreateChannelForm {
    kind: String,
    #[serde(default)]
    name: String,
    url: String,
    #[serde(default)]
    secret: String,
}

async fn create_notification_channel(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    Form(form): Form<CreateChannelForm>,
) -> Result<impl IntoResponse> {
    let outcome = match ChannelKind::parse(&form.kind) {
        Ok(kind) => {
            notification_event::create_channel(
                state.db.as_ref(),
                user.id,
                kind,
                &form.name,
                &form.url,
                &form.secret,
            )
            .await
        }
        Err(e) => Err(e),
    };
    match outcome {
        Ok(ch) => {
            render_channels_card(
                state.db.as_ref(),
                user.id,
                Some(format!(
                    "Added {} channel \"{}\". Click Test to verify delivery.",
                    ch.parsed_kind().label(),
                    ch.name
                )),
                None,
            )
            .await
        }
        Err(err) => {
            render_channels_card(state.db.as_ref(), user.id, None, Some(err.to_string())).await
        }
    }
}

async fn toggle_notification_channel(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<PrimaryKey>,
) -> Result<impl IntoResponse> {
    match notification_event::toggle_channel(state.db.as_ref(), user.id, id).await {
        Ok(enabled) => {
            let msg = if enabled {
                "Channel enabled."
            } else {
                "Channel paused."
            };
            render_channels_card(state.db.as_ref(), user.id, Some(msg.into()), None).await
        }
        Err(err) => {
            render_channels_card(state.db.as_ref(), user.id, None, Some(err.to_string())).await
        }
    }
}

async fn test_notification_channel(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<PrimaryKey>,
) -> Result<impl IntoResponse> {
    match alerts::send_test_to_channel(state.db.as_ref(), user.id, id).await {
        Ok((true, msg)) => {
            render_channels_card(
                state.db.as_ref(),
                user.id,
                Some(format!("Test alert sent: {msg}")),
                None,
            )
            .await
        }
        Ok((false, err)) => {
            render_channels_card(
                state.db.as_ref(),
                user.id,
                None,
                Some(format!("Test delivery failed: {err}")),
            )
            .await
        }
        Err(err) => {
            render_channels_card(state.db.as_ref(), user.id, None, Some(err.to_string())).await
        }
    }
}

async fn delete_notification_channel(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<PrimaryKey>,
) -> Result<impl IntoResponse> {
    match notification_event::delete_channel(state.db.as_ref(), user.id, id).await {
        Ok(()) => {
            render_channels_card(
                state.db.as_ref(),
                user.id,
                Some("Delivery channel removed.".into()),
                None,
            )
            .await
        }
        Err(err) => {
            render_channels_card(state.db.as_ref(), user.id, None, Some(err.to_string())).await
        }
    }
}
