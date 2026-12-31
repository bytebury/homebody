use crate::domain::api_token::ApiToken;
use crate::domain::avatar::{AvatarChoice, PIXEL_AVATARS};
use crate::domain::notification_event::{
    self, ALERT_EVENT_SPECS, ChannelKind, NotificationCategoryGroup, NotificationChannelView,
    NotificationEvent,
};
use crate::domain::push_subscription::PushSubscription;
use crate::domain::user::{NameForm, NameUpdate, User};
use crate::infra::api::SharedContext;
use crate::infra::api::auth::clear_auth_cookie;
use crate::infra::api::extract::current_user::CurrentUser;
use crate::infra::api::extract::image_upload::AvatarUpload;
use crate::infra::auth::local_auth;
use crate::infra::build_worker::{self, BuildWorkerInfo, CreatedWorkerPairing};
use crate::infra::channel_oauth;
use crate::infra::cloudflare::{self, CloudflareZone};
use crate::infra::connect;
use crate::infra::images::MAX_IMAGE_BYTES;
use crate::infra::origin;
use crate::infra::push;
use crate::infra::seo::PageMeta;
use crate::infra::source_picker::{self, GitHubConnectionStatus, GitHubLoginChallenge};
use crate::prelude::*;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Form, Json, Router};
use axum_extra::extract::CookieJar;
use cookie::Cookie;

const CHANNEL_OAUTH_COOKIE: &str = "hb_channel_oauth";

// Settings only ever touch the caller's own rows (except delete_push_device,
// which explicitly enforces `Access<PushSubscription>`).
pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/settings", get(settings_page).patch(update_name))
        .route("/settings/avatar", post(choose_pixel_avatar))
        .route("/settings/pair-phone", post(pair_phone_modal))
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
            "/settings/notifications/channels/oauth/discord",
            get(connect_discord_channel),
        )
        .route(
            "/settings/notifications/channels/oauth/discord/callback",
            get(discord_channel_callback),
        )
        .route(
            "/settings/notifications/channels/oauth/slack",
            get(connect_slack_channel),
        )
        .route(
            "/settings/notifications/channels/oauth/slack/callback",
            get(slack_channel_callback),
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
        .route("/settings/tokens", post(create_api_token))
        .route("/settings/tokens/{id}", delete(revoke_api_token))
        .route("/settings/builders", post(create_personal_builder))
        .route(
            "/settings/builders/{id}/concurrency",
            post(update_personal_builder_concurrency),
        )
        .route("/settings/builders/{id}", delete(delete_personal_builder))
        .route(
            "/settings/integrations/github",
            get(github_integration_card).delete(disconnect_github_integration),
        )
        .route(
            "/settings/integrations/github/token",
            post(connect_github_pat_integration),
        )
        .route(
            "/settings/integrations/github/cli-login",
            post(start_github_cli_integration),
        )
        .route(
            "/settings/integrations/cloudflare",
            post(connect_cloudflare_integration).delete(disconnect_cloudflare_integration),
        )
}

#[derive(Deserialize, Default)]
struct SettingsQuery {
    #[serde(default)]
    tab: String,
    #[serde(default)]
    connected: String,
    #[serde(default)]
    channel_err: String,
    #[serde(default)]
    github_err: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "settings/settings.html")]
struct SettingsTemplate {
    shared: SharedContext,
    user: User,
    active_tab: &'static str,
    vapid_public_key: &'static str,
    push_subscriptions: Vec<PushSubscription>,
    notification_groups: Vec<NotificationCategoryGroup>,
    active_notification_count: usize,
    total_notification_count: usize,
    notification_channels: Vec<NotificationChannelView>,
    enabled_channel_count: usize,
    discord_oauth_enabled: bool,
    slack_oauth_enabled: bool,
    channel_notice: Option<String>,
    channel_error: Option<String>,
    github_status: GitHubConnectionStatus,
    github_cli_challenge: Option<GitHubLoginChallenge>,
    github_notice: Option<String>,
    github_error: Option<String>,
    cloudflare_connected: bool,
    cloudflare_zones: Vec<CloudflareZone>,
    cloudflare_notice: Option<String>,
    cloudflare_error: Option<String>,
    recent_alerts: Vec<NotificationEvent>,
    unread_alert_count: usize,
    api_tokens: Vec<ApiToken>,
    mcp_url: String,
    newly_created_token: Option<String>,
    mcp_snippet: String,
    token_notice: Option<String>,
    token_error: Option<String>,
    personal_builders: Vec<BuildWorkerInfo>,
    node_builders: Vec<BuildWorkerInfo>,
    newly_created_builder: Option<CreatedWorkerPairing>,
    builder_notice: Option<String>,
    builder_error: Option<String>,
    cloud_compute_enabled: bool,
    pixel_avatars: &'static [AvatarChoice],
}

async fn settings_page(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    Query(query): Query<SettingsQuery>,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let caps = crate::infra::capabilities::current();
    let cloud_compute_enabled = caps.cloud_compute_enabled;
    let allow_host_github = user.is_admin() && caps.local_docker_workloads_enabled();
    let (
        push_res,
        prefs_res,
        notification_channels,
        recent_alerts,
        api_tokens,
        personal_builders,
        node_builders,
        github_status,
        cloudflare_zones_opt,
        shared_base,
    ) = tokio::join!(
        PushSubscription::list_for_user(db, user.id),
        notification_event::list_preferences_grouped(db, user.id),
        async {
            notification_event::list_channel_views_for_user(db, user.id)
                .await
                .unwrap_or_default()
        },
        async {
            notification_event::list_recent_for_user(db, user.id, 25)
                .await
                .unwrap_or_default()
        },
        async {
            ApiToken::list_active_for_user(db, user.id)
                .await
                .unwrap_or_default()
        },
        build_worker::list_workers_for_user(db, user.id),
        async {
            if user.is_admin() {
                build_worker::list_workers(db).await
            } else {
                Vec::new()
            }
        },
        source_picker::github_connection_status(db, user.id, allow_host_github),
        cloudflare::load_user_dns_zones(db, user.id),
        SharedContext::new(&state),
    );
    let cloudflare_connected = cloudflare_zones_opt.is_some();
    let cloudflare_zones = cloudflare_zones_opt.unwrap_or_default();
    let push_subscriptions = push_res?;
    let (notification_groups, active_notification_count) = prefs_res?;
    let enabled_channel_count = notification_channels.iter().filter(|c| c.enabled).count();
    let unread_alert_count = recent_alerts.iter().filter(|a| a.is_unread()).count();
    let site_url = origin::resolve(Some(&headers));
    let mcp_url = format!("{}/mcp", site_url.trim_end_matches('/'));
    let shared = shared_base
        .with_user(Some(user.clone()))
        .with_canonical_path("/settings")
        .with_meta(PageMeta::private("Settings"));
    let active_tab = match query.tab.trim().to_ascii_lowercase().as_str() {
        "channels" | "push" | "notifications" => "channels",
        "rules" | "events" => "rules",
        "history" | "alerts" => "history",
        "api" | "mcp" | "tokens" => "api",
        "github" | "integrations" | "cloudflare" if shared.can_use_projects() => "integrations",
        "builders" | "builds" if shared.can_use_projects() => "builders",
        _ => "profile",
    };
    let channel_notice = match query.connected.trim().to_ascii_lowercase().as_str() {
        "discord" => {
            Some("Connected Discord channel! Click Test below to send a sample embed.".into())
        }
        "slack" => {
            Some("Connected Slack channel! Click Test below to send a sample message.".into())
        }
        _ => None,
    };
    let github_notice = (query.connected.trim().eq_ignore_ascii_case("github"))
        .then(|| "Connected your GitHub account! Your repositories are ready to deploy.".into());
    let github_error = match query.github_err.trim() {
        "" => None,
        "state" => Some("GitHub authorization expired or did not match. Please try again.".into()),
        "exchange" => {
            Some("Could not complete GitHub authorization. Please try connecting again.".into())
        }
        _ => Some("Could not connect your GitHub account.".into()),
    };
    let channel_error = match query.channel_err.trim() {
        "" => None,
        "state" => {
            Some("OAuth state expired or did not match. Please try connecting again.".into())
        }
        "cancelled" => Some("Connection was cancelled before authorizing a channel.".into()),
        "exchange" => Some("Could not complete webhook authorization. Please try again.".into()),
        _ => Some("Could not connect delivery channel.".into()),
    };
    Ok(SettingsTemplate {
        shared,
        user,
        active_tab,
        vapid_public_key: push::public_vapid_key(),
        push_subscriptions,
        notification_groups,
        active_notification_count,
        total_notification_count: ALERT_EVENT_SPECS.len(),
        notification_channels,
        enabled_channel_count,
        discord_oauth_enabled: channel_oauth::discord_oauth_enabled(),
        slack_oauth_enabled: channel_oauth::slack_oauth_enabled(),
        channel_notice,
        channel_error,
        github_status,
        github_cli_challenge: None,
        github_notice,
        github_error,
        cloudflare_connected,
        cloudflare_zones,
        cloudflare_notice: None,
        cloudflare_error: None,
        recent_alerts,
        unread_alert_count,
        api_tokens,
        mcp_url,
        newly_created_token: None,
        mcp_snippet: String::new(),
        token_notice: None,
        token_error: None,
        personal_builders,
        node_builders,
        newly_created_builder: None,
        builder_notice: None,
        builder_error: None,
        cloud_compute_enabled,
        pixel_avatars: &PIXEL_AVATARS,
    })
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
    state
        .user_use_cases
        .update_profile
        .choose_pixel_avatar(&user, &form.slug)
        .await?;
    Ok(refresh!(&headers))
}

async fn update_name(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    Form(form): Form<NameForm>,
) -> Result<impl IntoResponse> {
    let update = NameUpdate::try_from(form)?;
    state
        .user_use_cases
        .update_profile
        .update_name(&user, &update)
        .await?;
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
    if !connect::is_relay_enabled() {
        return Err(AppError::Forbidden(
            "Profile photos are managed through your homebody.cloud account.".into(),
        ));
    }
    state
        .user_use_cases
        .change_profile_photo
        .execute(&user, Some(bytes))
        .await?;
    Ok(refresh!(&headers))
}

/// Resets back to a Homebody pixel avatar.
async fn remove_photo(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    if !connect::is_relay_enabled() {
        return Err(AppError::Forbidden(
            "Profile photos are managed through your homebody.cloud account.".into(),
        ));
    }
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
    let sub = state
        .notification_use_cases
        .push
        .subscribe(
            &user,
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
    state
        .notification_use_cases
        .push
        .unsubscribe(&user, &payload.endpoint)
        .await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn delete_push_device(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    state
        .notification_use_cases
        .push
        .delete_device(&user, id)
        .await?;
    Ok(refresh!(&headers))
}

async fn send_test_push(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
) -> Result<impl IntoResponse> {
    let report = state.notification_use_cases.push.send_test(&user).await?;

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
    state
        .notification_use_cases
        .preferences
        .execute(&user, &fields)
        .await?;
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
    discord_oauth_enabled: bool,
    slack_oauth_enabled: bool,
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
        discord_oauth_enabled: channel_oauth::discord_oauth_enabled(),
        slack_oauth_enabled: channel_oauth::slack_oauth_enabled(),
        channel_notice,
        channel_error,
    })
}

#[derive(Deserialize, Default)]
struct ChannelOAuthCallbackQuery {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    error: String,
}

fn build_channel_oauth_cookie(value: String, headers: &HeaderMap) -> Cookie<'static> {
    Cookie::build((CHANNEL_OAUTH_COOKIE, value))
        .path("/settings/notifications/channels/oauth")
        .max_age(::cookie::time::Duration::minutes(10))
        .http_only(true)
        .same_site(cookie::SameSite::Lax)
        .secure(origin::is_https(Some(headers)))
        .build()
}

fn clear_channel_oauth_cookie(headers: &HeaderMap) -> Cookie<'static> {
    Cookie::build(CHANNEL_OAUTH_COOKIE)
        .path("/settings/notifications/channels/oauth")
        .http_only(true)
        .same_site(cookie::SameSite::Lax)
        .secure(origin::is_https(Some(headers)))
        .build()
}

async fn connect_discord_channel(
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    cookies: CookieJar,
) -> Result<impl IntoResponse> {
    let nonce = channel_oauth::generate_state();
    let state_val = format!("discord:{}:{nonce}", user.id);
    let redirect_uri = channel_oauth::discord_callback_url(Some(&headers));
    let auth_url = channel_oauth::discord_authorize_url(&state_val, &redirect_uri)?;
    let cookies = cookies.add(build_channel_oauth_cookie(state_val, &headers));
    Ok((cookies, redirect!(&auth_url, &headers)))
}

async fn discord_channel_callback(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    cookies: CookieJar,
    Query(query): Query<ChannelOAuthCallbackQuery>,
) -> Result<impl IntoResponse> {
    let expected = cookies
        .get(CHANNEL_OAUTH_COOKIE)
        .map(|c| c.value().to_string())
        .unwrap_or_default();
    let cookies = cookies.remove(clear_channel_oauth_cookie(&headers));

    if !query.error.is_empty() {
        return Ok((
            cookies,
            redirect!("/settings?tab=channels&channel_err=cancelled", &headers),
        ));
    }
    let expected_prefix = format!("discord:{}:", user.id);
    if expected.is_empty()
        || !expected.starts_with(&expected_prefix)
        || query.state != expected
        || query.code.trim().is_empty()
    {
        return Ok((
            cookies,
            redirect!("/settings?tab=channels&channel_err=state", &headers),
        ));
    }

    let redirect_uri = channel_oauth::discord_callback_url(Some(&headers));
    match channel_oauth::exchange_discord_webhook(query.code.trim(), &redirect_uri).await {
        Ok(connected) => {
            if let Err(err) = notification_event::create_channel(
                state.db.as_ref(),
                user.id,
                ChannelKind::Discord,
                &connected.name,
                &connected.url,
                "",
            )
            .await
            {
                tracing::warn!(user_id = user.id, %err, "failed to persist Discord OAuth webhook");
                return Ok((
                    cookies,
                    redirect!("/settings?tab=channels&channel_err=exchange", &headers),
                ));
            }
            Ok((
                cookies,
                redirect!("/settings?tab=channels&connected=discord", &headers),
            ))
        }
        Err(err) => {
            tracing::warn!(user_id = user.id, %err, "Discord webhook OAuth exchange failed");
            Ok((
                cookies,
                redirect!("/settings?tab=channels&channel_err=exchange", &headers),
            ))
        }
    }
}

async fn connect_slack_channel(
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    cookies: CookieJar,
) -> Result<impl IntoResponse> {
    let nonce = channel_oauth::generate_state();
    let state_val = format!("slack:{}:{nonce}", user.id);
    let redirect_uri = channel_oauth::slack_callback_url(Some(&headers));
    let auth_url = channel_oauth::slack_authorize_url(&state_val, &redirect_uri)?;
    let cookies = cookies.add(build_channel_oauth_cookie(state_val, &headers));
    Ok((cookies, redirect!(&auth_url, &headers)))
}

async fn slack_channel_callback(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    cookies: CookieJar,
    Query(query): Query<ChannelOAuthCallbackQuery>,
) -> Result<impl IntoResponse> {
    let expected = cookies
        .get(CHANNEL_OAUTH_COOKIE)
        .map(|c| c.value().to_string())
        .unwrap_or_default();
    let cookies = cookies.remove(clear_channel_oauth_cookie(&headers));

    if !query.error.is_empty() {
        return Ok((
            cookies,
            redirect!("/settings?tab=channels&channel_err=cancelled", &headers),
        ));
    }
    let expected_prefix = format!("slack:{}:", user.id);
    if expected.is_empty()
        || !expected.starts_with(&expected_prefix)
        || query.state != expected
        || query.code.trim().is_empty()
    {
        return Ok((
            cookies,
            redirect!("/settings?tab=channels&channel_err=state", &headers),
        ));
    }

    let redirect_uri = channel_oauth::slack_callback_url(Some(&headers));
    match channel_oauth::exchange_slack_webhook(query.code.trim(), &redirect_uri).await {
        Ok(connected) => {
            if let Err(err) = notification_event::create_channel(
                state.db.as_ref(),
                user.id,
                ChannelKind::Slack,
                &connected.name,
                &connected.url,
                "",
            )
            .await
            {
                tracing::warn!(user_id = user.id, %err, "failed to persist Slack OAuth webhook");
                return Ok((
                    cookies,
                    redirect!("/settings?tab=channels&channel_err=exchange", &headers),
                ));
            }
            Ok((
                cookies,
                redirect!("/settings?tab=channels&connected=slack", &headers),
            ))
        }
        Err(err) => {
            tracing::warn!(user_id = user.id, %err, "Slack webhook OAuth exchange failed");
            Ok((
                cookies,
                redirect!("/settings?tab=channels&channel_err=exchange", &headers),
            ))
        }
    }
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
            state
                .notification_use_cases
                .channels
                .create(&user, kind, &form.name, &form.url, &form.secret)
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
    match state
        .notification_use_cases
        .channels
        .toggle(&user, id)
        .await
    {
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
    match state
        .notification_use_cases
        .channels
        .send_test(&user, id)
        .await
    {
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

#[derive(Template, WebTemplate)]
#[template(path = "settings/_api_tokens_card.html")]
struct ApiTokensCardTemplate {
    api_tokens: Vec<ApiToken>,
    mcp_url: String,
    newly_created_token: Option<String>,
    mcp_snippet: String,
    token_notice: Option<String>,
    token_error: Option<String>,
}

#[derive(Deserialize)]
struct CreateApiTokenForm {
    name: String,
    #[serde(default)]
    scopes: String,
}

fn build_mcp_snippet(mcp_url: &str, raw_token: &str) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "mcpServers": {
            "homebody": {
                "url": mcp_url,
                "headers": {
                    "Authorization": format!("Bearer {raw_token}")
                }
            }
        }
    }))
    .unwrap_or_default()
}

async fn create_api_token(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    Form(form): Form<CreateApiTokenForm>,
) -> Result<impl IntoResponse> {
    let site_url = origin::resolve(Some(&headers));
    let mcp_url = format!("{}/mcp", site_url.trim_end_matches('/'));
    let (newly_created_token, mcp_snippet, token_notice, token_error) =
        match ApiToken::create(state.db.as_ref(), user.id, &form.name, &form.scopes).await {
            Ok((tok, raw)) => {
                let snippet = build_mcp_snippet(&mcp_url, &raw);
                (
                    Some(raw),
                    snippet,
                    Some(format!("Created API token \"{}\".", tok.name)),
                    None,
                )
            }
            Err(err) => (None, String::new(), None, Some(err.to_string())),
        };
    let api_tokens = ApiToken::list_active_for_user(state.db.as_ref(), user.id)
        .await
        .unwrap_or_default();
    Ok(ApiTokensCardTemplate {
        api_tokens,
        mcp_url,
        newly_created_token,
        mcp_snippet,
        token_notice,
        token_error,
    })
}

async fn revoke_api_token(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    Path(id): Path<PrimaryKey>,
) -> Result<impl IntoResponse> {
    let site_url = origin::resolve(Some(&headers));
    let mcp_url = format!("{}/mcp", site_url.trim_end_matches('/'));
    let (token_notice, token_error) = match ApiToken::revoke(state.db.as_ref(), user.id, id).await {
        Ok(true) => (Some("API token revoked.".to_string()), None),
        Ok(false) => (None, Some("API token not found.".to_string())),
        Err(err) => (None, Some(err.to_string())),
    };
    let api_tokens = ApiToken::list_active_for_user(state.db.as_ref(), user.id)
        .await
        .unwrap_or_default();
    Ok(ApiTokensCardTemplate {
        api_tokens,
        mcp_url,
        newly_created_token: None,
        mcp_snippet: String::new(),
        token_notice,
        token_error,
    })
}

#[derive(Template, WebTemplate)]
#[template(path = "settings/_builders_card.html")]
struct BuildersCardTemplate {
    personal_builders: Vec<BuildWorkerInfo>,
    node_builders: Vec<BuildWorkerInfo>,
    newly_created_builder: Option<CreatedWorkerPairing>,
    builder_notice: Option<String>,
    builder_error: Option<String>,
    cloud_compute_enabled: bool,
}

#[derive(Deserialize)]
struct CreatePersonalBuilderForm {
    #[serde(default)]
    name: String,
    #[serde(default)]
    max_concurrent_builds: Option<i32>,
}

async fn create_personal_builder(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    Form(form): Form<CreatePersonalBuilderForm>,
) -> Result<impl IntoResponse> {
    let fallback_origin = origin::resolve(Some(&headers));
    let (newly_created_builder, builder_notice, builder_error) = match state
        .node_use_cases
        .pair_build_worker
        .pair_personal_worker(
            &user,
            &form.name,
            form.max_concurrent_builds,
            &fallback_origin,
        )
        .await
    {
        Ok(pairing) => {
            let name = pairing.name.clone();
            (
                Some(pairing),
                Some(format!(
                    "Created personal Build Machine \"{name}\". Run the command below to connect it."
                )),
                None,
            )
        }
        Err(err) => (None, None, Some(err.to_string())),
    };
    let (personal_builders, node_builders) = tokio::join!(
        build_worker::list_workers_for_user(state.db.as_ref(), user.id),
        async {
            if user.is_admin() {
                build_worker::list_workers(state.db.as_ref()).await
            } else {
                Vec::new()
            }
        },
    );
    Ok(BuildersCardTemplate {
        personal_builders,
        node_builders,
        newly_created_builder,
        builder_notice,
        builder_error,
        cloud_compute_enabled: crate::infra::capabilities::current().cloud_compute_enabled,
    })
}

#[derive(Deserialize)]
struct UpdateBuilderConcurrencyForm {
    max_concurrent_builds: i32,
}

async fn update_personal_builder_concurrency(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<PrimaryKey>,
    Form(form): Form<UpdateBuilderConcurrencyForm>,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_projects_access(&user)?;
    let (builder_notice, builder_error) = match build_worker::update_worker_concurrency_for_user(
        state.db.as_ref(),
        id,
        user.id,
        form.max_concurrent_builds,
    )
    .await
    {
        Ok(()) => (Some("Updated Build Machine concurrency.".to_string()), None),
        Err(err) => (None, Some(err.to_string())),
    };
    let (personal_builders, node_builders) = tokio::join!(
        build_worker::list_workers_for_user(state.db.as_ref(), user.id),
        async {
            if user.is_admin() {
                build_worker::list_workers(state.db.as_ref()).await
            } else {
                Vec::new()
            }
        },
    );
    Ok(BuildersCardTemplate {
        personal_builders,
        node_builders,
        newly_created_builder: None,
        builder_notice,
        builder_error,
        cloud_compute_enabled: crate::infra::capabilities::current().cloud_compute_enabled,
    })
}

async fn delete_personal_builder(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<PrimaryKey>,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_projects_access(&user)?;
    let (builder_notice, builder_error) =
        match build_worker::delete_worker_for_user(state.db.as_ref(), id, user.id).await {
            Ok(()) => (
                Some("Removed Build Machine and revoked its token.".to_string()),
                None,
            ),
            Err(err) => (None, Some(err.to_string())),
        };
    let (personal_builders, node_builders) = tokio::join!(
        build_worker::list_workers_for_user(state.db.as_ref(), user.id),
        async {
            if user.is_admin() {
                build_worker::list_workers(state.db.as_ref()).await
            } else {
                Vec::new()
            }
        },
    );
    Ok(BuildersCardTemplate {
        personal_builders,
        node_builders,
        newly_created_builder: None,
        builder_notice,
        builder_error,
        cloud_compute_enabled: crate::infra::capabilities::current().cloud_compute_enabled,
    })
}

#[derive(Template, WebTemplate)]
#[template(path = "settings/_cloudflare_card.html")]
struct CloudflareCardTemplate {
    cloudflare_connected: bool,
    cloudflare_zones: Vec<CloudflareZone>,
    cloudflare_notice: Option<String>,
    cloudflare_error: Option<String>,
}

#[derive(Deserialize, Default)]
struct ConnectCloudflareIntegrationForm {
    #[serde(default)]
    api_token: String,
}

async fn connect_cloudflare_integration(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    Form(form): Form<ConnectCloudflareIntegrationForm>,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_projects_access(&user)?;
    let (cloudflare_notice, cloudflare_error) = match cloudflare::save_user_dns_token(
        state.db.as_ref(),
        user.id,
        &form.api_token,
    )
    .await
    {
        Ok(zones) => {
            let word = if zones.len() == 1 { "zone" } else { "zones" };
            (
                Some(format!(
                    "Connected Cloudflare DNS ({} active {word}). 1-click custom domain setup is ready.",
                    zones.len()
                )),
                None,
            )
        }
        Err(err) => (None, Some(err.to_string())),
    };
    let zones_opt = cloudflare::load_user_dns_zones(state.db.as_ref(), user.id).await;
    Ok(CloudflareCardTemplate {
        cloudflare_connected: zones_opt.is_some(),
        cloudflare_zones: zones_opt.unwrap_or_default(),
        cloudflare_notice,
        cloudflare_error,
    })
}

async fn disconnect_cloudflare_integration(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_projects_access(&user)?;
    let (cloudflare_notice, cloudflare_error) =
        match cloudflare::disconnect_user_dns_token(state.db.as_ref(), user.id).await {
            Ok(()) => (
                Some("Disconnected Cloudflare DNS integration.".into()),
                None,
            ),
            Err(err) => (None, Some(err.to_string())),
        };
    let zones_opt = cloudflare::load_user_dns_zones(state.db.as_ref(), user.id).await;
    Ok(CloudflareCardTemplate {
        cloudflare_connected: zones_opt.is_some(),
        cloudflare_zones: zones_opt.unwrap_or_default(),
        cloudflare_notice,
        cloudflare_error,
    })
}

fn allow_host_github_for_settings(user: &User) -> bool {
    let caps = crate::infra::capabilities::current();
    user.is_admin() && caps.local_docker_workloads_enabled()
}

#[derive(Template, WebTemplate)]
#[template(path = "settings/_github_card.html")]
struct GitHubCardTemplate {
    github_status: GitHubConnectionStatus,
    github_cli_challenge: Option<GitHubLoginChallenge>,
    github_notice: Option<String>,
    github_error: Option<String>,
}

async fn github_integration_card(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_projects_access(&user)?;
    let allow_host = allow_host_github_for_settings(&user);
    let github_status =
        source_picker::github_connection_status(state.db.as_ref(), user.id, allow_host).await;
    let github_notice = github_status
        .authenticated
        .then(|| "Connected your GitHub account.".into());
    Ok(GitHubCardTemplate {
        github_status,
        github_cli_challenge: None,
        github_notice,
        github_error: None,
    })
}

#[derive(Deserialize, Default)]
struct ConnectGitHubPatForm {
    #[serde(default)]
    token: String,
}

async fn connect_github_pat_integration(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    Form(form): Form<ConnectGitHubPatForm>,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_projects_access(&user)?;
    let allow_host = allow_host_github_for_settings(&user);
    let (github_notice, github_error) =
        match source_picker::connect_user_github_pat(state.db.as_ref(), user.id, &form.token).await
        {
            Ok(acct) => {
                let msg = if acct.trim().is_empty() {
                    "Connected your GitHub account.".into()
                } else {
                    format!("Connected GitHub as @{acct}.")
                };
                (Some(msg), None)
            }
            Err(err) => (None, Some(err.to_string())),
        };
    let github_status =
        source_picker::github_connection_status(state.db.as_ref(), user.id, allow_host).await;
    Ok(GitHubCardTemplate {
        github_status,
        github_cli_challenge: None,
        github_notice,
        github_error,
    })
}

async fn start_github_cli_integration(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_projects_access(&user)?;
    let allow_host = allow_host_github_for_settings(&user);
    if !allow_host {
        return Err(AppError::Forbidden(
            "Host GitHub CLI sign-in is only available to self-hosted node admins.".to_string(),
        ));
    }
    let (github_cli_challenge, github_error) =
        match source_picker::start_github_device_login(state.db.as_ref().clone()).await {
            Ok(challenge) => (Some(challenge), None),
            Err(err) => (None, Some(err.to_string())),
        };
    let github_status =
        source_picker::github_connection_status(state.db.as_ref(), user.id, allow_host).await;
    Ok(GitHubCardTemplate {
        github_status,
        github_cli_challenge,
        github_notice: None,
        github_error,
    })
}

async fn disconnect_github_integration(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
) -> Result<impl IntoResponse> {
    crate::infra::api::ensure_projects_access(&user)?;
    let allow_host = allow_host_github_for_settings(&user);
    let (github_notice, github_error) =
        match source_picker::disconnect_user_github(state.db.as_ref(), user.id, allow_host).await {
            Ok(()) => (Some("Disconnected GitHub account.".into()), None),
            Err(err) => (None, Some(err.to_string())),
        };
    let github_status =
        source_picker::github_connection_status(state.db.as_ref(), user.id, allow_host).await;
    Ok(GitHubCardTemplate {
        github_status,
        github_cli_challenge: None,
        github_notice,
        github_error,
    })
}
