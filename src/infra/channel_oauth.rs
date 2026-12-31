//! One-click OAuth Incoming Webhook connectors for Discord (`webhook.incoming`)
//! and Slack (`incoming-webhook`), so users can pick a server/workspace and
//! channel in 1 click without copying webhook URLs by hand.

use crate::infra::origin;
use crate::prelude::*;
use axum::http::HeaderMap;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngExt;
use std::time::Duration;
use url::Url;

const OAUTH_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectedWebhook {
    pub name: String,
    pub url: String,
}

pub fn generate_state() -> String {
    let mut bytes = [0u8; 24];
    rand::rng().fill(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn env_non_empty(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.trim().is_empty())
}

pub fn discord_oauth_enabled() -> bool {
    env_non_empty("DISCORD_CLIENT_ID").is_some() && env_non_empty("DISCORD_CLIENT_SECRET").is_some()
}

pub fn slack_oauth_enabled() -> bool {
    env_non_empty("SLACK_CLIENT_ID").is_some() && env_non_empty("SLACK_CLIENT_SECRET").is_some()
}

pub fn discord_callback_url(headers: Option<&HeaderMap>) -> String {
    env_non_empty("DISCORD_WEBHOOK_CALLBACK_URL").unwrap_or_else(|| {
        format!(
            "{}/settings/notifications/channels/oauth/discord/callback",
            origin::resolve(headers).trim_end_matches('/')
        )
    })
}

pub fn slack_callback_url(headers: Option<&HeaderMap>) -> String {
    env_non_empty("SLACK_WEBHOOK_CALLBACK_URL").unwrap_or_else(|| {
        format!(
            "{}/settings/notifications/channels/oauth/slack/callback",
            origin::resolve(headers).trim_end_matches('/')
        )
    })
}

pub fn discord_authorize_url(state: &str, redirect_uri: &str) -> Result<String> {
    let client_id = env_non_empty("DISCORD_CLIENT_ID")
        .ok_or_else(|| AppError::BadRequest("Discord 1-click connect is not configured.".into()))?;
    build_discord_authorize_url(&client_id, state, redirect_uri)
}

pub fn slack_authorize_url(state: &str, redirect_uri: &str) -> Result<String> {
    let client_id = env_non_empty("SLACK_CLIENT_ID")
        .ok_or_else(|| AppError::BadRequest("Slack 1-click connect is not configured.".into()))?;
    build_slack_authorize_url(&client_id, state, redirect_uri)
}

fn build_discord_authorize_url(client_id: &str, state: &str, redirect_uri: &str) -> Result<String> {
    let mut url = Url::parse("https://discord.com/oauth2/authorize")
        .map_err(|e| AppError::Internal(format!("invalid discord url: {e}")))?;
    url.query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("response_type", "code")
        .append_pair("scope", "webhook.incoming")
        .append_pair("state", state)
        .append_pair("redirect_uri", redirect_uri);
    Ok(url.to_string())
}

fn build_slack_authorize_url(client_id: &str, state: &str, redirect_uri: &str) -> Result<String> {
    let mut url = Url::parse("https://slack.com/oauth/v2/authorize")
        .map_err(|e| AppError::Internal(format!("invalid slack url: {e}")))?;
    url.query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("scope", "incoming-webhook")
        .append_pair("state", state)
        .append_pair("redirect_uri", redirect_uri);
    Ok(url.to_string())
}

#[derive(Deserialize)]
struct DiscordTokenResponse {
    webhook: Option<DiscordWebhookObj>,
}

#[derive(Deserialize)]
struct DiscordWebhookObj {
    id: Option<String>,
    token: Option<String>,
    name: Option<String>,
    url: Option<String>,
}

fn parse_discord_token_response(val: serde_json::Value) -> Result<ConnectedWebhook> {
    let parsed: DiscordTokenResponse = serde_json::from_value(val)
        .map_err(|e| AppError::BadRequest(format!("Unexpected Discord OAuth response: {e}")))?;
    let wh = parsed.webhook.ok_or_else(|| {
        AppError::BadRequest("Discord did not return an incoming webhook.".into())
    })?;
    let url = wh
        .url
        .filter(|u| !u.trim().is_empty())
        .or_else(|| match (wh.id, wh.token) {
            (Some(id), Some(tok)) if !id.is_empty() && !tok.is_empty() => {
                Some(format!("https://discord.com/api/webhooks/{id}/{tok}"))
            }
            _ => None,
        })
        .ok_or_else(|| {
            AppError::BadRequest("Discord webhook response was missing a webhook URL.".into())
        })?;
    let name = wh
        .name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Discord Alerts".into());
    Ok(ConnectedWebhook { name, url })
}

fn oauth_client() -> &'static reqwest::Client {
    static CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
        reqwest::Client::builder()
            .timeout(OAUTH_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("Homebody/1.0")
            .build()
            .expect("failed to build channel OAuth HTTP client")
    });
    &CLIENT
}

pub async fn exchange_discord_webhook(code: &str, redirect_uri: &str) -> Result<ConnectedWebhook> {
    let client_id = env_non_empty("DISCORD_CLIENT_ID")
        .ok_or_else(|| AppError::BadRequest("Discord 1-click connect is not configured.".into()))?;
    let client_secret = env_non_empty("DISCORD_CLIENT_SECRET")
        .ok_or_else(|| AppError::BadRequest("Discord 1-click connect is not configured.".into()))?;

    let resp = oauth_client()
        .post("https://discord.com/api/oauth2/token")
        .form(&[
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
        ])
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Could not reach Discord OAuth: {e}")))?;

    if !resp.status().is_success() {
        return Err(AppError::BadRequest(format!(
            "Discord authorization failed (HTTP {}).",
            resp.status().as_u16()
        )));
    }
    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid JSON from Discord: {e}")))?;
    parse_discord_token_response(json)
}

#[derive(Deserialize)]
struct SlackTokenResponse {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    team: Option<SlackTeamObj>,
    incoming_webhook: Option<SlackWebhookObj>,
}

#[derive(Deserialize)]
struct SlackTeamObj {
    name: Option<String>,
}

#[derive(Deserialize)]
struct SlackWebhookObj {
    channel: Option<String>,
    url: Option<String>,
}

fn parse_slack_token_response(val: serde_json::Value) -> Result<ConnectedWebhook> {
    let parsed: SlackTokenResponse = serde_json::from_value(val)
        .map_err(|e| AppError::BadRequest(format!("Unexpected Slack OAuth response: {e}")))?;
    if !parsed.ok {
        let reason = parsed.error.unwrap_or_else(|| "unknown_error".into());
        return Err(AppError::BadRequest(format!(
            "Slack authorization failed: {reason}"
        )));
    }
    let wh = parsed
        .incoming_webhook
        .ok_or_else(|| AppError::BadRequest("Slack did not return an incoming webhook.".into()))?;
    let url = wh
        .url
        .filter(|u| !u.trim().is_empty())
        .ok_or_else(|| AppError::BadRequest("Slack response was missing a webhook URL.".into()))?;
    let team = parsed
        .team
        .and_then(|t| t.name)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let channel = wh
        .channel
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let name = match (team, channel) {
        (Some(t), Some(c)) => format!("{t} · {c}"),
        (None, Some(c)) => c,
        (Some(t), None) => format!("{t} Slack"),
        (None, None) => "Slack Alerts".into(),
    };
    Ok(ConnectedWebhook { name, url })
}

pub async fn exchange_slack_webhook(code: &str, redirect_uri: &str) -> Result<ConnectedWebhook> {
    let client_id = env_non_empty("SLACK_CLIENT_ID")
        .ok_or_else(|| AppError::BadRequest("Slack 1-click connect is not configured.".into()))?;
    let client_secret = env_non_empty("SLACK_CLIENT_SECRET")
        .ok_or_else(|| AppError::BadRequest("Slack 1-click connect is not configured.".into()))?;

    let resp = oauth_client()
        .post("https://slack.com/api/oauth.v2.access")
        .form(&[
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("code", code),
            ("redirect_uri", redirect_uri),
        ])
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Could not reach Slack OAuth: {e}")))?;

    if !resp.status().is_success() {
        return Err(AppError::BadRequest(format!(
            "Slack authorization failed (HTTP {}).",
            resp.status().as_u16()
        )));
    }
    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid JSON from Slack: {e}")))?;
    parse_slack_token_response(json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_discord_and_slack_authorize_urls() {
        let d = build_discord_authorize_url(
            "12345",
            "state-abc",
            "https://homebody.cloud/settings/notifications/channels/oauth/discord/callback",
        )
        .unwrap();
        assert!(d.starts_with("https://discord.com/oauth2/authorize?"));
        assert!(d.contains("scope=webhook.incoming"));
        assert!(d.contains("client_id=12345"));

        let s = build_slack_authorize_url(
            "67890",
            "state-xyz",
            "https://homebody.cloud/settings/notifications/channels/oauth/slack/callback",
        )
        .unwrap();
        assert!(s.starts_with("https://slack.com/oauth/v2/authorize?"));
        assert!(s.contains("scope=incoming-webhook"));
        assert!(s.contains("client_id=67890"));
    }

    #[test]
    fn parses_discord_and_slack_webhook_token_payloads() {
        let d = parse_discord_token_response(serde_json::json!({
            "webhook": {
                "id": "111222",
                "token": "secret-tok",
                "name": "Homebody Ops"
            }
        }))
        .unwrap();
        assert_eq!(d.name, "Homebody Ops");
        assert_eq!(d.url, "https://discord.com/api/webhooks/111222/secret-tok");

        let s = parse_slack_token_response(serde_json::json!({
            "ok": true,
            "team": { "name": "Bytebury" },
            "incoming_webhook": {
                "channel": "#deploys",
                "url": "https://hooks.slack.com/services/T1/B2/SECRET"
            }
        }))
        .unwrap();
        assert_eq!(s.name, "Bytebury · #deploys");
        assert_eq!(s.url, "https://hooks.slack.com/services/T1/B2/SECRET");
    }
}
