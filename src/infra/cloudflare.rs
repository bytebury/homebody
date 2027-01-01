//! One-click Cloudflare Tunnel + DNS automation for Homebody apps and dashboard.
//!
//! Uses a single scoped Cloudflare API token (stored AES-256-GCM encrypted in
//! `cloudflare_config`, never logged) to:
//! 1. Discover the user's Cloudflare account, active DNS zones/domains, and tunnel
//!    (auto-creating a `homebody` tunnel and launching `homebody-cloudflared` if needed).
//! 2. Publish any running app service to `https://<subdomain>.<domain>` in one click
//!    by updating the Cloudflare Tunnel ingress rules AND upserting a proxied CNAME record.
//! 3. Auto-sync ingress targets whenever an app redeploys to a new loopback port.

use crate::infra::encryption;
use crate::infra::node;
use crate::prelude::*;
use reqwest::Client;
use serde_json::{Value, json};
use sqlx::PgPool;
use std::time::Duration;

const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflareZone {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct CloudflareConfig {
    pub account_id: String,
    pub account_name: String,
    pub tunnel_id: String,
    pub tunnel_name: String,
    pub default_zone_id: String,
    pub default_zone_name: String,
    pub zones: Vec<CloudflareZone>,
    pub dashboard_url: String,
    api_token: String,
}

impl CloudflareConfig {
    pub(crate) fn api_token(&self) -> &str {
        &self.api_token
    }

    pub fn zone_for_id(&self, zone_id: &str) -> Option<&CloudflareZone> {
        self.zones.iter().find(|z| z.id == zone_id)
    }

    pub fn zone_for_hostname(&self, hostname: &str) -> Option<&CloudflareZone> {
        let lower = hostname.to_ascii_lowercase();
        self.zones
            .iter()
            .filter(|z| {
                let zname = z.name.to_ascii_lowercase();
                lower == zname || lower.ends_with(&format!(".{zname}"))
            })
            .max_by_key(|z| z.name.len())
    }
}

fn cf_client() -> Result<Client> {
    static CLIENT: std::sync::LazyLock<Client> = std::sync::LazyLock::new(|| {
        Client::builder()
            .timeout(Duration::from_secs(20))
            .user_agent("homebody/0.1")
            .build()
            .expect("failed to build Cloudflare HTTP client")
    });
    Ok(CLIENT.clone())
}

fn cf_error_message(body: &Value, fallback: &str) -> String {
    body.get("errors")
        .and_then(|e| e.as_array())
        .and_then(|arr| arr.first())
        .and_then(|err| err.get("message"))
        .and_then(|m| m.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| fallback.to_string())
}

/// Returns `true` when Cloudflare says a tunnel has no saved remote
/// configuration yet (normal for a freshly created tunnel before its first
/// `PUT /configurations` call).
fn is_tunnel_config_not_found_error(err: &AppError) -> bool {
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("configuration for tunnel not found")
        || lower.contains("tunnel configuration not found")
}

/// Returns `true` when Cloudflare rejected a tunnel API call because the stored
/// tunnel ID no longer exists in the Cloudflare account (e.g. deleted tunnel or
/// rotated account/token) or cannot be remotely configured.
pub fn is_tunnel_not_found_error(err: &AppError) -> bool {
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("tunnel not found")
        || lower.contains("tunnel was not found")
        || lower.contains("tunnel does not exist")
        || lower.contains("could not find tunnel")
        || lower.contains("cannot be configured remotely")
        || lower.contains("locally managed")
}

fn is_tunnel_name_conflict_error(err: &AppError) -> bool {
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("already have a tunnel")
        || lower.contains("already exists")
        || lower.contains("duplicate")
}

async fn cf_get(client: &Client, token: &str, path: &str) -> Result<Value> {
    cf_get_at(client, CF_API_BASE, token, path).await
}

async fn cf_get_at(client: &Client, api_base: &str, token: &str, path: &str) -> Result<Value> {
    let url = format!("{api_base}{path}");
    let resp = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Cloudflare request failed: {e}")))?;
    let body: Value = resp
        .json()
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid Cloudflare response: {e}")))?;
    if body.get("success").and_then(|v| v.as_bool()) != Some(true) {
        return Err(AppError::BadRequest(cf_error_message(
            &body,
            "Cloudflare API rejected the request. Check your token permissions.",
        )));
    }
    Ok(body)
}

async fn cf_post(client: &Client, token: &str, path: &str, payload: &Value) -> Result<Value> {
    cf_post_at(client, CF_API_BASE, token, path, payload).await
}

async fn cf_post_at(
    client: &Client,
    api_base: &str,
    token: &str,
    path: &str,
    payload: &Value,
) -> Result<Value> {
    let url = format!("{api_base}{path}");
    let resp = client
        .post(&url)
        .bearer_auth(token)
        .json(payload)
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Cloudflare request failed: {e}")))?;
    let body: Value = resp
        .json()
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid Cloudflare response: {e}")))?;
    if body.get("success").and_then(|v| v.as_bool()) != Some(true) {
        return Err(AppError::BadRequest(cf_error_message(
            &body,
            "Cloudflare API rejected the request.",
        )));
    }
    Ok(body)
}

async fn cf_put(client: &Client, token: &str, path: &str, payload: &Value) -> Result<Value> {
    cf_put_at(client, CF_API_BASE, token, path, payload).await
}

async fn cf_put_at(
    client: &Client,
    api_base: &str,
    token: &str,
    path: &str,
    payload: &Value,
) -> Result<Value> {
    let url = format!("{api_base}{path}");
    let resp = client
        .put(&url)
        .bearer_auth(token)
        .json(payload)
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Cloudflare request failed: {e}")))?;
    let body: Value = resp
        .json()
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid Cloudflare response: {e}")))?;
    if body.get("success").and_then(|v| v.as_bool()) != Some(true) {
        return Err(AppError::BadRequest(cf_error_message(
            &body,
            "Cloudflare API rejected the update.",
        )));
    }
    Ok(body)
}

async fn cf_delete(client: &Client, token: &str, path: &str) -> Result<Value> {
    let url = format!("{CF_API_BASE}{path}");
    let resp = client
        .delete(&url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Cloudflare request failed: {e}")))?;
    let body: Value = resp
        .json()
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid Cloudflare response: {e}")))?;
    if body.get("success").and_then(|v| v.as_bool()) != Some(true) {
        return Err(AppError::BadRequest(cf_error_message(
            &body,
            "Cloudflare API rejected the delete request.",
        )));
    }
    Ok(body)
}

pub async fn load_config(db: &PgPool) -> Result<Option<CloudflareConfig>> {
    let row = sqlx::query!(
        r#"
        SELECT api_token_encrypted, account_id, account_name, tunnel_id, tunnel_name,
               default_zone_id, default_zone_name, zones_json, dashboard_url
        FROM cloudflare_config
        WHERE id = 1
        "#
    )
    .fetch_optional(db)
    .await?;

    let Some(r) = row else {
        // When this server itself runs with `HOMEBODY_CONNECT_CF_API_TOKEN`,
        // auto-bootstrap 1-click domain publishing immediately — no manual token
        // paste or device-approval dance needed!
        if let Ok(token) = std::env::var("HOMEBODY_CONNECT_CF_API_TOKEN")
            && !token.trim().is_empty()
            && let Ok(mut cfg) = connect_with_api_token(db, &token).await
        {
            if cfg.dashboard_url.is_empty() {
                let url = std::env::var("HOMEBODY_CONNECT_URL")
                    .ok()
                    .map(|v| v.trim().trim_end_matches('/').to_string())
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| "https://homebody.cloud".to_string());
                let _ = save_dashboard_url(db, &url).await;
                cfg.dashboard_url = url;
            }
            return Ok(Some(cfg));
        }
        return Ok(None);
    };
    let api_token = encryption::decrypt(&r.api_token_encrypted)?;
    let zones: Vec<CloudflareZone> = serde_json::from_str(&r.zones_json).unwrap_or_default();
    let mut default_zone_id = r.default_zone_id;
    let mut default_zone_name = r.default_zone_name;
    if let Some(preferred) = preferred_configured_zone(&zones)
        && (default_zone_id != preferred.id
            || !default_zone_name.eq_ignore_ascii_case(&preferred.name))
    {
        default_zone_id = preferred.id.clone();
        default_zone_name = preferred.name.clone();
        let _ = sqlx::query!(
            "UPDATE cloudflare_config SET default_zone_id = $1, default_zone_name = $2, updated_at = NOW() WHERE id = 1",
            &default_zone_id,
            &default_zone_name,
        )
        .execute(db)
        .await;
        let _ = sqlx::query!(
            r#"
            UPDATE fleet_nodes
               SET tunnel_zone_id = $1,
                   tunnel_domain = $2
             WHERE tunnel_provider = 'cloudflare'
               AND (tunnel_zone_id <> $1 OR LOWER(tunnel_domain) <> LOWER($2))
            "#,
            &default_zone_id,
            &default_zone_name,
        )
        .execute(db)
        .await;
    }
    Ok(Some(CloudflareConfig {
        account_id: r.account_id,
        account_name: r.account_name,
        tunnel_id: r.tunnel_id,
        tunnel_name: r.tunnel_name,
        default_zone_id,
        default_zone_name,
        zones,
        dashboard_url: r.dashboard_url,
        api_token,
    }))
}

/// Resolves an explicitly configured zone override (`HOMEBODY_CONNECT_CF_ZONE_ID`
/// or `HOMEBODY_CONNECT_DOMAIN`, or `homebody.nexus` on Cloud Compute) so a
/// multi-zone Cloudflare account never falls back to whichever domain happens
/// to sort first alphabetically (e.g. `bibby.app`).
fn preferred_configured_zone(zones: &[CloudflareZone]) -> Option<CloudflareZone> {
    let env_zone_id = std::env::var("HOMEBODY_CONNECT_CF_ZONE_ID")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let env_domain = std::env::var("HOMEBODY_CONNECT_DOMAIN")
        .ok()
        .map(|v| v.trim().trim_matches('.').to_ascii_lowercase())
        .filter(|v| !v.is_empty());
    pick_preferred_zone_from_hints(
        zones,
        env_zone_id.as_deref(),
        env_domain.as_deref(),
        crate::infra::capabilities::current().cloud_compute_enabled,
    )
}

fn pick_preferred_zone_from_hints(
    zones: &[CloudflareZone],
    env_zone_id: Option<&str>,
    env_domain: Option<&str>,
    prefer_homebody_nexus: bool,
) -> Option<CloudflareZone> {
    if let Some(zid) = env_zone_id
        && let Some(found) = zones.iter().find(|z| z.id == zid)
    {
        return Some(found.clone());
    }
    if let Some(dom) = env_domain
        && let Some(found) = zones.iter().find(|z| z.name.eq_ignore_ascii_case(dom))
    {
        return Some(found.clone());
    }
    if prefer_homebody_nexus
        && let Some(found) = zones
            .iter()
            .find(|z| z.name.eq_ignore_ascii_case("homebody.nexus"))
    {
        return Some(found.clone());
    }
    None
}

pub async fn save_dashboard_url(db: &PgPool, url: &str) -> Result<()> {
    sqlx::query!(
        "UPDATE cloudflare_config SET dashboard_url = $1, updated_at = NOW() WHERE id = 1",
        url
    )
    .execute(db)
    .await?;
    crate::infra::app_proxy::set_configured_dashboard_url(url);
    crate::infra::api::extract::real_ip::refresh_cloudflare_tunnel_trust(db).await;
    Ok(())
}

pub async fn disconnect_config(db: &PgPool) -> Result<()> {
    // Evict BYO Cloudflare domain routes from the live in-process proxy and
    // clean up stale `service_domains` rows before deleting the config so old
    // custom domains don't remain active or re-hydrate on restart.
    if let Ok(cf_domains) =
        sqlx::query!("SELECT hostname, url FROM service_domains WHERE provider = 'cloudflare'")
            .fetch_all(db)
            .await
    {
        let mut urls = Vec::with_capacity(cf_domains.len());
        for dom in cf_domains {
            crate::infra::app_proxy::remove_route(&dom.hostname);
            let normalized = dom.url.trim().trim_end_matches('/').to_ascii_lowercase();
            if !normalized.is_empty() {
                urls.push(normalized);
            }
        }
        let _ = sqlx::query!("DELETE FROM service_domains WHERE provider = 'cloudflare'")
            .execute(db)
            .await;
        if !urls.is_empty() {
            let _ = sqlx::query!(
                r#"
                UPDATE services s
                   SET public_domain = COALESCE(
                       (SELECT sd.url FROM service_domains sd
                         WHERE sd.service_id = s.id
                         ORDER BY sd.id ASC
                         LIMIT 1),
                       ''
                   ),
                       updated_at = NOW()
                 WHERE LOWER(RTRIM(s.public_domain, '/')) = ANY($1)
                "#,
                &urls,
            )
            .execute(db)
            .await;
        }
    }
    sqlx::query!("DELETE FROM cloudflare_config WHERE id = 1")
        .execute(db)
        .await?;
    node::stop_custom_cloudflared().await;
    crate::infra::app_proxy::set_configured_dashboard_url("");
    crate::infra::api::extract::real_ip::refresh_cloudflare_tunnel_trust(db).await;
    Ok(())
}

/// Validates a Cloudflare API token, discovers accounts/zones/tunnels (creating
/// a `homebody` tunnel and starting `homebody-cloudflared` automatically if needed),
/// and stores the encrypted configuration in PostgreSQL.
pub async fn connect_with_api_token(db: &PgPool, raw_token: &str) -> Result<CloudflareConfig> {
    let token = raw_token.trim();
    if token.len() < 20 || token.chars().any(|c| c.is_whitespace()) {
        return Err(AppError::BadRequest(
            "Paste a valid Cloudflare API token (Account: Cloudflare Tunnel Edit + Zone: DNS Edit)."
                .to_string(),
        ));
    }

    let client = cf_client()?;

    // 1. Discover zones first (gives us both domains and account info even on minimal tokens)
    let zones_resp = cf_get(&client, token, "/zones?status=active&per_page=50").await?;
    let mut zones = Vec::new();
    let mut fallback_account: Option<(String, String)> = None;
    if let Some(arr) = zones_resp.get("result").and_then(|v| v.as_array()) {
        for z in arr {
            let id = z
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let name = z
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if fallback_account.is_none()
                && let Some(acct) = z.get("account")
                && let Some(aid) = acct.get("id").and_then(|v| v.as_str())
            {
                let aname = acct
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                fallback_account = Some((aid.to_string(), aname));
            }
            if !id.is_empty() && !name.is_empty() {
                zones.push(CloudflareZone { id, name });
            }
        }
    }

    if zones.is_empty() {
        return Err(AppError::BadRequest(
            "No active domains found on this Cloudflare token. Grant 'Zone -> DNS -> Edit' (and 'Zone -> Zone -> Read') for your domain."
                .to_string(),
        ));
    }

    // 2. Resolve Account ID (try /accounts, fallback to zone's account object)
    let (account_id, account_name) = match cf_get(&client, token, "/accounts?per_page=10").await {
        Ok(accts) => accts
            .get("result")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|a| {
                Some((
                    a.get("id")?.as_str()?.to_string(),
                    a.get("name")
                        .and_then(|n| n.as_str())
                        .unwrap_or_default()
                        .to_string(),
                ))
            })
            .or(fallback_account)
            .ok_or_else(|| {
                AppError::BadRequest("Could not detect Cloudflare Account ID.".to_string())
            })?,
        Err(_) => fallback_account.ok_or_else(|| {
            AppError::BadRequest("Could not detect Cloudflare Account ID.".to_string())
        })?,
    };

    // 3. Find an existing dedicated BYO tunnel (`homebody`), or create a fresh one.
    //    Never reuse `hb-*` tunnels owned by the Homebody Connect relay — Connect
    //    syncs overwrite their ingress rules when `*.homebody.nexus` routes change.
    let tunnels_path = format!("/accounts/{account_id}/cfd_tunnel?is_deleted=false");
    let tunnels_resp = cf_get(&client, token, &tunnels_path).await?;
    let existing = tunnels_resp
        .get("result")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|t| {
                    t.get("name")
                        .and_then(|n| n.as_str())
                        .is_some_and(|n| n.eq_ignore_ascii_case("homebody"))
                })
                .or_else(|| {
                    arr.iter().find(|t| {
                        let not_connect_relay = t
                            .get("name")
                            .and_then(|n| n.as_str())
                            .is_none_or(|n| !n.to_ascii_lowercase().starts_with("hb-"));
                        let healthy = t
                            .get("status")
                            .and_then(|s| s.as_str())
                            .is_some_and(|s| s.eq_ignore_ascii_case("healthy"));
                        not_connect_relay && healthy
                    })
                })
        });

    let (tunnel_id, tunnel_name) = if let Some(t) = existing {
        (
            t.get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            t.get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("homebody")
                .to_string(),
        )
    } else {
        let create_path = format!("/accounts/{account_id}/cfd_tunnel");
        let created = cf_post(
            &client,
            token,
            &create_path,
            &json!({
                "name": "homebody",
                "config_src": "cloudflare"
            }),
        )
        .await?;
        let res = created.get("result").ok_or_else(|| {
            AppError::BadRequest("Cloudflare did not return a tunnel ID.".to_string())
        })?;
        let tid = res
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        if !tid.is_empty() {
            let cfg_path = format!("/accounts/{account_id}/cfd_tunnel/{tid}/configurations");
            let _ = cf_put(
                &client,
                token,
                &cfg_path,
                &json!({ "config": { "ingress": [{ "service": "http_status:404" }] } }),
            )
            .await;
        }
        (
            tid,
            res.get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("homebody")
                .to_string(),
        )
    };

    if tunnel_id.is_empty() {
        return Err(AppError::BadRequest(
            "Could not find or create a Cloudflare Tunnel. Ensure the token has 'Account -> Cloudflare Tunnel -> Edit'."
                .to_string(),
        ));
    }

    // 4. Launch the dedicated custom-domains tunnel (`homebody-cloudflared-custom`)
    // side-by-side so custom Cloudflare domains never disrupt `*.homebody.nexus`.
    let tok_path = format!("/accounts/{account_id}/cfd_tunnel/{tunnel_id}/token");
    if let Ok(tok_resp) = cf_get(&client, token, &tok_path).await
        && let Some(run_token) = tok_resp.get("result").and_then(|v| v.as_str())
        && !run_token.is_empty()
    {
        let _ = node::start_custom_cloudflared(run_token).await;
    }

    let default_zone = preferred_configured_zone(&zones)
        .or_else(|| {
            zones
                .iter()
                .find(|z| z.name.eq_ignore_ascii_case("homebody.nexus"))
                .cloned()
        })
        .unwrap_or_else(|| zones[0].clone());
    let zones_json = serde_json::to_string(&zones).unwrap_or_else(|_| "[]".to_string());
    let encrypted = encryption::encrypt(token)?;

    sqlx::query!(
        r#"
        INSERT INTO cloudflare_config (
            id, api_token_encrypted, account_id, account_name,
            tunnel_id, tunnel_name, default_zone_id, default_zone_name, zones_json, updated_at
        )
        VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, NOW())
        ON CONFLICT (id) DO UPDATE SET
            api_token_encrypted = EXCLUDED.api_token_encrypted,
            account_id = EXCLUDED.account_id,
            account_name = EXCLUDED.account_name,
            tunnel_id = EXCLUDED.tunnel_id,
            tunnel_name = EXCLUDED.tunnel_name,
            default_zone_id = EXCLUDED.default_zone_id,
            default_zone_name = EXCLUDED.default_zone_name,
            zones_json = EXCLUDED.zones_json,
            updated_at = NOW()
        "#,
        encrypted,
        account_id,
        account_name,
        tunnel_id,
        tunnel_name,
        default_zone.id,
        default_zone.name,
        zones_json,
    )
    .execute(db)
    .await?;

    crate::infra::api::extract::real_ip::refresh_cloudflare_tunnel_trust(db).await;

    let existing_dashboard =
        sqlx::query_scalar!("SELECT dashboard_url FROM cloudflare_config WHERE id = 1")
            .fetch_optional(db)
            .await?
            .unwrap_or_default();

    Ok(CloudflareConfig {
        account_id,
        account_name,
        tunnel_id,
        tunnel_name,
        default_zone_id: default_zone.id,
        default_zone_name: default_zone.name,
        zones,
        dashboard_url: existing_dashboard,
        api_token: token.to_string(),
    })
}

/// Sanitizes a subdomain label (e.g. `my-app`) and builds `<subdomain>.<zone>`
/// (or apex `<zone>` if subdomain is empty or `@`).
pub fn build_hostname(subdomain: &str, zone_name: &str) -> Result<String> {
    let sub = subdomain.trim().trim_matches('.').to_ascii_lowercase();
    let zone = zone_name.trim().trim_matches('.').to_ascii_lowercase();
    if zone.is_empty() || !is_valid_dns_name(&zone) {
        return Err(AppError::BadRequest("Invalid domain selected.".to_string()));
    }
    if sub.is_empty() || sub == "@" {
        return Ok(zone);
    }
    let full = format!("{sub}.{zone}");
    if !is_valid_dns_name(&full) {
        return Err(AppError::BadRequest(
            "Subdomain may only contain letters, numbers, hyphens, and dots.".to_string(),
        ));
    }
    Ok(full)
}

pub fn is_valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Extracts hostname from a stored `public_domain` like `https://app.example.com`.
pub fn hostname_from_url(url: &str) -> Option<String> {
    let stripped = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))
        .unwrap_or(url.trim());
    let host = stripped.split('/').next()?.split(':').next()?.trim();
    if is_valid_dns_name(host) {
        Some(host.to_ascii_lowercase())
    } else {
        None
    }
}

/// Strictly validates that a tunnel target is `http://127.0.0.1:<port>` with a
/// valid non-zero TCP port and no userinfo, path, query, or host spoofing
/// (blocking inputs like `http://127.0.0.1:80@evil.com`).
pub fn is_valid_loopback_target(target: &str) -> bool {
    let trimmed = target.trim().trim_end_matches('/');
    let Some(port_str) = trimmed.strip_prefix("http://127.0.0.1:") else {
        return false;
    };
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|p| p > 0)
}

/// Publishes `hostname` through the configured Cloudflare Tunnel to `local_target`
/// (must be loopback `http://127.0.0.1:<port>`) and upserts the proxied DNS CNAME.
pub async fn publish_hostname(
    config: &CloudflareConfig,
    zone_id: &str,
    hostname: &str,
    local_target: &str,
) -> Result<String> {
    publish_hostname_on_tunnel(config, &config.tunnel_id, zone_id, hostname, local_target).await
}

/// Creates a dedicated Cloudflare Tunnel for a paired regional Fleet node and
/// returns `(tunnel_id, connector_token)`.
pub async fn create_fleet_tunnel(
    config: &CloudflareConfig,
    node_id: PrimaryKey,
    region: &str,
) -> Result<(String, String)> {
    let client = cf_client()?;
    create_fleet_tunnel_at(&client, CF_API_BASE, config, node_id, region).await
}

async fn create_fleet_tunnel_at(
    client: &Client,
    api_base: &str,
    config: &CloudflareConfig,
    node_id: PrimaryKey,
    region: &str,
) -> Result<(String, String)> {
    let clean_region: String = region
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let tunnel_name = format!("homebody-fleet-{node_id}-{clean_region}");
    let create_path = format!("/accounts/{}/cfd_tunnel", config.account_id);
    let created = match cf_post_at(
        client,
        api_base,
        &config.api_token,
        &create_path,
        &json!({
            "name": tunnel_name,
            "config_src": "cloudflare"
        }),
    )
    .await
    {
        Ok(resp) => resp,
        Err(err) if is_tunnel_name_conflict_error(&err) => {
            let suffix = &uuid::Uuid::new_v4().simple().to_string()[..6];
            let unique_name = format!("{tunnel_name}-{suffix}");
            cf_post_at(
                client,
                api_base,
                &config.api_token,
                &create_path,
                &json!({
                    "name": unique_name,
                    "config_src": "cloudflare"
                }),
            )
            .await?
        }
        Err(err) => return Err(err),
    };
    let tunnel_id = created
        .get("result")
        .and_then(|r| r.get("id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::BadRequest("Cloudflare did not return a fleet tunnel ID.".to_string())
        })?
        .to_string();

    // Initialize an empty catch-all remote ingress configuration immediately so
    // subsequent GET /configurations calls don't hit Cloudflare's 404
    // "Configuration for tunnel not found" state on freshly created tunnels.
    let cfg_path = format!(
        "/accounts/{}/cfd_tunnel/{tunnel_id}/configurations",
        config.account_id
    );
    let _ = cf_put_at(
        client,
        api_base,
        &config.api_token,
        &cfg_path,
        &json!({ "config": { "ingress": [{ "service": "http_status:404" }] } }),
    )
    .await;

    let tok_path = format!(
        "/accounts/{}/cfd_tunnel/{tunnel_id}/token",
        config.account_id
    );
    let tok_resp = cf_get_at(client, api_base, &config.api_token, &tok_path).await?;
    let run_token = tok_resp
        .get("result")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::BadRequest(
                "Cloudflare did not return a connector token for the fleet tunnel.".to_string(),
            )
        })?
        .to_string();

    Ok((tunnel_id, run_token))
}

/// Deletes a fleet node's dedicated Cloudflare Tunnel (cascading active connections).
pub async fn delete_fleet_tunnel(config: &CloudflareConfig, tunnel_id: &str) -> Result<()> {
    let tid = tunnel_id.trim();
    if tid.is_empty() {
        return Ok(());
    }
    let client = cf_client()?;
    let del_path = format!(
        "/accounts/{}/cfd_tunnel/{tid}?cascade=true",
        config.account_id
    );
    let _ = cf_delete(&client, &config.api_token, &del_path).await;
    Ok(())
}

/// Publishes `hostname` through a specific Cloudflare Tunnel `tunnel_id` to
/// `local_target` (`http://127.0.0.1:<port>`) and upserts the proxied DNS CNAME.
pub async fn publish_hostname_on_tunnel(
    config: &CloudflareConfig,
    tunnel_id: &str,
    zone_id: &str,
    hostname: &str,
    local_target: &str,
) -> Result<String> {
    if !is_valid_dns_name(hostname) {
        return Err(AppError::BadRequest("Invalid hostname.".to_string()));
    }
    if !is_valid_loopback_target(local_target) {
        return Err(AppError::BadRequest(
            "Deploy this service first so it has a running local port to route to.".to_string(),
        ));
    }
    if tunnel_id.trim().is_empty() {
        return Err(AppError::BadRequest("Missing Cloudflare tunnel ID.".into()));
    }

    let client = cf_client()?;

    // 1. Update Cloudflare Tunnel remote ingress config (preserving other routes!)
    upsert_tunnel_ingress(&client, config, tunnel_id, hostname, Some(local_target)).await?;

    // 2. Upsert proxied CNAME DNS record -> <tunnel_id>.cfargotunnel.com
    //    (If an existing A/AAAA record occupies this hostname, replace it cleanly
    //    so 1-click migration to Cloudflare Tunnel just works.)
    let cname_target = format!("{tunnel_id}.cfargotunnel.com");
    let lookup_path = format!(
        "/zones/{zone_id}/dns_records?name={}",
        url::form_urlencoded::byte_serialize(hostname.as_bytes()).collect::<String>()
    );
    let existing_records = cf_get(&client, &config.api_token, &lookup_path).await?;
    let mut existing_cname_id: Option<String> = None;
    if let Some(arr) = existing_records.get("result").and_then(|v| v.as_array()) {
        for rec in arr {
            let rec_type = rec
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_ascii_uppercase();
            let rec_id = rec
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if rec_id.is_empty() {
                continue;
            }
            if rec_type == "CNAME" && existing_cname_id.is_none() {
                existing_cname_id = Some(rec_id);
            } else if matches!(rec_type.as_str(), "A" | "AAAA" | "CNAME") {
                let del_path = format!("/zones/{zone_id}/dns_records/{rec_id}");
                let _ = cf_delete(&client, &config.api_token, &del_path).await;
            }
        }
    }

    let dns_payload = json!({
        "type": "CNAME",
        "name": hostname,
        "content": cname_target,
        "ttl": 1,
        "proxied": true,
        "comment": "Managed by Homebody"
    });

    if let Some(rec_id) = existing_cname_id {
        let put_path = format!("/zones/{zone_id}/dns_records/{rec_id}");
        cf_put(&client, &config.api_token, &put_path, &dns_payload).await?;
    } else {
        let post_path = format!("/zones/{zone_id}/dns_records");
        cf_post(&client, &config.api_token, &post_path, &dns_payload).await?;
    }

    Ok(format!("https://{hostname}"))
}

/// Validates a user-supplied custom domain FQDN (e.g. `api.example.com` or
/// `example.com`), stripping optional scheme/path and rejecting IP addresses,
/// wildcards, `localhost`, `.local`, and `.internal`.
pub fn validate_custom_domain_hostname(raw: &str) -> Result<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let host = trimmed
        .split('/')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return Err(AppError::BadRequest(
            "Enter a valid domain name (e.g. app.yourdomain.com).".into(),
        ));
    }
    if host.parse::<std::net::IpAddr>().is_ok()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return Err(AppError::BadRequest(
            "Custom domains must be a public domain name, not an IP or local address.".into(),
        ));
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err(AppError::BadRequest(
            "Enter a full domain name including TLD (e.g. app.yourdomain.com).".into(),
        ));
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(AppError::BadRequest(
                "Domain labels may only contain letters, digits, and hyphens.".into(),
            ));
        }
    }
    let tld = labels.last().copied().unwrap_or("");
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(AppError::BadRequest(
            "Domain must end with a valid top-level domain (e.g. .com, .dev, .io).".into(),
        ));
    }
    Ok(host)
}

/// Looks up the loopback port currently routed for `hostname` on a Cloudflare
/// Tunnel's remote ingress configuration (used as fallback after control-plane
/// restarts before the node's next port heartbeat arrives).
pub async fn lookup_tunnel_ingress_port(
    config: &CloudflareConfig,
    tunnel_id: &str,
    hostname: &str,
) -> Option<u16> {
    let client = cf_client().ok()?;
    let cfg_path = format!(
        "/accounts/{}/cfd_tunnel/{}/configurations",
        config.account_id, tunnel_id
    );
    let current = cf_get(&client, &config.api_token, &cfg_path).await.ok()?;
    let ingress = current
        .pointer("/result/config/ingress")
        .and_then(|v| v.as_array())?;
    for rule in ingress {
        let host_matches = rule
            .get("hostname")
            .and_then(|h| h.as_str())
            .is_some_and(|h| h.eq_ignore_ascii_case(hostname));
        if host_matches
            && let Some(svc) = rule.get("service").and_then(|s| s.as_str())
            && let Some(port_str) = svc
                .trim()
                .trim_end_matches('/')
                .strip_prefix("http://127.0.0.1:")
            && let Ok(port) = port_str.parse::<u16>()
            && port > 0
        {
            return Some(port);
        }
    }
    None
}

#[derive(Debug, Clone, Default)]
pub struct CustomHostnameInfo {
    pub id: String,
    pub status: String,
    pub ssl_status: String,
    pub ownership_txt_name: String,
    pub ownership_txt_value: String,
    pub ssl_validation_txt_name: String,
    pub ssl_validation_txt_value: String,
    pub verification_errors: Vec<String>,
}

impl CustomHostnameInfo {
    pub fn is_active(&self) -> bool {
        self.status.eq_ignore_ascii_case("active") && self.ssl_status.eq_ignore_ascii_case("active")
    }
}

fn parse_custom_hostname_info(item: &Value) -> CustomHostnameInfo {
    let id = item
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let status = item
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let ssl_status = item
        .pointer("/ssl/status")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let ownership_txt_name = item
        .pointer("/ownership_verification/name")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let ownership_txt_value = item
        .pointer("/ownership_verification/value")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .trim()
        .to_string();
    let mut ssl_validation_txt_name = String::new();
    let mut ssl_validation_txt_value = String::new();
    if let Some(records) = item
        .pointer("/ssl/validation_records")
        .and_then(|v| v.as_array())
    {
        for rec in records {
            if let (Some(n), Some(v)) = (
                rec.get("txt_name").and_then(|x| x.as_str()),
                rec.get("txt_value").and_then(|x| x.as_str()),
            ) && !n.trim().is_empty()
                && !v.trim().is_empty()
            {
                ssl_validation_txt_name = n.trim().trim_end_matches('.').to_ascii_lowercase();
                ssl_validation_txt_value = v.trim().to_string();
                break;
            }
        }
    }
    let verification_errors = item
        .get("verification_errors")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    CustomHostnameInfo {
        id,
        status,
        ssl_status,
        ownership_txt_name,
        ownership_txt_value,
        ssl_validation_txt_name,
        ssl_validation_txt_value,
        verification_errors,
    }
}

/// Ensures a Cloudflare for SaaS Custom Hostname exists on `zone_id` for
/// automatic edge TLS. Pass `custom_origin_server: None` for Edge Tunnel
/// routing so Cloudflare uses the zone's standard Fallback Origin (works on
/// Cloudflare for SaaS's free 100-hostname tier without Enterprise).
pub async fn ensure_saas_custom_hostname(
    config: &CloudflareConfig,
    zone_id: &str,
    hostname: &str,
    custom_origin_server: Option<&str>,
) -> Result<CustomHostnameInfo> {
    if zone_id.trim().is_empty() {
        return Err(AppError::BadRequest("Missing Cloudflare zone ID.".into()));
    }
    let client = cf_client()?;
    let mut payload = json!({
        "hostname": hostname,
        "ssl": {
            "method": "http",
            "type": "dv",
            "settings": { "min_tls_version": "1.2" }
        }
    });
    if let Some(origin) = custom_origin_server
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("custom_origin_server".to_string(), json!(origin));
    }

    let path = format!("/zones/{zone_id}/custom_hostnames");
    match cf_post(&client, &config.api_token, &path, &payload).await {
        Ok(resp) => {
            if let Some(res) = resp.get("result") {
                return Ok(parse_custom_hostname_info(res));
            }
            Ok(CustomHostnameInfo::default())
        }
        Err(post_err) => {
            if let Ok(Some(existing)) =
                get_saas_custom_hostname(config, zone_id, hostname, None).await
            {
                if let Some(origin) = custom_origin_server
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !existing.id.is_empty()
                {
                    let patch_path = format!("/zones/{zone_id}/custom_hostnames/{}", existing.id);
                    let _ = client
                        .patch(format!("{CF_API_BASE}{patch_path}"))
                        .bearer_auth(&config.api_token)
                        .json(&json!({ "custom_origin_server": origin }))
                        .send()
                        .await;
                }
                return Ok(existing);
            }
            Err(post_err)
        }
    }
}

/// Fetches the live Cloudflare for SaaS Custom Hostname status (DCV/SSL).
pub async fn get_saas_custom_hostname(
    config: &CloudflareConfig,
    zone_id: &str,
    hostname: &str,
    custom_hostname_id: Option<&str>,
) -> Result<Option<CustomHostnameInfo>> {
    if zone_id.trim().is_empty() {
        return Ok(None);
    }
    let client = cf_client()?;
    if let Some(id) = custom_hostname_id.map(str::trim).filter(|s| !s.is_empty()) {
        let path = format!("/zones/{zone_id}/custom_hostnames/{id}");
        if let Ok(resp) = cf_get(&client, &config.api_token, &path).await
            && let Some(res) = resp.get("result")
        {
            return Ok(Some(parse_custom_hostname_info(res)));
        }
    }
    let lookup_path = format!(
        "/zones/{zone_id}/custom_hostnames?hostname={}",
        url::form_urlencoded::byte_serialize(hostname.as_bytes()).collect::<String>()
    );
    let existing = cf_get(&client, &config.api_token, &lookup_path).await?;
    Ok(existing
        .get("result")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .map(parse_custom_hostname_info))
}

/// Deletes a Cloudflare for SaaS Custom Hostname by ID or hostname lookup.
pub async fn delete_saas_custom_hostname(
    config: &CloudflareConfig,
    zone_id: &str,
    hostname: &str,
    custom_hostname_id: Option<&str>,
) -> Result<()> {
    if zone_id.trim().is_empty() {
        return Ok(());
    }
    let client = cf_client()?;
    if let Some(id) = custom_hostname_id.map(str::trim).filter(|s| !s.is_empty()) {
        let del_path = format!("/zones/{zone_id}/custom_hostnames/{id}");
        let _ = cf_delete(&client, &config.api_token, &del_path).await;
        return Ok(());
    }
    let lookup_path = format!(
        "/zones/{zone_id}/custom_hostnames?hostname={}",
        url::form_urlencoded::byte_serialize(hostname.as_bytes()).collect::<String>()
    );
    if let Ok(existing) = cf_get(&client, &config.api_token, &lookup_path).await
        && let Some(arr) = existing.get("result").and_then(|v| v.as_array())
    {
        for item in arr {
            if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                let del_path = format!("/zones/{zone_id}/custom_hostnames/{id}");
                let _ = cf_delete(&client, &config.api_token, &del_path).await;
            }
        }
    }
    Ok(())
}

/// Publishes an external user custom domain (e.g. `app.yourdomain.com`) on a
/// Fleet Cloudflare Tunnel and best-effort registers a Cloudflare for SaaS
/// Custom Hostname on `zone_id` for automatic edge TLS.
pub async fn publish_custom_hostname_on_tunnel(
    config: &CloudflareConfig,
    tunnel_id: &str,
    zone_id: &str,
    hostname: &str,
    local_target: &str,
    fallback_origin: &str,
) -> Result<String> {
    if !is_valid_loopback_target(local_target) {
        return Err(AppError::BadRequest(
            "Service does not have a running local port yet. Deploy it first.".into(),
        ));
    }
    if tunnel_id.trim().is_empty() {
        return Err(AppError::BadRequest("Missing Cloudflare tunnel ID.".into()));
    }

    let client = cf_client()?;
    upsert_tunnel_ingress(&client, config, tunnel_id, hostname, Some(local_target)).await?;

    if !zone_id.trim().is_empty() {
        let origin_opt = (!fallback_origin.trim().is_empty()).then_some(fallback_origin);
        if let Err(err) = ensure_saas_custom_hostname(config, zone_id, hostname, origin_opt).await {
            warn!(
                zone_id,
                error = %err,
                "custom hostname registration on Cloudflare for SaaS skipped (tunnel ingress still active)"
            );
        }
    }

    Ok(format!("https://{hostname}"))
}

/// Removes an external custom domain from a Fleet tunnel's ingress and deletes
/// its Cloudflare for SaaS Custom Hostname record if present.
pub async fn remove_custom_hostname_on_tunnel(
    config: &CloudflareConfig,
    tunnel_id: &str,
    zone_id: &str,
    hostname: &str,
) -> Result<()> {
    let client = cf_client()?;
    let _ = upsert_tunnel_ingress(&client, config, tunnel_id, hostname, None).await;
    let _ = delete_saas_custom_hostname(config, zone_id, hostname, None).await;
    Ok(())
}

/// Saves a per-user Cloudflare DNS token (AES-256-GCM encrypted) after
/// discovering the user's active Cloudflare zones, for 1-click custom domain
/// CNAME configuration on Homebody Cloud.
pub async fn save_user_dns_token(
    db: &PgPool,
    user_id: PrimaryKey,
    raw_token: &str,
) -> Result<Vec<CloudflareZone>> {
    let token = raw_token.trim();
    if token.len() < 20 || token.chars().any(|c| c.is_whitespace()) {
        return Err(AppError::BadRequest(
            "Paste a valid Cloudflare API token with Zone: DNS Edit + Zone: Read permissions."
                .into(),
        ));
    }
    let client = cf_client()?;
    let zones_resp = cf_get(&client, token, "/zones?status=active&per_page=50").await?;
    let mut zones = Vec::new();
    if let Some(arr) = zones_resp.get("result").and_then(|v| v.as_array()) {
        for z in arr {
            let id = z
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let name = z
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if !id.is_empty() && !name.is_empty() {
                zones.push(CloudflareZone { id, name });
            }
        }
    }
    if zones.is_empty() {
        return Err(AppError::BadRequest(
            "No active Cloudflare domains found on this token. Grant Zone -> DNS -> Edit and Zone -> Zone -> Read."
                .into(),
        ));
    }
    let encrypted = encryption::encrypt(token)?;
    let zones_json = serde_json::to_string(&zones).unwrap_or_else(|_| "[]".to_string());
    sqlx::query!(
        r#"
        INSERT INTO user_cloudflare_dns (user_id, api_token_encrypted, zones_json, updated_at)
        VALUES ($1, $2, $3, NOW())
        ON CONFLICT (user_id) DO UPDATE SET
            api_token_encrypted = EXCLUDED.api_token_encrypted,
            zones_json = EXCLUDED.zones_json,
            updated_at = NOW()
        "#,
        user_id,
        encrypted,
        zones_json,
    )
    .execute(db)
    .await?;
    Ok(zones)
}

/// Returns whether `user_id` has a personal Cloudflare DNS token saved.
pub async fn user_has_dns_token(db: &PgPool, user_id: PrimaryKey) -> bool {
    sqlx::query_scalar!(
        "SELECT EXISTS(SELECT 1 FROM user_cloudflare_dns WHERE user_id = $1) AS \"exists!\"",
        user_id
    )
    .fetch_one(db)
    .await
    .unwrap_or(false)
}

/// Loads the active Cloudflare zones cached for `user_id` (returns `None` when
/// no personal Cloudflare DNS token is connected; never returns the token).
pub async fn load_user_dns_zones(db: &PgPool, user_id: PrimaryKey) -> Option<Vec<CloudflareZone>> {
    let zones_json = sqlx::query_scalar!(
        "SELECT zones_json FROM user_cloudflare_dns WHERE user_id = $1",
        user_id
    )
    .fetch_optional(db)
    .await
    .ok()??;
    Some(serde_json::from_str(&zones_json).unwrap_or_default())
}

/// Deletes `user_id`'s saved personal Cloudflare DNS token.
pub async fn disconnect_user_dns_token(db: &PgPool, user_id: PrimaryKey) -> Result<()> {
    sqlx::query!(
        "DELETE FROM user_cloudflare_dns WHERE user_id = $1",
        user_id
    )
    .execute(db)
    .await?;
    Ok(())
}

async fn load_user_dns_zone(
    db: &PgPool,
    user_id: PrimaryKey,
    hostname: &str,
) -> Result<(String, CloudflareZone)> {
    let row = sqlx::query!(
        "SELECT api_token_encrypted, zones_json FROM user_cloudflare_dns WHERE user_id = $1",
        user_id
    )
    .fetch_optional(db)
    .await?
    .ok_or_else(|| {
        AppError::BadRequest(
            "Connect your Cloudflare DNS token first to configure DNS records in 1 click.".into(),
        )
    })?;
    let api_token = encryption::decrypt(&row.api_token_encrypted)?;
    let zones: Vec<CloudflareZone> = serde_json::from_str(&row.zones_json).unwrap_or_default();
    let host = hostname
        .trim()
        .trim_start_matches("*.")
        .trim_matches('.')
        .to_ascii_lowercase();
    let Some(zone) = zones
        .iter()
        .filter(|z| {
            let zn = z.name.to_ascii_lowercase();
            host == zn || host.ends_with(&format!(".{zn}"))
        })
        .max_by_key(|z| z.name.len())
        .cloned()
    else {
        return Err(AppError::BadRequest(format!(
            "No matching Cloudflare zone found for '{host}' on your connected Cloudflare account."
        )));
    };
    Ok((api_token, zone))
}

async fn upsert_dns_txt_record(
    client: &Client,
    api_token: &str,
    zone_id: &str,
    txt_name: &str,
    txt_value: &str,
) -> Result<()> {
    let name = txt_name.trim().trim_matches('.').to_ascii_lowercase();
    let val = txt_value.trim();
    if name.is_empty() || val.is_empty() {
        return Ok(());
    }
    let lookup_path = format!(
        "/zones/{zone_id}/dns_records?type=TXT&name={}",
        url::form_urlencoded::byte_serialize(name.as_bytes()).collect::<String>()
    );
    let existing = cf_get(client, api_token, &lookup_path).await?;
    let mut existing_hb_txt_id: Option<String> = None;
    if let Some(arr) = existing.get("result").and_then(|v| v.as_array()) {
        for rec in arr {
            let content = rec
                .get("content")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .trim_matches('"');
            if content == val {
                return Ok(());
            }
            if (content.starts_with("hb-verify=")
                || name.starts_with("_homebody-verify.")
                || name.starts_with("_cf-custom-hostname."))
                && existing_hb_txt_id.is_none()
                && let Some(rec_id) = rec.get("id").and_then(|v| v.as_str())
            {
                existing_hb_txt_id = Some(rec_id.to_string());
            }
        }
    }
    let quoted = format!("\"{}\"", val.trim_matches('"'));
    let payload = json!({
        "type": "TXT",
        "name": name,
        "content": quoted,
        "ttl": 1,
        "comment": "Homebody domain verification"
    });
    if let Some(rec_id) = existing_hb_txt_id {
        let put_path = format!("/zones/{zone_id}/dns_records/{rec_id}");
        cf_put(client, api_token, &put_path, &payload).await?;
    } else {
        let post_path = format!("/zones/{zone_id}/dns_records");
        cf_post(client, api_token, &post_path, &payload).await?;
    }
    Ok(())
}

/// Uses `user_id`'s personal Cloudflare DNS token (DNS-only, zero tunnels) to
/// create or update a CNAME record (`hostname -> cname_target`) and optional
/// ownership TXT record in 1 click on the matching zone.
/// Leaves `proxied = false` (DNS-only) so Cloudflare for SaaS DCV / SSL
/// verification succeeds cleanly across accounts.
pub async fn set_user_cloudflare_custom_domain_records(
    db: &PgPool,
    user_id: PrimaryKey,
    hostname: &str,
    cname_target: &str,
    txt_name: Option<&str>,
    txt_value: Option<&str>,
) -> Result<()> {
    let (api_token, zone) = load_user_dns_zone(db, user_id, hostname).await?;
    let host = hostname.trim().trim_matches('.').to_ascii_lowercase();
    let client = cf_client()?;

    if !cname_target.trim().is_empty() {
        let lookup_path = format!(
            "/zones/{}/dns_records?name={}",
            zone.id,
            url::form_urlencoded::byte_serialize(host.as_bytes()).collect::<String>()
        );
        let existing = cf_get(&client, &api_token, &lookup_path).await?;
        let mut existing_cname_id: Option<String> = None;
        if let Some(arr) = existing.get("result").and_then(|v| v.as_array()) {
            for rec in arr {
                let rec_type = rec
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_ascii_uppercase();
                let rec_id = rec
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                if rec_id.is_empty() {
                    continue;
                }
                if rec_type == "CNAME" && existing_cname_id.is_none() {
                    existing_cname_id = Some(rec_id);
                } else if matches!(rec_type.as_str(), "A" | "AAAA" | "CNAME") {
                    let del_path = format!("/zones/{}/dns_records/{rec_id}", zone.id);
                    let _ = cf_delete(&client, &api_token, &del_path).await;
                }
            }
        }

        let dns_payload = json!({
            "type": "CNAME",
            "name": host,
            "content": cname_target.trim().trim_end_matches('.'),
            "ttl": 1,
            "proxied": false,
            "comment": "Managed by Homebody Cloud"
        });
        if let Some(rec_id) = existing_cname_id {
            let put_path = format!("/zones/{}/dns_records/{rec_id}", zone.id);
            cf_put(&client, &api_token, &put_path, &dns_payload).await?;
        } else {
            let post_path = format!("/zones/{}/dns_records", zone.id);
            cf_post(&client, &api_token, &post_path, &dns_payload).await?;
        }
    }

    if let (Some(name), Some(val)) = (txt_name, txt_value)
        && !name.trim().is_empty()
        && !val.trim().is_empty()
    {
        upsert_dns_txt_record(&client, &api_token, &zone.id, name, val).await?;
    }

    Ok(())
}

/// Uses `user_id`'s personal Cloudflare DNS token to set a DNS-only CNAME record.
pub async fn set_user_cloudflare_cname(
    db: &PgPool,
    user_id: PrimaryKey,
    hostname: &str,
    cname_target: &str,
) -> Result<()> {
    set_user_cloudflare_custom_domain_records(db, user_id, hostname, cname_target, None, None).await
}

/// Uses `user_id`'s personal Cloudflare DNS token (DNS-only, zero tunnels) to
/// point `hostname` directly at `ipv4` via an `A` record for standalone
/// self-hosted reverse-proxy setups.
pub async fn set_user_cloudflare_a_record(
    db: &PgPool,
    user_id: PrimaryKey,
    hostname: &str,
    ipv4: &str,
) -> Result<()> {
    let ip = ipv4.trim();
    if ip.parse::<std::net::Ipv4Addr>().is_err() {
        return Err(AppError::BadRequest(
            "Could not detect a valid public IPv4 address for this server.".into(),
        ));
    }
    let (api_token, zone) = load_user_dns_zone(db, user_id, hostname).await?;
    let host = hostname.trim().trim_matches('.').to_ascii_lowercase();
    let client = cf_client()?;

    let lookup_path = format!(
        "/zones/{}/dns_records?name={}",
        zone.id,
        url::form_urlencoded::byte_serialize(host.as_bytes()).collect::<String>()
    );
    let existing = cf_get(&client, &api_token, &lookup_path).await?;
    let mut existing_a_id: Option<String> = None;
    if let Some(arr) = existing.get("result").and_then(|v| v.as_array()) {
        for rec in arr {
            let rec_type = rec
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_ascii_uppercase();
            let rec_id = rec
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if rec_id.is_empty() {
                continue;
            }
            if rec_type == "A" && existing_a_id.is_none() {
                existing_a_id = Some(rec_id);
            } else if matches!(rec_type.as_str(), "A" | "CNAME") {
                let del_path = format!("/zones/{}/dns_records/{rec_id}", zone.id);
                let _ = cf_delete(&client, &api_token, &del_path).await;
            }
        }
    }

    let dns_payload = json!({
        "type": "A",
        "name": host,
        "content": ip,
        "ttl": 1,
        "proxied": false,
        "comment": "Managed by Homebody (Direct DNS, no tunnel)"
    });
    if let Some(rec_id) = existing_a_id {
        let put_path = format!("/zones/{}/dns_records/{rec_id}", zone.id);
        cf_put(&client, &api_token, &put_path, &dns_payload).await?;
    } else {
        let post_path = format!("/zones/{}/dns_records", zone.id);
        cf_post(&client, &api_token, &post_path, &dns_payload).await?;
    }
    Ok(())
}

/// Checks a Cloudflare Tunnel's live status (`"healthy"`, `"degraded"`,
/// `"down"`, `"inactive"`) via the Cloudflare API so Cloud Failover can double
/// check connectivity before triggering an outage failover.
pub async fn check_tunnel_status(config: &CloudflareConfig, tunnel_id: &str) -> Option<String> {
    if tunnel_id.trim().is_empty() {
        return None;
    }
    let client = cf_client().ok()?;
    let path = format!("/accounts/{}/cfd_tunnel/{}", config.account_id, tunnel_id);
    let resp = cf_get(&client, &config.api_token, &path).await.ok()?;
    resp.pointer("/result/status")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
}

/// Repoints a proxied CNAME DNS record in `zone_id` directly to `cname_target`
/// (e.g. `<home_tunnel_id>.cfargotunnel.com` during Cloud Failover failback).
pub async fn repoint_dns_cname(
    config: &CloudflareConfig,
    zone_id: &str,
    hostname: &str,
    cname_target: &str,
) -> Result<()> {
    let client = cf_client()?;
    let lookup_path = format!(
        "/zones/{zone_id}/dns_records?name={}",
        url::form_urlencoded::byte_serialize(hostname.as_bytes()).collect::<String>()
    );
    let existing = cf_get(&client, &config.api_token, &lookup_path).await?;
    let mut existing_cname_id: Option<String> = None;
    if let Some(arr) = existing.get("result").and_then(|v| v.as_array()) {
        for rec in arr {
            let rec_type = rec
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_ascii_uppercase();
            let rec_id = rec
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if rec_id.is_empty() {
                continue;
            }
            if rec_type == "CNAME" && existing_cname_id.is_none() {
                existing_cname_id = Some(rec_id);
            } else if matches!(rec_type.as_str(), "A" | "AAAA" | "CNAME") {
                let del_path = format!("/zones/{zone_id}/dns_records/{rec_id}");
                let _ = cf_delete(&client, &config.api_token, &del_path).await;
            }
        }
    }

    let dns_payload = json!({
        "type": "CNAME",
        "name": hostname,
        "content": cname_target,
        "ttl": 1,
        "proxied": true,
        "comment": "Managed by Homebody"
    });
    if let Some(rec_id) = existing_cname_id {
        let put_path = format!("/zones/{zone_id}/dns_records/{rec_id}");
        cf_put(&client, &config.api_token, &put_path, &dns_payload).await?;
    } else {
        let post_path = format!("/zones/{zone_id}/dns_records");
        cf_post(&client, &config.api_token, &post_path, &dns_payload).await?;
    }
    Ok(())
}

/// Removes a published hostname from the Cloudflare Tunnel ingress and deletes
/// its Homebody-managed CNAME DNS record.
pub async fn remove_hostname(config: &CloudflareConfig, hostname: &str) -> Result<()> {
    remove_hostname_on_tunnel(config, &config.tunnel_id, hostname).await
}

/// Removes a published hostname from a specific Cloudflare Tunnel's ingress
/// and deletes its Homebody-managed CNAME DNS record.
pub async fn remove_hostname_on_tunnel(
    config: &CloudflareConfig,
    tunnel_id: &str,
    hostname: &str,
) -> Result<()> {
    let client = cf_client()?;
    let _ = upsert_tunnel_ingress(&client, config, tunnel_id, hostname, None).await;

    if let Some(zone) = config.zone_for_hostname(hostname) {
        let cname_target = format!("{tunnel_id}.cfargotunnel.com");
        let lookup_path = format!(
            "/zones/{}/dns_records?type=CNAME&name={}",
            zone.id,
            url::form_urlencoded::byte_serialize(hostname.as_bytes()).collect::<String>()
        );
        if let Ok(records) = cf_get(&client, &config.api_token, &lookup_path).await
            && let Some(arr) = records.get("result").and_then(|v| v.as_array())
        {
            for rec in arr {
                let matches_tunnel = rec
                    .get("content")
                    .and_then(|v| v.as_str())
                    .is_some_and(|c| c.eq_ignore_ascii_case(&cname_target));
                if matches_tunnel && let Some(rec_id) = rec.get("id").and_then(|v| v.as_str()) {
                    let del_path = format!("/zones/{}/dns_records/{rec_id}", zone.id);
                    let _ = cf_delete(&client, &config.api_token, &del_path).await;
                }
            }
        }
    }

    Ok(())
}

/// Deletes any leftover CNAME records in `zone_id` pointing at a deleted
/// `<tunnel_id>.cfargotunnel.com` target so wildcard Edge Tunnel DNS records
/// (e.g. `*.homebody.nexus`) are no longer shadowed by dead per-app CNAMEs.
pub async fn delete_stale_tunnel_cnames(config: &CloudflareConfig, zone_id: &str, tunnel_id: &str) {
    let clean_zone = zone_id.trim();
    let clean_tid = tunnel_id.trim();
    if clean_zone.is_empty() || clean_zone == "edge" || clean_tid.is_empty() {
        return;
    }
    let Ok(client) = cf_client() else {
        return;
    };
    let cname_target = format!("{clean_tid}.cfargotunnel.com");
    let lookup_path = format!(
        "/zones/{clean_zone}/dns_records?type=CNAME&content={}&per_page=100",
        url::form_urlencoded::byte_serialize(cname_target.as_bytes()).collect::<String>()
    );
    if let Ok(records) = cf_get(&client, &config.api_token, &lookup_path).await
        && let Some(arr) = records.get("result").and_then(|v| v.as_array())
    {
        for rec in arr {
            if let Some(rec_id) = rec.get("id").and_then(|v| v.as_str()) {
                let del_path = format!("/zones/{clean_zone}/dns_records/{rec_id}");
                let _ = cf_delete(&client, &config.api_token, &del_path).await;
            }
        }
    }
}

/// Restarts `homebody-cloudflared-custom` using the stored BYO Cloudflare config's
/// tunnel connector token when the container has stopped or needs an upgrade.
pub async fn restart_configured_tunnel(db: &PgPool) -> Result<bool> {
    let Some(config) = load_config(db).await? else {
        return Ok(false);
    };
    let client = cf_client()?;
    let tok_path = format!(
        "/accounts/{}/cfd_tunnel/{}/token",
        config.account_id, config.tunnel_id
    );
    let tok_resp = cf_get(&client, &config.api_token, &tok_path).await?;
    let Some(run_token) = tok_resp
        .get("result")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    else {
        return Ok(false);
    };
    let outcome = node::start_custom_cloudflared(run_token).await;
    Ok(matches!(outcome, node::ActionOutcome::Succeeded(_)))
}

/// Best-effort sync of a published Cloudflare hostname whenever a service redeploys
/// to a fresh ephemeral loopback port (`http://127.0.0.1:<new_port>`).
pub async fn sync_hostname_target(
    db: &PgPool,
    public_domain: &str,
    new_local_target: &str,
) -> Result<bool> {
    if !public_domain.starts_with("https://") || !is_valid_loopback_target(new_local_target) {
        return Ok(false);
    }
    if crate::infra::connect::sync_app_route(db, public_domain, new_local_target)
        .await
        .unwrap_or(false)
    {
        return Ok(true);
    }
    let Some(hostname) = hostname_from_url(public_domain) else {
        return Ok(false);
    };
    let Some(config) = load_config(db).await? else {
        return Ok(false);
    };
    let client = cf_client()?;
    upsert_tunnel_ingress(
        &client,
        &config,
        &config.tunnel_id,
        &hostname,
        Some(new_local_target),
    )
    .await?;
    Ok(true)
}

static TUNNEL_INGRESS_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

async fn upsert_tunnel_ingress(
    client: &Client,
    config: &CloudflareConfig,
    tunnel_id: &str,
    hostname: &str,
    target_service: Option<&str>,
) -> Result<()> {
    upsert_tunnel_ingress_at(
        client,
        CF_API_BASE,
        config,
        tunnel_id,
        hostname,
        target_service,
    )
    .await
}

async fn upsert_tunnel_ingress_at(
    client: &Client,
    api_base: &str,
    config: &CloudflareConfig,
    tunnel_id: &str,
    hostname: &str,
    target_service: Option<&str>,
) -> Result<()> {
    // Serialize GET -> modify -> PUT so concurrent deploys or domain publishes
    // cannot overwrite each other's ingress rules.
    let _guard = TUNNEL_INGRESS_LOCK.lock().await;
    let cfg_path = format!(
        "/accounts/{}/cfd_tunnel/{tunnel_id}/configurations",
        config.account_id
    );
    // Fresh Cloudflare Tunnels have no configuration object yet and return 404
    // ("Configuration for tunnel not found") on GET until the first PUT writes
    // version 1. Treat that as an empty initial config so PUT initializes it
    // (or returns a real tunnel-not-found error if the tunnel itself is gone).
    let current = match cf_get_at(client, api_base, &config.api_token, &cfg_path).await {
        Ok(val) => val,
        Err(err) if is_tunnel_config_not_found_error(&err) => json!({}),
        Err(err) => return Err(err),
    };
    let mut cfg_obj = current
        .get("result")
        .and_then(|r| r.get("config"))
        .and_then(|c| c.as_object())
        .cloned()
        .unwrap_or_default();

    let existing_ingress = cfg_obj
        .get("ingress")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    // Skip the Cloudflare API PUT when the ingress table already has the exact
    // desired mapping so `cloudflared` doesn't reload its proxy on every deploy.
    let matching_services: Vec<Option<&str>> = existing_ingress
        .iter()
        .filter(|rule| {
            rule.get("hostname")
                .and_then(|v| v.as_str())
                .is_some_and(|h| h.eq_ignore_ascii_case(hostname))
        })
        .map(|rule| rule.get("service").and_then(|v| v.as_str()))
        .collect();
    let unchanged = match target_service {
        Some(svc) => matching_services.len() == 1 && matching_services[0] == Some(svc),
        None => matching_services.is_empty(),
    };
    if unchanged {
        return Ok(());
    }

    let mut rules: Vec<Value> = Vec::new();
    let mut catch_all: Option<Value> = None;

    for rule in existing_ingress {
        let rule_host = rule.get("hostname").and_then(|v| v.as_str());
        match rule_host {
            None | Some("") => {
                catch_all = Some(rule);
            }
            Some(h) if h.eq_ignore_ascii_case(hostname) => {
                // Dropped here; re-inserted below if target_service is Some
            }
            Some(_) => rules.push(rule),
        }
    }

    if let Some(svc) = target_service {
        rules.push(json!({
            "hostname": hostname,
            "service": svc
        }));
    }

    rules.push(catch_all.unwrap_or_else(|| json!({ "service": "http_status:404" })));
    cfg_obj.insert("ingress".to_string(), Value::Array(rules));

    cf_put_at(
        client,
        api_base,
        &config.api_token,
        &cfg_path,
        &json!({ "config": Value::Object(cfg_obj) }),
    )
    .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_validates_dns_hostnames() {
        assert_eq!(
            build_hostname("my-app", "example.com").unwrap(),
            "my-app.example.com"
        );
        assert_eq!(build_hostname("@", "example.com").unwrap(), "example.com");
        assert_eq!(build_hostname("", "example.com").unwrap(), "example.com");
        assert!(build_hostname("bad host!", "example.com").is_err());
        assert_eq!(
            hostname_from_url("https://api.example.com/"),
            Some("api.example.com".to_string())
        );

        assert!(is_valid_loopback_target("http://127.0.0.1:8080"));
        assert!(is_valid_loopback_target("http://127.0.0.1:32846/"));
        assert!(!is_valid_loopback_target("http://127.0.0.1:0"));
        assert!(!is_valid_loopback_target("http://127.0.0.1:80@evil.com"));
        assert!(!is_valid_loopback_target("http://127.0.0.1:8080/path"));
        assert!(!is_valid_loopback_target("http://169.254.169.254:80"));
        assert!(!is_valid_loopback_target("https://127.0.0.1:8080"));
    }

    #[test]
    fn picks_configured_or_homebody_nexus_zone_over_alphabetical_first() {
        let zones = vec![
            CloudflareZone {
                id: "zone-bibby".into(),
                name: "bibby.app".into(),
            },
            CloudflareZone {
                id: "zone-cloud".into(),
                name: "homebody.cloud".into(),
            },
            CloudflareZone {
                id: "zone-nexus".into(),
                name: "homebody.nexus".into(),
            },
        ];

        assert_eq!(
            pick_preferred_zone_from_hints(&zones, Some("zone-cloud"), None, true)
                .unwrap()
                .name,
            "homebody.cloud"
        );
        assert_eq!(
            pick_preferred_zone_from_hints(&zones, None, Some("homebody.nexus"), false)
                .unwrap()
                .id,
            "zone-nexus"
        );
        assert_eq!(
            pick_preferred_zone_from_hints(&zones, None, None, true)
                .unwrap()
                .name,
            "homebody.nexus"
        );
        assert!(pick_preferred_zone_from_hints(&zones, None, None, false).is_none());

        assert_eq!(
            validate_custom_domain_hostname("https://App.Example.COM/").unwrap(),
            "app.example.com"
        );
        assert!(validate_custom_domain_hostname("127.0.0.1").is_err());
        assert!(validate_custom_domain_hostname("*.example.com").is_err());
        assert!(validate_custom_domain_hostname("foo.internal").is_err());
        assert!(validate_custom_domain_hostname("localhost").is_err());
    }

    #[test]
    fn parses_cloudflare_saas_custom_hostname_payload() {
        let pending = json!({
            "id": "ch_123",
            "status": "pending",
            "ssl": {
                "status": "pending_validation",
                "validation_records": [
                    {
                        "txt_name": "_acme-challenge.schoolapi.org",
                        "txt_value": "dcv-token-xyz"
                    }
                ]
            },
            "ownership_verification": {
                "type": "txt",
                "name": "_cf-custom-hostname.schoolapi.org",
                "value": "cf-own-456"
            },
            "verification_errors": ["custom hostname does not CNAME to this zone."]
        });
        let info = parse_custom_hostname_info(&pending);
        assert_eq!(info.id, "ch_123");
        assert!(!info.is_active());
        assert_eq!(info.status, "pending");
        assert_eq!(info.ssl_status, "pending_validation");
        assert_eq!(info.ownership_txt_name, "_cf-custom-hostname.schoolapi.org");
        assert_eq!(info.ownership_txt_value, "cf-own-456");
        assert_eq!(
            info.ssl_validation_txt_name,
            "_acme-challenge.schoolapi.org"
        );
        assert_eq!(info.ssl_validation_txt_value, "dcv-token-xyz");
        assert_eq!(info.verification_errors.len(), 1);

        let active = json!({
            "id": "ch_123",
            "status": "active",
            "ssl": { "status": "active" }
        });
        assert!(parse_custom_hostname_info(&active).is_active());
    }

    #[test]
    fn detects_cloudflare_tunnel_not_found_errors() {
        assert!(is_tunnel_config_not_found_error(&AppError::BadRequest(
            "Configuration for tunnel not found".into()
        )));
        assert!(!is_tunnel_config_not_found_error(&AppError::BadRequest(
            "Tunnel not found".into()
        )));
        assert!(is_tunnel_not_found_error(&AppError::BadRequest(
            "Tunnel not found".into()
        )));
        assert!(is_tunnel_not_found_error(&AppError::BadRequest(
            "Configuration for tunnel not found".into()
        )));
        assert!(is_tunnel_not_found_error(&AppError::BadRequest(
            "The requested tunnel does not exist.".into()
        )));
        assert!(is_tunnel_not_found_error(&AppError::BadRequest(
            "This tunnel is locally managed and cannot be configured remotely.".into()
        )));
        assert!(!is_tunnel_not_found_error(&AppError::BadRequest(
            "Authentication error".into()
        )));
    }

    fn test_cloudflare_config() -> CloudflareConfig {
        CloudflareConfig {
            account_id: "acct-test".into(),
            account_name: "Test".into(),
            tunnel_id: "tun-initial".into(),
            tunnel_name: "homebody".into(),
            default_zone_id: "zone-test".into(),
            default_zone_name: "homebody.nexus".into(),
            zones: vec![CloudflareZone {
                id: "zone-test".into(),
                name: "homebody.nexus".into(),
            }],
            dashboard_url: String::new(),
            api_token: "test-token".into(),
        }
    }

    #[tokio::test]
    async fn upsert_tunnel_ingress_initializes_unconfigured_tunnel() {
        use axum::{Json, Router, routing::get};
        use std::sync::{Arc, Mutex};

        let saved_config: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let saved_for_get = Arc::clone(&saved_config);
        let saved_for_put = Arc::clone(&saved_config);

        let app = Router::new().route(
            "/accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations",
            get(move || {
                let state = Arc::clone(&saved_for_get);
                async move {
                    if let Some(cfg) = state.lock().unwrap().clone() {
                        Json(json!({ "success": true, "result": { "config": cfg } }))
                    } else {
                        Json(json!({
                            "success": false,
                            "errors": [{ "code": 1003, "message": "Configuration for tunnel not found" }]
                        }))
                    }
                }
            })
            .put(move |Json(payload): Json<Value>| {
                let state = Arc::clone(&saved_for_put);
                async move {
                    *state.lock().unwrap() = payload.get("config").cloned();
                    Json(json!({ "success": true, "result": payload }))
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let api_base = format!("http://{addr}");
        let client = cf_client().unwrap();
        let cfg = test_cloudflare_config();

        // Removing a hostname on an unconfigured tunnel is a clean no-op (no PUT).
        upsert_tunnel_ingress_at(
            &client,
            &api_base,
            &cfg,
            "tun-new",
            "bibby.homebody.nexus",
            None,
        )
        .await
        .expect("removing missing route on unconfigured tunnel should succeed");
        assert!(saved_config.lock().unwrap().is_none());

        // Publishing a hostname on an unconfigured tunnel falls back to empty
        // config on GET 404 and initializes it via PUT with the new rule + 404.
        upsert_tunnel_ingress_at(
            &client,
            &api_base,
            &cfg,
            "tun-new",
            "bibby.homebody.nexus",
            Some("http://127.0.0.1:32123"),
        )
        .await
        .expect("publishing on unconfigured tunnel should initialize config via PUT");

        let stored = saved_config
            .lock()
            .unwrap()
            .clone()
            .expect("PUT should have saved tunnel config");
        let ingress = stored
            .get("ingress")
            .and_then(|v| v.as_array())
            .expect("ingress array");
        assert_eq!(ingress.len(), 2);
        assert_eq!(
            ingress[0].get("hostname").and_then(|v| v.as_str()),
            Some("bibby.homebody.nexus")
        );
        assert_eq!(
            ingress[0].get("service").and_then(|v| v.as_str()),
            Some("http://127.0.0.1:32123")
        );
        assert_eq!(
            ingress[1].get("service").and_then(|v| v.as_str()),
            Some("http_status:404")
        );

        server.abort();
    }

    #[tokio::test]
    async fn create_fleet_tunnel_retries_duplicate_name_and_initializes_config() {
        use axum::{
            Json, Router,
            routing::{get, post, put},
        };
        use std::sync::{Arc, Mutex};

        let created_names: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let config_initialized: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));
        let names_for_post = Arc::clone(&created_names);
        let init_for_put = Arc::clone(&config_initialized);

        let app = Router::new()
            .route(
                "/accounts/{account_id}/cfd_tunnel",
                post(move |Json(payload): Json<Value>| {
                    let names = Arc::clone(&names_for_post);
                    async move {
                        let name = payload
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_string();
                        let mut guard = names.lock().unwrap();
                        guard.push(name.clone());
                        if guard.len() == 1 {
                            Json(json!({
                                "success": false,
                                "errors": [{ "code": 1013, "message": "You already have a tunnel with this name" }]
                            }))
                        } else {
                            Json(json!({
                                "success": true,
                                "result": { "id": "tun-fresh-42", "name": name }
                            }))
                        }
                    }
                }),
            )
            .route(
                "/accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations",
                put(move |Json(payload): Json<Value>| {
                    let init = Arc::clone(&init_for_put);
                    async move {
                        if payload.pointer("/config/ingress").is_some() {
                            *init.lock().unwrap() = true;
                        }
                        Json(json!({ "success": true, "result": payload }))
                    }
                }),
            )
            .route(
                "/accounts/{account_id}/cfd_tunnel/{tunnel_id}/token",
                get(|| async {
                    Json(json!({ "success": true, "result": "eyJ_mock_connector_token" }))
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let api_base = format!("http://{addr}");
        let client = cf_client().unwrap();
        let cfg = test_cloudflare_config();

        let (tid, tok) = create_fleet_tunnel_at(&client, &api_base, &cfg, 7, "us-east-1")
            .await
            .expect("should retry with unique name and initialize config");
        assert_eq!(tid, "tun-fresh-42");
        assert_eq!(tok, "eyJ_mock_connector_token");
        assert!(*config_initialized.lock().unwrap());

        let names = created_names.lock().unwrap().clone();
        assert_eq!(names.len(), 2);
        assert_eq!(names[0], "homebody-fleet-7-us-east-1");
        assert!(names[1].starts_with("homebody-fleet-7-us-east-1-"));

        server.abort();
    }
}
