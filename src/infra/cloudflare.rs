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
    Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent("homebody/0.1")
        .build()
        .map_err(|e| AppError::Internal(format!("HTTP client init failed: {e}")))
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

async fn cf_get(client: &Client, token: &str, path: &str) -> Result<Value> {
    let url = format!("{CF_API_BASE}{path}");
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
    let url = format!("{CF_API_BASE}{path}");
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
    let url = format!("{CF_API_BASE}{path}");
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
    Ok(Some(CloudflareConfig {
        account_id: r.account_id,
        account_name: r.account_name,
        tunnel_id: r.tunnel_id,
        tunnel_name: r.tunnel_name,
        default_zone_id: r.default_zone_id,
        default_zone_name: r.default_zone_name,
        zones,
        dashboard_url: r.dashboard_url,
        api_token,
    }))
}

pub async fn save_dashboard_url(db: &PgPool, url: &str) -> Result<()> {
    sqlx::query!(
        "UPDATE cloudflare_config SET dashboard_url = $1, updated_at = NOW() WHERE id = 1",
        url
    )
    .execute(db)
    .await?;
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
        (
            res.get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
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

    let default_zone = zones[0].clone();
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
    let created = cf_post(
        &client,
        &config.api_token,
        &create_path,
        &json!({
            "name": tunnel_name,
            "config_src": "cloudflare"
        }),
    )
    .await?;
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

    let tok_path = format!(
        "/accounts/{}/cfd_tunnel/{tunnel_id}/token",
        config.account_id
    );
    let tok_resp = cf_get(&client, &config.api_token, &tok_path).await?;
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
    // Serialize GET -> modify -> PUT so concurrent deploys or domain publishes
    // cannot overwrite each other's ingress rules.
    let _guard = TUNNEL_INGRESS_LOCK.lock().await;
    let cfg_path = format!(
        "/accounts/{}/cfd_tunnel/{tunnel_id}/configurations",
        config.account_id
    );
    let current = cf_get(client, &config.api_token, &cfg_path).await?;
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

    cf_put(
        client,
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
}
