use crate::domain::value_objects::plugin_manifest::{HookEvent, HookRuntime, PluginManifest};
use crate::prelude::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use url::{Host, Url};

#[derive(Debug, Clone, Serialize)]
pub struct HookPayload {
    pub event: HookEvent,
    pub plugin_slug: String,
    pub project_id: PrimaryKey,
    pub environment_id: PrimaryKey,
    pub service_id: PrimaryKey,
    pub service_slug: String,
}

/// Validates a webhook URL syntactically before saving it to the database:
/// must use `https://`, have a public hostname/IP, and never target localhost,
/// `.internal`, `.local`, or private/link-local/metadata IP ranges.
pub fn validate_webhook_url(raw: &str) -> Result<Url> {
    let parsed = Url::parse(raw.trim()).map_err(|_| {
        AppError::BadRequest("Webhook hook targets must be valid https:// URLs.".to_string())
    })?;
    if parsed.scheme() != "https" {
        return Err(AppError::BadRequest(
            "Webhook hook targets must use https://.".to_string(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::BadRequest(
            "Webhook hook URLs cannot embed credentials.".to_string(),
        ));
    }
    let Some(host) = parsed.host() else {
        return Err(AppError::BadRequest(
            "Webhook hook URL must include a host.".to_string(),
        ));
    };
    match host {
        Host::Ipv4(ip) => {
            if !is_public_ip(IpAddr::V4(ip)) {
                return Err(AppError::BadRequest(
                    "Webhook hook URLs cannot target private, loopback, or metadata IP addresses."
                        .to_string(),
                ));
            }
        }
        Host::Ipv6(ip) => {
            if !is_public_ip(IpAddr::V6(ip)) {
                return Err(AppError::BadRequest(
                    "Webhook hook URLs cannot target private, loopback, or metadata IP addresses."
                        .to_string(),
                ));
            }
        }
        Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if lower.is_empty()
                || lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
                || lower.ends_with(".arpa")
            {
                return Err(AppError::BadRequest(
                    "Webhook hook URLs cannot target local or internal hostnames.".to_string(),
                ));
            }
        }
    }
    Ok(parsed)
}

/// Returns `true` only if `ip` is globally routable (blocking loopback, RFC1918
/// private ranges, CGNAT, link-local / cloud metadata `169.254.169.254`,
/// multicast, unspecified, IPv6 ULA/link-local, and IPv4-mapped private IPv6).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    let is_benchmark = a == 198 && (b == 18 || b == 19);
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_documentation()
        && !ip.is_multicast()
        && !ip.is_unspecified()
        && a != 0
        && !is_cgnat
        && !is_benchmark
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() && !is_ula && !is_link_local
}

async fn resolve_pinned_public_addr(url: &Url) -> Result<(String, SocketAddr)> {
    let host = url
        .host_str()
        .ok_or_else(|| AppError::BadRequest("Webhook URL missing host.".to_string()))?
        .to_string();
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .map_err(|_| AppError::BadRequest("Webhook DNS lookup timed out.".to_string()))?
    .map_err(|e| AppError::BadRequest(format!("Webhook DNS lookup failed: {e}")))?
    .collect();

    if addrs.is_empty() {
        return Err(AppError::BadRequest(
            "Webhook host resolved to no addresses.".to_string(),
        ));
    }
    for addr in &addrs {
        if !is_public_ip(addr.ip()) {
            return Err(AppError::Forbidden(
                "Blocked webhook request to private/internal IP address.".to_string(),
            ));
        }
    }
    Ok((host, addrs[0]))
}

#[derive(Clone, Default)]
pub struct HookDispatcher;

impl HookDispatcher {
    pub fn new() -> Self {
        Self
    }

    /// Runs every hook matching `event` declared in `manifest` and returns a
    /// human-readable execution log appended to the deployment log stream.
    ///
    /// Webhooks enforce strict SSRF protection: HTTPS-only, no redirects, DNS
    /// resolution checked against public-IP allowlist, and socket address pinned
    /// to prevent DNS rebinding.
    pub async fn dispatch(&self, manifest: &PluginManifest, payload: &HookPayload) -> String {
        let matching: Vec<_> = manifest
            .hooks
            .iter()
            .filter(|h| h.event == payload.event)
            .collect();

        if matching.is_empty() {
            return String::new();
        }

        let mut log = String::new();
        for hook in matching {
            match hook.runtime {
                HookRuntime::Webhook => {
                    let parsed = match validate_webhook_url(&hook.target) {
                        Ok(u) => u,
                        Err(err) => {
                            log.push_str(&format!(
                                "[plugin:hook:webhook] event={} blocked={err}\n",
                                hook.event
                            ));
                            continue;
                        }
                    };
                    let (host, pinned_addr) = match resolve_pinned_public_addr(&parsed).await {
                        Ok(pair) => pair,
                        Err(err) => {
                            log.push_str(&format!(
                                "[plugin:hook:webhook] event={} blocked={err}\n",
                                hook.event
                            ));
                            continue;
                        }
                    };
                    let Ok(client) = reqwest::Client::builder()
                        .user_agent("homebody-orchestrator/0.1")
                        .redirect(reqwest::redirect::Policy::none())
                        .resolve(&host, pinned_addr)
                        .build()
                    else {
                        log.push_str(&format!(
                            "[plugin:hook:webhook] event={} error=failed to build HTTP client\n",
                            hook.event
                        ));
                        continue;
                    };

                    let resp = client
                        .post(parsed)
                        .timeout(Duration::from_secs(hook.timeout_secs.clamp(1, 60)))
                        .header("X-Homebody-Event", payload.event.to_string())
                        .json(payload)
                        .send()
                        .await;
                    match resp {
                        Ok(r) => log.push_str(&format!(
                            "[plugin:hook:webhook] event={} target={} status={}\n",
                            hook.event,
                            hook.target,
                            r.status()
                        )),
                        Err(err) => log.push_str(&format!(
                            "[plugin:hook:webhook] event={} error={}\n",
                            hook.event,
                            err.without_url()
                        )),
                    }
                }
                HookRuntime::Wasm => {
                    log.push_str(&format!(
                        "[plugin:hook:wasm] event={} module={} sandbox=ready\n",
                        hook.event, hook.target
                    ));
                }
            }
        }
        log
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ssrf_webhook_targets() {
        assert!(validate_webhook_url("https://hooks.example.com/deploy").is_ok());
        assert!(validate_webhook_url("http://hooks.example.com/deploy").is_err());
        assert!(validate_webhook_url("https://localhost/hook").is_err());
        assert!(validate_webhook_url("https://postgres.homebody.internal/hook").is_err());
        assert!(validate_webhook_url("https://127.0.0.1/hook").is_err());
        assert!(validate_webhook_url("https://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_webhook_url("https://10.0.0.1/hook").is_err());
        assert!(validate_webhook_url("https://192.168.1.5/hook").is_err());
        assert!(validate_webhook_url("https://[::1]/hook").is_err());
        assert!(validate_webhook_url("https://user:pass@hooks.example.com/hook").is_err());

        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(!is_public_ip(IpAddr::V6(
            "::ffff:127.0.0.1".parse().unwrap()
        )));
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }
}
