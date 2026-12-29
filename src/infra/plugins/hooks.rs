use crate::domain::value_objects::plugin_manifest::{HookEvent, HookRuntime, PluginManifest};
use crate::prelude::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, LazyLock};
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
    let is_ietf_protocol = a == 192 && b == 0;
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
        && !is_ietf_protocol
        && !is_benchmark
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    let seg = ip.segments();
    // IPv4-compatible (::/96)
    if seg[0..6] == [0; 6] {
        return false;
    }
    // NAT64 well-known (64:ff9b::/96) & local-use (64:ff9b:1::/48)
    let is_nat64 =
        seg[0] == 0x0064 && seg[1] == 0xff9b && (seg[2..6] == [0; 4] || seg[2] == 0x0001);
    // 6to4 (2002::/16), Teredo (2001:0000::/32), Documentation (2001:db8::/32),
    // Benchmarking (2001:2::/48), Discard (100::/64)
    let is_6to4 = seg[0] == 0x2002;
    let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
    let is_doc = seg[0] == 0x2001 && seg[1] == 0x0db8;
    let is_benchmark = seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000;
    let is_discard = seg[0] == 0x0100 && seg[1..4] == [0; 3];
    let is_ula = (seg[0] & 0xfe00) == 0xfc00;
    let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
    let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !is_nat64
        && !is_6to4
        && !is_teredo
        && !is_doc
        && !is_benchmark
        && !is_discard
        && !is_ula
        && !is_link_local
        && !is_site_local
}

/// Custom DNS resolver for SSRF-guarded outbound HTTP calls: validates every
/// resolved IP against `is_public_ip` inside Hyper's connector, preventing DNS
/// rebinding while allowing a single shared `reqwest::Client` and TLS root store.
pub(crate) struct PublicOnlyDnsResolver;

impl reqwest::dns::Resolve for PublicOnlyDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::lookup_host((host.as_str(), 0)),
            )
            .await
            .map_err(|_| {
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "DNS lookup timed out",
                )) as Box<dyn std::error::Error + Send + Sync>
            })?
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
            .collect();

            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "Host resolved to no addresses",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &addrs {
                if !is_public_ip(addr.ip()) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Blocked request to private/loopback/link-local IP address",
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

static PUBLIC_HTTP_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .user_agent("Homebody/1.0")
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(2)
        .dns_resolver(Arc::new(PublicOnlyDnsResolver))
        .build()
        .expect("Public SSRF-safe HTTP client init")
});

static TRUSTED_HTTP_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .user_agent("Homebody/1.0")
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(4)
        .build()
        .expect("Shared outbound HTTP client init")
});

/// Shared SSRF-safe HTTP client (no redirects, DNS pinned to public IPs only).
/// Reuse this for webhooks, external status probes, alerts, and logo fetches
/// to avoid per-request TLS root store allocations.
pub fn public_http_client() -> &'static reqwest::Client {
    &PUBLIC_HTTP_CLIENT
}

/// Shared outbound HTTP client for trusted endpoints (`homebody.cloud` registry
/// sync, S3 backups, GitHub release feeds). Disables redirects by default.
pub fn trusted_http_client() -> &'static reqwest::Client {
    &TRUSTED_HTTP_CLIENT
}

/// Streams a `reqwest::Response` body in chunks, aborting immediately if the
/// response exceeds `max_bytes` (even on chunked responses without `Content-Length`).
pub async fn read_response_capped(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length()
        && len as usize > max_bytes
    {
        return Err(format!("Response exceeds {} byte limit.", max_bytes));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("Response exceeds {} byte limit.", max_bytes));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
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
                    let resp = public_http_client()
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
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 0, 1))));
        assert!(!is_public_ip(IpAddr::V6(
            "::ffff:127.0.0.1".parse().unwrap()
        )));
        // IPv6 transition & special ranges (NAT64, 6to4, Teredo, doc, IPv4-compatible)
        assert!(!is_public_ip(IpAddr::V6(
            "64:ff9b::127.0.0.1".parse().unwrap()
        )));
        assert!(!is_public_ip(IpAddr::V6(
            "2002:7f00:0001::".parse().unwrap()
        )));
        assert!(!is_public_ip(IpAddr::V6("2001:0::1".parse().unwrap())));
        assert!(!is_public_ip(IpAddr::V6("2001:db8::1".parse().unwrap())));
        assert!(!is_public_ip(IpAddr::V6("::127.0.0.1".parse().unwrap())));
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(is_public_ip(IpAddr::V6(
            "2606:4700:4700::1111".parse().unwrap()
        )));
    }
}
