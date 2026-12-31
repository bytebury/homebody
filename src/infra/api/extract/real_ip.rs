use crate::prelude::*;
use axum::extract::{ConnectInfo, FromRequestParts};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};

static CLOUDFLARE_TUNNEL_TRUSTED: AtomicBool = AtomicBool::new(false);

/// Marks whether this self-hosted node actively terminates traffic through a
/// local Cloudflare Tunnel (`homebody-cloudflared`), allowing `CF-Connecting-IP`
/// to be trusted from loopback peers.
pub fn set_cloudflare_tunnel_trusted(trusted: bool) {
    CLOUDFLARE_TUNNEL_TRUSTED.store(trusted, Ordering::Relaxed);
}

/// Refreshes `CLOUDFLARE_TUNNEL_TRUSTED` from Postgres on self-hosted nodes
/// (true when either Homebody Connect or a custom Cloudflare Tunnel is configured).
pub async fn refresh_cloudflare_tunnel_trust(db: &sqlx::PgPool) {
    if crate::infra::connect::is_relay_enabled() {
        return;
    }
    let has_tunnel = sqlx::query_scalar!(
        "SELECT EXISTS(SELECT 1 FROM homebody_connect_client) OR EXISTS(SELECT 1 FROM cloudflare_config)"
    )
    .fetch_one(db)
    .await
    .ok()
    .flatten()
    .unwrap_or(false);
    set_cloudflare_tunnel_trusted(has_tunnel);
}

fn trust_cloudflare_headers_env() -> bool {
    std::env::var("TRUST_CLOUDFLARE_HEADERS")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn is_cloud_hub() -> bool {
    crate::infra::connect::is_relay_enabled()
}

fn should_trust_cloudflare_headers(peer_ip: IpAddr, headers: &axum::http::HeaderMap) -> bool {
    if !headers.contains_key("cf-ray") || !is_trusted_proxy_peer(peer_ip) {
        return false;
    }
    if trust_cloudflare_headers_env() {
        return true;
    }
    // On cloud hub deployments behind an outer reverse proxy that sets
    // authoritative `X-Real-IP`, require explicit `TRUST_CLOUDFLARE_HEADERS=1`
    // before trusting `CF-Connecting-IP`.
    if is_cloud_hub() {
        return false;
    }
    // On self-hosted nodes, prefer `CF-Connecting-IP` only when the peer is
    // loopback or a Docker bridge address (where `homebody-cloudflared` runs),
    // preventing Tailscale/LAN clients from spoofing `CF-Ray` + `CF-Connecting-IP`.
    let is_local_tunnel_peer = match canonicalize_ip(peer_ip) {
        IpAddr::V4(v4) => {
            v4.is_loopback() || (v4.octets()[0] == 172 && (16..=31).contains(&v4.octets()[1]))
        }
        IpAddr::V6(v6) => v6.is_loopback(),
    };
    is_local_tunnel_peer && CLOUDFLARE_TUNNEL_TRUSTED.load(Ordering::Relaxed)
}

fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Resolves the authoritative client IP from a TCP peer address and request
/// headers. Shared by `RealIp` (Homebody's own auth/rate-limiting/logging) and
/// `app_proxy` (setting authoritative `X-Real-IP` / `X-Forwarded-For` for
/// deployed containers).
pub fn resolve_client_ip(peer_ip: IpAddr, headers: &axum::http::HeaderMap) -> IpAddr {
    let peer_ip = canonicalize_ip(peer_ip);
    canonicalize_ip(extract_real_ip(
        peer_ip,
        headers,
        should_trust_cloudflare_headers(peer_ip, headers),
        is_cloud_hub(),
    ))
}

/// The client's IP address.
///
/// On cloud hub deployments behind an outer reverse proxy, `X-Real-IP` is
/// authoritative unless `TRUST_CLOUDFLARE_HEADERS=1` is set. Behind a local
/// Cloudflare Tunnel (`homebody-cloudflared`), `CF-Connecting-IP` is preferred
/// when `CF-Ray` is present so remote callers cannot spoof `X-Real-IP`. Behind
/// self-hosted reverse proxies (Caddy, Traefik, Tailscale Serve, Nginx, or
/// Homebody's outer `app_proxy`), the rightmost valid hop in `X-Forwarded-For`
/// is preferred over `X-Real-IP` because proxies like Caddy/Traefik/Tailscale
/// do not strip client-supplied `X-Real-IP` headers. Public TCP peers are never
/// trusted for forwarded headers.
#[derive(Clone)]
pub struct RealIp(pub String);

impl<S> FromRequestParts<S> for RealIp
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut axum::http::request::Parts, state: &S) -> Result<Self> {
        let connect_info = ConnectInfo::<SocketAddr>::from_request_parts(parts, state)
            .await
            .map_err(|err| AppError::Internal(format!("Unable to get IP Address: {err}")))?;
        let ip = resolve_client_ip(connect_info.ip(), &parts.headers);
        Ok(RealIp(ip.to_string()))
    }
}

fn extract_rightmost_xff(headers: &axum::http::HeaderMap) -> Option<IpAddr> {
    // Only inspect the single rightmost non-empty token appended by the trusted
    // proxy directly in front of Homebody; never walk left into client-spoofable
    // hops if the rightmost token is malformed or "unknown".
    for value in headers.get_all("x-forwarded-for").iter().rev() {
        let Ok(raw) = value.to_str() else {
            return None;
        };
        for part in raw.rsplit(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                return parse_ip(trimmed);
            }
        }
    }
    None
}

fn extract_real_ip(
    peer_ip: IpAddr,
    headers: &axum::http::HeaderMap,
    trust_cf: bool,
    prefer_x_real_ip: bool,
) -> IpAddr {
    if !is_trusted_proxy_peer(peer_ip) {
        return peer_ip;
    }
    let cf_ip = if trust_cf {
        headers
            .get("cf-connecting-ip")
            .and_then(|value| value.to_str().ok())
            .and_then(parse_ip)
    } else {
        None
    };
    let x_real_ip = || {
        headers
            .get("x-real-ip")
            .and_then(|value| value.to_str().ok())
            .and_then(parse_ip)
    };
    if prefer_x_real_ip {
        cf_ip
            .or_else(x_real_ip)
            .or_else(|| extract_rightmost_xff(headers))
            .unwrap_or(peer_ip)
    } else {
        cf_ip
            .or_else(|| extract_rightmost_xff(headers))
            .or_else(x_real_ip)
            .unwrap_or(peer_ip)
    }
}

/// Whether `ip` is a loopback, private (RFC 1918 / ULA), link-local, or CGNAT
/// (`100.64.0.0/10`, used by Tailscale and internal proxy meshes) address that
/// can legitimately sit in front of the app as a trusted reverse proxy.
pub fn is_trusted_proxy_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                // RFC 6598 CGNAT / Tailscale: 100.64.0.0/10
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_trusted_proxy_peer(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

/// The header's address, if it is a valid IP address (the value ends up in
/// several tables).
fn parse_ip(header: &str) -> Option<IpAddr> {
    header.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_an_ipv4_or_ipv6_address() {
        assert_eq!(
            parse_ip("203.0.113.7"),
            Some("203.0.113.7".parse().unwrap())
        );
        assert_eq!(
            parse_ip(" 2001:db8::1 "),
            Some("2001:db8::1".parse().unwrap())
        );
    }

    #[test]
    fn ignores_anything_that_is_not_an_address() {
        assert_eq!(parse_ip(""), None);
        assert_eq!(parse_ip("unknown"), None);
        assert_eq!(parse_ip("8.8.8.8, 203.0.113.7"), None);
        assert_eq!(parse_ip(&"9".repeat(100_000)), None);
    }

    #[test]
    fn only_trusts_proxy_headers_from_internal_peers() {
        for internal in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.2",
            "100.64.0.12",
            "::1",
            "fd12::1",
        ] {
            assert!(
                is_trusted_proxy_peer(internal.parse().unwrap()),
                "{internal} should be trusted"
            );
        }
        for public in ["203.0.113.7", "8.8.8.8", "100.128.0.1", "2001:db8::1"] {
            assert!(
                !is_trusted_proxy_peer(public.parse().unwrap()),
                "{public} should not be trusted"
            );
        }
        assert!(is_trusted_proxy_peer("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_trusted_proxy_peer("::ffff:100.64.0.12".parse().unwrap()));
    }

    #[test]
    fn resolves_real_ip_across_cloudflare_cloud_hub_and_xff_proxies() {
        let proxy_peer: IpAddr = "100.64.0.12".parse().unwrap();
        let public_peer: IpAddr = "198.51.100.9".parse().unwrap();

        // Behind a cloud hub outer proxy (trust_cf = false, prefer_x_real_ip = true), spoofed CF-Connecting-IP is ignored in favor of X-Real-IP.
        let mut h = axum::http::HeaderMap::new();
        h.insert("cf-ray", "fake-ray".parse().unwrap());
        h.insert("cf-connecting-ip", "1.2.3.4".parse().unwrap());
        h.insert("x-real-ip", "203.0.113.55".parse().unwrap());
        assert_eq!(
            extract_real_ip(proxy_peer, &h, false, true),
            "203.0.113.55".parse::<IpAddr>().unwrap()
        );

        // Behind Cloudflare Tunnel (trust_cf = true), CF-Connecting-IP beats spoofed X-Real-IP.
        assert_eq!(
            extract_real_ip(proxy_peer, &h, true, false),
            "1.2.3.4".parse::<IpAddr>().unwrap()
        );

        // Behind Caddy / Tailscale Serve (prefer_x_real_ip = false), rightmost X-Forwarded-For beats spoofed X-Real-IP.
        let mut xff_spoof = axum::http::HeaderMap::new();
        xff_spoof.insert("x-real-ip", "1.1.1.1".parse().unwrap());
        xff_spoof.insert("x-forwarded-for", "9.9.9.9, 198.51.100.42".parse().unwrap());
        assert_eq!(
            extract_real_ip(proxy_peer, &xff_spoof, false, false),
            "198.51.100.42".parse::<IpAddr>().unwrap()
        );

        // Unparseable rightmost XFF token does not walk left into client-spoofable hops.
        let mut xff_bad = axum::http::HeaderMap::new();
        xff_bad.insert("x-forwarded-for", "9.9.9.9, unknown".parse().unwrap());
        assert_eq!(
            extract_real_ip(proxy_peer, &xff_bad, false, false),
            proxy_peer
        );

        // Direct public TCP peer never trusts any forwarded header.
        assert_eq!(extract_real_ip(public_peer, &h, true, true), public_peer);
    }
}
