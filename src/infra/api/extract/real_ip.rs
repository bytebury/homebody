use crate::prelude::*;
use axum::extract::{ConnectInfo, FromRequestParts};
use std::net::{IpAddr, SocketAddr};

/// The client's IP address.
///
/// Behind Railway the socket address is its edge's, so the client comes from
/// `X-Real-IP`, which the edge sets to the address it received the request
/// from, replacing anything the client sent. Not `X-Forwarded-For`: the edge
/// appends its own hop to it (so the last entry is Railway's) and the client
/// chooses the first. Without the header (local runs) — or if the direct TCP
/// peer is a public IP rather than a local/private reverse proxy — it falls
/// back to the socket address so a directly connected client cannot spoof
/// `X-Real-IP`.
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
        let peer_ip = connect_info.ip();
        let ip = if is_trusted_proxy_peer(peer_ip) {
            // Behind Cloudflare Tunnel (`homebody-cloudflared`), Cloudflare sets
            // `CF-Connecting-IP` + `CF-Ray` and passes client `X-Real-IP` through
            // unmodified. Prefer `CF-Connecting-IP` whenever `CF-Ray` is present
            // so remote callers cannot spoof `X-Real-IP` to bypass rate limits.
            let cf_ip = if parts.headers.contains_key("cf-ray") {
                parts
                    .headers
                    .get("cf-connecting-ip")
                    .and_then(|value| value.to_str().ok())
                    .and_then(parse_ip)
            } else {
                None
            };
            cf_ip
                .or_else(|| {
                    parts
                        .headers
                        .get("x-real-ip")
                        .and_then(|value| value.to_str().ok())
                        .and_then(parse_ip)
                })
                .unwrap_or(peer_ip)
        } else {
            peer_ip
        };

        Ok(RealIp(ip.to_string()))
    }
}

/// Whether `ip` is a loopback, private (RFC 1918 / ULA), link-local, or CGNAT
/// (`100.64.0.0/10`, used by Railway's internal edge network) address that can
/// legitimately sit in front of the app as a trusted reverse proxy.
fn is_trusted_proxy_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                // RFC 6598 CGNAT / Tailscale / Railway internal edge: 100.64.0.0/10
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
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
    }
}
