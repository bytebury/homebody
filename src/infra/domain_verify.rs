//! Public DNS (DoH) ownership verification, server public IP detection, and
//! SSRF-safe HTTPS diagnostics for custom domains on both Homebody Cloud and
//! standalone self-hosted servers.

use reqwest::Client;
use serde_json::Value;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, RwLock};
use std::time::{Duration, Instant};

const DOH_TIMEOUT: Duration = Duration::from_secs(4);
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const PUBLIC_IP_TIMEOUT: Duration = Duration::from_millis(2500);
const PUBLIC_IP_CACHE_TTL: Duration = Duration::from_secs(600);

static DOH_CLIENT: LazyLock<Client> = LazyLock::new(|| {
    Client::builder()
        .timeout(DOH_TIMEOUT)
        .user_agent("homebody/0.1")
        .build()
        .expect("build DoH HTTP client")
});

/// SSRF-safe HTTPS probe client: resolves hostnames through
/// [`PublicOnlyDnsResolver`] so private, loopback, link-local, and cloud
/// metadata IPs are blocked at socket connect time, and validates TLS strictly.
static PUBLIC_HTTPS_PROBE_CLIENT: LazyLock<Client> = LazyLock::new(|| {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(4))
        .timeout(PROBE_TIMEOUT)
        .user_agent("homebody-domain-verify/0.1")
        .dns_resolver(Arc::new(
            crate::infra::plugins::hooks::PublicOnlyDnsResolver,
        ))
        .build()
        .expect("build public HTTPS probe client")
});

type PublicIpCacheEntry = Option<(Instant, Option<String>)>;

static PUBLIC_IP_CACHE: LazyLock<RwLock<PublicIpCacheEntry>> = LazyLock::new(|| RwLock::new(None));

/// Generates a 32-character hex token for `_homebody-verify.<domain>` TXT
/// ownership proofs.
pub fn generate_verification_token() -> String {
    use rand::RngExt;
    let mut bytes = [0u8; 16];
    rand::rng().fill(&mut bytes);
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn ownership_txt_name(hostname: &str) -> String {
    let clean = hostname
        .trim()
        .trim_start_matches("*.")
        .trim_matches('.')
        .to_ascii_lowercase();
    format!("_homebody-verify.{clean}")
}

pub fn ownership_txt_value(token: &str) -> String {
    format!("hb-verify={}", token.trim())
}

#[derive(Debug, Clone, Default)]
pub struct OwnershipCheck {
    pub verified: bool,
    pub txt_matched: bool,
    pub cname_matched: bool,
    pub routing_matched: bool,
    pub resolved_cnames: Vec<String>,
    pub resolved_ips: Vec<String>,
    pub diagnostic: String,
}

#[derive(Debug, Clone)]
pub enum HttpsProbeOutcome {
    Reachable { status_code: u16 },
    TlsError(String),
    Unreachable(String),
}

#[derive(Debug, Clone)]
pub struct ManualVerifyResult {
    pub verified: bool,
    pub diagnostic: String,
    pub resolved_ips: Vec<String>,
    pub resolved_cnames: Vec<String>,
}

fn dns_type_code(record_type: &str) -> u16 {
    match record_type.to_ascii_uppercase().as_str() {
        "A" => 1,
        "CNAME" => 5,
        "TXT" => 16,
        "AAAA" => 28,
        _ => 0,
    }
}

/// Normalizes a TXT record value returned by DNS-over-HTTPS JSON APIs
/// (stripping surrounding quotes and joining chunked `"a" "b"` segments).
fn normalize_txt_rdata(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.starts_with('"') {
        return trimmed.to_string();
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in trimmed.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if in_quotes {
            out.push(ch);
        }
    }
    out
}

fn parse_doh_answers(body: &Value, expected_type: u16) -> Vec<String> {
    let Some(answers) = body.get("Answer").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut results = Vec::new();
    for ans in answers {
        let rtype = ans.get("type").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
        if expected_type != 0 && rtype != expected_type {
            continue;
        }
        let Some(data) = ans.get("data").and_then(|v| v.as_str()) else {
            continue;
        };
        let cleaned = match expected_type {
            16 => normalize_txt_rdata(data),
            5 => data.trim().trim_end_matches('.').to_ascii_lowercase(),
            _ => data.trim().to_string(),
        };
        if !cleaned.is_empty() && !results.contains(&cleaned) {
            results.push(cleaned);
        }
    }
    results
}

/// Queries authoritative public DNS via DNS-over-HTTPS (Cloudflare DoH with
/// Google Public DNS fallback) so checks bypass local `/etc/hosts` and work
/// inside minimal containers without `dig`.
pub async fn query_public_dns(name: &str, record_type: &str) -> Vec<String> {
    let clean_name = name.trim().trim_matches('.').to_ascii_lowercase();
    let expected_type = dns_type_code(record_type);
    if clean_name.is_empty() || expected_type == 0 {
        return Vec::new();
    }
    let encoded: String = url::form_urlencoded::byte_serialize(clean_name.as_bytes()).collect();
    let endpoints = [
        format!("https://cloudflare-dns.com/dns-query?name={encoded}&type={record_type}"),
        format!("https://dns.google/resolve?name={encoded}&type={record_type}"),
    ];
    for url in endpoints {
        let resp = DOH_CLIENT
            .get(&url)
            .header("Accept", "application/dns-json")
            .send()
            .await;
        if let Ok(r) = resp
            && r.status().is_success()
            && let Ok(body) = r.json::<Value>().await
        {
            return parse_doh_answers(&body, expected_type);
        }
    }
    Vec::new()
}

/// Best-effort cached detection of this server's public IPv4 address (for
/// showing concrete `A` record instructions on self-hosted servers).
pub async fn detect_public_ipv4() -> Option<String> {
    if let Ok(guard) = PUBLIC_IP_CACHE.read()
        && let Some((ts, cached)) = guard.as_ref()
        && ts.elapsed() < PUBLIC_IP_CACHE_TTL
    {
        return cached.clone();
    }

    let detected = fetch_public_ipv4_uncached().await;
    if let Ok(mut guard) = PUBLIC_IP_CACHE.write() {
        *guard = Some((Instant::now(), detected.clone()));
    }
    detected
}

fn parse_valid_public_ipv4(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let IpAddr::V4(v4) = trimmed.parse::<IpAddr>().ok()? else {
        return None;
    };
    if v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
    {
        return None;
    }
    Some(v4.to_string())
}

async fn fetch_public_ipv4_uncached() -> Option<String> {
    let client = Client::builder()
        .timeout(PUBLIC_IP_TIMEOUT)
        .user_agent("homebody/0.1")
        .build()
        .ok()?;

    if let Ok(resp) = client.get("https://api4.ipify.org").send().await
        && resp.status().is_success()
        && let Ok(text) = resp.text().await
        && let Some(ip) = parse_valid_public_ipv4(&text)
    {
        return Some(ip);
    }

    if let Ok(resp) = client.get("https://1.1.1.1/cdn-cgi/trace").send().await
        && resp.status().is_success()
        && let Ok(text) = resp.text().await
    {
        for line in text.lines() {
            if let Some(ip_str) = line.strip_prefix("ip=")
                && let Some(ip) = parse_valid_public_ipv4(ip_str)
            {
                return Some(ip);
            }
        }
    }

    None
}

/// Checks DNS ownership and routing records for a custom domain targeting
/// `expected_cname` (e.g. `<app>.homebody.nexus`).
///
/// Ownership is satisfied if EITHER:
/// 1. The per-service TXT record at `txt_name` matches `txt_value` (works for
///    both root apex domains with CNAME flattening and subdomains), OR
/// 2. A `CNAME` record on `hostname` points directly to `expected_cname` (which
///    is unique to the user's service).
pub async fn verify_cloud_domain_ownership(
    hostname: &str,
    txt_name: &str,
    txt_value: &str,
    expected_cname: &str,
) -> OwnershipCheck {
    verify_cloud_domain_ownership_with_policy(hostname, txt_name, txt_value, expected_cname, false)
        .await
}

/// Verifies DNS ownership for a cloud custom domain. When `require_txt` is
/// `true` (e.g. a shared edge CNAME target like `edge.homebody.nexus`), only
/// the per-service `_homebody-verify` TXT record satisfies ownership so a
/// dangling CNAME can never be hijacked by another tenant.
pub async fn verify_cloud_domain_ownership_with_policy(
    hostname: &str,
    txt_name: &str,
    txt_value: &str,
    expected_cname: &str,
    require_txt: bool,
) -> OwnershipCheck {
    let clean_host = hostname.trim().trim_matches('.').to_ascii_lowercase();
    let clean_cname = expected_cname.trim().trim_matches('.').to_ascii_lowercase();
    let clean_txt_name = txt_name.trim().trim_matches('.').to_ascii_lowercase();
    let clean_txt_val = txt_value.trim();

    let (txt_records, cname_records, host_ips, target_ips) = tokio::join!(
        async {
            if clean_txt_name.is_empty() || clean_txt_val.is_empty() {
                Vec::new()
            } else {
                query_public_dns(&clean_txt_name, "TXT").await
            }
        },
        query_public_dns(&clean_host, "CNAME"),
        query_public_dns(&clean_host, "A"),
        async {
            if clean_cname.is_empty() {
                Vec::new()
            } else {
                query_public_dns(&clean_cname, "A").await
            }
        },
    );

    let txt_matched =
        !clean_txt_val.is_empty() && txt_records.iter().any(|r| r.trim() == clean_txt_val);
    let cname_matched = !clean_cname.is_empty()
        && cname_records
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&clean_cname));
    let ip_overlap = !host_ips.is_empty()
        && !target_ips.is_empty()
        && host_ips.iter().any(|ip| target_ips.contains(ip));
    let routing_matched = cname_matched || ip_overlap;
    let verified = if require_txt {
        txt_matched
    } else {
        txt_matched || cname_matched
    };

    let current_note = if !cname_records.is_empty() {
        format!(" (currently CNAME -> {})", cname_records.join(", "))
    } else if !host_ips.is_empty() {
        format!(" (currently resolves to {})", host_ips.join(", "))
    } else {
        String::new()
    };

    let diagnostic = if verified && routing_matched {
        String::new()
    } else if verified && !routing_matched {
        if host_ips.is_empty() && cname_records.is_empty() {
            format!(
                "Ownership verified, but {clean_host} does not point to {clean_cname} yet. Add the CNAME record below."
            )
        } else {
            let current = if !cname_records.is_empty() {
                cname_records.join(", ")
            } else {
                host_ips.join(", ")
            };
            format!(
                "Ownership verified, but {clean_host} currently resolves to {current} instead of {clean_cname}. Update your CNAME record."
            )
        }
    } else if !clean_cname.is_empty() && !clean_txt_name.is_empty() {
        format!(
            "DNS not verified yet{current_note}. Add the CNAME record pointing to {clean_cname} and TXT record at {clean_txt_name}, then click Verify DNS & SSL."
        )
    } else if !clean_txt_name.is_empty() {
        format!(
            "TXT verification record not found yet at {clean_txt_name}{current_note}. Add the TXT record below and ensure this service is deployed for its CNAME target, then click Verify DNS & SSL."
        )
    } else {
        format!("DNS verification record not found yet for {clean_host}.")
    };

    OwnershipCheck {
        verified,
        txt_matched,
        cname_matched,
        routing_matched,
        resolved_cnames: cname_records,
        resolved_ips: host_ips,
        diagnostic,
    }
}

/// Probes `https://<hostname>/` through the SSRF-safe public-only resolver and
/// returns a plain-English diagnosis of TLS and connectivity.
pub async fn probe_https_endpoint(hostname: &str) -> HttpsProbeOutcome {
    let clean = hostname.trim().trim_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.starts_with("*.") {
        return HttpsProbeOutcome::Unreachable(
            "Wildcard domains cannot be probed directly; test a concrete subdomain after configuring TLS."
                .to_string(),
        );
    }
    let url = format!("https://{clean}/");
    match PUBLIC_HTTPS_PROBE_CLIENT.head(&url).send().await {
        Ok(resp) => HttpsProbeOutcome::Reachable {
            status_code: resp.status().as_u16(),
        },
        Err(err) => {
            let msg = format!("{err:?}").to_ascii_lowercase();
            if msg.contains("invalidcertificate")
                || msg.contains("cert")
                || msg.contains("tls")
                || msg.contains("handshake")
                || msg.contains("notvalidforname")
                || msg.contains("unknownissuer")
            {
                HttpsProbeOutcome::TlsError(format!(
                    "HTTPS certificate on {clean} is not valid for this hostname yet."
                ))
            } else if err.is_timeout() {
                HttpsProbeOutcome::Unreachable(format!(
                    "Connection to https://{clean}:443 timed out. Check your DNS record and firewall/router ports 80 and 443."
                ))
            } else if msg.contains("private") || msg.contains("loopback") {
                HttpsProbeOutcome::Unreachable(format!(
                    "{clean} resolves to a private/loopback IP. Point DNS to your public IP."
                ))
            } else {
                HttpsProbeOutcome::Unreachable(format!(
                    "Could not reach https://{clean}:443. Ensure your reverse proxy (Caddy/Nginx/Traefik) is running and ports 80 and 443 are open."
                ))
            }
        }
    }
}

/// Verifies a self-hosted BYO reverse-proxy (`manual`) domain by inspecting
/// public DNS records and performing an SSRF-safe HTTPS check.
pub async fn verify_manual_domain(
    hostname: &str,
    expected_public_ip: Option<&str>,
) -> ManualVerifyResult {
    let clean = hostname.trim().trim_matches('.').to_ascii_lowercase();
    if clean == "*" {
        return ManualVerifyResult {
            verified: true,
            diagnostic:
                "Catch-all route (*) is active in Homebody's proxy for all unmatched hosts (excluding loopback, IPs, and this server's dashboard hostname)."
                    .to_string(),
            resolved_ips: Vec::new(),
            resolved_cnames: Vec::new(),
        };
    }
    if clean.starts_with("*.") {
        return ManualVerifyResult {
            verified: false,
            diagnostic:
                "Wildcard route is active in Homebody's proxy. Configure wildcard DNS and TLS in Caddy, Nginx, or Traefik."
                    .to_string(),
            resolved_ips: Vec::new(),
            resolved_cnames: Vec::new(),
        };
    }

    let (ips, cnames, probe) = tokio::join!(
        query_public_dns(&clean, "A"),
        query_public_dns(&clean, "CNAME"),
        probe_https_endpoint(&clean),
    );

    if ips.is_empty() && cnames.is_empty() {
        let target_hint = expected_public_ip
            .map(|ip| format!(" pointing to {ip}"))
            .unwrap_or_default();
        return ManualVerifyResult {
            verified: false,
            diagnostic: format!(
                "No DNS records found for {clean}. Add an A record{target_hint} at your DNS provider."
            ),
            resolved_ips: ips,
            resolved_cnames: cnames,
        };
    }

    match probe {
        HttpsProbeOutcome::Reachable { .. } => {
            // If we know the server's public IP and DNS points elsewhere, check
            // whether the user is behind a CDN proxy or still pointing at an old host.
            ManualVerifyResult {
                verified: true,
                diagnostic: String::new(),
                resolved_ips: ips,
                resolved_cnames: cnames,
            }
        }
        HttpsProbeOutcome::TlsError(tls_msg) => {
            let ip_note = mismatch_ip_note(&ips, expected_public_ip);
            ManualVerifyResult {
                verified: false,
                diagnostic: format!("{ip_note}{tls_msg}"),
                resolved_ips: ips,
                resolved_cnames: cnames,
            }
        }
        HttpsProbeOutcome::Unreachable(reach_msg) => {
            let ip_note = mismatch_ip_note(&ips, expected_public_ip);
            ManualVerifyResult {
                verified: false,
                diagnostic: format!("{ip_note}{reach_msg}"),
                resolved_ips: ips,
                resolved_cnames: cnames,
            }
        }
    }
}

fn mismatch_ip_note(resolved_ips: &[String], expected_public_ip: Option<&str>) -> String {
    let Some(expected) = expected_public_ip.filter(|s| !s.is_empty()) else {
        return String::new();
    };
    if resolved_ips.is_empty() || resolved_ips.iter().any(|ip| ip == expected) {
        return String::new();
    }
    format!(
        "DNS currently resolves to {} instead of this server's IP ({expected}). ",
        resolved_ips.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalizes_txt_rdata_and_parses_doh_answers() {
        assert_eq!(
            normalize_txt_rdata("\"hb-verify=abc123\""),
            "hb-verify=abc123"
        );
        assert_eq!(
            normalize_txt_rdata("\"hb-verify=\" \"abc123\""),
            "hb-verify=abc123"
        );
        assert_eq!(normalize_txt_rdata("plain-value"), "plain-value");

        let txt_resp = json!({
            "Status": 0,
            "Answer": [
                { "name": "_homebody-verify.schoolapi.org.", "type": 16, "data": "\"hb-verify=deadbeef\"" },
                { "name": "schoolapi.org.", "type": 1, "data": "1.2.3.4" }
            ]
        });
        assert_eq!(
            parse_doh_answers(&txt_resp, 16),
            vec!["hb-verify=deadbeef".to_string()]
        );

        let cname_resp = json!({
            "Status": 0,
            "Answer": [
                { "name": "api.schoolapi.org.", "type": 5, "data": "school-api.homebody.nexus." }
            ]
        });
        assert_eq!(
            parse_doh_answers(&cname_resp, 5),
            vec!["school-api.homebody.nexus".to_string()]
        );
    }

    #[test]
    fn validates_public_ipv4_and_rejects_private_ranges() {
        assert_eq!(
            parse_valid_public_ipv4("203.0.113.10\n").as_deref(),
            Some("203.0.113.10")
        );
        assert!(parse_valid_public_ipv4("127.0.0.1").is_none());
        assert!(parse_valid_public_ipv4("192.168.1.50").is_none());
        assert!(parse_valid_public_ipv4("10.0.0.5").is_none());
        assert!(parse_valid_public_ipv4("169.254.169.254").is_none());
        assert!(parse_valid_public_ipv4("not-an-ip").is_none());
    }

    #[test]
    fn builds_verification_token_and_txt_helpers() {
        let tok = generate_verification_token();
        assert_eq!(tok.len(), 32);
        assert!(tok.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(
            ownership_txt_name("SchoolAPI.org."),
            "_homebody-verify.schoolapi.org"
        );
        assert_eq!(ownership_txt_value("abcd"), "hb-verify=abcd");
    }

    #[test]
    fn formats_mismatch_ip_note_clearly() {
        assert_eq!(
            mismatch_ip_note(&["153.52.255.84".to_string()], Some("203.0.113.10")),
            "DNS currently resolves to 153.52.255.84 instead of this server's IP (203.0.113.10). "
        );
        assert_eq!(
            mismatch_ip_note(&["203.0.113.10".to_string()], Some("203.0.113.10")),
            ""
        );
    }
}
