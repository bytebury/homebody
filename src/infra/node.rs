//! Home-server node security posture, zero-exposure bind defaults, Tailscale
//! private access inspection, and generated systemd / firewall scripts.
//!
//! All inspection commands are read-only, bounded by short timeouts, never
//! require root privileges, and never log secrets or PII.

use std::env;
use std::net::IpAddr;
use std::path::Path;
use std::process::Stdio;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

const CMD_TIMEOUT: Duration = Duration::from_millis(1500);
const ACTION_TIMEOUT: Duration = Duration::from_secs(30);

/// Returns the configured bind host for Homebody's HTTP listener.
///
/// Smart security default: `127.0.0.1` (loopback only) on self-hosted home
/// servers so Homebody is NEVER accidentally exposed to the public internet.
/// Set `HOMEBODY_BIND=0.0.0.0` explicitly inside containers or reverse-proxied
/// hosts where an upstream proxy forwards traffic to the process.
pub fn configured_bind_host() -> String {
    if let Ok(v) = env::var("HOMEBODY_BIND") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "127.0.0.1".to_string()
}

/// Returns the configured listening port (defaults to `8080`).
pub fn configured_port() -> String {
    env::var("PORT")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "8080".to_string())
}

/// Host-facing loopback port where `127.0.0.1:<port>` reaches Homebody.
/// Inside Docker (`HOMEBODY_CONTAINER=1`), the container binds `PORT=8080`
/// while the host maps `127.0.0.1:${HOMEBODY_PORT:-8080}:8080`, so tunnels
/// running on the host network (`homebody-cloudflared`) must target
/// `HOMEBODY_HOST_PORT` when set.
pub fn host_port() -> String {
    env::var("HOMEBODY_HOST_PORT")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(configured_port)
}

/// True when Homebody itself is running inside a Docker container (e.g. via
/// `curl -fsSL https://homebody.cloud/install.sh | sh`), where host-level
/// `sudo`, `ufw`, `systemctl`, and `tailscale` commands live on the host rather
/// than inside the container.
pub fn is_container_mode() -> bool {
    env::var_os("HOMEBODY_CONTAINER").is_some() || Path::new("/.dockerenv").exists()
}

fn parse_container_id_from_mountinfo(mountinfo: &str) -> Option<String> {
    const MARKER: &str = "/docker/containers/";
    for line in mountinfo.lines() {
        let Some(pos) = line.find(MARKER) else {
            continue;
        };
        let rest = &line[pos + MARKER.len()..];
        let id = rest.split('/').next().unwrap_or("");
        if id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(id.to_ascii_lowercase());
        }
    }
    None
}

/// Returns this container's validated ID/hostname when running inside Docker,
/// cached once per process. Prefers `/proc/self/mountinfo` over `/etc/hostname`
/// so `--network host` containers still resolve their real container ID rather
/// than the host's hostname.
pub fn self_container_id() -> Option<&'static str> {
    static SELF_CONTAINER_ID: LazyLock<Option<String>> = LazyLock::new(|| {
        if !is_container_mode() {
            return None;
        }
        if let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo")
            && let Some(id) = parse_container_id_from_mountinfo(&mountinfo)
        {
            return Some(id);
        }
        let raw = std::fs::read_to_string("/etc/hostname").ok()?;
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return None;
        }
        Some(trimmed.to_string())
    });
    SELF_CONTAINER_ID.as_deref()
}

/// Returns total host RAM in bytes from `/proc/meminfo`, cached once per process.
pub fn host_total_ram_bytes() -> u64 {
    static HOST_TOTAL_RAM_BYTES: LazyLock<u64> = LazyLock::new(|| {
        let (mem_total_kb, _, _, _) = read_meminfo();
        mem_total_kb.saturating_mul(1024)
    });
    *HOST_TOTAL_RAM_BYTES
}

/// True when the bind address listens on all network interfaces (`0.0.0.0` / `::`).
pub fn is_wildcard_bind(host: &str) -> bool {
    matches!(host.trim(), "0.0.0.0" | "::" | "[::]" | "*")
}

/// True when the bind address is restricted to loopback or a Tailscale CGNAT IP.
pub fn is_private_bind(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match trimmed.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            if v4.is_loopback() {
                return true;
            }
            // Tailscale CGNAT range 100.64.0.0/10
            let [a, b, _, _] = v4.octets();
            a == 100 && (64..=127).contains(&b)
        }
        Ok(IpAddr::V6(v6)) => {
            if v6.is_loopback() {
                return true;
            }
            // Tailscale IPv6 ULA fd7a:115c:a1e0::/48
            let segs = v6.segments();
            segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0
        }
        Err(_) => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

impl CheckStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "secured",
            Self::Warn => "needs setup",
            Self::Fail => "action required",
        }
    }

    pub fn badge_class(self) -> &'static str {
        match self {
            Self::Pass => "badge-success",
            Self::Warn => "badge-warning",
            Self::Fail => "badge-danger",
        }
    }

    pub fn led_class(self) -> &'static str {
        match self {
            Self::Pass => "led-running",
            Self::Warn => "led-building",
            Self::Fail => "led-failed",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PostureCheck {
    pub id: &'static str,
    pub title: &'static str,
    pub status: CheckStatus,
    pub summary: String,
    pub detail: String,
    pub fix_command: Option<String>,
    pub action_slug: Option<&'static str>,
    pub action_label: Option<&'static str>,
}

/// Fixed, allow-listed one-click host remediation actions.
/// Never accepts arbitrary shell commands from user input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeAction {
    RunFullSetup,
    FixDocker,
    StartWireGuard,
    RestartWireGuard,
    StopWireGuard,
    StartCloudflareTunnel,
    RestartCloudflareTunnel,
    StopCloudflareTunnel,
    InstallTailscale,
    ConnectTailscale,
    EnableTailscaleServe,
    DisableTailscaleServe,
    DisconnectTailscale,
    LockdownFirewall,
    EnableBoot,
    RestartBootService,
    DisableBoot,
}

impl NodeAction {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "full-setup" => Some(Self::RunFullSetup),
            "fix-docker" => Some(Self::FixDocker),
            "start-wireguard" => Some(Self::StartWireGuard),
            "restart-wireguard" => Some(Self::RestartWireGuard),
            "stop-wireguard" => Some(Self::StopWireGuard),
            "start-cloudflare-tunnel" => Some(Self::StartCloudflareTunnel),
            "restart-cloudflare-tunnel" => Some(Self::RestartCloudflareTunnel),
            "stop-cloudflare-tunnel" => Some(Self::StopCloudflareTunnel),
            "install-tailscale" => Some(Self::InstallTailscale),
            "connect-tailscale" => Some(Self::ConnectTailscale),
            "tailscale-serve" => Some(Self::EnableTailscaleServe),
            "disable-tailscale-serve" => Some(Self::DisableTailscaleServe),
            "disconnect-tailscale" => Some(Self::DisconnectTailscale),
            "lockdown-firewall" => Some(Self::LockdownFirewall),
            "enable-boot" => Some(Self::EnableBoot),
            "restart-boot-service" => Some(Self::RestartBootService),
            "disable-boot" => Some(Self::DisableBoot),
            _ => None,
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::RunFullSetup => "full-setup",
            Self::FixDocker => "fix-docker",
            Self::StartWireGuard => "start-wireguard",
            Self::RestartWireGuard => "restart-wireguard",
            Self::StopWireGuard => "stop-wireguard",
            Self::StartCloudflareTunnel => "start-cloudflare-tunnel",
            Self::RestartCloudflareTunnel => "restart-cloudflare-tunnel",
            Self::StopCloudflareTunnel => "stop-cloudflare-tunnel",
            Self::InstallTailscale => "install-tailscale",
            Self::ConnectTailscale => "connect-tailscale",
            Self::EnableTailscaleServe => "tailscale-serve",
            Self::DisableTailscaleServe => "disable-tailscale-serve",
            Self::DisconnectTailscale => "disconnect-tailscale",
            Self::LockdownFirewall => "lockdown-firewall",
            Self::EnableBoot => "enable-boot",
            Self::RestartBootService => "restart-boot-service",
            Self::DisableBoot => "disable-boot",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::RunFullSetup => "Run Full Home Server Setup",
            Self::FixDocker => "Fix Docker Engine Access",
            Self::StartWireGuard => "Launch WireGuard VPN + QR",
            Self::RestartWireGuard => "Restart WireGuard VPN",
            Self::StopWireGuard => "Stop & Remove WireGuard VPN",
            Self::StartCloudflareTunnel => "Connect Cloudflare Tunnel",
            Self::RestartCloudflareTunnel => "Restart Cloudflare Tunnel",
            Self::StopCloudflareTunnel => "Stop Cloudflare Tunnel",
            Self::InstallTailscale => "Install Tailscale",
            Self::ConnectTailscale => "Sign In to Tailscale",
            Self::EnableTailscaleServe => "Enable Tailscale Private HTTPS",
            Self::DisableTailscaleServe => "Disable Tailscale HTTPS Proxy",
            Self::DisconnectTailscale => "Disconnect Tailscale",
            Self::LockdownFirewall => "Lock Down Host Firewall",
            Self::EnableBoot => "Enable Auto-Start on Boot",
            Self::RestartBootService => "Restart homebody.service",
            Self::DisableBoot => "Disable Auto-Start on Boot",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::RunFullSetup => {
                "One-click setup: ensures Docker is running & accessible immediately, enables auto-start on boot, and locks down the UFW + DOCKER-USER firewall."
            }
            Self::FixDocker => {
                "Installs (if needed), starts & enables Docker on boot, adds your user to the docker group, and grants immediate /var/run/docker.sock access without needing to log out."
            }
            Self::StartWireGuard => {
                "Launches a 100% self-hosted $0 WireGuard VPN container (wg-easy) with QR code phone pairing and binds its admin UI strictly to 127.0.0.1:51821."
            }
            Self::RestartWireGuard => {
                "Restarts the homebody-wireguard container without losing your paired phone configs."
            }
            Self::StopWireGuard => {
                "Stops and removes the homebody-wireguard container (your config volume is preserved)."
            }
            Self::StartCloudflareTunnel => {
                "Launches a $0 outbound cloudflared container with zero open router ports for automatic trusted HTTPS on web & mobile PWA push notifications."
            }
            Self::RestartCloudflareTunnel => {
                "Restarts the homebody-cloudflared container to reconnect cleanly to Cloudflare's edge."
            }
            Self::StopCloudflareTunnel => {
                "Stops and removes the homebody-cloudflared tunnel container immediately."
            }
            Self::InstallTailscale => {
                "Installs Tailscale via the official installer, enables tailscaled on boot, and sets your user as operator for passwordless private HTTPS."
            }
            Self::ConnectTailscale => {
                "Starts Tailscale authentication and opens your private Tailscale login link so this home server joins your tailnet with zero open router ports."
            }
            Self::EnableTailscaleServe => {
                "Configures Tailscale Serve to expose Homebody privately over HTTPS inside your tailnet with zero open router ports."
            }
            Self::DisableTailscaleServe => {
                "Clears active Tailscale Serve HTTPS proxy routes on this host."
            }
            Self::DisconnectTailscale => {
                "Disconnects this host from your Tailscale tailnet (`tailscale down`)."
            }
            Self::LockdownFirewall => {
                "Enables UFW with default-deny inbound, allows private VPN interfaces (WireGuard / Tailscale), and guards Docker's DOCKER-USER iptables chain."
            }
            Self::EnableBoot => {
                "Installs Homebody's hardened systemd unit and enables both homebody.service and docker.service to start automatically after reboots."
            }
            Self::RestartBootService => "Restarts the homebody.service systemd unit cleanly.",
            Self::DisableBoot => {
                "Disables automatic startup of homebody.service on future reboots."
            }
        }
    }

    pub fn preview_command(self, port: &str, user: &str) -> String {
        match self {
            Self::RunFullSetup => format!(
                "docker + systemd auto-boot + UFW/DOCKER-USER lockdown (user={user}, port={port})"
            ),
            Self::FixDocker => format!(
                "systemctl enable --now docker && usermod -aG docker {user} && setfacl -m u:{user}:rw /var/run/docker.sock"
            ),
            Self::StartWireGuard => {
                "docker run -d --restart unless-stopped --name homebody-wireguard -p 51820:51820/udp -p 127.0.0.1:51821:51821/tcp ghcr.io/wg-easy/wg-easy:14"
                    .to_string()
            }
            Self::RestartWireGuard => "docker restart homebody-wireguard".to_string(),
            Self::StopWireGuard => "docker rm -f homebody-wireguard".to_string(),
            Self::StartCloudflareTunnel => {
                "docker run -d --restart unless-stopped --network host --name homebody-cloudflared cloudflare/cloudflared:latest tunnel --no-autoupdate --protocol http2 --metrics 127.0.0.1:20241 --grace-period 30s run"
                    .to_string()
            }
            Self::RestartCloudflareTunnel => "docker restart homebody-cloudflared".to_string(),
            Self::StopCloudflareTunnel => "docker rm -f homebody-cloudflared".to_string(),
            Self::InstallTailscale => format!(
                "curl -fsSL https://tailscale.com/install.sh | sh && systemctl enable --now tailscaled && tailscale set --operator={user}"
            ),
            Self::ConnectTailscale => format!("tailscale set --operator={user} && tailscale up"),
            Self::EnableTailscaleServe => {
                format!("tailscale serve --bg http://127.0.0.1:{port}")
            }
            Self::DisableTailscaleServe => "tailscale serve reset".to_string(),
            Self::DisconnectTailscale => "tailscale down".to_string(),
            Self::LockdownFirewall => {
                format!(
                    "ufw default deny incoming + wg0/tailscale0 allow + DOCKER-USER guard (port={port})"
                )
            }
            Self::EnableBoot => {
                "systemctl daemon-reload && systemctl enable docker.service homebody.service"
                    .to_string()
            }
            Self::RestartBootService => "systemctl restart homebody.service".to_string(),
            Self::DisableBoot => "systemctl disable homebody.service".to_string(),
        }
    }

    fn timeout(self) -> Duration {
        match self {
            Self::RunFullSetup => Duration::from_secs(240),
            Self::InstallTailscale
            | Self::FixDocker
            | Self::StartWireGuard
            | Self::StartCloudflareTunnel => Duration::from_secs(180),
            _ => ACTION_TIMEOUT,
        }
    }

    pub fn requires_host_sudo(self) -> bool {
        !matches!(
            self,
            Self::StartCloudflareTunnel
                | Self::RestartCloudflareTunnel
                | Self::StopCloudflareTunnel
                | Self::StartWireGuard
                | Self::RestartWireGuard
                | Self::StopWireGuard
        )
    }
}

#[derive(Debug, Default)]
pub struct ActionInput<'a> {
    pub sudo_password: Option<&'a str>,
    pub tunnel_token: Option<&'a str>,
    pub wg_host: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub enum ActionOutcome {
    Succeeded(String),
    OpenLoginUrl { url: String },
    NeedsPassword,
    Failed(String),
}

#[derive(Debug, Clone, Default)]
pub struct WireGuardStatus {
    pub running: bool,
    pub qr_ui_url: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CloudflaredStatus {
    pub running: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TailscaleStatus {
    pub installed: bool,
    pub running: bool,
    pub dns_name: Option<String>,
    pub tailnet_ip: Option<String>,
    pub serve_active: bool,
    pub https_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NodePosture {
    pub bind_host: String,
    pub port: String,
    pub in_container: bool,
    pub overall_status: CheckStatus,
    pub overall_label: &'static str,
    pub checks: Vec<PostureCheck>,
    pub wireguard: WireGuardStatus,
    pub cloudflared: CloudflaredStatus,
    pub tailscale: TailscaleStatus,
    pub systemd_enabled: bool,
    pub firewall_active: bool,
    pub docker_user_guarded: bool,
    pub docker_ready: bool,
}

impl NodePosture {
    pub fn passed_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == CheckStatus::Pass)
            .count()
    }

    pub fn total_count(&self) -> usize {
        self.checks.len()
    }
}

static NODE_POSTURE_CACHE: LazyLock<tokio::sync::Mutex<Option<(std::time::Instant, NodePosture)>>> =
    LazyLock::new(|| tokio::sync::Mutex::new(None));
const NODE_POSTURE_TTL: Duration = Duration::from_secs(15);

/// Invalidates cached node posture & telemetry so state-changing actions
/// (starting tunnels, firewall lockdown, systemd changes) reflect immediately.
pub async fn invalidate_node_cache() {
    *NODE_POSTURE_CACHE.lock().await = None;
    *HOST_TELEMETRY_CACHE.lock().await = None;
    *STATIC_DOCKER_HOST_INFO.lock().await = None;
}

/// Runs fast, non-blocking read-only checks against the local host (coalesced
/// with a 15-second in-memory cache so concurrent or repeated `/node` visits
/// don't spawn a dozen subprocesses per hit).
pub async fn inspect_node() -> NodePosture {
    let mut cache = NODE_POSTURE_CACHE.lock().await;
    if let Some((at, ref posture)) = *cache
        && at.elapsed() < NODE_POSTURE_TTL
    {
        return posture.clone();
    }
    let fresh = inspect_node_uncached().await;
    *cache = Some((std::time::Instant::now(), fresh.clone()));
    fresh
}

async fn inspect_node_uncached() -> NodePosture {
    let in_container = is_container_mode();
    let bind_host = if in_container {
        "127.0.0.1".to_string()
    } else {
        configured_bind_host()
    };
    let port = if in_container {
        host_port()
    } else {
        configured_port()
    };

    let (
        wireguard,
        cloudflared,
        tailscale,
        (firewall_active, firewall_name, docker_user_guarded),
        (systemd_enabled, docker_boot_enabled),
        (docker_ready, docker_summary),
    ) = tokio::join!(
        inspect_wireguard(),
        inspect_cloudflared(),
        inspect_tailscale(&port),
        inspect_firewall(),
        inspect_systemd(),
        inspect_docker(),
    );

    let mut checks = Vec::with_capacity(4);

    // 1. Bind address isolation (zero internet exposure)
    let bind_check = if in_container {
        PostureCheck {
            id: "bind",
            title: "Zero Public Internet Exposure",
            status: CheckStatus::Pass,
            summary: format!("Locked to host loopback 127.0.0.1:{port} via Docker"),
            detail: "Docker Compose publishes Homebody strictly on 127.0.0.1 so it is unreachable from your LAN or WAN. Use Homebody Connect for private HTTPS.".to_string(),
            fix_command: None,
            action_slug: None,
            action_label: None,
        }
    } else if is_wildcard_bind(&bind_host) {
        PostureCheck {
            id: "bind",
            title: "Zero Public Internet Exposure",
            status: CheckStatus::Fail,
            summary: format!("Bound to wildcard {bind_host}:{port}"),
            detail: "Wildcard binding listens on every network interface. Switch HOMEBODY_BIND=127.0.0.1 and use Homebody Connect for private remote access.".to_string(),
            fix_command: Some("HOMEBODY_BIND=127.0.0.1".to_string()),
            action_slug: None,
            action_label: None,
        }
    } else if is_private_bind(&bind_host) {
        PostureCheck {
            id: "bind",
            title: "Zero Public Internet Exposure",
            status: CheckStatus::Pass,
            summary: format!("Locked to private interface {bind_host}:{port}"),
            detail: "Control plane refuses connections from the public internet. Containers launch with zero host port publishing and no-new-privileges.".to_string(),
            fix_command: None,
            action_slug: None,
            action_label: None,
        }
    } else {
        PostureCheck {
            id: "bind",
            title: "Zero Public Internet Exposure",
            status: CheckStatus::Warn,
            summary: format!("Bound to custom address {bind_host}:{port}"),
            detail: "Verify this address is not routable from the public internet. Prefer 127.0.0.1 with Homebody Connect.".to_string(),
            fix_command: Some("HOMEBODY_BIND=127.0.0.1".to_string()),
            action_slug: None,
            action_label: None,
        }
    };
    checks.push(bind_check);

    // 2. Host firewall + DOCKER-USER isolation
    let fw_check = if in_container {
        PostureCheck {
            id: "firewall",
            title: "Host Firewall & Docker Isolation",
            status: CheckStatus::Pass,
            summary: "Loopback-isolated in Docker (0 public ports published)".to_string(),
            detail: "Homebody and Postgres stay isolated on loopback/internal Docker networks. You can optionally download and run lockdown-firewall.sh directly on your host machine.".to_string(),
            fix_command: None,
            action_slug: None,
            action_label: None,
        }
    } else if firewall_active && docker_user_guarded {
        PostureCheck {
            id: "firewall",
            title: "Host Firewall & Docker Isolation",
            status: CheckStatus::Pass,
            summary: format!("{firewall_name} active with DOCKER-USER guard"),
            detail: "Inbound WAN traffic is blocked and Docker cannot bypass host firewall rules."
                .to_string(),
            fix_command: None,
            action_slug: None,
            action_label: None,
        }
    } else if firewall_active {
        PostureCheck {
            id: "firewall",
            title: "Host Firewall & Docker Isolation",
            status: CheckStatus::Warn,
            summary: format!("{firewall_name} active — DOCKER-USER guard not confirmed"),
            detail: "Docker can bypass UFW if a container publishes ports. Click below to add the DOCKER-USER guard automatically.".to_string(),
            fix_command: Some("sudo bash scripts/lockdown-firewall.sh".to_string()),
            action_slug: Some(NodeAction::LockdownFirewall.slug()),
            action_label: Some("Lock Down Firewall"),
        }
    } else {
        PostureCheck {
            id: "firewall",
            title: "Host Firewall & Docker Isolation",
            status: CheckStatus::Warn,
            summary: "Host firewall (UFW / nftables / firewalld) not confirmed active".to_string(),
            detail: "Apply Homebody's zero-exposure firewall preset in one click: deny all inbound WAN ports, allow loopback & Tailscale only, and guard DOCKER-USER.".to_string(),
            fix_command: Some("sudo bash scripts/lockdown-firewall.sh".to_string()),
            action_slug: Some(NodeAction::LockdownFirewall.slug()),
            action_label: Some("Lock Down Firewall"),
        }
    };
    checks.push(fw_check);

    // 4. Auto-start on boot (systemd or Docker restart policy)
    let boot_check = if in_container {
        PostureCheck {
            id: "boot",
            title: "Auto-Start on Boot",
            status: CheckStatus::Pass,
            summary: "Managed by Docker Compose (restart: unless-stopped)".to_string(),
            detail: "Homebody, Postgres, and all deployed project containers automatically recover after power outages or host reboots via Docker's restart policy.".to_string(),
            fix_command: None,
            action_slug: None,
            action_label: None,
        }
    } else if systemd_enabled && docker_boot_enabled {
        PostureCheck {
            id: "boot",
            title: "Auto-Start on Boot",
            status: CheckStatus::Pass,
            summary: "homebody.service & docker.service enabled on boot".to_string(),
            detail: "After a power outage or reboot, Homebody and all containers (--restart unless-stopped) come right back up automatically.".to_string(),
            fix_command: None,
            action_slug: None,
            action_label: None,
        }
    } else {
        let missing = match (systemd_enabled, docker_boot_enabled) {
            (false, false) => "homebody.service & docker.service not enabled yet",
            (false, true) => "docker.service enabled; homebody.service not installed yet",
            (true, false) => "homebody.service enabled; docker.service not enabled",
            (true, true) => unreachable!(),
        };
        PostureCheck {
            id: "boot",
            title: "Auto-Start on Boot",
            status: CheckStatus::Warn,
            summary: missing.to_string(),
            detail: "Install Homebody's hardened systemd unit so your home server automatically recovers after reboots without touching a terminal.".to_string(),
            fix_command: Some("sudo bash scripts/install.sh".to_string()),
            action_slug: Some(NodeAction::EnableBoot.slug()),
            action_label: Some("Enable Auto-Start"),
        }
    };
    checks.push(boot_check);

    // 5. Docker Engine
    let docker_check = if docker_ready {
        PostureCheck {
            id: "docker",
            title: "In-House Docker Engine",
            status: CheckStatus::Pass,
            summary: docker_summary,
            detail: "Ready to run isolated project environments and plugins locally with automatic container recovery.".to_string(),
            fix_command: None,
            action_slug: None,
            action_label: None,
        }
    } else {
        PostureCheck {
            id: "docker",
            title: "In-House Docker Engine",
            status: CheckStatus::Warn,
            summary: docker_summary,
            detail: if in_container {
                "Verify /var/run/docker.sock is mounted and DOCKER_GID matches your host docker group in ~/.homebody/.env.".to_string()
            } else {
                "Click once to start Docker on boot and grant Homebody immediate access to /var/run/docker.sock.".to_string()
            },
            fix_command: Some("sudo systemctl enable --now docker".to_string()),
            action_slug: (!in_container).then(|| NodeAction::FixDocker.slug()),
            action_label: (!in_container).then_some("Fix Docker Access"),
        }
    };
    checks.push(docker_check);

    let overall_status = if checks.iter().any(|c| c.status == CheckStatus::Fail) {
        CheckStatus::Fail
    } else if checks.iter().all(|c| c.status == CheckStatus::Pass) {
        CheckStatus::Pass
    } else {
        CheckStatus::Warn
    };

    let overall_label = match overall_status {
        CheckStatus::Pass => "Locked Down & Boot-Ready",
        CheckStatus::Warn => "Private Defaults Active · Finish Setup",
        CheckStatus::Fail => "Exposed Bind Detected — Lock Down Now",
    };

    NodePosture {
        bind_host,
        port,
        in_container,
        overall_status,
        overall_label,
        checks,
        wireguard,
        cloudflared,
        tailscale,
        systemd_enabled,
        firewall_active,
        docker_user_guarded,
        docker_ready,
    }
}

async fn inspect_wireguard() -> WireGuardStatus {
    // Check either our managed `homebody-wireguard` container or a host `wg0` interface.
    let container_running = run_cmd(
        "docker",
        &[
            "ps",
            "--filter",
            "name=^/homebody-wireguard$",
            "--filter",
            "status=running",
            "--format",
            "{{.Names}}",
        ],
    )
    .await
    .is_some_and(|(ok, out)| ok && !out.is_empty());

    if container_running {
        return WireGuardStatus {
            running: true,
            qr_ui_url: Some("http://127.0.0.1:51821".to_string()),
        };
    }

    let iface_up = Path::new("/sys/class/net/wg0").exists();
    WireGuardStatus {
        running: iface_up,
        qr_ui_url: None,
    }
}

async fn inspect_cloudflared() -> CloudflaredStatus {
    let container_running = run_cmd(
        "docker",
        &[
            "ps",
            "--filter",
            "name=^/homebody-cloudflared$",
            "--filter",
            "status=running",
            "--format",
            "{{.Names}}",
        ],
    )
    .await
    .is_some_and(|(ok, out)| ok && !out.is_empty());

    if container_running {
        return CloudflaredStatus { running: true };
    }

    let svc_active = run_cmd("systemctl", &["is-active", "cloudflared"])
        .await
        .is_some_and(|(ok, out)| ok && out == "active");

    CloudflaredStatus {
        running: svc_active,
    }
}

async fn run_cmd(program: &str, args: &[&str]) -> Option<(bool, String)> {
    let fut = Command::new(program).args(args).kill_on_drop(true).output();
    match tokio::time::timeout(CMD_TIMEOUT, fut).await {
        Ok(Ok(out)) => {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            Some((out.status.success(), stdout))
        }
        _ => None,
    }
}

async fn inspect_tailscale(port: &str) -> TailscaleStatus {
    let mut status = TailscaleStatus::default();
    let Some((ok, stdout)) = run_cmd("tailscale", &["status", "--json"]).await else {
        return status;
    };
    status.installed = true;
    if !ok || stdout.is_empty() {
        return status;
    }

    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&stdout) {
        let backend = json
            .get("BackendState")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        status.running = backend.eq_ignore_ascii_case("Running");

        if let Some(self_node) = json.get("Self") {
            if let Some(dns) = self_node
                .get("DNSName")
                .and_then(|v| v.as_str())
                .map(|s| s.trim_end_matches('.'))
                .filter(|s| !s.is_empty())
            {
                status.dns_name = Some(dns.to_string());
                status.https_url = Some(format!("https://{dns}"));
            }
            if let Some(ip) = self_node
                .get("TailscaleIPs")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.first())
                .and_then(|v| v.as_str())
            {
                status.tailnet_ip = Some(ip.to_string());
            }
        }
    }

    if status.running
        && let Some((serve_ok, serve_out)) =
            run_cmd("tailscale", &["serve", "status", "--json"]).await
        && serve_ok
    {
        let needle = format!(":{port}");
        if serve_out.contains(&needle) {
            status.serve_active = true;
        }
    }

    status
}

async fn inspect_firewall() -> (bool, String, bool) {
    let mut active = false;
    let mut name = String::new();

    for (svc, label) in [
        ("ufw", "UFW"),
        ("nftables", "nftables"),
        ("firewalld", "firewalld"),
    ] {
        if let Some((ok, out)) = run_cmd("systemctl", &["is-active", svc]).await
            && ok
            && out == "active"
        {
            active = true;
            name = label.to_string();
            break;
        }
    }

    // Check for Homebody / ufw-docker DOCKER-USER guard in standard config files
    // without requiring sudo.
    let docker_user_guarded = [
        "/etc/ufw/after.rules",
        "/etc/nftables.conf",
        "/etc/homebody/firewall.lockdown",
    ]
    .iter()
    .any(|path| {
        Path::new(path).exists()
            && std::fs::read_to_string(path)
                .map(|c| c.contains("DOCKER-USER") || c.contains("HOMEBODY_FIREWALL_LOCKDOWN"))
                .unwrap_or(false)
    });

    (active, name, docker_user_guarded)
}

async fn inspect_systemd() -> (bool, bool) {
    let hb = run_cmd("systemctl", &["is-enabled", "homebody.service"])
        .await
        .is_some_and(|(ok, out)| ok && out == "enabled");
    let docker = run_cmd("systemctl", &["is-enabled", "docker.service"])
        .await
        .is_some_and(|(ok, out)| ok && out == "enabled");
    (hb, docker)
}

async fn inspect_docker() -> (bool, String) {
    match run_cmd(
        "docker",
        &[
            "info",
            "--format",
            "Docker {{.ServerVersion}} · {{.ContainersRunning}} running",
        ],
    )
    .await
    {
        Some((true, out)) if !out.is_empty() => (true, out),
        Some((true, _)) => (true, "Docker Engine reachable".to_string()),
        Some((false, _)) => (
            false,
            "Docker installed but daemon not reachable".to_string(),
        ),
        None => (false, "Docker CLI not found on PATH".to_string()),
    }
}

/// Generates a hardened systemd unit file configured for loopback-only binding
/// and automatic restart across power outages / reboots.
pub fn render_systemd_unit(port: &str, bind_host: &str) -> String {
    let safe_bind = if is_wildcard_bind(bind_host) {
        "127.0.0.1"
    } else {
        bind_host
    };
    format!(
        r#"[Unit]
Description=Homebody Self-Hosted Cloud Orchestrator
Documentation=https://homebody.local
After=network-online.target docker.service tailscaled.service postgresql.service
Wants=network-online.target docker.service tailscaled.service

[Service]
Type=simple
User=homebody
Group=homebody
SupplementaryGroups=docker
WorkingDirectory=/opt/homebody
EnvironmentFile=/etc/homebody/env
Environment=HOMEBODY_BIND={safe_bind}
Environment=PORT={port}
ExecStart=/opt/homebody/homebody
Restart=always
RestartSec=3
TimeoutStopSec=20

# Security hardening (zero public bind, minimal OS privileges)
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/homebody
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
"#
    )
}

/// Generates a safe, beginner-friendly UFW + DOCKER-USER firewall lockdown
/// script that denies all inbound WAN traffic and allows only loopback and
/// private VPN interfaces (`wg0`, `tailscale0`).
pub fn render_firewall_script(port: &str) -> String {
    format!(
        r#"#!/usr/bin/env bash
# Homebody Zero-Exposure Home Server Firewall Lockdown
# - Blocks all unsolicited inbound traffic from the internet / WAN
# - Allows private encrypted VPN interfaces (WireGuard wg0 & Tailscale tailscale0)
# - Protects Docker's DOCKER-USER chain so containers never bypass UFW
set -euo pipefail

if [[ "${{EUID}}" -ne 0 ]]; then
  echo "Please run with sudo: sudo bash $0" >&2
  exit 1
fi

if ! command -v ufw >/dev/null 2>&1; then
  echo "UFW not found. Install it first (e.g. apt install ufw / pacman -S ufw)." >&2
  exit 1
fi

echo "[homebody] Setting UFW defaults: deny incoming, allow outgoing..."
ufw default deny incoming
ufw default allow outgoing

# Allow traffic strictly over private encrypted VPN interfaces (zero public TCP ports)
ufw allow in on wg0 comment 'Homebody private WireGuard VPN'
ufw allow in on tailscale0 comment 'Homebody private Tailscale mesh'

# Allow WireGuard stealth UDP port only if WireGuard is active
if docker ps --filter 'name=^/homebody-wireguard$' --format '{{{{.Names}}}}' 2>/dev/null | grep -q homebody-wireguard || [[ -d /sys/class/net/wg0 ]]; then
  ufw allow 51820/udp comment 'Homebody WireGuard VPN UDP'
fi

# Prevent accidental lockout if you are currently connected over local LAN SSH
if [[ -n "${{SSH_CONNECTION:-}}" ]]; then
  echo "[homebody] Active SSH session detected — allowing private LAN SSH only (RFC1918)..."
  ufw allow from 10.0.0.0/8 to any port 22 proto tcp comment 'LAN SSH'
  ufw allow from 172.16.0.0/12 to any port 22 proto tcp comment 'LAN SSH'
  ufw allow from 192.168.0.0/16 to any port 22 proto tcp comment 'LAN SSH'
fi

# Ensure Homebody's local port ({port}) is NEVER opened on public interfaces
ufw delete allow {port}/tcp >/dev/null 2>&1 || true

# Guard Docker's DOCKER-USER chain in /etc/ufw/after.rules so containers cannot
# accidentally punch through UFW onto the WAN.
AFTER_RULES="/etc/ufw/after.rules"
if [[ -f "${{AFTER_RULES}}" ]] && ! grep -q "HOMEBODY_FIREWALL_LOCKDOWN" "${{AFTER_RULES}}"; then
  echo "[homebody] Adding DOCKER-USER isolation rules to ${{AFTER_RULES}}..."
  cat <<'EOF' >> "${{AFTER_RULES}}"

# BEGIN HOMEBODY_FIREWALL_LOCKDOWN
*filter
:DOCKER-USER - [0:0]
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A DOCKER-USER -i lo -j RETURN
-A DOCKER-USER -i wg0 -j RETURN
-A DOCKER-USER -i tailscale0 -j RETURN
-A DOCKER-USER -i docker0 -j RETURN
-A DOCKER-USER -i br-+ -j RETURN
-A DOCKER-USER -s 10.0.0.0/8 -j RETURN
-A DOCKER-USER -s 172.16.0.0/12 -j RETURN
-A DOCKER-USER -s 192.168.0.0/16 -j RETURN
-A DOCKER-USER -j DROP
COMMIT
# END HOMEBODY_FIREWALL_LOCKDOWN
EOF
fi

mkdir -p /etc/homebody
echo "HOMEBODY_FIREWALL_LOCKDOWN=1" > /etc/homebody/firewall.lockdown

ufw --force enable
ufw reload

echo ""
echo "[homebody] Firewall locked down! Zero public TCP ports are open."
echo "[homebody] Pair your phone via WireGuard QR, Cloudflare Tunnel ($0), or Tailscale on /node."
"#
    )
}

/// Returns the current OS username running Homebody (validated to safe POSIX chars).
pub async fn current_os_user() -> String {
    if let Some((true, out)) = run_cmd("whoami", &[]).await
        && is_safe_username(&out)
    {
        return out;
    }
    env::var("USER")
        .ok()
        .filter(|u| is_safe_username(u))
        .unwrap_or_else(|| "homebody".to_string())
}

fn is_safe_username(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 64
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Runs one of Homebody's fixed, allow-listed host remediation actions.
///
/// Never interpolates untrusted strings into shell commands and never logs or
/// persists `sudo_password` or `tunnel_token`.
pub async fn execute_action(action: NodeAction, input: ActionInput<'_>) -> ActionOutcome {
    let out = execute_action_inner(action, input).await;
    invalidate_node_cache().await;
    out
}

async fn execute_action_inner(action: NodeAction, input: ActionInput<'_>) -> ActionOutcome {
    let port_num: u16 = match configured_port().parse() {
        Ok(p) if p > 0 => p,
        _ => return ActionOutcome::Failed("Invalid PORT configuration.".to_string()),
    };
    let port = port_num.to_string();
    let user = current_os_user().await;
    let sudo_password = input.sudo_password;

    // WireGuard container launch (runs directly via Docker when user already has socket access)
    if action == NodeAction::StartWireGuard {
        let wg_host = input
            .wg_host
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("homebody.local");
        if wg_host.len() > 253
            || !wg_host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
        {
            return ActionOutcome::Failed(
                "WireGuard hostname must be a valid domain or IP address.".to_string(),
            );
        }
        if sudo_password.is_none()
            && let Some(out) = try_docker_start_wireguard(wg_host).await
        {
            return out;
        }
    }

    // Cloudflare Tunnel container launch (runs directly via Docker when user already has socket access)
    if action == NodeAction::StartCloudflareTunnel {
        let token = match input.tunnel_token.map(str::trim).filter(|t| !t.is_empty()) {
            Some(t) if t.len() <= 2048 && !t.chars().any(|c| c.is_whitespace()) => t,
            Some(_) => {
                return ActionOutcome::Failed(
                    "Invalid Cloudflare Tunnel token format.".to_string(),
                );
            }
            None => {
                return ActionOutcome::Failed(
                    "Paste your free Cloudflare Tunnel token to connect.".to_string(),
                );
            }
        };
        if sudo_password.is_none()
            && let Some(out) = try_docker_start_cloudflared(token).await
        {
            return out;
        }
    }

    // Direct Docker restart/stop for managed WireGuard & Cloudflare Tunnel containers
    if sudo_password.is_none() {
        match action {
            NodeAction::RestartWireGuard => {
                if let Some((true, _)) = run_cmd("docker", &["restart", "homebody-wireguard"]).await
                {
                    return ActionOutcome::Succeeded("WireGuard container restarted.".to_string());
                }
            }
            NodeAction::StopWireGuard => {
                if let Some((true, _)) =
                    run_cmd("docker", &["rm", "-f", "homebody-wireguard"]).await
                {
                    return ActionOutcome::Succeeded("WireGuard container stopped.".to_string());
                }
            }
            NodeAction::RestartCloudflareTunnel => {
                if let Some((true, _)) =
                    run_cmd("docker", &["restart", "homebody-cloudflared"]).await
                {
                    return ActionOutcome::Succeeded(
                        "Cloudflare Tunnel restarted cleanly.".to_string(),
                    );
                }
            }
            NodeAction::StopCloudflareTunnel => {
                if let Some((true, _)) =
                    run_cmd("docker", &["rm", "-f", "homebody-cloudflared"]).await
                {
                    return ActionOutcome::Succeeded("Cloudflare Tunnel stopped.".to_string());
                }
            }
            NodeAction::DisableTailscaleServe => {
                if let Some((true, _)) = run_cmd("tailscale", &["serve", "reset"]).await {
                    return ActionOutcome::Succeeded(
                        "Tailscale Serve HTTPS routes cleared.".to_string(),
                    );
                }
            }
            NodeAction::DisconnectTailscale => {
                if let Some((true, _)) = run_cmd("tailscale", &["down"]).await {
                    return ActionOutcome::Succeeded("Tailscale disconnected.".to_string());
                }
            }
            _ => {}
        }
    }

    // Tailscale serve can often succeed without root if the user is a Tailscale operator.
    if action == NodeAction::EnableTailscaleServe && sudo_password.is_none() {
        let target = format!("http://127.0.0.1:{port}");
        if let Some((true, _)) = run_cmd("tailscale", &["serve", "--bg", &target]).await {
            return ActionOutcome::Succeeded(
                "Tailscale private HTTPS proxy is now active.".to_string(),
            );
        }
    }

    let mut temp_cleanup_file: Option<std::path::PathBuf> = None;

    let (program, args): (&str, Vec<String>) = match action {
        NodeAction::RunFullSetup => {
            let unit = render_systemd_unit(&port, &configured_bind_host());
            let fw_script = render_firewall_script(&port);
            (
                "bash",
                vec![
                    "-c".to_string(),
                    r#"set -euo pipefail
# 1. Docker Engine + immediate socket access
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sh
fi
systemctl enable --now docker
usermod -aG docker "$1" || true
if [ -S /var/run/docker.sock ]; then
  if command -v setfacl >/dev/null 2>&1; then
    setfacl -m "u:$1:rw" /var/run/docker.sock
  else
    chgrp docker /var/run/docker.sock
    chmod g+rw /var/run/docker.sock
  fi
fi

# 2. Auto-start on boot (systemd)
if [ ! -f /etc/systemd/system/homebody.service ]; then
  printf '%s' "$2" > /etc/systemd/system/homebody.service
fi
systemctl daemon-reload
systemctl enable docker.service homebody.service

# 3. Firewall lockdown (UFW + DOCKER-USER)
if command -v ufw >/dev/null 2>&1; then
  bash -c "$3"
fi
"#
                    .to_string(),
                    "--".to_string(),
                    user,
                    unit,
                    fw_script,
                ],
            )
        }
        NodeAction::StartWireGuard => {
            let wg_host = input
                .wg_host
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("homebody.local")
                .to_string();
            (
                "bash",
                vec![
                    "-c".to_string(),
                    r#"set -euo pipefail
docker rm -f homebody-wireguard >/dev/null 2>&1 || true
docker run -d \
  --name homebody-wireguard \
  --restart unless-stopped \
  -e "WG_HOST=$1" \
  -e "WG_PORT=51820" \
  -e "WG_DEFAULT_DNS=1.1.1.1" \
  -v homebody-wireguard-data:/etc/wireguard \
  -p 51820:51820/udp \
  -p 127.0.0.1:51821:51821/tcp \
  --cap-add NET_ADMIN \
  --cap-add SYS_MODULE \
  --sysctl net.ipv4.ip_forward=1 \
  --sysctl net.ipv4.conf.all.src_valid_mark=1 \
  ghcr.io/wg-easy/wg-easy:14
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow 51820/udp comment 'Homebody WireGuard VPN UDP' >/dev/null 2>&1 || true
fi
"#
                    .to_string(),
                    "--".to_string(),
                    wg_host,
                ],
            )
        }
        NodeAction::RestartWireGuard => (
            "docker",
            vec!["restart".to_string(), "homebody-wireguard".to_string()],
        ),
        NodeAction::StopWireGuard => (
            "docker",
            vec![
                "rm".to_string(),
                "-f".to_string(),
                "homebody-wireguard".to_string(),
            ],
        ),
        NodeAction::StartCloudflareTunnel => {
            let token = input.tunnel_token.unwrap_or_default().trim().to_string();
            let protocol = cloudflared_protocol().to_string();
            // Write token to a mode-0600 temp env-file removed immediately after
            // `docker run` so `TUNNEL_TOKEN` is never recorded in sudo audit logs
            // or `/proc/<pid>/cmdline`.
            let env_file = std::env::temp_dir().join(format!("hb-cf-{}.env", uuid::Uuid::new_v4()));
            let mut opts = std::fs::OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            if let Ok(mut f) = opts.open(&env_file) {
                use std::io::Write;
                let _ = writeln!(f, "TUNNEL_TOKEN={token}");
            }
            let env_path = env_file.to_string_lossy().to_string();
            temp_cleanup_file = Some(env_file);
            (
                "bash",
                vec![
                    "-c".to_string(),
                    r#"set -euo pipefail
ENV_FILE="$1"
PROTOCOL="$2"
trap 'rm -f "$ENV_FILE"' EXIT
docker rm -f homebody-cloudflared >/dev/null 2>&1 || true
docker run -d \
  --name homebody-cloudflared \
  --restart unless-stopped \
  --oom-score-adj -500 \
  --security-opt no-new-privileges:true \
  --network host \
  --env-file "$ENV_FILE" \
  cloudflare/cloudflared:latest tunnel --no-autoupdate --protocol "$PROTOCOL" --metrics 127.0.0.1:20241 --grace-period 30s run
"#
                    .to_string(),
                    "--".to_string(),
                    env_path,
                    protocol,
                ],
            )
        }
        NodeAction::RestartCloudflareTunnel => (
            "docker",
            vec!["restart".to_string(), "homebody-cloudflared".to_string()],
        ),
        NodeAction::StopCloudflareTunnel => (
            "docker",
            vec![
                "rm".to_string(),
                "-f".to_string(),
                "homebody-cloudflared".to_string(),
            ],
        ),
        NodeAction::FixDocker => (
            "bash",
            vec![
                "-c".to_string(),
                r#"set -euo pipefail
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sh
fi
systemctl enable --now docker
usermod -aG docker "$1"
if [ -S /var/run/docker.sock ]; then
  if command -v setfacl >/dev/null 2>&1; then
    setfacl -m "u:$1:rw" /var/run/docker.sock
  else
    chgrp docker /var/run/docker.sock
    chmod g+rw /var/run/docker.sock
  fi
fi
"#
                .to_string(),
                "--".to_string(),
                user,
            ],
        ),
        NodeAction::InstallTailscale => (
            "bash",
            vec![
                "-c".to_string(),
                r#"set -euo pipefail
curl -fsSL https://tailscale.com/install.sh | sh
systemctl enable --now tailscaled || true
tailscale set --operator="$1" || true
"#
                .to_string(),
                "--".to_string(),
                user,
            ],
        ),
        NodeAction::ConnectTailscale => (
            "bash",
            vec![
                "-c".to_string(),
                r#"set -euo pipefail
systemctl enable --now tailscaled || true
tailscale set --operator="$1" || true
tailscale up --timeout=5s 2>&1 || true
"#
                .to_string(),
                "--".to_string(),
                user,
            ],
        ),
        NodeAction::EnableTailscaleServe => (
            "tailscale",
            vec![
                "serve".to_string(),
                "--bg".to_string(),
                format!("http://127.0.0.1:{port}"),
            ],
        ),
        NodeAction::DisableTailscaleServe => {
            ("tailscale", vec!["serve".to_string(), "reset".to_string()])
        }
        NodeAction::DisconnectTailscale => ("tailscale", vec!["down".to_string()]),
        NodeAction::LockdownFirewall => {
            let script = render_firewall_script(&port);
            ("bash", vec!["-c".to_string(), script])
        }
        NodeAction::EnableBoot => {
            let unit = render_systemd_unit(&port, &configured_bind_host());
            (
                "bash",
                vec![
                    "-c".to_string(),
                    r#"set -euo pipefail
if [ ! -f /etc/systemd/system/homebody.service ]; then
  printf '%s' "$1" > /etc/systemd/system/homebody.service
fi
systemctl daemon-reload
systemctl enable docker.service homebody.service
"#
                    .to_string(),
                    "--".to_string(),
                    unit,
                ],
            )
        }
        NodeAction::RestartBootService => (
            "systemctl",
            vec!["restart".to_string(), "homebody.service".to_string()],
        ),
        NodeAction::DisableBoot => (
            "systemctl",
            vec!["disable".to_string(), "homebody.service".to_string()],
        ),
    };

    let outcome = run_elevated(program, &args, sudo_password, action.timeout()).await;
    if let Some(path) = temp_cleanup_file {
        let _ = std::fs::remove_file(path);
    }
    if action == NodeAction::ConnectTailscale
        && let ActionOutcome::Succeeded(ref raw_out) = outcome
    {
        if let Some(url) = extract_tailscale_login_url(raw_out) {
            return ActionOutcome::OpenLoginUrl { url };
        }
        if let Some((true, status_json)) = run_cmd("tailscale", &["status", "--json"]).await
            && let Ok(v) = serde_json::from_str::<serde_json::Value>(&status_json)
            && let Some(url) = v
                .get("AuthURL")
                .and_then(|u| u.as_str())
                .filter(|u| u.starts_with("https://"))
        {
            return ActionOutcome::OpenLoginUrl {
                url: url.to_string(),
            };
        }
    }
    outcome
}

fn extract_tailscale_login_url(text: &str) -> Option<String> {
    text.split_whitespace()
        .find(|tok| tok.starts_with("https://login.tailscale.com/"))
        .map(|s| {
            s.trim_end_matches(&['.', ',', ')', '"', '\''][..])
                .to_string()
        })
}

async fn try_docker_start_wireguard(wg_host: &str) -> Option<ActionOutcome> {
    let _ = Command::new("docker")
        .args(["rm", "-f", "homebody-wireguard"])
        .output()
        .await;
    let output = tokio::time::timeout(
        Duration::from_secs(120),
        Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                "homebody-wireguard",
                "--restart",
                "unless-stopped",
                "-e",
                &format!("WG_HOST={wg_host}"),
                "-e",
                "WG_PORT=51820",
                "-e",
                "WG_DEFAULT_DNS=1.1.1.1",
                "-v",
                "homebody-wireguard-data:/etc/wireguard",
                "-p",
                "51820:51820/udp",
                "-p",
                "127.0.0.1:51821:51821/tcp",
                "--cap-add",
                "NET_ADMIN",
                "--cap-add",
                "SYS_MODULE",
                "--sysctl",
                "net.ipv4.ip_forward=1",
                "--sysctl",
                "net.ipv4.conf.all.src_valid_mark=1",
                "ghcr.io/wg-easy/wg-easy:14",
            ])
            .output(),
    )
    .await;

    match output {
        Ok(Ok(out)) if out.status.success() => Some(ActionOutcome::Succeeded(
            "WireGuard VPN launched! Open http://127.0.0.1:51821 to scan your phone QR code."
                .to_string(),
        )),
        Ok(Ok(out)) => {
            let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
            if stderr.contains("permission denied") {
                None
            } else {
                Some(ActionOutcome::Failed(
                    String::from_utf8_lossy(&out.stderr)
                        .lines()
                        .next()
                        .unwrap_or("Failed to launch WireGuard container.")
                        .to_string(),
                ))
            }
        }
        _ => None,
    }
}

/// Transport protocol for `homebody-cloudflared`. Defaults to `http2` (TCP/443)
/// because QUIC/UDP frequently drops or stalls behind home NATs, VPS firewalls,
/// and Linux's default UDP receive buffer cap, causing intermittent 502s.
/// Override via `HOMEBODY_CLOUDFLARED_PROTOCOL=quic|http2|auto`.
pub fn cloudflared_protocol() -> &'static str {
    match env::var("HOMEBODY_CLOUDFLARED_PROTOCOL")
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("quic") => "quic",
        Some("auto") => "auto",
        _ => "http2",
    }
}

/// Returns the Docker state status (`running`, `exited`, `restarting`, ...) of
/// `homebody-cloudflared`, or `None` if the container does not exist or Docker
/// is unreachable.
pub async fn cloudflared_container_status() -> Option<String> {
    let (ok, out) = run_cmd(
        "docker",
        &[
            "inspect",
            "--format",
            "{{.State.Status}}",
            "homebody-cloudflared",
        ],
    )
    .await?;
    if ok && !out.is_empty() {
        Some(out.to_ascii_lowercase())
    } else {
        None
    }
}

/// Returns true if an existing `homebody-cloudflared` container was launched
/// without `--protocol` or `--metrics 127.0.0.1:20241` so the watchdog can
/// upgrade it once seamlessly.
pub async fn cloudflared_needs_config_upgrade() -> bool {
    cloudflared_container_needs_upgrade("homebody-cloudflared", "127.0.0.1:20241").await
}

/// Returns true if an existing `homebody-cloudflared-custom` container was
/// launched without `--protocol` or `--metrics 127.0.0.1:20242`.
pub async fn custom_cloudflared_needs_config_upgrade() -> bool {
    cloudflared_container_needs_upgrade("homebody-cloudflared-custom", "127.0.0.1:20242").await
}

fn cloudflared_args_need_upgrade(args_json: &str, metrics_addr: &str) -> bool {
    !args_json.contains("\"--protocol\"")
        || !args_json.contains(&format!("\"{metrics_addr}\""))
        || args_json.contains("\"--token\"")
}

async fn cloudflared_container_needs_upgrade(container: &str, metrics_addr: &str) -> bool {
    let Some((true, args)) = run_cmd(
        "docker",
        &["inspect", "--format", "{{json .Args}}", container],
    )
    .await
    else {
        return false;
    };
    cloudflared_args_need_upgrade(&args, metrics_addr)
}

static LOCAL_METRICS_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .expect("failed to build local metrics HTTP client")
});

/// Queries `cloudflared`'s loopback `/ready` endpoint (`127.0.0.1:20241/ready`)
/// on bare-metal hosts to verify active Cloudflare edge HA connections.
/// Returns `None` inside Docker containers (where host loopback isn't directly
/// reachable from the container namespace).
pub async fn cloudflared_ready_connections() -> Option<u32> {
    cloudflared_ready_connections_at(20241).await
}

/// Queries `homebody-cloudflared-custom`'s loopback `/ready` endpoint
/// (`127.0.0.1:20242/ready`) on bare-metal hosts to detect zombie custom tunnels.
pub async fn custom_cloudflared_ready_connections() -> Option<u32> {
    cloudflared_ready_connections_at(20242).await
}

async fn cloudflared_ready_connections_at(port: u16) -> Option<u32> {
    if is_container_mode() {
        return None;
    }
    let url = format!("http://127.0.0.1:{port}/ready");
    let resp = LOCAL_METRICS_CLIENT.get(&url).send().await.ok()?;
    let body: serde_json::Value = resp.json().await.ok()?;
    body.get("readyConnections")
        .and_then(|v| v.as_u64())
        .map(|n| n as u32)
}

/// Fast (2s) outbound TCP check to Cloudflare's anycast edge (1.1.1.1 / 1.0.0.1
/// port 443, no DNS required) so the tunnel watchdog can distinguish an ISP/WAN
/// outage from a wedged `cloudflared` process.
pub async fn wan_tcp_reachable() -> bool {
    for addr in ["1.1.1.1:443", "1.0.0.1:443"] {
        if tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(addr))
            .await
            .is_ok_and(|res| res.is_ok())
        {
            return true;
        }
    }
    false
}

async fn try_docker_start_cloudflared(token: &str) -> Option<ActionOutcome> {
    let _ = Command::new("docker")
        .args(["rm", "-f", "homebody-cloudflared"])
        .output()
        .await;
    let protocol = cloudflared_protocol();
    let child = Command::new("docker")
        .env("TUNNEL_TOKEN", token)
        .args([
            "run",
            "-d",
            "--name",
            "homebody-cloudflared",
            "--restart",
            "unless-stopped",
            "--oom-score-adj",
            "-500",
            "--security-opt",
            "no-new-privileges:true",
            "--network",
            "host",
            "-e",
            "TUNNEL_TOKEN",
            "cloudflare/cloudflared:latest",
            "tunnel",
            "--no-autoupdate",
            "--protocol",
            protocol,
            "--metrics",
            "127.0.0.1:20241",
            "--grace-period",
            "30s",
            "run",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    let output = tokio::time::timeout(Duration::from_secs(120), child.wait_with_output()).await;

    match output {
        Ok(Ok(out)) if out.status.success() => Some(ActionOutcome::Succeeded(
            "Cloudflare Tunnel connected! Point your tunnel's public hostname to http://127.0.0.1."
                .to_string(),
        )),
        Ok(Ok(out)) => {
            let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
            if stderr.contains("permission denied") {
                None
            } else {
                Some(ActionOutcome::Failed(
                    String::from_utf8_lossy(&out.stderr)
                        .lines()
                        .next()
                        .unwrap_or("Failed to launch Cloudflare Tunnel container.")
                        .to_string(),
                ))
            }
        }
        _ => None,
    }
}

/// Launches the dedicated BYO Cloudflare Custom Domains tunnel container
/// (`homebody-cloudflared-custom`) side-by-side with `homebody-cloudflared`
/// so custom domains (e.g. `bytebury.com`) work without interrupting
/// `*.homebody.nexus`.
pub async fn start_custom_cloudflared(token: &str) -> ActionOutcome {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return ActionOutcome::Failed("Missing Cloudflare Tunnel token.".to_string());
    }
    let _ = Command::new("docker")
        .args(["rm", "-f", "homebody-cloudflared-custom"])
        .output()
        .await;
    let protocol = cloudflared_protocol();
    let child = match Command::new("docker")
        .env("TUNNEL_TOKEN", trimmed)
        .args([
            "run",
            "-d",
            "--name",
            "homebody-cloudflared-custom",
            "--restart",
            "unless-stopped",
            "--oom-score-adj",
            "-500",
            "--security-opt",
            "no-new-privileges:true",
            "--network",
            "host",
            "-e",
            "TUNNEL_TOKEN",
            "cloudflare/cloudflared:latest",
            "tunnel",
            "--no-autoupdate",
            "--protocol",
            protocol,
            "--metrics",
            "127.0.0.1:20242",
            "--grace-period",
            "30s",
            "run",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return ActionOutcome::Failed(format!("Failed to invoke docker: {e}"));
        }
    };
    let output = tokio::time::timeout(Duration::from_secs(120), child.wait_with_output()).await;

    match output {
        Ok(Ok(out)) if out.status.success() => ActionOutcome::Succeeded(
            "Custom domain Cloudflare Tunnel started (homebody-cloudflared-custom).".to_string(),
        ),
        Ok(Ok(out)) => ActionOutcome::Failed(
            String::from_utf8_lossy(&out.stderr)
                .lines()
                .next()
                .unwrap_or("Failed to launch custom Cloudflare Tunnel container.")
                .to_string(),
        ),
        _ => ActionOutcome::Failed(
            "Timed out launching custom Cloudflare Tunnel container.".to_string(),
        ),
    }
}

pub async fn stop_custom_cloudflared() {
    let _ = tokio::time::timeout(
        Duration::from_secs(10),
        Command::new("docker")
            .args(["rm", "-f", "homebody-cloudflared-custom"])
            .output(),
    )
    .await;
}

pub async fn custom_cloudflared_status() -> Option<String> {
    let fut = Command::new("docker")
        .args([
            "inspect",
            "--format",
            "{{.State.Status}}",
            "homebody-cloudflared-custom",
        ])
        .output();
    let out = tokio::time::timeout(Duration::from_secs(3), fut)
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

async fn run_elevated(
    program: &str,
    args: &[String],
    sudo_password: Option<&str>,
    timeout: Duration,
) -> ActionOutcome {
    if is_container_mode() {
        return ActionOutcome::Failed(
            "Host-level sudo actions (UFW, systemd, Tailscale) cannot run from inside the Homebody Docker container. Run the downloaded script directly on your host machine, or use Docker-managed Homebody Connect / Cloudflare Tunnel / WireGuard."
                .to_string(),
        );
    }

    let mut cmd = Command::new("sudo");
    let has_pw = sudo_password.is_some_and(|p| !p.is_empty());

    if has_pw {
        cmd.args(["-S", "-p", "", "--", program]);
        cmd.stdin(Stdio::piped());
    } else {
        cmd.args(["-n", "--", program]);
        cmd.stdin(Stdio::null());
    }
    cmd.args(args);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return ActionOutcome::Failed(
                "sudo is not available in this environment. Run this host command directly on your server."
                    .to_string(),
            );
        }
        Err(err) => return ActionOutcome::Failed(format!("Failed to invoke sudo: {err}")),
    };

    if let Some(pw) = sudo_password.filter(|p| !p.is_empty())
        && let Some(mut stdin) = child.stdin.take()
    {
        let _ = stdin.write_all(pw.as_bytes()).await;
        let _ = stdin.write_all(b"\n").await;
        let _ = stdin.shutdown().await;
    }

    let output = match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(err)) => return ActionOutcome::Failed(format!("Host action failed: {err}")),
        Err(_) => {
            return ActionOutcome::Failed(format!(
                "Host action timed out after {}s.",
                timeout.as_secs()
            ));
        }
    };

    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        return ActionOutcome::Succeeded(if stdout.is_empty() {
            "Host configuration updated.".to_string()
        } else {
            stdout
        });
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let lower = stderr.to_ascii_lowercase();
    if !has_pw
        && (lower.contains("password is required")
            || lower.contains("a terminal is required")
            || lower.contains("no tty present"))
    {
        return ActionOutcome::NeedsPassword;
    }
    if has_pw && (lower.contains("incorrect password") || lower.contains("sorry, try again")) {
        return ActionOutcome::Failed("Incorrect system password. Please try again.".to_string());
    }

    let first_line = stderr
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("Command exited with a non-zero status.")
        .to_string();
    ActionOutcome::Failed(first_line)
}

#[derive(Debug, Clone)]
pub struct DetailFact {
    pub label: &'static str,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct DetailAction {
    pub label: &'static str,
    pub action_slug: &'static str,
    pub style: &'static str,
    pub opens_modal: bool,
    pub confirm: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub struct NodeSectionDetails {
    pub section: String,
    pub title: &'static str,
    pub subtitle: &'static str,
    pub status: CheckStatus,
    pub status_label: &'static str,
    pub facts: Vec<DetailFact>,
    pub link_url: Option<String>,
    pub link_label: Option<&'static str>,
    pub preview_title: Option<&'static str>,
    pub preview_text: Option<String>,
    pub actions: Vec<DetailAction>,
}

async fn docker_container_logs(name: &str, tail: &str) -> Option<String> {
    let fut = Command::new("docker")
        .args(["logs", "--timestamps", "--tail", tail, name])
        .output();
    let out = tokio::time::timeout(Duration::from_secs(3), fut)
        .await
        .ok()?
        .ok()?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let trimmed = combined.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(redact_sensitive_tokens(trimmed))
    }
}

async fn docker_container_status(name: &str) -> Option<String> {
    let (_, out) = run_cmd(
        "docker",
        &[
            "ps",
            "-a",
            "--filter",
            &format!("name=^/{name}$"),
            "--format",
            "{{.Status}}",
        ],
    )
    .await?;
    let trimmed = out.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn redact_sensitive_tokens(text: &str) -> String {
    text.lines()
        .map(|line| {
            if line.contains("TUNNEL_TOKEN=") || line.contains("--token ") {
                "[redacted token line]".to_string()
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Inspects live configuration, status, logs, and management controls for a
/// specific `/node` card so users can view and modify anything they've set up.
pub async fn inspect_section(section: &str) -> Option<NodeSectionDetails> {
    let posture = inspect_node().await;
    let in_container = posture.in_container;
    let mut details = inspect_section_inner(section, posture).await?;
    if in_container {
        details.actions.retain(|action| {
            NodeAction::parse(action.action_slug).is_none_or(|a| !a.requires_host_sudo())
        });
    }
    Some(details)
}

async fn inspect_section_inner(section: &str, posture: NodePosture) -> Option<NodeSectionDetails> {
    let port = posture.port.clone();
    let bind = posture.bind_host.clone();

    match section.trim() {
        "bind" => {
            let status = if is_wildcard_bind(&bind) {
                CheckStatus::Fail
            } else if is_private_bind(&bind) {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            };
            let ss_out = run_cmd("ss", &["-tlnH"]).await.and_then(|(ok, out)| {
                if !ok {
                    return None;
                }
                let needle = format!(":{port}");
                let matched: Vec<&str> = out.lines().filter(|l| l.contains(&needle)).collect();
                if matched.is_empty() {
                    None
                } else {
                    Some(matched.join("\n"))
                }
            });

            Some(NodeSectionDetails {
                section: "bind".to_string(),
                title: "Zero Public Internet Exposure",
                subtitle: "Control-plane listener & container network isolation settings.",
                status,
                status_label: status.label(),
                facts: vec![
                    DetailFact {
                        label: "Bind Address",
                        value: format!("{bind}:{port}"),
                    },
                    DetailFact {
                        label: "Exposure Mode",
                        value: if is_private_bind(&bind) {
                            "Loopback / private interface only (0 public TCP ports)".to_string()
                        } else {
                            "Non-loopback bind — set HOMEBODY_BIND=127.0.0.1".to_string()
                        },
                    },
                    DetailFact {
                        label: "App Previews",
                        value: "127.0.0.1 ephemeral loopback ports only".to_string(),
                    },
                    DetailFact {
                        label: "Container Security",
                        value: "--security-opt no-new-privileges:true".to_string(),
                    },
                ],
                link_url: None,
                link_label: None,
                preview_title: Some("Active Listening Sockets"),
                preview_text: Some(
                    ss_out.unwrap_or_else(|| format!("Listening privately on {bind}:{port}")),
                ),
                actions: vec![DetailAction {
                    label: "Lock Down Firewall",
                    action_slug: NodeAction::LockdownFirewall.slug(),
                    style: "btn-secondary",
                    opens_modal: false,
                    confirm: None,
                }],
            })
        }
        "docker" => {
            let containers = run_cmd(
                "docker",
                &[
                    "ps",
                    "-a",
                    "--format",
                    "{{.Names}}\t{{.Status}}\t{{.Image}}",
                ],
            )
            .await
            .and_then(|(ok, out)| {
                if ok && !out.is_empty() {
                    Some(out)
                } else {
                    None
                }
            });
            let socket_info = run_cmd("ls", &["-l", "/var/run/docker.sock"])
                .await
                .map(|(_, o)| o)
                .filter(|o| !o.is_empty())
                .unwrap_or_else(|| "/var/run/docker.sock".to_string());
            let status = if posture.docker_ready {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            };
            Some(NodeSectionDetails {
                section: "docker".to_string(),
                title: "In-House Docker Engine",
                subtitle: "Local container runtime powering your projects, plugins, and remote tunnels.",
                status,
                status_label: if posture.docker_ready {
                    "connected"
                } else {
                    "needs setup"
                },
                facts: vec![
                    DetailFact {
                        label: "Socket",
                        value: socket_info,
                    },
                    DetailFact {
                        label: "Status",
                        value: if posture.docker_ready {
                            "Reachable without sudo".to_string()
                        } else {
                            "Needs socket permission / daemon start".to_string()
                        },
                    },
                ],
                link_url: None,
                link_label: None,
                preview_title: Some("Host Containers (docker ps -a)"),
                preview_text: Some(containers.unwrap_or_else(|| {
                    "No containers running yet (or Docker socket not yet accessible).".to_string()
                })),
                actions: vec![DetailAction {
                    label: if posture.docker_ready {
                        "Re-verify Docker Access"
                    } else {
                        "Fix Docker Access"
                    },
                    action_slug: NodeAction::FixDocker.slug(),
                    style: "btn-mint",
                    opens_modal: false,
                    confirm: None,
                }],
            })
        }
        "firewall" => {
            let status = if posture.firewall_active && posture.docker_user_guarded {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            };
            let after_rules_snippet = std::fs::read_to_string("/etc/ufw/after.rules")
                .ok()
                .and_then(|content| {
                    let start = content.find("# BEGIN HOMEBODY_FIREWALL_LOCKDOWN")?;
                    Some(content[start..].trim().to_string())
                });
            let preview = after_rules_snippet.unwrap_or_else(|| render_firewall_script(&port));
            Some(NodeSectionDetails {
                section: "firewall".to_string(),
                title: "Host Firewall & Docker Isolation",
                subtitle: "Default-deny WAN inbound policy + DOCKER-USER iptables isolation.",
                status,
                status_label: status.label(),
                facts: vec![
                    DetailFact {
                        label: "Host Firewall",
                        value: if posture.firewall_active {
                            "Active (default deny inbound)".to_string()
                        } else {
                            "Not confirmed active".to_string()
                        },
                    },
                    DetailFact {
                        label: "DOCKER-USER Guard",
                        value: if posture.docker_user_guarded {
                            "Installed in /etc/ufw/after.rules".to_string()
                        } else {
                            "Not yet installed".to_string()
                        },
                    },
                    DetailFact {
                        label: "Blocked WAN Port",
                        value: format!("{port}/tcp denied from public interfaces"),
                    },
                ],
                link_url: Some("/node/download/lockdown-firewall.sh".to_string()),
                link_label: Some("Download lockdown-firewall.sh"),
                preview_title: Some(if posture.docker_user_guarded {
                    "Installed DOCKER-USER Isolation Rules"
                } else {
                    "Firewall Lockdown Script Preview"
                }),
                preview_text: Some(preview),
                actions: vec![DetailAction {
                    label: if posture.firewall_active && posture.docker_user_guarded {
                        "Re-apply Lockdown"
                    } else {
                        "Lock Down Firewall"
                    },
                    action_slug: NodeAction::LockdownFirewall.slug(),
                    style: "btn-mint",
                    opens_modal: false,
                    confirm: None,
                }],
            })
        }
        "boot" => {
            let (hb_enabled, docker_enabled) = inspect_systemd().await;
            let hb_active = run_cmd("systemctl", &["is-active", "homebody.service"])
                .await
                .map(|(_, o)| o)
                .filter(|o| !o.is_empty())
                .unwrap_or_else(|| "inactive".to_string());
            let unit_path = "/etc/systemd/system/homebody.service";
            let unit_installed = Path::new(unit_path).is_file();
            let unit_text = std::fs::read_to_string(unit_path)
                .ok()
                .unwrap_or_else(|| render_systemd_unit(&port, &bind));
            let status = if hb_enabled && docker_enabled {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            };

            let mut actions = vec![DetailAction {
                label: if hb_enabled {
                    "Re-enable on Boot"
                } else {
                    "Enable Auto-Start"
                },
                action_slug: NodeAction::EnableBoot.slug(),
                style: "btn-mint",
                opens_modal: false,
                confirm: None,
            }];
            if unit_installed {
                actions.push(DetailAction {
                    label: "Restart Service",
                    action_slug: NodeAction::RestartBootService.slug(),
                    style: "btn-secondary",
                    opens_modal: false,
                    confirm: None,
                });
            }
            if hb_enabled {
                actions.push(DetailAction {
                    label: "Disable Auto-Start",
                    action_slug: NodeAction::DisableBoot.slug(),
                    style: "btn-danger",
                    opens_modal: false,
                    confirm: Some("Disable Homebody auto-start on future reboots?"),
                });
            }

            Some(NodeSectionDetails {
                section: "boot".to_string(),
                title: "Auto-Start on Boot (systemd)",
                subtitle: "Automatic recovery after power outages and host reboots.",
                status,
                status_label: status.label(),
                facts: vec![
                    DetailFact {
                        label: "homebody.service",
                        value: format!(
                            "{} ({hb_active})",
                            if hb_enabled { "enabled" } else { "disabled" }
                        ),
                    },
                    DetailFact {
                        label: "docker.service",
                        value: if docker_enabled {
                            "enabled on boot".to_string()
                        } else {
                            "not enabled".to_string()
                        },
                    },
                    DetailFact {
                        label: "Unit File",
                        value: if unit_installed {
                            unit_path.to_string()
                        } else {
                            format!("{unit_path} (not installed yet)")
                        },
                    },
                ],
                link_url: Some("/node/download/homebody.service".to_string()),
                link_label: Some("Download homebody.service"),
                preview_title: Some(if unit_installed {
                    "Installed /etc/systemd/system/homebody.service"
                } else {
                    "Generated Systemd Unit Preview"
                }),
                preview_text: Some(unit_text),
                actions,
            })
        }
        "cloudflare-tunnel" => {
            let status_text = docker_container_status("homebody-cloudflared")
                .await
                .unwrap_or_else(|| "not running".to_string());
            let logs = docker_container_logs("homebody-cloudflared", "25").await;
            let status = if posture.cloudflared.running {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            };

            let mut actions = vec![DetailAction {
                label: if posture.cloudflared.running {
                    "Change Token / Reconnect"
                } else {
                    "Connect Tunnel"
                },
                action_slug: NodeAction::StartCloudflareTunnel.slug(),
                style: "btn-primary",
                opens_modal: true,
                confirm: None,
            }];
            if posture.cloudflared.running {
                actions.push(DetailAction {
                    label: "Restart Tunnel",
                    action_slug: NodeAction::RestartCloudflareTunnel.slug(),
                    style: "btn-secondary",
                    opens_modal: false,
                    confirm: None,
                });
                actions.push(DetailAction {
                    label: "Stop Tunnel",
                    action_slug: NodeAction::StopCloudflareTunnel.slug(),
                    style: "btn-danger",
                    opens_modal: false,
                    confirm: Some("Stop and remove the Cloudflare Tunnel container?"),
                });
            }

            Some(NodeSectionDetails {
                section: "cloudflare-tunnel".to_string(),
                title: "Cloudflare Tunnel ($0)",
                subtitle: "Outbound HTTPS tunnel with zero open router ports — ideal for web & mobile PWA Push.",
                status,
                status_label: if posture.cloudflared.running {
                    "active"
                } else {
                    "not running"
                },
                facts: vec![
                    DetailFact {
                        label: "Container",
                        value: format!("homebody-cloudflared · {status_text}"),
                    },
                    DetailFact {
                        label: "Local Origin Target",
                        value: format!("http://127.0.0.1:{port}"),
                    },
                    DetailFact {
                        label: "Open Router Ports",
                        value: "0 (outbound-only)".to_string(),
                    },
                    DetailFact {
                        label: "Hostname Routing",
                        value: "Managed in Cloudflare Zero Trust -> Networks -> Tunnels"
                            .to_string(),
                    },
                ],
                link_url: Some("https://one.dash.cloudflare.com".to_string()),
                link_label: Some("Open Cloudflare Dashboard ↗"),
                preview_title: Some("Recent Tunnel Logs (homebody-cloudflared)"),
                preview_text: Some(logs.unwrap_or_else(|| {
                    "No tunnel logs yet. Connect your free Cloudflare Tunnel token to start."
                        .to_string()
                })),
                actions,
            })
        }
        "wireguard" => {
            let status_text = docker_container_status("homebody-wireguard")
                .await
                .unwrap_or_else(|| "not running".to_string());
            let wg_host = run_cmd(
                "docker",
                &[
                    "inspect",
                    "--format",
                    "{{range .Config.Env}}{{println .}}{{end}}",
                    "homebody-wireguard",
                ],
            )
            .await
            .and_then(|(ok, out)| {
                if !ok {
                    return None;
                }
                out.lines()
                    .find_map(|l| l.strip_prefix("WG_HOST="))
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| "not configured".to_string());
            let logs = docker_container_logs("homebody-wireguard", "25").await;
            let status = if posture.wireguard.running {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            };

            let mut actions = vec![DetailAction {
                label: if posture.wireguard.running {
                    "Reconfigure Host"
                } else {
                    "Launch WireGuard + QR"
                },
                action_slug: NodeAction::StartWireGuard.slug(),
                style: "btn-primary",
                opens_modal: true,
                confirm: None,
            }];
            if posture.wireguard.running {
                actions.push(DetailAction {
                    label: "Restart WireGuard",
                    action_slug: NodeAction::RestartWireGuard.slug(),
                    style: "btn-secondary",
                    opens_modal: false,
                    confirm: None,
                });
                actions.push(DetailAction {
                    label: "Stop WireGuard",
                    action_slug: NodeAction::StopWireGuard.slug(),
                    style: "btn-danger",
                    opens_modal: false,
                    confirm: Some(
                        "Stop WireGuard VPN? Your paired device configs volume stays saved.",
                    ),
                });
            }

            Some(NodeSectionDetails {
                section: "wireguard".to_string(),
                title: "WireGuard VPN + QR ($0 Self-Hosted)",
                subtitle: "100% self-hosted kernel VPN with loopback-only QR code pairing.",
                status,
                status_label: if posture.wireguard.running { "active" } else { "not running" },
                facts: vec![
                    DetailFact {
                        label: "Container",
                        value: format!("homebody-wireguard · {status_text}"),
                    },
                    DetailFact {
                        label: "Endpoint Host (WG_HOST)",
                        value: wg_host,
                    },
                    DetailFact {
                        label: "VPN Port",
                        value: "51820/udp".to_string(),
                    },
                    DetailFact {
                        label: "QR Admin UI",
                        value: "http://127.0.0.1:51821 (loopback-only)".to_string(),
                    },
                ],
                link_url: posture.wireguard.qr_ui_url.clone(),
                link_label: Some("Open QR Admin UI ↗"),
                preview_title: Some("Recent WireGuard Logs"),
                preview_text: Some(logs.unwrap_or_else(|| {
                    "WireGuard container is not running yet. Click Launch WireGuard + QR to set it up."
                        .to_string()
                })),
                actions,
            })
        }
        "tailscale" => {
            let serve_status =
                run_cmd("tailscale", &["serve", "status"])
                    .await
                    .and_then(|(ok, out)| {
                        if ok && !out.is_empty() {
                            Some(out)
                        } else {
                            None
                        }
                    });
            let status = if posture.tailscale.serve_active {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            };

            let mut actions = Vec::new();
            if !posture.tailscale.installed {
                actions.push(DetailAction {
                    label: "Install Tailscale",
                    action_slug: NodeAction::InstallTailscale.slug(),
                    style: "btn-primary",
                    opens_modal: false,
                    confirm: None,
                });
            } else if !posture.tailscale.running {
                actions.push(DetailAction {
                    label: "Sign in to Tailscale",
                    action_slug: NodeAction::ConnectTailscale.slug(),
                    style: "btn-primary",
                    opens_modal: false,
                    confirm: None,
                });
            } else {
                if !posture.tailscale.serve_active {
                    actions.push(DetailAction {
                        label: "Enable Private HTTPS",
                        action_slug: NodeAction::EnableTailscaleServe.slug(),
                        style: "btn-mint",
                        opens_modal: false,
                        confirm: None,
                    });
                } else {
                    actions.push(DetailAction {
                        label: "Disable HTTPS Proxy",
                        action_slug: NodeAction::DisableTailscaleServe.slug(),
                        style: "btn-secondary",
                        opens_modal: false,
                        confirm: Some("Clear active Tailscale Serve HTTPS proxy routes?"),
                    });
                }
                actions.push(DetailAction {
                    label: "Disconnect Tailscale",
                    action_slug: NodeAction::DisconnectTailscale.slug(),
                    style: "btn-danger",
                    opens_modal: false,
                    confirm: Some("Disconnect this server from Tailscale?"),
                });
            }

            Some(NodeSectionDetails {
                section: "tailscale".to_string(),
                title: "Tailscale Mesh ($0 Personal)",
                subtitle: "Optional zero-port WireGuard mesh with automatic MagicDNS HTTPS.",
                status,
                status_label: if posture.tailscale.serve_active {
                    "https active"
                } else if posture.tailscale.running {
                    "connected"
                } else {
                    "not connected"
                },
                facts: vec![
                    DetailFact {
                        label: "CLI Installed",
                        value: if posture.tailscale.installed {
                            "yes"
                        } else {
                            "no"
                        }
                        .to_string(),
                    },
                    DetailFact {
                        label: "MagicDNS",
                        value: posture
                            .tailscale
                            .dns_name
                            .clone()
                            .unwrap_or_else(|| "not signed in".to_string()),
                    },
                    DetailFact {
                        label: "Tailnet IP",
                        value: posture
                            .tailscale
                            .tailnet_ip
                            .clone()
                            .unwrap_or_else(|| "—".to_string()),
                    },
                    DetailFact {
                        label: "Private HTTPS Proxy",
                        value: if posture.tailscale.serve_active {
                            format!("Active -> http://127.0.0.1:{port}")
                        } else {
                            "Inactive".to_string()
                        },
                    },
                ],
                link_url: if posture.tailscale.serve_active {
                    posture.tailscale.https_url.clone()
                } else {
                    None
                },
                link_label: Some("Open Tailscale HTTPS ↗"),
                preview_title: Some("Tailscale Serve Routes"),
                preview_text: Some(
                    serve_status.unwrap_or_else(|| "No active Tailscale Serve routes.".to_string()),
                ),
                actions,
            })
        }
        "remote_access" => {
            let status = if posture.wireguard.running
                || posture.cloudflared.running
                || posture.tailscale.serve_active
            {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            };
            Some(NodeSectionDetails {
                section: "remote_access".to_string(),
                title: "Private Remote Access Overview",
                subtitle: "Live status across all $0 remote access transports on this node.",
                status,
                status_label: status.label(),
                facts: vec![
                    DetailFact {
                        label: "Cloudflare Tunnel",
                        value: if posture.cloudflared.running {
                            "Active (homebody-cloudflared)".to_string()
                        } else {
                            "Not configured".to_string()
                        },
                    },
                    DetailFact {
                        label: "WireGuard VPN (QR)",
                        value: if posture.wireguard.running {
                            "Active (http://127.0.0.1:51821)".to_string()
                        } else {
                            "Not configured".to_string()
                        },
                    },
                    DetailFact {
                        label: "Tailscale Mesh",
                        value: if posture.tailscale.serve_active {
                            posture
                                .tailscale
                                .https_url
                                .clone()
                                .unwrap_or_else(|| "Active".to_string())
                        } else {
                            "Not configured".to_string()
                        },
                    },
                ],
                link_url: None,
                link_label: None,
                preview_title: None,
                preview_text: None,
                actions: vec![
                    DetailAction {
                        label: "Configure Cloudflare Tunnel",
                        action_slug: NodeAction::StartCloudflareTunnel.slug(),
                        style: "btn-primary",
                        opens_modal: true,
                        confirm: None,
                    },
                    DetailAction {
                        label: "Configure WireGuard",
                        action_slug: NodeAction::StartWireGuard.slug(),
                        style: "btn-secondary",
                        opens_modal: true,
                        confirm: None,
                    },
                ],
            })
        }
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct HostTelemetry {
    pub hostname: String,
    pub os_name: String,
    pub kernel: String,
    pub arch: String,
    pub cpu_model: String,
    pub cpu_cores: u32,
    pub gpu_name: String,
    pub gpu_detail: Option<String>,
    pub uptime: String,
    pub cpu_pct: u8,
    pub load_1m: String,
    pub load_5m: String,
    pub load_15m: String,
    pub mem_used_bytes: u64,
    pub mem_total_bytes: u64,
    pub mem_pct: u8,
    pub swap_used_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_pct: u8,
    pub disk_used_bytes: u64,
    pub disk_total_bytes: u64,
    pub disk_avail_bytes: u64,
    pub disk_pct: u8,
    pub cpu_temp_c: Option<f64>,
}

impl HostTelemetry {
    pub fn fmt_bytes(bytes: u64) -> String {
        const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
        const MIB: f64 = 1024.0 * 1024.0;
        let b = bytes as f64;
        if b >= GIB {
            format!("{:.1} GiB", b / GIB)
        } else if b >= MIB {
            format!("{:.0} MiB", b / MIB)
        } else {
            format!("{} KiB", bytes / 1024)
        }
    }

    pub fn mem_used_label(&self) -> String {
        Self::fmt_bytes(self.mem_used_bytes)
    }

    pub fn mem_total_label(&self) -> String {
        Self::fmt_bytes(self.mem_total_bytes)
    }

    pub fn swap_label(&self) -> String {
        if self.swap_total_bytes == 0 {
            "none".to_string()
        } else {
            format!(
                "{} / {}",
                Self::fmt_bytes(self.swap_used_bytes),
                Self::fmt_bytes(self.swap_total_bytes)
            )
        }
    }

    pub fn disk_used_label(&self) -> String {
        Self::fmt_bytes(self.disk_used_bytes)
    }

    pub fn disk_total_label(&self) -> String {
        Self::fmt_bytes(self.disk_total_bytes)
    }

    pub fn disk_avail_label(&self) -> String {
        Self::fmt_bytes(self.disk_avail_bytes)
    }

    pub fn temp_c_label(&self) -> Option<String> {
        self.cpu_temp_c.map(|c| format!("{c:.1}°C"))
    }

    pub fn temp_f_label(&self) -> Option<String> {
        self.cpu_temp_c
            .map(|c| format!("{:.0}°F", (c * 9.0 / 5.0) + 32.0))
    }

    pub fn temp_bar_pct(&self) -> u8 {
        match self.cpu_temp_c {
            Some(c) => ((c / 100.0) * 100.0).clamp(0.0, 100.0).round() as u8,
            None => 0,
        }
    }

    pub fn temp_fill(&self) -> &'static str {
        match self.cpu_temp_c {
            Some(c) if c >= 85.0 => "#fb7185",
            Some(c) if c >= 70.0 => "#fbbf24",
            Some(_) => "#34d399",
            None => "#52525b",
        }
    }

    pub fn bar_fill(pct: u8) -> &'static str {
        if pct >= 90 {
            "#fb7185"
        } else if pct >= 75 {
            "#fbbf24"
        } else {
            "#34d399"
        }
    }

    pub fn cpu_fill(&self) -> &'static str {
        Self::bar_fill(self.cpu_pct)
    }

    pub fn mem_fill(&self) -> &'static str {
        Self::bar_fill(self.mem_pct)
    }

    pub fn disk_fill(&self) -> &'static str {
        Self::bar_fill(self.disk_pct)
    }

    pub fn health_status(&self) -> CheckStatus {
        let hot = self.cpu_temp_c.is_some_and(|c| c >= 85.0);
        let warm = self.cpu_temp_c.is_some_and(|c| c >= 72.0);
        if self.mem_pct >= 92 || self.disk_pct >= 92 || hot {
            CheckStatus::Fail
        } else if self.mem_pct >= 80 || self.disk_pct >= 82 || self.cpu_pct >= 85 || warm {
            CheckStatus::Warn
        } else {
            CheckStatus::Pass
        }
    }

    pub fn health_label(&self) -> &'static str {
        match self.health_status() {
            CheckStatus::Pass => "healthy",
            CheckStatus::Warn => "elevated",
            CheckStatus::Fail => "under pressure",
        }
    }
}

static LAST_CPU_SAMPLE: LazyLock<Mutex<Option<(u64, u64)>>> = LazyLock::new(|| Mutex::new(None));
static HOST_TELEMETRY_CACHE: LazyLock<
    tokio::sync::Mutex<Option<(std::time::Instant, HostTelemetry)>>,
> = LazyLock::new(|| tokio::sync::Mutex::new(None));
const HOST_TELEMETRY_TTL: Duration = Duration::from_secs(5);

type StaticDockerHostTuple = (String, String, String, String, u32, u64);
static STATIC_DOCKER_HOST_INFO: LazyLock<tokio::sync::Mutex<Option<StaticDockerHostTuple>>> =
    LazyLock::new(|| tokio::sync::Mutex::new(None));
type RootDiskTuple = (u64, u64, u64, u8);
type RootDiskCacheEntry = (std::time::Instant, Option<RootDiskTuple>);
static ROOT_DISK_CACHE: LazyLock<tokio::sync::Mutex<Option<RootDiskCacheEntry>>> =
    LazyLock::new(|| tokio::sync::Mutex::new(None));
const ROOT_DISK_TTL: Duration = Duration::from_secs(15);
static HAS_NVIDIA_SMI: LazyLock<tokio::sync::OnceCell<bool>> =
    LazyLock::new(tokio::sync::OnceCell::new);
static STATIC_DRM_GPU: LazyLock<Option<(String, Option<String>)>> =
    LazyLock::new(detect_drm_gpu_once);

/// Lightweight cached root filesystem stats `(hostname, total, used, avail, used_pct)`
/// (15s TTL) — used by `alerts.rs` so low-disk checks never spawn `docker info` or `nvidia-smi`.
pub async fn cached_root_disk() -> Option<(String, u64, u64, u64, u8)> {
    let (total, used, avail, pct) = inspect_root_disk().await?;
    let host = read_local_hostname();
    Some((host, total, used, avail, pct))
}

/// Collects real host hardware specs (OS, kernel, CPU, GPU) and live health
/// metrics (CPU %, load avg, RAM/swap, disk, temperature, uptime). Coalesced
/// with a 5s cache and static caching for `docker info` and GPU presence.
pub async fn inspect_host_telemetry() -> HostTelemetry {
    let mut cache = HOST_TELEMETRY_CACHE.lock().await;
    if let Some((at, ref telemetry)) = *cache
        && at.elapsed() < HOST_TELEMETRY_TTL
    {
        return telemetry.clone();
    }
    let fresh = inspect_host_telemetry_uncached().await;
    *cache = Some((std::time::Instant::now(), fresh.clone()));
    fresh
}

async fn inspect_host_telemetry_uncached() -> HostTelemetry {
    let (docker_host, disk, gpu, cpu_pct) = tokio::join!(
        inspect_docker_host_info(),
        inspect_root_disk(),
        inspect_gpu(),
        sample_host_cpu_pct(),
    );

    let (hostname, os_name, kernel, arch, docker_cpus, docker_mem) =
        docker_host.unwrap_or_else(|| {
            (
                read_local_hostname(),
                read_os_release_pretty().unwrap_or_else(|| std::env::consts::OS.to_string()),
                read_kernel_release().unwrap_or_else(|| "unknown".to_string()),
                std::env::consts::ARCH.to_string(),
                0,
                0,
            )
        });

    let (cpu_model, proc_cores) = read_cpu_info();
    let cpu_cores = if docker_cpus > 0 {
        docker_cpus
    } else if proc_cores > 0 {
        proc_cores
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1)
    };

    let (mem_total_kb, mem_avail_kb, swap_total_kb, swap_free_kb) = read_meminfo();
    let mem_total_bytes = if mem_total_kb > 0 {
        mem_total_kb.saturating_mul(1024)
    } else {
        docker_mem
    };
    let mem_avail_bytes = mem_avail_kb.saturating_mul(1024).min(mem_total_bytes);
    let mem_used_bytes = mem_total_bytes.saturating_sub(mem_avail_bytes);
    let mem_pct = pct_u8(mem_used_bytes, mem_total_bytes);

    let swap_total_bytes = swap_total_kb.saturating_mul(1024);
    let swap_free_bytes = swap_free_kb.saturating_mul(1024).min(swap_total_bytes);
    let swap_used_bytes = swap_total_bytes.saturating_sub(swap_free_bytes);
    let swap_pct = pct_u8(swap_used_bytes, swap_total_bytes);

    let (disk_total_bytes, disk_used_bytes, disk_avail_bytes, disk_pct) =
        disk.unwrap_or((0, 0, 0, 0));
    let (load_1m, load_5m, load_15m) = read_loadavg();
    let uptime = read_uptime();
    let cpu_temp_c = read_cpu_temperature_c();

    let (gpu_name, gpu_detail) = refine_gpu_label(gpu, &cpu_model);

    HostTelemetry {
        hostname,
        os_name,
        kernel,
        arch,
        cpu_model,
        cpu_cores,
        gpu_name,
        gpu_detail,
        uptime,
        cpu_pct,
        load_1m,
        load_5m,
        load_15m,
        mem_used_bytes,
        mem_total_bytes,
        mem_pct,
        swap_used_bytes,
        swap_total_bytes,
        swap_pct,
        disk_used_bytes,
        disk_total_bytes,
        disk_avail_bytes,
        disk_pct,
        cpu_temp_c,
    }
}

fn pct_u8(used: u64, total: u64) -> u8 {
    if total == 0 {
        return 0;
    }
    ((used as f64 / total as f64) * 100.0)
        .clamp(0.0, 100.0)
        .round() as u8
}

async fn inspect_docker_host_info() -> Option<(String, String, String, String, u32, u64)> {
    {
        let cached = STATIC_DOCKER_HOST_INFO.lock().await;
        if let Some(ref info) = *cached {
            return Some(info.clone());
        }
    }

    let (ok, out) = run_cmd(
        "docker",
        &[
            "info",
            "--format",
            "{{.Name}}|{{.OperatingSystem}}|{{.KernelVersion}}|{{.Architecture}}|{{.NCPU}}|{{.MemTotal}}",
        ],
    )
    .await?;
    if !ok || out.is_empty() {
        return None;
    }
    let parts: Vec<&str> = out.split('|').collect();
    if parts.len() < 6 {
        return None;
    }
    let hostname = parts[0].trim().to_string();
    let os_name = parts[1].trim().to_string();
    let kernel = parts[2].trim().to_string();
    let arch = parts[3].trim().to_string();
    let ncpu = parts[4].trim().parse::<u32>().unwrap_or(0);
    let mem_total = parts[5].trim().parse::<u64>().unwrap_or(0);
    if os_name.is_empty() {
        return None;
    }
    let info = (
        if hostname.is_empty() {
            read_local_hostname()
        } else {
            hostname
        },
        os_name,
        kernel,
        arch,
        ncpu,
        mem_total,
    );
    *STATIC_DOCKER_HOST_INFO.lock().await = Some(info.clone());
    Some(info)
}

fn read_local_hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "home-server".to_string())
}

fn read_os_release_pretty() -> Option<String> {
    static OS_RELEASE_PRETTY: LazyLock<Option<String>> = LazyLock::new(|| {
        let raw = std::fs::read_to_string("/etc/os-release").ok()?;
        for line in raw.lines() {
            if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
                return Some(val.trim().trim_matches('"').to_string());
            }
        }
        None
    });
    OS_RELEASE_PRETTY.clone()
}

fn read_kernel_release() -> Option<String> {
    static KERNEL_RELEASE: LazyLock<Option<String>> = LazyLock::new(|| {
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });
    KERNEL_RELEASE.clone()
}

fn read_cpu_info() -> (String, u32) {
    static CPU_INFO: LazyLock<(String, u32)> = LazyLock::new(|| {
        let Ok(raw) = std::fs::read_to_string("/proc/cpuinfo") else {
            return ("Unknown CPU".to_string(), 0);
        };
        parse_proc_cpuinfo(&raw)
    });
    CPU_INFO.clone()
}

fn parse_proc_cpuinfo(raw: &str) -> (String, u32) {
    let mut model: Option<String> = None;
    let mut hardware: Option<String> = None;
    let mut cores: u32 = 0;
    for line in raw.lines() {
        if let Some((key, val)) = line.split_once(':') {
            let k = key.trim();
            let v = val.trim();
            if k == "processor" {
                cores = cores.saturating_add(1);
            } else if model.is_none() && matches!(k, "model name" | "Model") && !v.is_empty() {
                model = Some(v.to_string());
            } else if hardware.is_none() && k == "Hardware" && !v.is_empty() {
                hardware = Some(v.to_string());
            }
        }
    }
    let name = model
        .or(hardware)
        .unwrap_or_else(|| format!("{} CPU", std::env::consts::ARCH));
    (name, cores)
}

fn read_meminfo() -> (u64, u64, u64, u64) {
    let Ok(raw) = std::fs::read_to_string("/proc/meminfo") else {
        return (0, 0, 0, 0);
    };
    parse_proc_meminfo(&raw)
}

fn parse_proc_meminfo(raw: &str) -> (u64, u64, u64, u64) {
    let mut mem_total = 0u64;
    let mut mem_avail = 0u64;
    let mut mem_free = 0u64;
    let mut swap_total = 0u64;
    let mut swap_free = 0u64;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val_str) = parts.next() else {
            continue;
        };
        let Ok(val) = val_str.parse::<u64>() else {
            continue;
        };
        match key {
            "MemTotal:" => mem_total = val,
            "MemAvailable:" => mem_avail = val,
            "MemFree:" => mem_free = val,
            "SwapTotal:" => swap_total = val,
            "SwapFree:" => swap_free = val,
            _ => {}
        }
    }
    if mem_avail == 0 {
        mem_avail = mem_free;
    }
    (mem_total, mem_avail, swap_total, swap_free)
}

fn read_proc_stat_totals() -> Option<(u64, u64)> {
    let raw = std::fs::read_to_string("/proc/stat").ok()?;
    let first = raw.lines().next()?;
    if !first.starts_with("cpu ") {
        return None;
    }
    let nums: Vec<u64> = first
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();
    if nums.len() < 4 {
        return None;
    }
    let idle = nums[3].saturating_add(nums.get(4).copied().unwrap_or(0));
    let total: u64 = nums.iter().copied().sum();
    Some((idle, total))
}

async fn sample_host_cpu_pct() -> u8 {
    let Some(now) = read_proc_stat_totals() else {
        return 0;
    };
    let prev = {
        let mut guard = LAST_CPU_SAMPLE.lock().unwrap_or_else(|e| e.into_inner());
        let old = *guard;
        *guard = Some(now);
        old
    };

    let (prev_idle, prev_total) = match prev {
        Some(p) if now.1 > p.1 => p,
        _ => {
            tokio::time::sleep(Duration::from_millis(120)).await;
            let Some(next) = read_proc_stat_totals() else {
                return 0;
            };
            *LAST_CPU_SAMPLE.lock().unwrap_or_else(|e| e.into_inner()) = Some(next);
            let total_delta = next.1.saturating_sub(now.1);
            let idle_delta = next.0.saturating_sub(now.0);
            if total_delta == 0 {
                return 0;
            }
            let busy = total_delta.saturating_sub(idle_delta);
            return pct_u8(busy, total_delta);
        }
    };

    let total_delta = now.1.saturating_sub(prev_total);
    let idle_delta = now.0.saturating_sub(prev_idle);
    if total_delta == 0 {
        return 0;
    }
    let busy = total_delta.saturating_sub(idle_delta);
    pct_u8(busy, total_delta)
}

fn read_loadavg() -> (String, String, String) {
    let Ok(raw) = std::fs::read_to_string("/proc/loadavg") else {
        return ("0.00".into(), "0.00".into(), "0.00".into());
    };
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() >= 3 {
        (
            parts[0].to_string(),
            parts[1].to_string(),
            parts[2].to_string(),
        )
    } else {
        ("0.00".into(), "0.00".into(), "0.00".into())
    }
}

fn read_uptime() -> String {
    let Ok(raw) = std::fs::read_to_string("/proc/uptime") else {
        return "unknown".to_string();
    };
    let secs = raw
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0) as u64;
    format_uptime_secs(secs)
}

fn format_uptime_secs(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
}

async fn inspect_root_disk() -> Option<(u64, u64, u64, u8)> {
    let mut cache = ROOT_DISK_CACHE.lock().await;
    if let Some((at, stats)) = *cache
        && at.elapsed() < ROOT_DISK_TTL
    {
        return stats;
    }
    let fresh = inspect_root_disk_uncached().await;
    *cache = Some((std::time::Instant::now(), fresh));
    fresh
}

async fn inspect_root_disk_uncached() -> Option<(u64, u64, u64, u8)> {
    let (ok, out) = run_cmd("df", &["-Pk", "/"]).await?;
    if !ok {
        return None;
    }
    parse_df_root_output(&out)
}

fn parse_df_root_output(raw: &str) -> Option<(u64, u64, u64, u8)> {
    let line = raw.lines().nth(1)?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 5 {
        return None;
    }
    let total_kb: u64 = cols[1].parse().ok()?;
    let used_kb: u64 = cols[2].parse().ok()?;
    let avail_kb: u64 = cols[3].parse().ok()?;
    let pct: u8 = cols[4].trim_end_matches('%').parse().ok()?;
    Some((
        total_kb.saturating_mul(1024),
        used_kb.saturating_mul(1024),
        avail_kb.saturating_mul(1024),
        pct,
    ))
}

fn read_cpu_temperature_c() -> Option<f64> {
    // 1. Prefer named CPU/SoC hwmon sensors (`k10temp`, `coretemp`, `cpu_thermal`, `zenpower`).
    let mut fallback: Option<f64> = None;
    if let Ok(entries) = std::fs::read_dir("/sys/class/hwmon") {
        for entry in entries.flatten() {
            let dir = entry.path();
            let name = std::fs::read_to_string(dir.join("name"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let is_cpu_hwmon = matches!(
                name.as_str(),
                "k10temp" | "coretemp" | "cpu_thermal" | "soc_thermal" | "zenpower" | "acpitz"
            );
            if let Ok(raw) = std::fs::read_to_string(dir.join("temp1_input"))
                && let Ok(milli) = raw.trim().parse::<f64>()
            {
                let c = milli / 1000.0;
                if (5.0..=125.0).contains(&c) {
                    if is_cpu_hwmon {
                        return Some(c);
                    }
                    if fallback.is_none() {
                        fallback = Some(c);
                    }
                }
            }
        }
    }

    // 2. Check `/sys/class/thermal/thermal_zone*` (standard on Raspberry Pi & x86 laptops).
    if let Ok(entries) = std::fs::read_dir("/sys/class/thermal") {
        for entry in entries.flatten() {
            let dir = entry.path();
            let zone_name = dir.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            if !zone_name.starts_with("thermal_zone") {
                continue;
            }
            let ztype = std::fs::read_to_string(dir.join("type"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            if let Ok(raw) = std::fs::read_to_string(dir.join("temp"))
                && let Ok(milli) = raw.trim().parse::<f64>()
            {
                let c = milli / 1000.0;
                if (5.0..=125.0).contains(&c) {
                    if ztype.contains("cpu") || ztype.contains("x86_pkg") || ztype.contains("soc") {
                        return Some(c);
                    }
                    if fallback.is_none() {
                        fallback = Some(c);
                    }
                }
            }
        }
    }

    fallback
}

async fn inspect_gpu() -> Option<(String, Option<String>)> {
    // Probe `nvidia-smi` at most once per process; non-NVIDIA hosts (Raspberry
    // Pi, AMD/Intel mini-PCs, VPSes) skip spawning `nvidia-smi` forever after.
    let has_nvidia = *HAS_NVIDIA_SMI
        .get_or_init(|| async {
            matches!(
                run_cmd("nvidia-smi", &["--query-gpu=name", "--format=csv,noheader"]).await,
                Some((true, ref out)) if !out.trim().is_empty()
            )
        })
        .await;

    if has_nvidia
        && let Some((true, out)) = run_cmd(
            "nvidia-smi",
            &[
                "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
                "--format=csv,noheader,nounits",
            ],
        )
        .await
        && let Some(line) = out.lines().next()
    {
        let cols: Vec<&str> = line.split(',').map(str::trim).collect();
        if cols.len() >= 5 && !cols[0].is_empty() {
            let detail = format!(
                "{}% util · {} / {} MiB · {}°C",
                cols[1], cols[2], cols[3], cols[4]
            );
            return Some((cols[0].to_string(), Some(detail)));
        }
    }

    STATIC_DRM_GPU.clone()
}

fn detect_drm_gpu_once() -> Option<(String, Option<String>)> {
    // 2. Linux DRM kernel driver detection (AMD, Intel, Raspberry Pi VideoCore, VirtIO).
    if let Ok(entries) = std::fs::read_dir("/sys/class/drm") {
        let mut drivers = Vec::new();
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if !fname.starts_with("card") || fname.contains('-') {
                continue;
            }
            if let Ok(uevent) = std::fs::read_to_string(entry.path().join("device/uevent")) {
                for line in uevent.lines() {
                    if let Some(drv) = line.strip_prefix("DRIVER=") {
                        let d = drv.trim().to_string();
                        if !d.is_empty() && !drivers.contains(&d) {
                            drivers.push(d);
                        }
                    }
                }
            }
        }
        for drv in &drivers {
            match drv.as_str() {
                "amdgpu" | "radeon" => {
                    return Some(("AMD Radeon GPU".to_string(), Some(drv.clone())));
                }
                "i915" | "xe" => {
                    return Some(("Intel Integrated / Arc GPU".to_string(), Some(drv.clone())));
                }
                "vc4" | "v3d" => {
                    return Some(("Raspberry Pi VideoCore GPU".to_string(), Some(drv.clone())));
                }
                "nvidia" | "nouveau" => {
                    return Some(("NVIDIA GPU".to_string(), Some(drv.clone())));
                }
                _ => {}
            }
        }
        if let Some(first) = drivers.first() {
            return Some(("Virtualized / Headless".to_string(), Some(first.clone())));
        }
    }

    None
}

fn refine_gpu_label(
    detected: Option<(String, Option<String>)>,
    cpu_model: &str,
) -> (String, Option<String>) {
    match detected {
        Some((name, detail)) if name == "AMD Radeon GPU" => {
            if let Some((_, igpu)) = cpu_model.split_once("w/ ") {
                (igpu.trim().to_string(), detail)
            } else {
                (name, detail)
            }
        }
        Some(pair) => pair,
        None => ("None / Headless".to_string(), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_host_classification_protects_against_wildcard_exposure() {
        assert!(is_wildcard_bind("0.0.0.0"));
        assert!(is_wildcard_bind("::"));
        assert!(is_wildcard_bind("[::]"));
        assert!(!is_wildcard_bind("127.0.0.1"));

        assert!(is_private_bind("127.0.0.1"));
        assert!(is_private_bind("::1"));
        assert!(is_private_bind("localhost"));
        assert!(is_private_bind("100.101.102.103"));
        assert!(is_private_bind("fd7a:115c:a1e0::1"));
        assert!(!is_private_bind("0.0.0.0"));
        assert!(!is_private_bind("8.8.8.8"));
    }

    #[test]
    fn generated_systemd_unit_never_uses_wildcard_bind() {
        let unit = render_systemd_unit("9090", "0.0.0.0");
        assert!(unit.contains("Environment=HOMEBODY_BIND=127.0.0.1"));
        assert!(unit.contains("Environment=PORT=9090"));
        assert!(unit.contains("Restart=always"));
        assert!(unit.contains("NoNewPrivileges=true"));
        assert!(unit.contains("WantedBy=multi-user.target"));
    }

    #[test]
    fn generated_firewall_script_guards_docker_user_and_vpns() {
        let script = render_firewall_script("9090");
        assert!(script.contains("ufw default deny incoming"));
        assert!(script.contains("ufw allow in on wg0"));
        assert!(script.contains("ufw allow in on tailscale0"));
        assert!(script.contains("DOCKER-USER"));
    }

    #[test]
    fn node_action_allowlist_and_username_validation() {
        assert_eq!(NodeAction::parse("fix-docker"), Some(NodeAction::FixDocker));
        assert_eq!(
            NodeAction::parse("start-wireguard"),
            Some(NodeAction::StartWireGuard)
        );
        assert_eq!(
            NodeAction::parse("start-cloudflare-tunnel"),
            Some(NodeAction::StartCloudflareTunnel)
        );
        assert_eq!(
            NodeAction::parse("install-tailscale"),
            Some(NodeAction::InstallTailscale)
        );
        assert_eq!(
            NodeAction::parse("connect-tailscale"),
            Some(NodeAction::ConnectTailscale)
        );
        assert_eq!(
            NodeAction::parse("lockdown-firewall"),
            Some(NodeAction::LockdownFirewall)
        );
        assert_eq!(NodeAction::parse("rm -rf /"), None);

        assert_eq!(
            extract_tailscale_login_url(
                "To authenticate, visit:\n\thttps://login.tailscale.com/a/1234abcd\n"
            ),
            Some("https://login.tailscale.com/a/1234abcd".to_string())
        );

        assert!(is_safe_username("marcello"));
        assert!(is_safe_username("homebody-svc_1"));
        assert!(!is_safe_username(""));
        assert!(!is_safe_username("marcello; id"));
    }

    #[test]
    fn parses_host_cpuinfo_meminfo_and_uptime() {
        let cpuinfo =
            "processor\t: 0\nmodel name\t: AMD RYZEN AI MAX+ 395 w/ Radeon 8060S\nprocessor\t: 1\n";
        let (model, cores) = parse_proc_cpuinfo(cpuinfo);
        assert_eq!(model, "AMD RYZEN AI MAX+ 395 w/ Radeon 8060S");
        assert_eq!(cores, 2);

        let (gpu, drv) = refine_gpu_label(
            Some(("AMD Radeon GPU".to_string(), Some("amdgpu".to_string()))),
            &model,
        );
        assert_eq!(gpu, "Radeon 8060S");
        assert_eq!(drv.as_deref(), Some("amdgpu"));

        let meminfo = "MemTotal:        469000 kB\nMemFree:          13000 kB\nMemAvailable:    101000 kB\nSwapTotal:      2097148 kB\nSwapFree:       1900000 kB\n";
        assert_eq!(
            parse_proc_meminfo(meminfo),
            (469_000, 101_000, 2_097_148, 1_900_000)
        );
        assert_eq!(format_uptime_secs(93_780), "1d 2h 3m");
        assert_eq!(format_uptime_secs(3_720), "1h 2m");
        assert_eq!(format_uptime_secs(420), "7m");

        let df_sample = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 10485760 5242880 4399104 50% /\n";
        assert_eq!(
            parse_df_root_output(df_sample),
            Some((10_737_418_240, 5_368_709_120, 4_504_682_496, 50))
        );
        assert_eq!(parse_df_root_output("invalid"), None);
    }

    #[test]
    fn parses_container_id_from_proc_mountinfo() {
        let sample = "42 29 8:1 /var/lib/docker/containers/eede9a0c6008b64354e4240c5485a8f1586d1504bd899f20fa6c8cba075436eb/resolv.conf /etc/resolv.conf rw - ext4 /dev/vda1 rw\n";
        assert_eq!(
            parse_container_id_from_mountinfo(sample).as_deref(),
            Some("eede9a0c6008b64354e4240c5485a8f1586d1504bd899f20fa6c8cba075436eb")
        );
        assert_eq!(
            parse_container_id_from_mountinfo(
                "42 29 8:1 /var/lib/docker/containers/nothex/hosts /etc/hosts\n"
            ),
            None
        );
    }

    #[test]
    fn cloudflared_upgrade_detects_missing_loopback_metrics_or_cli_token() {
        assert!(!cloudflared_args_need_upgrade(
            r#"["tunnel","--no-autoupdate","--protocol","http2","--metrics","127.0.0.1:20242","--grace-period","30s","run"]"#,
            "127.0.0.1:20242"
        ));
        assert!(cloudflared_args_need_upgrade(
            r#"["tunnel","--no-autoupdate","--protocol","http2","run"]"#,
            "127.0.0.1:20242"
        ));
        assert!(cloudflared_args_need_upgrade(
            r#"["tunnel","--no-autoupdate","--protocol","http2","--metrics","127.0.0.1:20242","run","--token","secret"]"#,
            "127.0.0.1:20242"
        ));
    }
}
