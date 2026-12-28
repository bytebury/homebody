//! Home-server node security posture, zero-exposure bind defaults, Tailscale
//! private access inspection, and generated systemd / firewall scripts.
//!
//! All inspection commands are read-only, bounded by short timeouts, never
//! require root privileges, and never log secrets or PII.

use std::env;
use std::net::IpAddr;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

const CMD_TIMEOUT: Duration = Duration::from_millis(1500);
const ACTION_TIMEOUT: Duration = Duration::from_secs(30);

/// Returns the configured bind host for Homebody's HTTP listener.
///
/// Smart security default: `127.0.0.1` (loopback only) so Homebody is NEVER
/// accidentally exposed to the public internet or untrusted LAN devices.
pub fn configured_bind_host() -> String {
    env::var("HOMEBODY_BIND")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

/// Returns the configured listening port (defaults to `8080`).
pub fn configured_port() -> String {
    env::var("PORT")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "8080".to_string())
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
    StartCloudflareTunnel,
    InstallTailscale,
    ConnectTailscale,
    EnableTailscaleServe,
    LockdownFirewall,
    EnableBoot,
}

impl NodeAction {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "full-setup" => Some(Self::RunFullSetup),
            "fix-docker" => Some(Self::FixDocker),
            "start-wireguard" => Some(Self::StartWireGuard),
            "start-cloudflare-tunnel" => Some(Self::StartCloudflareTunnel),
            "install-tailscale" => Some(Self::InstallTailscale),
            "connect-tailscale" => Some(Self::ConnectTailscale),
            "tailscale-serve" => Some(Self::EnableTailscaleServe),
            "lockdown-firewall" => Some(Self::LockdownFirewall),
            "enable-boot" => Some(Self::EnableBoot),
            _ => None,
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::RunFullSetup => "full-setup",
            Self::FixDocker => "fix-docker",
            Self::StartWireGuard => "start-wireguard",
            Self::StartCloudflareTunnel => "start-cloudflare-tunnel",
            Self::InstallTailscale => "install-tailscale",
            Self::ConnectTailscale => "connect-tailscale",
            Self::EnableTailscaleServe => "tailscale-serve",
            Self::LockdownFirewall => "lockdown-firewall",
            Self::EnableBoot => "enable-boot",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::RunFullSetup => "Run Full Home Server Setup",
            Self::FixDocker => "Fix Docker Engine Access",
            Self::StartWireGuard => "Launch WireGuard VPN + QR",
            Self::StartCloudflareTunnel => "Connect Cloudflare Tunnel",
            Self::InstallTailscale => "Install Tailscale",
            Self::ConnectTailscale => "Sign In to Tailscale",
            Self::EnableTailscaleServe => "Enable Tailscale Private HTTPS",
            Self::LockdownFirewall => "Lock Down Host Firewall",
            Self::EnableBoot => "Enable Auto-Start on Boot",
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
            Self::StartCloudflareTunnel => {
                "Launches a $0 outbound cloudflared container with zero open router ports for automatic trusted HTTPS on web & mobile PWA push notifications."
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
            Self::LockdownFirewall => {
                "Enables UFW with default-deny inbound, allows private VPN interfaces (WireGuard / Tailscale), and guards Docker's DOCKER-USER iptables chain."
            }
            Self::EnableBoot => {
                "Installs Homebody's hardened systemd unit and enables both homebody.service and docker.service to start automatically after reboots."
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
            Self::StartCloudflareTunnel => {
                "docker run -d --restart unless-stopped --network host --name homebody-cloudflared cloudflare/cloudflared:latest tunnel --no-autoupdate run"
                    .to_string()
            }
            Self::InstallTailscale => format!(
                "curl -fsSL https://tailscale.com/install.sh | sh && systemctl enable --now tailscaled && tailscale set --operator={user}"
            ),
            Self::ConnectTailscale => format!("tailscale set --operator={user} && tailscale up"),
            Self::EnableTailscaleServe => {
                format!("tailscale serve --bg http://127.0.0.1:{port}")
            }
            Self::LockdownFirewall => {
                format!(
                    "ufw default deny incoming + wg0/tailscale0 allow + DOCKER-USER guard (port={port})"
                )
            }
            Self::EnableBoot => {
                "systemctl daemon-reload && systemctl enable docker.service homebody.service"
                    .to_string()
            }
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

    pub fn tailscale_serve_command(&self) -> String {
        format!("tailscale serve --bg http://127.0.0.1:{}", self.port)
    }
}

/// Runs fast, non-blocking read-only checks against the local host.
pub async fn inspect_node() -> NodePosture {
    let bind_host = configured_bind_host();
    let port = configured_port();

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

    let mut checks = Vec::with_capacity(5);

    // 1. Bind address isolation (zero internet exposure)
    let bind_check = if is_wildcard_bind(&bind_host) {
        PostureCheck {
            id: "bind",
            title: "Zero Public Internet Exposure",
            status: CheckStatus::Fail,
            summary: format!("Bound to wildcard {bind_host}:{port}"),
            detail: "Wildcard binding listens on every network interface. Switch HOMEBODY_BIND=127.0.0.1 and use Tailscale Serve for private remote access.".to_string(),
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
            detail: "Verify this address is not routable from the public internet. Prefer 127.0.0.1 with Tailscale Serve.".to_string(),
            fix_command: Some("HOMEBODY_BIND=127.0.0.1".to_string()),
            action_slug: None,
            action_label: None,
        }
    };
    checks.push(bind_check);

    // 2. Pluggable Private Remote Access (WireGuard / Cloudflare Tunnel / Tailscale)
    let mut active_methods = Vec::new();
    if wireguard.running {
        active_methods.push("WireGuard VPN");
    }
    if cloudflared.running {
        active_methods.push("Cloudflare Tunnel");
    }
    if tailscale.running && tailscale.serve_active {
        active_methods.push("Tailscale HTTPS");
    }

    let remote_check = if !active_methods.is_empty() {
        PostureCheck {
            id: "remote_access",
            title: "Private Remote Access (Web & Mobile)",
            status: CheckStatus::Pass,
            summary: format!("Active via {}", active_methods.join(" + ")),
            detail: "Your home server is privately reachable from web & mobile without exposing Homebody directly to the public internet.".to_string(),
            fix_command: None,
            action_slug: None,
            action_label: None,
        }
    } else {
        PostureCheck {
            id: "remote_access",
            title: "Private Remote Access (Web & Mobile)",
            status: CheckStatus::Warn,
            summary: "No private VPN or tunnel active yet — choose any $0 option below".to_string(),
            detail: "Pick 100% self-hosted WireGuard QR, $0 zero-port Cloudflare Tunnel (best for mobile PWA Push), or Tailscale Personal.".to_string(),
            fix_command: None,
            action_slug: Some(NodeAction::StartWireGuard.slug()),
            action_label: Some("Launch WireGuard ($0)"),
        }
    };
    checks.push(remote_check);

    // 3. Host firewall + DOCKER-USER isolation
    let fw_check = if firewall_active && docker_user_guarded {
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

    // 4. Auto-start on boot (systemd)
    let boot_check = if systemd_enabled && docker_boot_enabled {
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
            detail: "Click once to start Docker on boot and grant Homebody immediate access to /var/run/docker.sock.".to_string(),
            fix_command: Some("sudo systemctl enable --now docker".to_string()),
            action_slug: Some(NodeAction::FixDocker.slug()),
            action_label: Some("Fix Docker Access"),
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
    let fut = Command::new(program).args(args).output();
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

    // Tailscale serve can often succeed without root if the user is a Tailscale operator.
    if action == NodeAction::EnableTailscaleServe && sudo_password.is_none() {
        let target = format!("http://127.0.0.1:{port}");
        if let Some((true, _)) = run_cmd("tailscale", &["serve", "--bg", &target]).await {
            return ActionOutcome::Succeeded(
                "Tailscale private HTTPS proxy is now active.".to_string(),
            );
        }
    }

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
        NodeAction::StartCloudflareTunnel => {
            let token = input.tunnel_token.unwrap_or_default().trim().to_string();
            (
                "bash",
                vec![
                    "-c".to_string(),
                    r#"set -euo pipefail
docker rm -f homebody-cloudflared >/dev/null 2>&1 || true
docker run -d \
  --name homebody-cloudflared \
  --restart unless-stopped \
  --security-opt no-new-privileges:true \
  --network host \
  -e "TUNNEL_TOKEN=$1" \
  cloudflare/cloudflared:latest tunnel --no-autoupdate run
"#
                    .to_string(),
                    "--".to_string(),
                    token,
                ],
            )
        }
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
    };

    let outcome = run_elevated(program, &args, sudo_password, action.timeout()).await;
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

async fn try_docker_start_cloudflared(token: &str) -> Option<ActionOutcome> {
    let _ = Command::new("docker")
        .args(["rm", "-f", "homebody-cloudflared"])
        .output()
        .await;
    let output = tokio::time::timeout(
        Duration::from_secs(120),
        Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                "homebody-cloudflared",
                "--restart",
                "unless-stopped",
                "--security-opt",
                "no-new-privileges:true",
                "--network",
                "host",
                "-e",
                &format!("TUNNEL_TOKEN={token}"),
                "cloudflare/cloudflared:latest",
                "tunnel",
                "--no-autoupdate",
                "run",
            ])
            .output(),
    )
    .await;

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

async fn run_elevated(
    program: &str,
    args: &[String],
    sudo_password: Option<&str>,
    timeout: Duration,
) -> ActionOutcome {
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

    let mut child = match cmd.spawn() {
        Ok(c) => c,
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
}
