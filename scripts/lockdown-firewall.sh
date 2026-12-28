#!/usr/bin/env bash
# Homebody Zero-Exposure Home Server Firewall Lockdown
# - Blocks all unsolicited inbound traffic from the internet / WAN
# - Allows private encrypted VPN interfaces (WireGuard wg0 & Tailscale tailscale0)
# - Guards Docker's DOCKER-USER chain so containers never bypass UFW
set -euo pipefail

HOMEBODY_PORT="${PORT:-9090}"

if [[ "${EUID}" -ne 0 ]]; then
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
if docker ps --filter 'name=^/homebody-wireguard$' --format '{{.Names}}' 2>/dev/null | grep -q homebody-wireguard || [[ -d /sys/class/net/wg0 ]]; then
  ufw allow 51820/udp comment 'Homebody WireGuard VPN UDP'
fi

# Prevent accidental lockout when run over an active local LAN SSH session
if [[ -n "${SSH_CONNECTION:-}" ]]; then
  echo "[homebody] Active SSH session detected — allowing private LAN SSH only (RFC1918)..."
  ufw allow from 10.0.0.0/8 to any port 22 proto tcp comment 'LAN SSH'
  ufw allow from 172.16.0.0/12 to any port 22 proto tcp comment 'LAN SSH'
  ufw allow from 192.168.0.0/16 to any port 22 proto tcp comment 'LAN SSH'
fi

# Ensure Homebody's local port is NEVER exposed on public interfaces
ufw delete allow "${HOMEBODY_PORT}/tcp" >/dev/null 2>&1 || true

# Guard Docker's DOCKER-USER chain so published container ports cannot punch through UFW
AFTER_RULES="/etc/ufw/after.rules"
if [[ -f "${AFTER_RULES}" ]] && ! grep -q "HOMEBODY_FIREWALL_LOCKDOWN" "${AFTER_RULES}"; then
  echo "[homebody] Adding DOCKER-USER isolation rules to ${AFTER_RULES}..."
  cat <<'EOF' >> "${AFTER_RULES}"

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
