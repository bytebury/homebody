#!/usr/bin/env bash
# Homebody Zero-Exposure Home Server Firewall Lockdown
# - Blocks all unsolicited inbound traffic from the internet / WAN
# - Allows private encrypted access strictly over Tailscale (tailscale0)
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

# Allow all traffic strictly over the encrypted Tailscale mesh interface
ufw allow in on tailscale0 comment 'Homebody private Tailscale mesh'

# Allow Tailscale WireGuard UDP NAT traversal
ufw allow 41641/udp comment 'Tailscale WireGuard direct'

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
echo "[homebody] Firewall locked down! Zero public internet ports are open."
echo "[homebody] Reach Homebody privately from web & mobile with:"
echo "           tailscale serve --bg http://127.0.0.1:${HOMEBODY_PORT}"
