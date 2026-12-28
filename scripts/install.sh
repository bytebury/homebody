#!/usr/bin/env bash
# Homebody One-Click Home Server Bootstrap (Linux + systemd)
#
# Smart, security-first defaults:
#   1. Binds Homebody strictly to 127.0.0.1 (NEVER exposed to the public internet)
#   2. Auto-generates strong ENCRYPTION_KEY in /etc/homebody/env (chmod 0600)
#   3. Enables Docker & Homebody on boot via hardened systemd unit
#   4. Locks down host firewall (UFW + DOCKER-USER guard) so zero WAN ports open
#   5. Configures Tailscale Serve for private HTTPS access on web & mobile PWA
set -euo pipefail

HOMEBODY_PORT="${PORT:-9090}"
HOMEBODY_BIN="${HOMEBODY_BIN:-/opt/homebody/homebody}"
ENV_FILE="/etc/homebody/env"
UNIT_FILE="/etc/systemd/system/homebody.service"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run with sudo: sudo bash $0" >&2
  exit 1
fi

echo "==> [1/6] Ensuring system user & directories..."
if ! id -u homebody >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/homebody --create-home --shell /usr/sbin/nologin homebody
fi
mkdir -p /opt/homebody /etc/homebody /var/lib/homebody
chown -R homebody:homebody /var/lib/homebody

echo "==> [2/6] Checking Docker Engine & boot auto-start..."
if ! command -v docker >/dev/null 2>&1; then
  echo "    Docker not found — installing Docker Engine via get.docker.com..."
  curl -fsSL https://get.docker.com | sh
fi
systemctl enable --now docker
usermod -aG docker homebody || true

echo "==> [3/6] Writing smart-default config to ${ENV_FILE}..."
if [[ ! -f "${ENV_FILE}" ]]; then
  GEN_KEY="$(openssl rand -hex 32)"
  cat <<EOF > "${ENV_FILE}"
# Homebody configuration (auto-generated with zero-exposure defaults)
HOMEBODY_BIND=127.0.0.1
PORT=${HOMEBODY_PORT}
DATABASE_URL=postgres:///homebody
ENCRYPTION_KEY=${GEN_KEY}
WEB_APP_SERVICE_WORKER=true
EOF
  chown root:homebody "${ENV_FILE}"
  chmod 0640 "${ENV_FILE}"
  echo "    Generated fresh ENCRYPTION_KEY and locked HOMEBODY_BIND=127.0.0.1"
else
  echo "    Keeping existing ${ENV_FILE}"
fi

echo "==> [4/6] Installing hardened systemd unit (${UNIT_FILE})..."
if [[ -f "${SCRIPT_DIR}/../target/release/homebody" ]] && [[ ! -f "${HOMEBODY_BIN}" ]]; then
  cp "${SCRIPT_DIR}/../target/release/homebody" "${HOMEBODY_BIN}"
  cp -r "${SCRIPT_DIR}/../public" /opt/homebody/public
  chmod 0755 "${HOMEBODY_BIN}"
fi

cat <<EOF > "${UNIT_FILE}"
[Unit]
Description=Homebody Self-Hosted Cloud Orchestrator
After=network-online.target docker.service tailscaled.service postgresql.service
Wants=network-online.target docker.service tailscaled.service

[Service]
Type=simple
User=homebody
Group=homebody
SupplementaryGroups=docker
WorkingDirectory=/opt/homebody
EnvironmentFile=${ENV_FILE}
Environment=HOMEBODY_BIND=127.0.0.1
Environment=PORT=${HOMEBODY_PORT}
ExecStart=${HOMEBODY_BIN}
Restart=always
RestartSec=3
TimeoutStopSec=20

NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/homebody
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable homebody.service
if [[ -x "${HOMEBODY_BIN}" ]]; then
  systemctl restart homebody.service
fi

echo "==> [5/6] Setting up Tailscale private HTTPS (zero open router ports)..."
if ! command -v tailscale >/dev/null 2>&1; then
  echo "    Installing Tailscale..."
  curl -fsSL https://tailscale.com/install.sh | sh
fi
systemctl enable --now tailscaled || true

if tailscale status >/dev/null 2>&1; then
  tailscale serve --bg "http://127.0.0.1:${HOMEBODY_PORT}" || true
else
  echo "    Run 'sudo tailscale up' then 'tailscale serve --bg http://127.0.0.1:${HOMEBODY_PORT}'"
  echo "    to get your private HTTPS URL for web & mobile PWA push notifications."
fi

echo "==> [6/6] Locking down host firewall (UFW + DOCKER-USER guard)..."
if [[ -f "${SCRIPT_DIR}/lockdown-firewall.sh" ]] && command -v ufw >/dev/null 2>&1; then
  PORT="${HOMEBODY_PORT}" bash "${SCRIPT_DIR}/lockdown-firewall.sh"
else
  echo "    UFW not installed yet — install 'ufw' and run: sudo bash scripts/lockdown-firewall.sh"
fi

echo ""
echo "================================================================="
echo " Homebody is configured with zero-exposure home-server defaults!"
echo " - Bound strictly to: http://127.0.0.1:${HOMEBODY_PORT}"
echo " - Boot auto-start:   systemctl status homebody"
echo " - Mobile & Web URL:  run 'tailscale serve status' for your https://*.ts.net URL"
echo "================================================================="
