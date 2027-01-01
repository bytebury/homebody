#!/usr/bin/env bash
# Homebody Cloud Control Plane + On-Demand Edge TLS One-Command VPS Bootstrap
#
# Stands up a dedicated, hardened Control Plane VPS with:
#   - PostgreSQL 18 (internal Docker network only, never exposed on host)
#   - Homebody Cloud Hub (bound strictly to 127.0.0.1:4480, zero Docker socket)
#   - Hardened Caddy On-Demand Let's Encrypt edge proxy (ports 80/443, SNI/Host
#     enforcement, header stripping, admin off, cap_drop ALL, read-only rootfs)
#   - Optional hardened cloudflared tunnel (loopback metrics 127.0.0.1:20242)
#   - UFW host firewall (default deny incoming; SSH + 80 + 443/tcp+udp only)
#   - Optional automatic Postgres restore from a .sql or .sql.gz backup
#
# Usage (fresh VPS or migration):
#   sudo PUBLIC_SITE_URL=https://homebody.cloud \
#        HOMEBODY_EDGE_CUSTOM_DOMAIN_CNAME=edge.homebody.nexus \
#        ADMIN_EMAILS=you@example.com \
#        CLOUDFLARE_TUNNEL_TOKEN=<token> \
#        bash scripts/control-plane/setup.sh
#
# Migration from an existing server (preserve ENCRYPTION_KEY + restore DB):
#   sudo ENCRYPTION_KEY=<existing-hex-key> \
#        CLOUDFLARE_TUNNEL_TOKEN=<token> \
#        RESTORE_SQL_FILE=/root/homebody-backup.sql.gz \
#        bash scripts/control-plane/setup.sh

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo bash $0" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="${HOMEBODY_CONTROL_PLANE_DIR:-/opt/homebody-control-plane}"
SSH_PORT="$(printf '%s' "${HOMEBODY_SSH_PORT:-22}" | tr -cd '0-9')"
[[ -z "${SSH_PORT}" ]] && SSH_PORT="22"

echo "==> [1/7] Ensuring Docker Engine & Compose plugin..."
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sh
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl enable --now docker
fi
if ! docker compose version >/dev/null 2>&1; then
  echo "Error: 'docker compose' v2 plugin is required." >&2
  exit 1
fi

echo "==> [2/7] Preparing ${INSTALL_DIR} with locked-down permissions..."
mkdir -p "${INSTALL_DIR}/caddy/data" "${INSTALL_DIR}/caddy/config"
chmod 700 "${INSTALL_DIR}" "${INSTALL_DIR}/caddy" "${INSTALL_DIR}/caddy/data" "${INSTALL_DIR}/caddy/config"

cp "${SCRIPT_DIR}/docker-compose.yml" "${INSTALL_DIR}/docker-compose.yml"
cp "${SCRIPT_DIR}/Caddyfile" "${INSTALL_DIR}/Caddyfile"
chmod 600 "${INSTALL_DIR}/docker-compose.yml" "${INSTALL_DIR}/Caddyfile"

ENV_FILE="${INSTALL_DIR}/.env"
if [[ ! -f "${ENV_FILE}" ]]; then
  echo "==> [3/7] Generating ${ENV_FILE} (chmod 0600)..."
  GEN_PG_PASS="${POSTGRES_PASSWORD:-$(openssl rand -hex 24)}"
  GEN_ENC_KEY="${ENCRYPTION_KEY:-$(openssl rand -hex 32)}"
  SITE_URL="${PUBLIC_SITE_URL:-https://homebody.cloud}"
  CTRL_HOST="${HOMEBODY_CONTROL_PLANE_HOST:-$(printf '%s' "${SITE_URL}" | sed -E 's|^https?://||; s|/.*$||; s|:.*$||')}"
  EDGE_DOMAIN="${HOMEBODY_EDGE_DOMAIN:-homebody.nexus}"
  EDGE_CNAME="${HOMEBODY_EDGE_CUSTOM_DOMAIN_CNAME:-edge.homebody.nexus}"
  ACME_EMAIL="${HOMEBODY_ACME_EMAIL:-admin@homebody.cloud}"
  if [[ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" ]]; then
    TRUST_CF="${TRUST_CLOUDFLARE_HEADERS:-true}"
  else
    TRUST_CF="${TRUST_CLOUDFLARE_HEADERS:-false}"
  fi

  umask 077
  cat > "${ENV_FILE}" <<EOF
PUBLIC_SITE_URL=${SITE_URL}
HOMEBODY_CONTROL_PLANE_HOST=${CTRL_HOST}
HOMEBODY_EDGE_DOMAIN=${EDGE_DOMAIN}
HOMEBODY_EDGE_CUSTOM_DOMAIN_CNAME=${EDGE_CNAME}
HOMEBODY_ACME_EMAIL=${ACME_EMAIL}
HOMEBODY_CLOUD_COMPUTE=${HOMEBODY_CLOUD_COMPUTE:-true}
HOMEBODY_IMAGE=${HOMEBODY_IMAGE:-ghcr.io/bytebury/homebody:latest}
HOMEBODY_PORT=${HOMEBODY_PORT:-4480}
POSTGRES_PASSWORD=${GEN_PG_PASS}
ENCRYPTION_KEY=${GEN_ENC_KEY}
ADMIN_EMAILS=${ADMIN_EMAILS:-}
CLOUDFLARE_TUNNEL_TOKEN=${CLOUDFLARE_TUNNEL_TOKEN:-}
TRUST_CLOUDFLARE_HEADERS=${TRUST_CF}
EOF
  chmod 600 "${ENV_FILE}"
else
  echo "==> [3/7] Keeping existing ${ENV_FILE}."
  chmod 600 "${ENV_FILE}"
fi

# Read non-secret settings needed for validation and profile selection.
read_env_val() {
  local key="$1"
  awk -F= -v k="${key}" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "${ENV_FILE}"
}

HOMEBODY_PORT_VAL="$(read_env_val HOMEBODY_PORT)"
HOMEBODY_PORT_VAL="${HOMEBODY_PORT_VAL:-4480}"
ACME_EMAIL_VAL="$(read_env_val HOMEBODY_ACME_EMAIL)"
CTRL_HOST_VAL="$(read_env_val HOMEBODY_CONTROL_PLANE_HOST)"
EDGE_CNAME_VAL="$(read_env_val HOMEBODY_EDGE_CUSTOM_DOMAIN_CNAME)"
CF_TOKEN_SET="false"
if [[ -n "$(read_env_val CLOUDFLARE_TUNNEL_TOKEN)" ]]; then
  CF_TOKEN_SET="true"
fi

echo "==> [4/7] Validating hardened Caddyfile..."
docker run --rm \
  -e "HOMEBODY_ACME_EMAIL=${ACME_EMAIL_VAL:-admin@homebody.cloud}" \
  -e "HOMEBODY_CONTROL_PLANE_HOST=${CTRL_HOST_VAL:-homebody.cloud}" \
  -e "HOMEBODY_EDGE_CNAME=${EDGE_CNAME_VAL:-edge.homebody.nexus}" \
  -v "${INSTALL_DIR}/Caddyfile:/etc/caddy/Caddyfile:ro" \
  caddy:2-alpine caddy validate --config /etc/caddy/Caddyfile >/dev/null

echo "==> [5/7] Configuring UFW host firewall..."
if ! command -v ufw >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ufw >/dev/null 2>&1 || true
fi
if command -v ufw >/dev/null 2>&1; then
  ufw default deny incoming >/dev/null
  ufw default allow outgoing >/dev/null
  ufw allow "${SSH_PORT}/tcp" comment "SSH" >/dev/null
  ufw allow 80/tcp comment "Caddy HTTP / ACME" >/dev/null
  ufw allow 443/tcp comment "Caddy HTTPS" >/dev/null
  ufw allow 443/udp comment "Caddy HTTP/3" >/dev/null
  ufw --force enable >/dev/null
  echo "    UFW active: allowing ${SSH_PORT}/tcp, 80/tcp, 443/tcp, 443/udp only."
else
  echo "    Warning: ufw not available; ensure your cloud firewall allows only ${SSH_PORT}/tcp, 80/tcp, 443/tcp, 443/udp." >&2
fi

COMPOSE_ARGS=(--env-file "${ENV_FILE}" -f "${INSTALL_DIR}/docker-compose.yml")
if [[ "${CF_TOKEN_SET}" == "true" ]]; then
  COMPOSE_ARGS+=(--profile cloudflare)
fi

echo "==> [6/7] Pulling images and starting control plane..."
docker compose "${COMPOSE_ARGS[@]}" pull

if [[ -n "${RESTORE_SQL_FILE:-}" ]]; then
  if [[ ! -f "${RESTORE_SQL_FILE}" ]]; then
    echo "Error: RESTORE_SQL_FILE not found: ${RESTORE_SQL_FILE}" >&2
    exit 1
  fi
  echo "    Starting Postgres and restoring ${RESTORE_SQL_FILE}..."
  docker compose "${COMPOSE_ARGS[@]}" up -d postgres
  for _ in $(seq 1 30); do
    if docker compose "${COMPOSE_ARGS[@]}" exec -T postgres pg_isready -U homebody -d homebody >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  if [[ "${RESTORE_SQL_FILE}" == *.gz ]]; then
    gzip -dc "${RESTORE_SQL_FILE}" | docker compose "${COMPOSE_ARGS[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U homebody -d homebody >/dev/null
  else
    docker compose "${COMPOSE_ARGS[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U homebody -d homebody < "${RESTORE_SQL_FILE}" >/dev/null
  fi
  echo "    Database restore complete."
fi

docker compose "${COMPOSE_ARGS[@]}" up -d

echo "==> [7/7] Verifying control plane health..."
HEALTHY="false"
for _ in $(seq 1 30); do
  if curl -fsS --max-time 2 "http://127.0.0.1:${HOMEBODY_PORT_VAL}/sign-in" >/dev/null 2>&1; then
    HEALTHY="true"
    break
  fi
  sleep 1
done

if [[ "${HEALTHY}" != "true" ]]; then
  echo "Warning: Homebody did not respond on 127.0.0.1:${HOMEBODY_PORT_VAL}/sign-in within 30s. Inspect logs with:" >&2
  echo "  docker compose -f ${INSTALL_DIR}/docker-compose.yml logs --tail 50 homebody" >&2
  exit 1
fi

PUBLIC_IP="$(curl -fsS --max-time 3 https://api.ipify.org 2>/dev/null || echo '<this-vps-ip>')"
echo ""
echo "================================================================="
echo " Homebody Control Plane is live!"
echo " - Install dir:  ${INSTALL_DIR}"
echo " - Local bind:   http://127.0.0.1:${HOMEBODY_PORT_VAL}"
echo " - Edge Caddy:   ports 80 / 443 (On-Demand Let's Encrypt active)"
if [[ "${CF_TOKEN_SET}" == "true" ]]; then
  echo " - Cloudflare:   cloudflared active (metrics on 127.0.0.1:20242)"
fi
echo ""
echo " Next step for custom domains:"
echo "   Point DNS-only A record: ${EDGE_CNAME_VAL:-edge.homebody.nexus} -> ${PUBLIC_IP}"
echo ""
echo " Enroll dedicated Fleet compute droplets via /node -> Add Compute Node."
echo "================================================================="
