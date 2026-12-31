#!/usr/bin/env bash
# Hardens a dedicated Linux Homebody Cloud Compute node (AWS EC2, Hetzner,
# DigitalOcean, GCP, or bare metal) for multi-tenant container workloads.
#
# Idempotent: safe to run from AWS EC2 User Data, Ansible, or cloud-init.
#
# What it enforces in Docker's DOCKER-USER chain:
#   1. Blocks tenant containers from reaching AWS/cloud metadata IPs
#      (169.254.169.254 IPv4 and fd00:ec2::254 IPv6).
#   2. Blocks outbound SMTP port 25 from tenant containers (prevents spam abuse).
#   3. Blocks cross-tenant Docker bridge-to-bridge routing (br-+ -> br-+) while
#      preserving outbound internet access and established connections.
#
# Recommended AWS EC2 companion settings (run via AWS CLI or Terraform):
#   aws ec2 modify-instance-metadata-options \
#     --instance-id <INSTANCE_ID> \
#     --http-tokens required \
#     --http-put-response-hop-limit 1
#
# Recommended Fleet node-agent environment variables on AWS:
#   HOMEBODY_STRICT_ISOLATION=true
#   HOMEBODY_CONTAINER_RUNTIME=runsc     # if gVisor is installed in Docker
#   HOMEBODY_NODE_PROVIDER=aws
#   HOMEBODY_NODE_AZ=us-east-1a
#   HOMEBODY_DEFAULT_CPU_MILLICORES=500
#   HOMEBODY_DEFAULT_MEMORY_MB=512
#   HOMEBODY_DEFAULT_PIDS_LIMIT=256

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run this script as root (sudo $0)." >&2
  exit 1
fi

ensure_rule_v4() {
  if ! iptables -C DOCKER-USER "$@" 2>/dev/null; then
    iptables -I DOCKER-USER 1 "$@"
  fi
}

ensure_rule_v6() {
  if command -v ip6tables >/dev/null 2>&1 && ip6tables -L DOCKER-USER >/dev/null 2>&1; then
    if ! ip6tables -C DOCKER-USER "$@" 2>/dev/null; then
      ip6tables -I DOCKER-USER 1 "$@"
    fi
  fi
}

if ! iptables -L DOCKER-USER >/dev/null 2>&1; then
  echo "DOCKER-USER iptables chain not found. Start Docker first, then re-run." >&2
  exit 1
fi

echo "Applying Homebody multi-tenant DOCKER-USER firewall rules..."

# Remove legacy wildcard rule that dropped same-bridge container traffic on br_netfilter hosts.
iptables -D DOCKER-USER -i br-+ -o br-+ -j DROP 2>/dev/null || true

# Insert bottom-to-top (`-I DOCKER-USER 1`) so top rules evaluate first:
# 1. Isolate default docker0 from project bridges (Docker's built-in
#    DOCKER-ISOLATION-STAGE-1/2 isolates separate br-* networks while preserving
#    same-bridge `.homebody.internal` traffic).
ensure_rule_v4 -i br-+ -o docker0 -j DROP
ensure_rule_v4 -i docker0 -o br-+ -j DROP

# 2. Allow return traffic for established/related connections.
ensure_rule_v4 -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN

# 3. Block outbound SMTP port 25 from tenant containers.
ensure_rule_v4 -p tcp --dport 25 -j DROP
ensure_rule_v6 -p tcp --dport 25 -j DROP

# 4. Block cloud instance metadata service (AWS/GCP/Azure/DigitalOcean IMDS).
ensure_rule_v4 -d 169.254.170.2/32 -j DROP
ensure_rule_v4 -d 169.254.169.254/32 -j DROP
ensure_rule_v6 -d fd00:ec2::254/128 -j DROP

echo "Done. Persist rules across reboots with netfilter-persistent or systemd."
