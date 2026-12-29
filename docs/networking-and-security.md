# Networking, Domains & Security

Homebody is built around a **zero open ports** posture: the dashboard and every service container bind strictly to loopback or private Docker bridge networks, and all public ingress flows through outbound encrypted tunnels.

## Publishing a Service on HTTPS

Open any HTTP service on the canvas and select the **Networking** tab:

1. **Instant `*.homebody.nexus` Domain**: One click publishes your service at `https://<subdomain>.homebody.nexus` with automatic TLS through Homebody Connect.
2. **Custom Domain via Cloudflare Tunnel**: Connect your Cloudflare API token on **Node & Security** (with `Zone: DNS: Edit` and `Account: Cloudflare Tunnel: Edit`). Homebody automatically creates the tunnel ingress rule and the proxied `CNAME` record in Cloudflare DNS.

### Branded Error 1033 Pages

When a home server is offline or rebooting, Cloudflare normally shows a generic Error 1033 page. With `Account: Workers Scripts: Edit` and `Zone: Workers Routes: Edit` permissions on the Cloudflare token, Homebody auto-deploys a lightweight edge error worker that displays a clean branded offline page instead.

## Private Remote Access Options

In addition to `homebody connect`, **Node & Security** (`/node`) inspects and supports:

- **WireGuard QR**: Fast peer-to-peer VPN directly to your home host.
- **Tailscale**: Zero-config mesh networking.
- **Cloudflare Tunnel**: Self-managed `cloudflared` tunnel on your own domain.

## Host Security Posture

The **Node & Security** dashboard monitors:

- **Loopback-only binding**: Homebody binds strictly to `127.0.0.1` so the control plane is never accidentally exposed on `0.0.0.0`.
- **Firewall (UFW + `DOCKER-USER`)**: Checks host firewall rules so Docker port mappings cannot bypass UFW.
- **Encryption at Rest**: All user PII, OAuth tokens, backup snapshots, and provider credentials are encrypted in PostgreSQL with AES-256-GCM (`ENCRYPTION_KEY`) and support zero-downtime key rotation.
- **Strict CSP & CSRF**: Zero inline scripts, strict Content-Security-Policy headers, SameSite cookies, and double-submit CSRF tokens on all browser mutations.
