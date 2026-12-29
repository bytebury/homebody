# Quick Start & Self-Hosting

Homebody is a self-hosted cloud orchestrator shipped as a single Rust binary and multi-arch Docker image (`linux/amd64` and `linux/arm64`). Run it on **Linux**, **macOS** (Apple Silicon & Intel), **Windows** (Docker Desktop + WSL2), a **Raspberry Pi**, or a VPS to get Railway-style projects, instant HTTPS, a built-in database viewer, encrypted backups, and zero open ports.

## 1-Line Install (Recommended)

### Linux (Ubuntu, Debian, Arch, Fedora, Raspberry Pi)

Automatically installs Docker Engine if missing, configures non-root permissions, sets up a 2 GB swapfile on low-RAM hosts, starts Homebody + PostgreSQL on loopback `127.0.0.1:4480`, and pairs `*.homebody.nexus` HTTPS:

```bash
curl -fsSL https://homebody.cloud/install.sh | sh
```

### macOS (Apple Silicon & Intel)

Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) or [OrbStack](https://orbstack.dev/), then run the same installer:

```bash
curl -fsSL https://homebody.cloud/install.sh | sh
```

### Windows (PowerShell + Docker Desktop)

Install [Docker Desktop for Windows](https://www.docker.com/products/docker-desktop/) with the WSL2 backend enabled, then run in PowerShell:

```powershell
irm https://homebody.cloud/install.ps1 | iex
```

*(You can also run the Linux `install.sh` command directly inside a WSL2 Ubuntu terminal.)*

## Manual / Bare-Metal Setup (Linux Binary)

If you prefer running the standalone `homebody` binary directly with your own PostgreSQL 16+ database (PostgreSQL 18 recommended):

```bash
export DATABASE_URL="postgres://homebody:strong-password@127.0.0.1:5432/homebody"
export ENCRYPTION_KEY="$(openssl rand -base64 32)"
export PORT=8080
homebody serve
```

`ENCRYPTION_KEY` is required at startup. Homebody uses it with AES-256-GCM to encrypt user PII, OAuth tokens, webhook secrets, database backup snapshots, and provider credentials at rest. Store a copy safely in your password manager.

### Optional Environment Variables

| Variable | Purpose |
| --- | --- |
| `PORT` | Local HTTP port (default `8080`, always bound to `127.0.0.1`) |
| `HOMEBODY_WORKERS` | Tokio worker thread count (default `2` to `4` for low RAM) |
| `HOMEBODY_BACKUPS_DIR` | Directory for local encrypted backups (default `/var/lib/homebody/backups`) |
| `HOMEBODY_PUBLIC_URL` | Public origin URL when running behind a custom reverse proxy |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | Enable GitHub OAuth sign-in and private repo access |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | Enable Google OAuth sign-in |

## Connect for Instant HTTPS (`*.homebody.nexus`)

To pair a bare-metal host with Homebody Connect (zero router port-forwarding):

```bash
homebody connect --name my-home-server --port 8080
```

On a headless server, print a one-click sign-in link anytime:

```bash
homebody link
```

## Open the Dashboard

Visit `http://127.0.0.1:4480` (or your `*.homebody.nexus` URL), create your admin account, and head to **Projects** to deploy your first app or database.
