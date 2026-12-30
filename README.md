# Homebody

**Your own cloud, right at home.**

Homebody is a self-hosted Railway alternative in a single Rust binary. Deploy Git repositories and Docker images, inspect and dump databases, schedule AES-256 encrypted backups, publish services over instant HTTPS with zero open ports, and manage your server from the web UI, CLI, or AI agents over MCP.

Built in Rust with **Axum**, **SQLx**, **Askama**, **HTMX**, and **Tailwind CSS v4**. Runs on Linux, macOS, and Windows (Docker Desktop / WSL2) with multi-arch `linux/amd64` and `linux/arm64` Docker images.

---

## Features

- **Visual Project Canvas**: Organize projects, environments (`production`, `staging`, `preview`), Git services, Docker images, and plugins on a single interactive canvas with auto-wired internal DNS (`*.homebody.internal`).
- **Zero-Exposure Networking**: Publish services with instant HTTPS via Cloudflare Tunnel (`homebody.nexus` or your own domain), WireGuard, or Tailscale without opening firewall ports.
- **Built-in Database Viewer & 1-Click Dump/Import**: Browse tables, run queries, and stream `.sql` / `.sql.gz` / `.dump` / `.db` exports and imports directly for PostgreSQL, MySQL, MariaDB, SQLite, and Redis.
- **Encrypted Backups That Outlast Services**: AES-256-GCM backups to local disk or S3 / Cloudflare R2 / Backblaze B2 with scheduled retention and automatic pre-delete snapshots whenever a database is removed.
- **Serverless Sleep & Wake**: Scale idle services to zero and wake them automatically on the next incoming HTTP request.
- **Plugin Hub**: Declarative `homebody-plugin.toml` templates (PostgreSQL 18, Redis, MinIO, Backups, and community plugins) with auto-exported env vars, automated security auditing, mandatory 16x16 pixel logos, and an admin approval queue.
- **Built-in MCP Server & CLI**: Token-efficient Streamable HTTP MCP server (`POST /mcp`, 28 IDOR/RBAC-enforced tools), `/llms.txt` + `/llms-full.txt` agent docs, and a standalone [`homebody`](https://crates.io/crates/homebody) CLI with a stdio MCP bridge.
- **Alerts & Mobile PWA**: Real-time latency, 5xx, CPU, memory, and disk alerts via Web Push, Discord, Slack, or signed webhooks, plus a 1-click installable mobile PWA.

---

## Quick Start (Self-Host)

### Linux / macOS

```sh
curl -fsSL https://homebody.cloud/install.sh | sh
```

### Windows (PowerShell)

```powershell
irm https://homebody.cloud/install.ps1 | iex
```

### Docker

```sh
docker pull ghcr.io/bytebury/homebody:latest
```

See the full setup guide in [docs/getting-started.md](docs/getting-started.md) or at `https://homebody.cloud/docs/getting-started`.

---

## CLI & MCP Server

Install the CLI from crates.io:

```sh
cargo install homebody
homebody login --url https://your-server.homebody.nexus --token hb_pat_...
homebody status
homebody projects
```

Create a Personal Access Token in **Settings > API & MCP** (`/settings?tab=api`), then connect any MCP client (Claude Code, Cursor, Windsurf, Codex, Antigravity) directly over HTTP:

```json
{
  "mcpServers": {
    "homebody": {
      "url": "https://your-server.homebody.nexus/mcp",
      "headers": {
        "Authorization": "Bearer hb_pat_your_token_here"
      }
    }
  }
}
```

Or use the stdio bridge via the CLI (`"command": "homebody", "args": ["mcp"]`). Full reference in [docs/mcp.md](docs/mcp.md) and [docs/cli.md](docs/cli.md).

---

## Documentation

All documentation lives in [`docs/`](docs/) and is embedded into the binary at `/docs`, `/docs/{slug}.md`, `/llms.txt`, and `/llms-full.txt`:

- [Getting Started](docs/getting-started.md)
- [Projects & Deploys](docs/projects-and-deploys.md)
- [Databases & Backups](docs/databases-and-backups.md)
- [Networking & Security](docs/networking-and-security.md)
- [Notifications & Alerts](docs/notifications.md)
- [Plugin Hub](docs/plugins.md)
- [Building Community Plugins](docs/creating-plugins.md)
- [MCP Server (AI Agents)](docs/mcp.md)
- [Homebody CLI](docs/cli.md)

---

## Workspace Structure

```text
.
├── Cargo.toml                 # Cargo workspace (homebody-server + crates/homebody-cli)
├── src/
│   ├── domain/                # Models & value objects (models own their SQL)
│   ├── use_cases/             # Application business logic & Docker orchestrator
│   └── infra/                 # Axum routes, MCP server, auth, backups, plugins, Docker
├── crates/homebody-cli/       # Standalone `homebody` CLI crate (published to crates.io)
├── templates/                 # Askama server-rendered HTML templates
├── public/                    # Tailwind CSS v4 source + vanilla JS + pixel SVG assets
├── docs/                      # Human & LLM Markdown docs embedded in the binary
├── migrations/                # Embedded PostgreSQL SQLx migrations
└── e2e/                       # Playwright end-to-end test suite
```

---

## Local Development

### Prerequisites

- Rust 1.95+ (`rustup.rs`)
- Node.js 22+ and npm (Tailwind CSS v4 + Playwright)
- PostgreSQL reachable at `DATABASE_URL`
- Docker (for building and running containers locally)
- `sqlx-cli`: `cargo install sqlx-cli --no-default-features --features postgres,rustls`

### Run Locally

```sh
./dev.sh
```

`./dev.sh` runs database migrations, starts Tailwind CSS in watch mode (`--watch=always`), runs `cargo-watch` for `homebody-server`, and configures `.githooks`.

### Test & Verify

```sh
# Format & lint
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings

# Unit + PostgreSQL database tests (requires DATABASE_URL)
cargo test --workspace --locked

# End-to-end Playwright suite
./e2e.sh
```

---

## Ethos & Contributing

Every contribution to Homebody is evaluated on three principles, in order:

1. **Simplicity**: Direct, readable code with zero speculative abstractions. Models own their SQL; business logic lives in `use_cases`.
2. **Security**: Strict IDOR/RBAC enforcement across every web route and MCP tool, strict CSP (no inline scripts/styles), CSRF protection, SSRF validation, and encryption at rest.
3. **Performance**: Low memory footprint (~18 MB idle), parallel async fetches, compact MCP payloads, and immutable content-hashed static assets.

**Contributors and AI agents**: read [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) before opening a pull request. Commits and PR titles use [Conventional Commits](https://www.conventionalcommits.org/). To report a security issue privately, see [SECURITY.md](SECURITY.md).

---

## License

- **Homebody Server (`homebody-server`)**: [PolyForm Shield License 1.0.0](LICENSE). Copyright (c) 2026 Bytebury LLC. Free to self-host, modify, and run your own personal or business projects with attribution (`Required Notice` must be preserved). Repackaging Homebody or providing any competing product or hosted service requires a commercial license from Bytebury LLC.
- **Homebody CLI (`crates/homebody-cli`)**: [MIT License](crates/homebody-cli/LICENSE). Copyright (c) 2026 Bytebury LLC.
