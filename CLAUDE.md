# CLAUDE.md

Architecture and implementation notes for AI assistants working in **Homebody**.
Read [AGENTS.md](AGENTS.md) first for the core ethos (Simplicity, Security, Performance), UX/theming rules (Hearth dark + Daylight light, zero gradients, zero em-dashes, pixel-art iconography), and load-bearing template/security conventions.

---

## Core Values (In Order)

1. **Simplicity.** Code a person or AI can read once and understand. No repository layer (models own their SQL, business logic lives in `use_cases`), no speculative abstractions, delete dead code cleanly.
2. **Security & Correctness.** Sound logic, IDOR/RBAC checks on every web route and MCP tool, strict CSP + CSRF, SSRF checks, encryption at rest, and green unit + DB + e2e tests before pushing.
3. **Performance.** Keep the binary small and fast (~18 MB idle RAM), eliminate unnecessary queries, parallelize independent async work with `tokio::join!`, keep MCP JSON compact and token-efficient, and keep CI fast.

---

## Workspace & Stack

- **Cargo Workspace**:
  - `homebody-server` (root crate, binary `homebody-server`, `publish = false`, Rust edition 2024, MSRV 1.95)
  - `homebody` (`crates/homebody-cli`, standalone CLI + stdio MCP bridge, published to crates.io)
- **Server**: Axum 0.8 on multi-thread Tokio, listening on `$PORT` (default `8080`, local dev `9090` if overridden)
- **Views**: Askama 0.16 + `askama_web`, HTMX, Tailwind CSS v4 (`public/styles/tailwind.css` -> `public/styles.css`)
- **Database**: PostgreSQL via SQLx **0.9** (compile-time checked queries, embedded migrations in `migrations/`)
- **Release Optimization**: musl static binaries (`x86_64` + `aarch64`), `mimalloc`, `opt-level = "s"`, thin LTO, stripped

---

## Key Subsystems

### 1. Local Docker Orchestrator (`src/infra/docker.rs`, `src/use_cases/orchestrator/`)
- Self-hosted Docker engine only (legacy cloud compute providers AWS/GCP/DigitalOcean were removed).
- Builds Git repositories (Nixpacks / Dockerfile) and runs container images on an isolated per-environment Docker bridge network with internal DNS (`<service>.homebody.internal`).
- Supports zero-downtime swaps, serverless sleep-on-idle + wake-on-HTTP (`src/infra/app_proxy.rs`), resource caps, soft-delete trash with 48h restore window, and automatic pre-delete database backups.
- Reverse proxy & HTTPS: Cloudflare Tunnel (`homebody.nexus` 1-click relay or custom domain with automatic Cloudflare DNS CNAME management), WireGuard, or Tailscale.

### 2. Databases & Encrypted Backups (`src/infra/db_viewer.rs`, `src/infra/backups.rs`)
- Built-in database explorer + 1-click streaming dump (`GET .../database/dump?format=sql|gz`) and import (`POST .../database/import` for `.sql`, `.sql.gz`, `.dump`, `.db`) for Postgres, MySQL/MariaDB, SQLite, and Redis.
- Backups are AES-256-GCM encrypted and stored on local disk and/or off-site S3 / Cloudflare R2 / Backblaze B2.
- `service_backups.{project_id, environment_id, service_id}` use `ON DELETE SET NULL` with preserved `project_name` and `environment_name`, so snapshots outlast deleted services/environments/projects and remain downloadable from the Backups plugin and `/node`.

### 3. Plugin Hub, Security Auditor & Pixel Logos (`src/domain/plugin.rs`, `src/infra/plugins/`)
- Official built-in plugins live in `src/infra/plugins/builtin.rs` (including `postgresql-18`, deprecated `postgresql-17`, Redis, MinIO, Homebody Backups, etc.) and sync via `/api/plugins/registry`.
- Community plugins (via web or MCP `submit_plugin`):
  1. Checked for duplicates via `Plugin::find_duplicate` (slug, normalized name, and normalized base container image repo).
  2. Assigned a mandatory 16x16 pixelated SVG via `src/infra/plugins/pixel_logo.rs` (sanitized pixel SVG, pixelated raster logo, or contextual 16x16 pixel generator).
  3. Audited via `src/infra/plugins/audit.rs` (pinned image tag, secret hygiene, hook HTTPS safety, volumes/healthcheck, pixel logo verification).
  4. Placed into the **Admin Approval Bucket** (`approval_status = 'pending'`) until an admin approves or rejects them on `/plugins` or via MCP `review_plugin`.

### 4. MCP Server & Personal Access Tokens (`src/infra/api/mcp.rs`, `src/domain/api_token.rs`)
- Streamable HTTP JSON-RPC 2.0 at `POST /mcp` (`GET /mcp` returns discovery metadata).
- Authenticates strictly via Bearer PAT (`hb_pat_...`, SHA-256 hashed in `api_tokens`), never browser cookies.
- Non-blocking `last_used_at` touch via `tokio::spawn`.
- Exposes **28 tools** with full IDOR/RBAC/scope parity and compact JSON responses (`compact_json` strips nulls, empty strings, and empty arrays) + MCP resources (`homebody://docs/{slug}`, `homebody://node/status`).

### 5. Documentation & Agent Endpoints (`docs/`, `src/infra/docs.rs`, `src/infra/api/docs.rs`)
- 9 Markdown docs embedded at compile time via `include_str!`.
- Served as HTML at `/docs` and `/docs/{slug}`, raw Markdown at `/docs/{slug}.md` (or `Accept: text/markdown`), `/llms.txt`, and `/llms-full.txt`.
- Server-side XSS-safe syntax highlighting (`.tok-*`) for `toml`, `json`, `bash`/`sh`/`powershell`, and `sql` in `src/infra/markdown.rs`, with automatic copy buttons via `public/scripts/interactions.js`.

### 6. Releases & GitHub Contributor Credits (`src/domain/blog.rs`, `src/infra/github_releases.rs`, `src/infra/api/releases.rs`)
- Releases live at `/releases` and `/releases/{id}/{slug}` (backed by `blogs` table with `contributors_json`).
- Admins can draft releases in 1 click from GitHub commits (`POST /releases/draft-github` or MCP `draft_release_from_github`), auto-grouping changes and extracting sanitized GitHub contributor avatars (`https://avatars.githubusercontent.com/...` or `https://github.com/{login}.png?size=64`).

### 7. Auth, Encryption & Bytebury Services (`src/infra/auth/`, `src/infra/encryption.rs`, `src/infra/bytebury.rs`)
- Supports local admin setup, Google OAuth, and emailed 6-digit one-time codes (HMAC-SHA256 hashed, 10m TTL, 5 attempts, rate-limited).
- `ADMIN_EMAILS` bootstraps admin accounts on verified sign-in. Unverified or locked users never receive a session (`users.session_version` invalidates sessions globally).
- User PII and integration secrets are encrypted at rest with AES-256-GCM + HMAC-SHA256 blind indexes (`ENCRYPTION_KEY`, zero-downtime rotation via `ENCRYPTION_KEY_PREVIOUS`).
- Optional Bytebury SDK (`bibby` crate, `BYTEBURY_API_TOKEN`) powers Vault startup config, Geo, Mailer, Uploader, and Images. When absent, the app degrades gracefully and runs fully standalone.

---

## Running Locally & Testing

```sh
./dev.sh                                                              # local dev watcher
export DATABASE_URL="postgres:///homebody"
npm run css:build                                                     # rebuild Tailwind v4 CSS
cargo fmt --all -- --check                                            # formatting
cargo clippy --workspace --all-targets --locked -- -D warnings        # zero-warning lint
cargo test --workspace --locked                                       # unit + #[sqlx::test] DB tests
./e2e.sh                                                              # Playwright e2e suite
```

### Critical Automated Guardrails (Tests That Must Stay Green)
- `infra::security::tests::templates_have_no_inline_scripts_styles_or_eval_triggers`: blocks any CSP violation in `templates/`.
- `infra::assets::tests::templates_link_scripts_and_styles_through_the_asset_helper`: ensures every `.js`/`.css` link uses `shared.asset(...)`.
- `infra::api::mcp::tests::mcp_tool_catalog_has_expected_tools_and_resources`: validates MCP tool catalog & resource definitions.
- `use_cases::orchestrator::tests::idor_regression_team_roles_domains_and_backups` & `project_plugin_install_and_idor_protection`: IDOR regression coverage.
- `infra::plugins::pixel_logo::tests::*` & `infra::plugins::audit::tests::*`: mandatory pixel logo and security audit invariants.
