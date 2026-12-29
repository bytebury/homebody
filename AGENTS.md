# AGENTS.md

Guidance for AI coding agents (Claude, Cursor, Copilot, Codex, Antigravity, etc.) and human contributors working in **Homebody**. Read this end-to-end before making changes. These conventions are load-bearing: violating them produces builds that fail CI, break strict CSP/security tests, or drift from the product's design and ethos.

---

## 1. Core Ethos (Judge Every Change By These)

1. **Simplicity first.** Write code a human or agent can read once and understand. No repository layers, no speculative abstractions, no feature flags for hypothetical future needs. Three similar lines beat a premature abstraction. Delete unused code instead of leaving backwards-compat shims or commented-out blocks.
2. **Security by default.** Every route and MCP tool must enforce strict IDOR/RBAC checks, CSRF, strict CSP, SSRF guards, and encryption at rest. Never trade security for convenience.
3. **Performance & low footprint.** Homebody runs on small home servers and Raspberry Pis (~18 MB RAM idle). Avoid N+1 queries and needless allocations, parallelize independent async reads with `tokio::join!`, keep MCP responses compact and token-efficient, and never block request hot paths on non-critical writes.

---

## 2. Project & Workspace Overview

Homebody is a self-hosted Railway alternative in a single Rust binary, structured as a Cargo workspace:

- **Root crate (`homebody-server`, `publish = false`)**: Axum 0.8 + SQLx 0.9 (PostgreSQL) + Askama 0.16 + HTMX + Tailwind CSS v4. Binary is `target/debug/homebody-server` (not `target/debug/homebody`).
- **CLI crate (`crates/homebody-cli`, package & binary `homebody`, published to crates.io)**: Standalone Rust CLI (`clap` + `reqwest` + `tokio`) including the `homebody mcp` stdio bridge.

```text
src/
├── domain/                 # Models + value objects. Models own their own SQL.
│   ├── api_token.rs        # Personal Access Tokens (SHA-256 hashed)
│   ├── release_note.rs     # Releases & GitHub contributor credits
│   ├── plugin.rs           # Plugin catalog, duplicate checks, approval state
│   ├── project.rs          # Projects, team membership, webhooks
│   ├── service.rs          # Services, env refs, soft-delete trash
│   ├── user.rs             # Encrypted PII + HMAC blind indexes
│   └── value_objects/      # Newtypes (Slug, Email, Markdown, PluginManifest, etc.)
├── use_cases/              # Business logic. One struct per use case with .execute(...)
│   ├── orchestrator/       # Docker deploys, plugins, backups, domains, trash/purge
│   ├── release_note/       # Releases + media lifecycle
│   └── user/               # Auth, profile, search, plan lifecycle
└── infra/
    ├── api/                # Axum handlers + extractors + Streamable HTTP MCP (/mcp)
    ├── auth/               # Local auth, Google OAuth, JWT, GitHub OAuth
    ├── plugins/            # Built-in manifests, security auditor, 16x16 pixel logo engine
    ├── backups.rs          # AES-256-GCM backups (local disk + S3/R2/B2)
    ├── db_viewer.rs        # DB browser + streaming SQL/dump export & import
    ├── docker.rs           # Local Docker engine wrapper (builds, runs, logs, exec)
    ├── docs.rs             # Embedded Markdown docs (/docs, /llms.txt, /llms-full.txt)
    ├── github_releases.rs  # GitHub commit compare + contributor avatar drafter
    ├── markdown.rs         # XSS-safe Markdown + server-side syntax highlighting
    ├── security.rs         # Strict CSP + security headers
    └── csrf.rs             # Fetch Metadata + Origin + double-submit CSRF cookie
```

### Clean Architecture Without Repositories

Data access lives directly on domain models (`User::find_by_id`, `Project::list_visible`, `Plugin::find_duplicate`); business logic lives in `use_cases`. **Do not introduce a repository layer.** If you need a new query, add an async method on the model.

---

## 3. Idiomatic Rust Rules

- `use crate::prelude::*;` at the top of every file in `src/`. Do not re-import prelude items individually.
- Return `Result<T>` (`crate::error::Result`), not `Box<dyn Error>` or ad-hoc per-module error enums.
- Prefer `?` over `match` for error propagation.
- Use newtype value objects in `src/domain/value_objects/` for strings with invariants (emails, slugs, manifests, enums stored as lowercase `TEXT` with `#[sqlx(type_name = "TEXT", rename_all = "snake_case")]`). Prefer parse-don't-validate.
- Never add `#[allow(...)]` to silence compiler or clippy warnings; fix the underlying warning.
- Do not write comments that restate what the code does. Comments are for *why* (hidden invariants, edge cases, external quirks).
- Never `clone()` blindly to sidestep lifetimes without checking if a borrow works cleanly.
- SQLx is **0.9** (with `shima` 0.8+ for Stripe IDs). Keep `DATABASE_URL` pointed at a migrated Postgres DB when running `cargo clippy` / `cargo test`.

---

## 4. Security & Privacy Rules (Non-Negotiable)

### IDOR & Authorization Parity (Web + MCP)
- Every handler, use case, and MCP tool that reads, modifies, or deletes a resource identified by request input **MUST** verify caller authorization on the server. Authentication (`CurrentUser` / `Admin` / valid PAT) alone is never enough.
- Scope queries to the authenticated user or verify access through `Access<T>` (`user.ensure_can_read(&entity)?`, `user.ensure_can_write(&entity)?`) and team membership checks.
- Verify parent ownership on every nested resource (environment, service, deployment, backup, domain, env var, note, upload).
- In `src/infra/api/mcp.rs`, enforce **both** resource authorization AND token scopes (`read` vs `read,write`) AND admin checks (`require_admin`) on admin-only tools (`create_release`, `update_release`, `draft_release_from_github`, `list_pending_plugins`, `review_plugin`, `get_node_status`).

### Strict CSP & CSRF
- `src/infra/security.rs` sends a strict `Content-Security-Policy`: `script-src 'self'`, `style-src 'self'`, `img-src 'self' https: blob:` (no `'unsafe-inline'`, no `'unsafe-eval'`, no `data:` URIs).
- **Never** add inline `<script>`, inline `<style>`, `style="..."`, inline `on*=` handlers, `javascript:` URLs, `hx-on` attributes, or `hx-trigger` filter expressions (`[...]`) in templates. A unit test (`templates_have_no_inline_scripts_styles_or_eval_triggers`) fails the build if any appear.
- Every state-changing HTTP request (`POST`, `PUT`, `PATCH`, `DELETE`) is protected by `src/infra/csrf.rs`. `public/scripts/csrf.js` attaches `X-CSRF-Token` automatically to HTMX requests; custom `fetch()` mutations must pass `X-CSRF-Token: csrfToken()`.

### Secrets, SSRF & PII
- **Never read `.env` or secret vaults directly** unless the user explicitly asks, and never print secrets into logs or command output.
- **Never log or emit PII** (emails, names, IPs, tokens) in `tracing` logs or outgoing webhooks. Reference records by ID (`user_id`, `project_id`, `service_id`).
- Validate every user-supplied outbound URL (webhooks, plugin logo URLs, Git repos) against SSRF (HTTPS only where required, reject loopback/private/link-local IPs).
- User PII and sensitive integration credentials are encrypted at rest with AES-256-GCM (`src/infra/encryption.rs`). Personal Access Tokens (`hb_pat_...`) are stored only as SHA-256 hashes.

---

## 5. UX, Copy & Theming Guidelines

Homebody has a distinct, cohesive visual identity. Every UI change must honor these rules:

- **Reuse Existing Patterns & Components Whenever Possible**: Before inventing new CSS classes, markup patterns, or UI primitives, check `public/styles/tailwind.css`, `templates/_macros/`, and existing pages. Reuse established components (`.page-header`, `.card`, `.btn-primary`/`secondary`/`danger`/`ghost`, `.badge-*`, `.terminal-box`, `.threshold-input-group`, `.filter-chip`, `ui::spinner_button`, `pagination::pager`, `logos::*`, `mascot::*`, `<details class="menu">`, `#modal`, `data-tooltip`, dismissible `role="status"` banners) so the app stays visually consistent and easy to maintain.
- **Two First-Class Themes**: Dark (**Hearth**) and Light (**Daylight**), controlled via `data-theme="dark" | "light"` and `--hb-*` CSS custom properties in `public/styles/tailwind.css`.
  - Always check both dark and light modes. Do not hardcode dark-only or neon colors (e.g., raw `text-zinc-400`, `bg-[#0a0a0d]`, or bright emerald hover borders) without verifying light-mode contrast and token overrides.
  - Use semantic classes (`.cozy-muted`, `.cozy-accent`, `.footer-tagline`, `.footer-link`, `.card`, `.btn-primary`, `.btn-secondary`, `.btn-danger`, `.btn-ghost`, `.badge-*`, `.terminal-box`) over ad-hoc color utilities.
- **Zero Gradients**: Never use CSS `linear-gradient` or `radial-gradient` anywhere in the UI. Stick to flat, tactile surfaces, crisp 1px borders, and warm contrast.
- **Zero Em-Dashes (`—`)**: Never use em-dashes in user-facing UI copy, tooltips, placeholders, or documentation. Use colons, parentheses, commas, or short sentences instead.
- **Pixel-Art Iconography**:
  - Icons on buttons, nav links, tabs, modals, account menu items, and plugins must use crisp `shape-rendering="crispEdges"` pixel-art SVGs (`class="pixel-art"`). Avoid mixing smooth/rounded Lucide-style icons into pixel UI surfaces.
  - All community plugins **must** have a 16x16 pixelated SVG logo (`src/infra/plugins/pixel_logo.rs`): accept verified pixel SVGs, auto-pixelate raster logos, or generate a contextual 16x16 pixel equivalent when none is provided.
- **Form Controls & Micro-UX**:
  - Prefer custom styled toggles/pills over raw browser checkboxes/radios when appropriate, and keep prefixed/suffixed numeric inputs unified inside one bordered box (`.threshold-input-group`).
  - Give status/notice banners `role="status"` or `role="alert"` so `public/scripts/interactions.js` automatically attaches a dismiss button.
  - Include pixel disclosure carets on collapsible `<details>` bars (excluding `.menu`).
  - Keep code blocks syntax-highlighted (`.tok-*` via `src/infra/markdown.rs`) with Copy buttons.
  - Keep the homepage and marketing copy concise and scannable; avoid AI-sounding filler.

---

## 6. Load-Bearing Technical Conventions

### Redirects Always Use `redirect!` / `refresh!`
- Never call `axum::response::Redirect::to(...)` directly in handlers that HTMX can invoke. Use `redirect!(url, &headers)` or `refresh!(&headers)` from `src/infra/api/mod.rs` so HTMX requests receive `HX-Redirect` / `HX-Refresh` and standard requests receive `303 See Other`.
- Every handler that may redirect must accept `HeaderMap`.

### Static Assets Go Through `shared.asset(...)`
- Reference every file in `public/` as `{{ shared.asset("/assets/scripts/foo.js") }}` so content-hash cache busting and `immutable` caching work. A unit test in `src/infra/assets.rs` fails on bare `/assets/*.js` or `/assets/*.css` links.

### Timestamps Use `<time data-utc>`
- Render displayed timestamps as `<time data-utc="{{ x.created_at }}"></time>` (empty body; `public/scripts/timezones.js` formats in the user's timezone on load and after `htmx:afterSwap`).
- Exception: SEO release pages may render `<time datetime="{{ x.to_rfc3339() }}">{{ x.display_date() }}</time>`.

### HTMX Inheritance Pitfalls
- HTMX inherits `hx-target`, `hx-swap`, and `hx-confirm` down the DOM tree. Any nested element with its own `hx-get`/`hx-post` (for example `#nav-bell-badge-slot` inside `<summary hx-target="#nav-bell-feed">`) **must** set an explicit `hx-target="this"` (or `hx-disinherit="*"`).

### Askama 0.16 Quirks
1. `{% call %}` is always a block tag and must be closed with `{% endcall %}` even when there is no caller body.
2. `self.` is **not** auto-prefixed inside macro arguments, `{% let %}` right-hand sides, or Rust expressions (only inside `{{ ... }}`). Prefer `{% let url = format!("/x/{}", self.id) %}` then pass `url.as_str()`.
3. When iterating over a `Vec` in a template and also calling `.len()` or indexing it afterward, iterate by reference (`{% for item in &items %}`) to avoid borrow-after-move errors.

### Built-in UI Primitives (`templates/_layouts/base.html`)
- **Spinners**: Automatic CSS-only spinners on `.htmx-request` (150ms grace window); use `ui::spinner_button` from `templates/_macros/buttons.html`.
- **Tooltips**: `data-tooltip="..."` (delegated from `document`; requires `<div id="tooltip" class="tooltip"></div>` in base layout).
- **Modals**: Trigger with `hx-get="..." hx-target="#modal"`. Partials must be content-only, start with an `<h2>`, and use `data-close-modal` on close buttons (or server `HX-Trigger: closeModal`).
- **Popover Menus**: Native `<details class="menu">` with `.menu-items` (handled by `public/scripts/menu.js`).

### Performance & MCP Rules
- Keep MCP tool schemas concise and wrap tool outputs in `compact_json(...)` (strips `null`, `""`, and `[]`) so agents burn minimal context tokens.
- Keep `dev.sh`'s Tailwind watcher on `--watch=always` so it does not exit when stdin closes.

### Community Plugins & Releases
- Community plugins submitted via MCP or web always check `Plugin::find_duplicate` first (slug, normalized name, and base container image repo) and reject duplicates with a clear reason.
- Unapproved plugins stay in the **Admin Approval Bucket** on `/plugins` and are hidden from public listings and blocked from `install_plugin` until approved.
- Releases support GitHub contributor credits (`release_notes.contributors_json`), 1-click drafting from GitHub (`src/infra/github_releases.rs`), and admin-only MCP publishing.

---

## 7. Verification & Git Workflow

Before finishing any change or pushing:

1. Rebuild Tailwind CSS if you touched `public/styles/tailwind.css` or templates:
   ```sh
   npm run css:build
   ```
2. Format, lint, and run the full test suite:
   ```sh
   export DATABASE_URL="postgres:///homebody"
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo test --workspace --locked
   ```
3. For UI changes, verify in a real browser against a running `./target/debug/homebody-server` (check both Dark/Hearth and Light/Daylight themes).
4. **Commit & PR hygiene**:
   - Always use **Conventional Commits** (`feat:`, `fix:`, `docs:`, `refactor:`, `chore:`, `test:`).
   - Prefer new commits over amending; never skip hooks (`--no-verify`) without explicit permission.
   - Stop and ask before destructive operations (force push, `reset --hard`, dropping tables, deleting branches, publishing crates).
   - Do not create ad-hoc planning/summary `.md` files in the repo unless requested.
