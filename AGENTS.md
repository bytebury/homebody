# AGENTS.md

Guidance for AI coding agents (Claude, Cursor, Copilot, etc.) working in this repo. Read this end-to-end before making
changes. The conventions here are load-bearing — violating them produces builds that compile but break at runtime, or
PRs that get rejected.

## Project overview

`homebody` is the Bytebury full-stack application template, written in Rust and built on [Bytebury](https://bytebury.com) using the official [`bibby`](https://github.com/bytebury/bibby-rs) Rust SDK. Stack:

- **bytebury (`bibby` SDK)** — core platform services (Geo, Mailer, Uploader, Images, PDF, Cron, Forms, Webhooks, Monitors, Vault) via one `BYTEBURY_API_TOKEN`
- **axum 0.8** — HTTP framework
- **sqlx 0.9** with PostgreSQL — database (note: `0.9`, not `0.8` — see [shima IDs on models](#shima-ids-on-models))
- **askama 0.16** + `askama_web` — server-rendered templates
- **htmx** — interactivity without an SPA
- **tailwindcss v4** — styling
- **Playwright** — e2e tests (`./e2e.sh`)

Out-of-the-box integrations: Bytebury (`BYTEBURY_API_TOKEN`), Stripe, OAuth (Google by default), Postgres, Geolocation, Email, Image uploads, Blogs, Announcements, User Management, Privacy/ToS pages.

Run `./init.sh <app-slug> ["Display Name"]` once when creating a new app from the template, then `./dev.sh` (debug build, file-watch for Rust + HTML + CSS).

## Architecture: Clean Architecture, no repositories

The project follows Clean Architecture, but **data access lives on the model itself** rather than in a repository layer.
Business logic lives in `use_cases`. Concretely:

```
src/
├── domain/          # Models + value objects. Models own their own SQL.
│   ├── user.rs      # impl User { pub async fn create(...), find_by_email(...), ... }
│   └── value_objects/
├── use_cases/       # Business logic. One struct per use case, with .execute(request).
│   └── user/register_user_use_case.rs
├── infra/           # HTTP handlers, auth, db, payments, pagination, etc.
│   ├── api/         # axum handlers + extractors
│   ├── auth/
│   └── db.rs
├── error.rs
├── prelude.rs       # Re-exports for every module
└── main.rs
```

Idiomatic example (from the README):

```rust
pub async fn execute(&self, request: &CreateUser) -> Result<User> {
    match User::find_by_email(self.db.as_ref(), &request.email).await {
        Ok(user) => Ok(user),
        Err(_) => User::create(self.db.as_ref(), &request).await,
    }
}
```

**Do not introduce a repository layer.** If you find yourself wanting one, the right answer is a new async method on the
model.

### Use case shape

Each use case is its own struct (`FooUseCase`), constructed with whatever infra it needs (typically `SharedDatabase`),
and exposes a single `pub async fn execute(&self, request: &Request) -> Result<T>`. Group related use cases under a
parent struct (e.g. `UserUseCases { register, search }`) so they can be wired through `SharedState`.

## Idiomatic Rust

- Prefer `?` over `match` for error propagation. Use `match` only when both arms do meaningful work (the README example
  is one of those — both arms return `Ok`).
- Return `Result<T>` (the alias in `error.rs`), not `Result<T, Box<dyn Error>>` or ad-hoc error enums per module.
- `use crate::prelude::*;` at the top of every file in `src/`. The prelude re-exports `SharedState`, `error::*`,
  `PrimaryKey`, askama traits, chrono types, serde derives, `sqlx::prelude::*`, and `Display`/`Formatter`. Don't
  re-import these individually.
- Don't `clone()` to dodge a borrow checker error without thinking. Look at lifetimes first.
- Don't add `#[allow(...)]` to silence warnings — fix the warning.
- Don't add error handling, retries, or fallbacks for cases that can't happen. Trust framework guarantees and internal
  invariants. Validate only at system boundaries (HTTP input, external APIs).
- Don't write comments that restate what the code already says. Comments are for *why* — hidden constraints, subtle
  invariants, workarounds for specific bugs. If removing the comment wouldn't confuse a future reader, don't write it.
- Doc comments (`///`) on `pub` items are welcome when the function's purpose isn't obvious from the signature (see
  `RegisterUserUseCase::execute` for an example).

## Newtype / value object pattern

Use the newtype pattern for any primitive that carries domain meaning. Live examples in `src/domain/value_objects/`:

- `Severity` — enum stored as lowercase TEXT, with `sqlx::Type`, serde, and `Display`.
- `Markdown` — wraps a markdown string with a sanitization/render boundary.

When introducing a new value object:

1. Put it in `src/domain/value_objects/` and add it to `mod.rs`.
2. Derive what the surrounding code needs: `Debug, Clone, Deserialize, Serialize`, and `sqlx::Type` if it's persisted.
3. Implement `Display` (and `From` / `TryFrom` where conversion is meaningful).
4. For enums persisted as TEXT, use `#[sqlx(rename_all = "lowercase", type_name = "TEXT")]` and a matching
   `#[serde(rename_all = "lowercase")]`.
5. Prefer parse-don't-validate: if `Email` is a value object, the constructor returns `Result<Email>` and downstream
   code never has to re-check.

A raw `String` in a struct field is a code smell when the string has invariants (an email, a slug, a Stripe id). Wrap
it.

## Critical, non-obvious conventions

These are the things that compile fine but break at runtime, or get caught in code review every time.

### Never read environment variables directly unless explicitly asked

That covers a deployed service's variables (Railway's `list-variables`, `railway variables`, a dashboard) and local
`.env` files: listing them prints every secret in plain text (Stripe keys, OAuth secrets, `JWT_SECRET`, database
passwords), and anything read ends up in the session. Don't pull credentials from them to connect to a database either.
If you need to know a value or whether one is set, ask.

### Never log or emit PII

Never log or emit personally identifiable information (email addresses, names, IP addresses, etc.) in `tracing` logs or
outgoing webhook events (`src/infra/webhooks.rs`). Always reference records by ID (`user_id`, `blog_id`, `updated_by_id`,
etc.) instead. Admins can look up any user by ID on `/users` (plain number, `#42`, `id:42`, or `user_id=42`).

### Redirects always go through `redirect!`

Every handler redirect must use the `redirect!(url, &headers)` macro from `src/infra/api/mod.rs`. **Never** call
`axum::response::Redirect::to(...)` directly.

```rust
async fn sample(headers: HeaderMap) -> impl IntoResponse {
    redirect!("/", &headers)
}
```

**Why:** the macro inspects `HX-Request` and returns an `HX-Redirect` response for HTMX callers (falling back to a 303).
`Redirect::to` causes HTMX to swap the redirect target into the triggering element instead of doing a full-page nav.

**Implication:** every handler that *may* redirect must accept a `HeaderMap` parameter — including pure GET pages that
gate on auth/role and bounce to `/` or `/upgrade`. There is no "this redirect can't be HTMX" exception.

### Static files go through `shared.asset(...)`

Link anything under `public/` with `{{ shared.asset("/assets/scripts/foo.js") }}`, not a literal `/assets/...` path. The
helper appends `?v=<hash of the file's contents>`, so a deploy busts the cache for exactly the files that changed, and
release builds serve that URL with `Cache-Control: immutable`. A bare path only gets `max-age=3600`. A unit test in
`src/infra/assets.rs` fails on any template that links a `.js` or `.css` file without the helper. Don't hand-write
`?v=` query strings.

### Timestamps render through `<time data-utc>`

Every displayed timestamp in an askama template must render as:

```html

<time data-utc="{{ x.created_at }}"></time>
```

(empty body — `public/scripts/timezones.js` fills `textContent` on load and after `htmx:afterSwap`.) Never print a
`DateTime<Utc>` directly into visible page content.

Exceptions:

- Hidden form inputs (`<input type="hidden" name="last_seen_at" value="{{ ... }}">`) — stay raw so they round-trip to
  the server.
- Public/SEO blog pages may use `<time datetime="{{ x.to_rfc3339() }}">{{ x.display_date() }}</time>` for
  server-rendered text.

### Tooltip container must be present

If a layout loads `public/scripts/tooltip.js`, it must render `<div id="tooltip" class="tooltip"></div>` once near the
end of `<body>`, and ship matching `.tooltip` / `.tooltip.show` CSS. The script depends on the implicit DOM global
`tooltip`; without that element, the first hover throws `ReferenceError: tooltip is not defined`.

Don't rename the id. `templates/_layouts/base.html` already does this — keep it.

### Always check for IDOR vulnerabilities

Every handler or use case that reads, modifies, or deletes a resource identified by request input (path parameter, query string, form field, JSON body, or header) **MUST** verify that the authenticated caller is authorized to access that specific resource — authentication (`CurrentUser` / `Admin`) alone is never enough.

- Always load the target entity (or scope the SQL query directly to `user.id` from the session, never from a client-supplied `user_id`) and enforce access through the `Access<T>` trait (`user.ensure_can_read(&entity)?` for reads, `user.ensure_can_write(&entity)?` for mutations), including inside `Admin` handlers.
- Never trust client-supplied ownership fields (`user_id`, `account_id`, `customer_id`, `image_id`, etc.) without verifying ownership/authorization on the server.
- For nested or related resources (e.g., notes, flags, uploads, images, billing portals), verify authorization against the owning parent entity as well as the child resource.
- When reviewing or adding routes, explicitly check every endpoint for horizontal privilege escalation (user A accessing user B's resource by ID) and vertical privilege escalation (non-admin accessing admin resources).

### Strict CSP and CSRF

- Every response carries a strict `Content-Security-Policy` (`src/infra/security.rs`) with `script-src 'self'` and
  `style-src 'self'` — no `'unsafe-inline'` and no `'unsafe-eval'`. Never add inline `<script>`, inline `<style>`,
  `style="..."`, inline `on*=` event handlers, `javascript:` URLs, `hx-on` attributes, or `hx-trigger` filter
  expressions (`[...]`) to templates. A unit test in `src/infra/security.rs` fails on any template that introduces them.
- Every state-changing request (`POST`, `PUT`, `PATCH`, `DELETE`) is protected by two layers in `src/infra/csrf.rs`:
  Fetch Metadata (`Sec-Fetch-Site`) + strict `Origin`/`Referer` matching (fail closed), and a double-submit
  `HttpOnly` `csrf_token` cookie matched against `X-CSRF-Token`. `public/scripts/csrf.js` attaches `X-CSRF-Token`
  automatically to all HTMX requests; custom `fetch()` mutations must include `X-CSRF-Token: csrfToken()`.

### Modal wrapper structure is fixed

Any layout that loads `modal.js` must render this triplet near the end of `<body>`:

```html
<div id="modal_wrapper" class="modal wrapper" hidden>
    <div class="underlay" data-close-modal></div>
    <div id="modal" class="content"></div>
</div>
```

Plus matching CSS for `.modal.wrapper`, `.modal.wrapper[hidden]`, `.modal.wrapper > .content`,
`.modal.wrapper > .underlay`, `.modal.wrapper.closing`, and `fadeIn` / `fadeOut` / `zoomOut` keyframes.

Modal partials returned to HTMX must be **content-only** (just the inner card) — no outer fixed/overlay div. Use
`data-close-modal` on close buttons (not `onclick` or custom DOM removal). To close from the server after a successful action,
emit:

```rust
([("HX-Trigger", "closeModal")], "").into_response()
```

### Askama macro quirks (0.16)

1. **`{% call %}` is a BLOCK tag.** It must always be paired with `{% endcall %}`, even for macros with no caller body:
   ```
   {% call ui::spinner_button("delete", "/x", "Go") %}{% endcall %}
   ```
   Omitting `{% endcall %}` makes askama swallow the rest of the template into the call body and produces confusing
   errors like `node 'when' was not expected in the current context: 'call' block`.

2. **`self.` is NOT auto-applied inside macro args, `{% let %}` RHS, or any other Rust expression** — only inside
   `{{ ... }}` interpolation:
   ```
   {{ user.id }}                                       ✓ resolves to self.user.id
   {% call ui::btn(format!("/u/{}", user.id)) %}       ✗ "cannot find value `user`"
   {% call ui::btn(format!("/u/{}", self.user.id)) %}  ✓
   {% let path = format!("/u/{}", self.user.id) %}     ✓
   ```
   For dynamic URLs / confirm prompts, build them with `{% let path = format!(..., self.field) %}` first, then pass
   `path.as_str()` to the macro. The call site reads better too.

If you see `cannot find value 'x'` originating from a `Template` derive after editing a template, the fix is almost
always to prefix with `self.` inside whatever expression you just wrote.

### shima IDs on models

shima 0.8+ implements `sqlx::Type` for sqlx 0.9, so shima IDs go directly on models
(`User::stripe_customer_id: Option<CustomerId>`). In `query_as!`, give the column a type override:
`stripe_customer_id as "stripe_customer_id: CustomerId"`. Don't drop shima below 0.8 — 0.7 and earlier target sqlx 0.8
and put two `sqlx_core` versions in the dep tree.

### dev.sh tailwind watch flag

The tailwind watcher in `dev.sh` must use `--watch=always`, not plain `--watch`. Tailwind v4's default `--watch` exits
when stdin closes, and IDE run consoles (RustRover) close the script's stdin — so the watcher does the initial build,
dies silently, and `styles.css` goes stale.

Keep `cargo-watch` in the foreground in `dev.sh` (don't background it with `wait -n` — it terminates immediately without
a TTY).

## Web utilities cheat sheet

All wired into `templates/_layouts/base.html` — just use the markup conventions, no per-page imports.

### Spinners

Every HTMX-driven button gets a CSS-only loading spinner via `htmx-request` (toggled by HTMX itself). 150ms grace
window. Spinner color is per-variant via `--spinner-color`.

For the common case, prefer the `spinner_button` macro:

```html
{% import "_macros/buttons.html" as ui %}
{% call ui::spinner_button("post", "/users/123/promote", "Promote") %}{% endcall %}
{% call ui::spinner_button("delete", url, "Delete user", "btn-danger", confirm_text) %}{% endcall %}
```

### Tooltips

`data-tooltip="..."` on any element. A word that explains itself in a tooltip also gets `class="tooltip-term"`
(dotted underline; it's text, so not focusable). Opt out on mobile with `data-tooltip-no-mobile`. Delegated from `document`,
so swapped-in content works without rebinding.

### Modals

HTMX-driven. Trigger: `hx-get="..." hx-target="#modal"`. Close: `closeModal()` from a button, underlay click, `Escape`,
or server-emitted `HX-Trigger: closeModal`. `modal.js` makes it a dialog: named by the partial's first heading, focus on
its first field, Tab wrapped inside, page behind `inert`, focus back to the opener on close. Partials start with an `<h2>`
and the `&times;` button carries `aria-label="Close"`.

### Popover menus

Use native `<details class="menu">`. `menu.js` handles outside-click, item-click-closes, and `Escape` (which returns focus
to the `<summary>`). Keyboard + a11y come from `<details>`; give an icon-only `<summary>` an `aria-label`.

## Pagination

Implement the `Paginate` trait on a model and call its methods:

```rust
impl Paginate for User {
    fn table_name() -> &'static str { "user_details" } // a view is fine
}

User::paginate(&db, &paging).await?; // newest first
User::paginate_where(&db, "WHERE role = $1 ORDER BY last_seen_at DESC", vec!["admin"], &paging).await?;
```

Render the links with `{% call pagination::pager(self.items, "/items?") %}{% endcall %}`.

## OAuth

Google is wired by default: `src/infra/auth/google.rs` is three functions (`is_configured`, `auth_url`,
`exchange_code`), and `/auth/google` and `/auth/google/callback` are hard-coded routes in `src/infra/api/auth.rs`. To add
a provider, write the same three functions in `src/infra/auth/<provider>.rs`, then its start and callback handlers and
routes by hand, mirroring the
Google ones (`oauth_nonce` cookie + signed `OAuthState`). If accounts should record the provider, add an `AuthProvider`
variant and widen the `users.auth_provider` check constraint in a migration.

## Email sign-up and sign-in (one-time codes)

Besides Google, `/sign-up` creates an account from a first name, last name, and any email
(`users.auth_provider = 'email'`, random farm-animal avatar from `domain/avatar.rs`), and `/sign-in` signs anyone in
with a 6-digit code emailed through Bytebury Mailer (`BYTEBURY_API_KEY`; mail goes out from the account connected on bytebury.com).

- Codes live in `one_time_passcodes`, stored only as an HMAC keyed with `JWT_SECRET` and bound to the address. They
  expire after 10 minutes, allow 5 attempts, and sends are throttled per address (see `domain/one_time_passcode.rs`).
- Email sign-ups start `verified = false`; entering the first code verifies them. **Unverified (or locked) users never
  get a session** — `session_user` treats them as signed out. A verified Google sign-in converts an email account to
  `'google'`, taking Google's name and photo.
- The send and sign-up steps answer identically whether or not an address has an account. Keep it that way.
- e2e specs can't read the inbox: the test-auth shim (`infra/api/auth_test.rs`, mounted only when
  `ENABLE_TEST_AUTH=true` and guarded by `TEST_AUTH_TOKEN`) exposes `POST /auth/test/sign-in-code`, wrapped by
  `issueSignInCode` in `e2e/fixtures.ts`.

## Stripe

```sh
stripe listen --forward-to localhost:8080/stripe
```

`STRIPE_WEBHOOK_SECRET` lives in `.env`.

## Bytebury Core Framework (`bibby` SDK)

`homebody` uses [Bytebury](https://bytebury.com/docs) as its core platform through the official [`bibby`](https://github.com/bytebury/bibby-rs) Rust SDK (`src/infra/bytebury.rs`, exposed on `AppState` as `state.bytebury: bibby::Bibby`) and one token, `BYTEBURY_API_TOKEN` (from `https://bytebury.com/api-keys`).

There is no local `.env` file: `bytebury::load_vault_env()` runs at startup (before Tokio spawns worker threads) and pulls secrets from Bytebury Vault (`BYTEBURY_VAULT_PROJECT`, defaulting to `homebody`), using `development` on localhost/debug builds and `production` otherwise (`BYTEBURY_VAULT_ENV` overrides).

| Product  | SDK Client                   | Used for                                                                               |
|----------|------------------------------|----------------------------------------------------------------------------------------|
| Vault    | `state.bytebury.vault()`     | Application configuration loaded at startup (`infra/bytebury.rs`, no local `.env`).    |
| Geo      | `state.bytebury.geo()`       | Country / region / city of a sign-in, and the user page's map (`infra/geolocation.rs`). |
| Mailer   | `state.bytebury.mailer()`    | Sign-in codes and plan emails (`infra/email.rs`, using `bibby::email!`).                |
| Uploader | `state.bytebury.uploader()`  | Stores uploaded images privately (`infra/images.rs`).                                   |
| Images   | `state.bytebury.images()`    | Checks, strips, shrinks, and resizes uploaded images (`infra/images.rs`).               |
| More     | `pdf()`, `cron()`, `forms()`, `webhooks()`, `monitors()` | Ready to use anywhere on `state.bytebury`. |

## Image uploads

Blog cover images, and images in a post's body (the editor's "Insert image"), go through the `bibby` SDK to
Bytebury: Images reads every upload from its bytes (so an SVG or HTML file is never stored), re-encodes it without its
metadata and shrinks it to 1600px wide, and Uploader stores it privately, named by its integer file id. Photos are kept
as JPEG, images with transparency as WebP.
`/blogs/images/{id}` serves the image through the app with a year-long immutable cache, so the files stay private: the
stored file, or `?w=` / `?h=` from the fixed list `images::SIZES` (both crop to fill that box), resized by Images on
each request (a paid request, so only listed sizes, and never for a size the stored file already is; its format and
size are read from `uploads`). Covers carry a width `srcset` (`Blog::cover_srcset`); body images get a `<picture>` with a
narrow-screen `<source>` from `src/infra/markdown.rs`, or, when a size was picked in the editor's dropdown (`?w=`, any
of `images::SIZES`), a fixed width with a `2x` `srcset` from `images::double_size`. `Images` records each uploaded image's format and dimensions in `uploads` and removes the row on delete, so always upload and delete through it.
The "Profile photo uploads" feature toggle lets email accounts (never Google ones) upload their own photo in Settings; it
is stored the same way and served from `/avatars/{id}`. `blog_images` tracks which post uses each body image.
An image is deleted when nothing uses it any more: the post is deleted, its cover is replaced or removed, or the image
is taken out of the text (`src/use_cases/blog/`); the daily tick deletes uploads from drafts that were never saved.
Tests run against `test_support::FakeBytebury`, one in-memory Uploader + Images shared by the whole run, so each test
uploads bytes of its own and reads back only its requests.

## Tests

End-to-end tests are Playwright, run via `./e2e.sh`. GitHub Actions runs unit + e2e on every PR. Mission-critical
features should have e2e coverage.

## Workflow expectations for agents

- Edit existing files; don't create new ones unless the task requires it.
- Don't write `*.md` documentation files (including planning docs, decision logs, summaries) unless the user asks for
  them.
- Don't introduce abstractions, helpers, or feature flags for hypothetical future requirements. Three similar lines
  beats a premature abstraction.
- Don't add backwards-compat shims (renamed `_var`, re-exports, `// removed: ...` comments) — if it's unused, delete it.
- For UI/frontend changes, run `./dev.sh` and exercise the feature in a browser before claiming it works.
  Type-checking ≠ feature-correctness.
- For risky/destructive actions (force push, `reset --hard`, dropping tables, deleting branches), stop and confirm with
  the user.
- Prefer creating a new commit over amending. Never skip hooks (`--no-verify`) without explicit permission.
- ALWAYS run cargo fmt when you are done making changes.
- Whenever you make a commit or open a PR, the title must always be using conventional-commit format.