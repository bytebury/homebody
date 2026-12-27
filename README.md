# homebody

The official full-stack application template built on [Bytebury](https://bytebury.com) and powered by the [`bibby`](https://github.com/bytebury/bibby-rs) Rust SDK.

Written in Rust with **axum**, **sqlx**, **htmx**, **tailwindcss**, and **askama**. Out-of-the-box integration with Bytebury (Geo, Mailer, Uploader, Images, plus typed SDK clients for PDF, Cron, Forms, Webhooks, Monitors, and Vault), Stripe, OAuth, Postgres, Blogs, Announcements, User Management, Privacy and Terms of Service, and more.

# Quick Setup

1. **Create a repo from this template** and run `./init.sh` once to rename the crate and app defaults:

   ```sh
   ./init.sh my-app "My App"
   ```

2. **Set only the required environment variables** (in your shell, Railway, or Bytebury Vault):

   | Variable | Purpose |
   |---|---|
   | `BYTEBURY_API_TOKEN` | Your [Bytebury API key](https://bytebury.com/api-keys) (powers email sign-in, Geo, Uploader, Images, Webhooks, Vault, etc.) |
   | `ADMIN_EMAILS` | Comma-separated email address(es) that become admins on sign-in |
   | `DATABASE_URL` | PostgreSQL connection string (set automatically by Railway Postgres) |
   | `ENCRYPTION_KEY` | Secret key (at least 32 characters, e.g. `openssl rand -hex 32`) used to encrypt user PII in Postgres |

   - **`JWT_SECRET`** is optional — if unset, the app generates a 32-byte random secret on first boot and stores it in Postgres (`app_secrets`).
   - **Site URL / Origin** is inferred automatically from incoming request headers (`X-Forwarded-Proto` + `X-Forwarded-Host` / `Host`), `RAILWAY_PUBLIC_DOMAIN`, or `http://localhost:8080`.
   - **Bytebury Vault** is optional — if `BYTEBURY_VAULT_PROJECT` is set, secrets are pulled from Vault at startup; otherwise the app boots directly from your environment.

3. **Run locally** (or deploy to Railway):

   ```sh
   ./dev.sh
   ```

4. **Sign in as an admin** at `/sign-in` (using an address from `ADMIN_EMAILS`) and open **Account menu → Admin → App settings (`/admin/settings`)** to configure everything else live with no restart:
   - App name and optional Site URL override
   - SEO defaults (title, description, social image, Twitter/X handle, robots)
   - Web App / PWA manifest (name, short name, colors, display mode, service worker)
   - Stripe Pro price IDs (`Monthly Pro`, `Annual Pro`)
   - Additional allowed OAuth relay targets

   Saving settings emits a `homebody.settings.updated` event to Bytebury Webhooks.

### Optional secrets (environment variables only)

Only secret credentials belong in environment variables when you enable these features:

- **Google sign-in**: `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_CALLBACK_URL`
- **Stripe billing**: `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET` (price IDs are configured in `/admin/settings`)
- **Bytebury Vault**: `BYTEBURY_VAULT_PROJECT` (and optional `BYTEBURY_VAULT_ENV`)
- **Encryption key rotation**: `ENCRYPTION_KEY_PREVIOUS` (temporary, during key rotation — see below)

### Rotating `ENCRYPTION_KEY`

`ENCRYPTION_KEY` encrypts user PII at rest with post-quantum resistant AES-256-GCM and derives the HMAC-SHA256 blind-index key (`email_hash`, `last_known_ip_hash`, `image_url_hash`, `stripe_customer_id_hash`). Back it up outside Railway — if lost, encrypted PII cannot be recovered. To rotate it without downtime:

1. Generate a new key: `openssl rand -hex 32`.
2. Copy your current `ENCRYPTION_KEY` into `ENCRYPTION_KEY_PREVIOUS`, set `ENCRYPTION_KEY` to the new key, and deploy. On startup, `User::encrypt_unencrypted_rows` automatically decrypts rows still under the previous key, re-encrypts them under the new key, and refreshes every blind index (idempotent across restarts).
3. Once the deploy is healthy, remove `ENCRYPTION_KEY_PREVIOUS` and redeploy.

## Prerequisites

- [Rust](https://rustup.rs) (the version in `Cargo.toml`'s `rust-version`, or newer)
- [Node.js](https://nodejs.org) and npm, for Tailwind and Playwright
- [PostgreSQL](https://www.postgresql.org), reachable at `DATABASE_URL`
- A [Bytebury API key](https://bytebury.com/api-keys) (`BYTEBURY_API_TOKEN`)
- `sqlx-cli`, which `./dev.sh` uses to create and migrate the database:

  ```sh
  cargo install sqlx-cli --no-default-features --features postgres,rustls
  ```

`./dev.sh` runs the application in debug mode with file watching for Rust, HTML, and Tailwind CSS, and enables the repo's pre-commit hooks automatically. If you need to enable hooks manually, run:

```sh
git config core.hooksPath .githooks
```

The pre-commit hook runs `cargo fmt --all` and `cargo sqlx prepare`. If either command changes files, the commit stops so you can review and stage the generated changes before committing again.

## Rename after cloning

Run `./init.sh <app-slug> ["Display Name"]` once right after creating your repository from this template. It renames the crate, local database, Docker binary, CI cache keys, and default app name across the repo, then deletes itself. Afterward:

- [ ] Run `npm install` so `package-lock.json` matches `package.json` (otherwise `npm ci` in Docker builds fails).
- [ ] Update `templates/privacy.html` and `templates/terms.html` — every `[BRACKETED]` placeholder (contact email, effective date, jurisdiction, providers, and so on). Remove the "replace before launch" banner once a lawyer has reviewed them.

## Design Decisions
This framework follows Clean Architecture relatively close. We do not use repositories, as all of our data gathering happens directly on the model itself. This allows for more ergonomic code as seen below.

```rs
pub async fn execute(&self, request: &CreateUser) -> Result<User> {
  match User::find_by_email(self.db.as_ref(), &request.email).await {
      Ok(user) => Ok(user),
      Err(_) => User::create(self.db.as_ref(), &request).await,
  }
}
```

Therefore, we use `use_cases` to derive business logic.

## Common Utilities

### SEO and Web App Metadata
Bibby renders SEO, social sharing, and installable web-app metadata from `SharedContext` in `templates/_layouts/base.html`. All defaults (app name, site URL, SEO title/description/image/Twitter handle/robots, PWA manifest name/colors/display mode, and service worker toggle) are managed live in **Admin → App settings (`/admin/settings`)** and take effect immediately without restarting. When Site URL is left blank, canonical URLs, Open Graph URLs, `robots.txt`, and `sitemap.xml` infer the origin automatically from the request.

Root metadata endpoints are built in:

- `/robots.txt`
- `/sitemap.xml`
- `/site.webmanifest`
- `/service-worker.js`

For page-specific metadata, set it in the handler when constructing `SharedContext`:

```rs
use crate::infra::seo::PageMeta;

shared: SharedContext::new(&state)
    .with_user(user)
    .with_canonical_path("/pricing")
    .with_meta(
        PageMeta::new()
            .title("Pricing")
            .description("Choose the plan that fits your team."),
    )
```

For pages that should not be indexed, such as admin screens, auth interstitials, and account billing pages, use:

```rs
shared: SharedContext::new(&state)
    .with_user(Some(user))
    .with_canonical_path("/users")
    .with_meta(PageMeta::new().title("Manage Users").robots("noindex,nofollow"))
```

Blog posts use `PageMeta::article(&blog)`, which sets article structured data, title, excerpt description, image, published date, updated date, and the canonical slug URL. If you add new public content types, add a model method for sitemap data and include those URLs in `sitemap_xml` in `src/infra/api/core.rs`.

### Pagination
You can use the Paginate trait to implement pagination on models.

`table_name` can be a view: `User` paginates over `user_details`, which joins in the user's country, region, and city.

```rs
impl Paginate for User {
    fn table_name() -> &'static str {
        "user_details"
    }
}
```

**Sample Usage**
```rs
User::paginate(&db, &paging).await?; // newest first
User::paginate_where(&db, "WHERE role = $1 ORDER BY last_seen_at DESC", vec!["admin"], &paging).await?;
```

Bindings are positional and passed as `&str`. Only put fixed SQL fragments in the clause, never request data. `page` and `page_size` come from the query string and are clamped (at most 100 rows).

In the template, `{% call pagination::pager(self.users, "/users?") %}{% endcall %}` (from `templates/_macros/pagination.html`) renders the Previous / Next links. Pass a third argument, the element to swap, to page over HTMX instead.

### Macros

Bibby keeps repetition down with a few small macros:

- `redirect!(url, &headers)` and `refresh!(&headers)`: redirect or reload correctly for both plain and HTMX requests (below).
- `static_page!(about, "about.html", "/about", PageMeta::new().title("About"))`: the whole handler for a page that only needs the layout. Route it with `.route("/about", get(about))`.
- `select_user!("WHERE id = $1", id)`: a compile-time-checked `User` query; the column list lives once in `src/domain/user.rs`.
- Template macros: `ui::spinner_button` (`templates/_macros/buttons.html`) and `pagination::pager` (`templates/_macros/pagination.html`).

### Redirects

It is strongly encouraged to use the provided `redirect!` macro when dealing with redirects. Standard browser requests receive a typical 303 Redirect.
HTMX requests receive a 200 OK with the `HX-Redirect` header, preventing HTMX from swapping the redirect target into the current element and forcing a full-page navigation instead.

**Sample Usage**
```rs
async fn sample(headers: HeaderMap) -> impl IntoResponse {
    redirect!("/", &headers)
}
```

## Web Utilities

These are the small, framework-agnostic UI helpers that ship with bibby. They are all driven by plain CSS + a tiny script and are wired into the base layout (`templates/_layouts/base.html`), so you don't have to import anything per-page — just use the markup conventions below.

### Spinners
Every HTMX-driven button gets an in-flight loading spinner for free. There is no JS to call and no class to add: the CSS in `public/styles/tailwind.css` targets the `htmx-request` class that HTMX itself toggles while a request is in flight, transparentizes the label, and paints a CSS-only spinner via `::after`.

A 150ms grace window means quick requests never flash a spinner — only requests that take longer than 150ms render one. The spinner color is per-variant (`--spinner-color`), so contrast holds on every button class.

**Sample Usage**
```html
<!-- Plain HTMX button — spinner is automatic -->
<button hx-post="/users/123/promote" hx-swap="none" class="btn-primary">
  Promote
</button>

<!-- Form submit — `htmx-request` lands on the <form>, the submit button gets the spinner -->
<form hx-post="/users" hx-swap="none">
  <button type="submit" class="btn-primary">Create</button>
</form>
```

For the common HTMX button case, prefer the `spinner_button` macro in `templates/_macros/buttons.html`, which bundles the standard HTMX attribute set:

```html
{% import "_macros/buttons.html" as ui %}

{% call ui::spinner_button("post", "/users/123/promote", "Promote") %}{% endcall %}
{% call ui::spinner_button("delete", url, "Delete user", "btn-danger", confirm_text) %}{% endcall %}
```

### Tooltips
Add `data-tooltip="..."` to any element and `public/scripts/tooltip.js` will position a tooltip below it on hover. For a word or name that explains itself in a tooltip, add `class="tooltip-term"` for a dotted underline. Listeners are delegated from `document`, so it works on swapped-in content too. Keyboard focus shows it as well, Escape hides it, and screen readers read it as the element's description.

The base layout already renders the required `<div id="tooltip" class="tooltip"></div>` element — don't remove it. On mobile (`max-width: 748px`) you can opt-out with `data-tooltip-no-mobile`, which is useful for tap targets where a hover tooltip just gets in the way.

**Sample Usage**
```html
<!-- Basic tooltip -->
<img
  src="/assets/images/flags/us.svg"
  data-tooltip="United States"
  class="h-4 w-5"
/>

<!-- Suppress on mobile -->
<button data-tooltip="Delete this user" data-tooltip-no-mobile class="btn-ghost">
  &times;
</button>
```

Templates already do this for the flag overlay on user avatars (see `templates/users/users.html` and `templates/users/user.html`).

### Modals
Modals are HTMX-driven: any button that targets `#modal` loads a partial into the modal slot, and `public/scripts/modal.js` opens it as an accessible dialog: it is named after the partial's first heading, focus moves to its first field, Tab stays inside it while the page behind is `inert`, and focus returns to the button that opened it. Closing is handled by `closeModal()` (the underlay click, an `&times;` button, the `Escape` key, or a server-emitted `closeModal` event all work).

The base layout already renders the required wrapper:

```html
<div id="modal_wrapper" class="modal wrapper" style="display: none">
  <div class="underlay" onclick="closeModal()"></div>
  <div id="modal" class="content" role="dialog" aria-modal="true" tabindex="-1"></div>
</div>
```

Modal partials should be **content-only** — just the inner card markup, no wrapper. Start with an `<h2>` (it names the dialog) and give the close button `aria-label="Close"`.

**Sample Usage**
```html
<!-- Trigger: any button that swaps a partial into #modal -->
<button hx-get="/users/123/edit" hx-target="#modal" class="btn-link">
  Edit
</button>

<!-- Partial returned by /users/123/edit (content-only) -->
<div class="card-header">
  <h2 class="card-title">Edit user</h2>
  <button type="button" class="btn-ghost" onclick="closeModal()" aria-label="Close">&times;</button>
</div>
<form hx-patch="/users/123" hx-swap="none" class="card-body">
  <!-- ...fields... -->
</form>
```

To close the modal from the server after a successful action, emit the `closeModal` event via `HX-Trigger`:

```rs
([("HX-Trigger", "closeModal")], "").into_response()
```

### Popover Menus
Popover menus use the native `<details>` element with the `menu` class — no extra state to manage. `public/scripts/menu.js` adds two behaviors on top: clicking outside the open menu closes it, clicking an item inside `.menu-items` closes it, and `Escape` closes all open menus. Because it's just a `<details>`, keyboard activation and screen reader semantics come for free.

**Sample Usage**
```html
<details class="menu relative">
  <summary class="btn-ghost cursor-pointer list-none">
    Actions
  </summary>
  <div class="menu-items absolute right-0 mt-1 w-44 rounded-md border border-gray-200 bg-white shadow-lg">
    <button hx-get="/users/123/edit" hx-target="#modal" class="block w-full px-3 py-2 text-left text-sm hover:bg-gray-50">
      Edit
    </button>
    <button hx-delete="/users/123" hx-confirm="Delete this user?" class="block w-full px-3 py-2 text-left text-sm text-red-600 hover:bg-gray-50">
      Delete
    </button>
  </div>
</details>
```

Note: the tooltip script automatically suppresses hover tooltips on `details.menu > summary` so a tooltip doesn't pop while the menu is opening.

## Feature Toggles
Admins switch features on for everyone at `/admin/feature-toggles`. A toggle is on or off and can carry a value. Flipping a switch saves it straight away (along with anything typed in its box); toggles with a value also have a Save button for changing the value alone. A value can be left empty, even while the toggle is on, and filled in later; until then the feature does nothing. The first one is **Google Analytics**, off by default: turn it on with your Google tag ID (`G-XXXXXXXXXX`) and gtag loads on every page, and the privacy policy mentions its cookies.

**Reviewer sign-in** is for an outside reviewer (Google's OAuth verification, an app store) who can't read the inbox a sign-in code goes to. Type their address into the toggle (several, comma-separated) and switch it on: entering a listed address on `/sign-in` then signs straight in with no code. The account is created on first use as a Free user called "App Reviewer". Treat each address as a shared password, since anyone who knows it can use that account: use one nobody could guess (an address from `ADMIN_EMAILS` is refused), and switch the toggle off when the review is finished.

Features are declared in code (`Feature` in `src/domain/feature_toggle.rs`) and stored in the `feature_toggles` table. Each page reads them with the announcement banner (`shared.site.toggles`), so a change shows everywhere as soon as it is saved.

## OAuth Providers
Google OAuth is supported out of the box, alongside email sign-up and sign-in with emailed one-time codes. `src/infra/auth/google.rs` is three functions: `is_configured`, `auth_url` and `exchange_code`. The routes are written out in `src/infra/api/auth.rs`: `/auth/google` starts the flow and `/auth/google/callback` finishes it.

To add another provider:

1. Add `src/infra/auth/<provider>.rs` with the same three functions, reading its client id, secret, and callback URL from the environment.
2. Add a start route and a callback route for it in `src/infra/api/auth.rs`, following the Google handlers (they set and check the `oauth_nonce` cookie and the signed `OAuthState`).
3. If accounts should record which provider created them, add a variant to `AuthProvider` in `src/domain/user.rs` and widen the `users.auth_provider` check constraint in a new migration.
4. Add a button for it next to `templates/_partials/google_button.html`.

## Bytebury API (opt-out)
bibby uses the [Bytebury API](https://bytebury.com/docs) out of the box. One key, `BYTEBURY_API_KEY` (create it at bytebury.com/api-keys), covers every product it uses. Without it, email isn't sent, sign-in locations show as "Unknown" and image uploads are hidden. You can delete any you feel are not important to your needs.

| Product | Used for |
| --- | --- |
| Geo | The country, region and city a user signs in from, and a map of it on the admin user page (maps need a paid Bytebury plan). |
| Mailer | Sign-in codes and plan emails, sent from the email account you connect on bytebury.com. |
| Uploader | Stores uploaded images, privately. |
| Images | Checks, resizes and converts uploaded images. |

## Image Uploads

Blog cover images, and images inside a post ("Insert image" in the editor), are checked by Bytebury Images from their bytes, re-encoded without metadata such as GPS location, shrunk to at most 1600px wide, and stored privately in Bytebury Uploader. Photos are kept as JPEG and images with transparency as WebP. Without `BYTEBURY_API_KEY` the upload field is hidden and covers can still be linked by URL.

Pages download the smallest file that is still sharp: covers carry a `srcset` of widths for the browser to pick from, and an image in a post's body is served at 800px on screens up to 640px wide. When inserting an image, the editor's optional Size dropdown lists every size the app serves (16px to 1600px); the post shows the image at that width and downloads only that size, or one at least twice as wide on sharp screens. Admins can browse every image uploaded to the app, newest first, at `/admin/uploads`: `Images` (`src/infra/images.rs`) records each upload in an `uploads` table and removes the row when the image is deleted, so new features that upload through it show up there too. Each image there has a trash-can button to delete it: the image is taken off whatever shows it first (a post loses it as its cover or from its text, an account goes back to an animal avatar), so nothing is left with a broken image.

With the **Profile photo uploads** feature toggle on, people who sign in with an emailed code can upload their own profile photo in Settings. Google accounts always show their Google photo and never see the option.

The files stay private: `/blogs/images/{id}` serves each image through the app, with a year-long immutable cache. It is the stored file, or resized by Bytebury Images with `?w=` and `?h=` (give both to crop to exactly that box, e.g. `?w=24&h=24`). Sizes come from a fixed list (`SIZES` in `src/infra/images.rs`): each resize is a paid request on your key, so an open-ended size would let anyone run up the bill. An image is deleted from Bytebury when nothing uses it any more: the post is deleted, its cover is replaced or removed, or an image is taken out of the text. The daily jobs delete images uploaded into drafts that were never saved.

## Listening to Stripe Webhooks
```sh
stripe listen --forward-to localhost:8080/stripe
```

# Tests
- **Unit tests** (`cargo test`) cover the rules, parsing and validation, next to the code.
- **Database tests** (`#[sqlx::test]`, also run by `cargo test`) cover queries and use-cases against a real Postgres. Each test gets its own fresh database, so they run in parallel. They need `DATABASE_URL`, which `./dev.sh` writes to `.env`.
- **End-to-end tests** (Playwright, `./e2e.sh`) cover what needs a browser: flows across pages, routes, keyboard behaviour, layout, and an accessibility scan.

Prefer the first two; they run in seconds. GitHub Actions runs all three on every pull request.
