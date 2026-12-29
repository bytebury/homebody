# Building Community Plugins

Homebody plugins are defined by a single declarative TOML manifest (`homebody-plugin.toml`). A plugin can package a runnable Docker/OCI container (like Meilisearch, NATS, PocketBase, or Plausible), attach lifecycle hooks (`webhook` or `wasm`), or combine both.

## Quick Example: Meilisearch Plugin

Here is a complete, ready-to-register community plugin manifest:

```toml
[plugin]
slug = "meilisearch"
name = "Meilisearch"
version = "1.12.0"
author = "yourname"
description = "Fast, typo-tolerant search engine with automatic master key generation."
category = "database"
icon = "search"
repository = "https://github.com/yourname/homebody-meilisearch"

[runtime]
image = "getmeili/meilisearch:v1.12"
internal_port = 7700
volumes = ["/meili_data"]
healthcheck = "wget -qO- http://127.0.0.1:7700/health || exit 1"

[runtime.default_env]
MEILI_ENV = "{{MEILI_ENV}}"
MEILI_MASTER_KEY = "{{MASTER_KEY}}"

[[config]]
key = "MEILI_ENV"
label = "Environment Mode"
field_type = "select"
default = "production"
options = ["production", "development"]
description = "Production requires MEILI_MASTER_KEY on every request."

[[config]]
key = "MASTER_KEY"
label = "Master Key"
field_type = "secret"
description = "Leave blank to auto-generate a secure random key."

[[exports]]
key = "MEILISEARCH_URL"
template = "http://{{INTERNAL_HOST}}:{{PORT}}"
description = "Private internal URL for sibling services in the same environment."

[[exports]]
key = "MEILISEARCH_KEY"
template = "{{MASTER_KEY}}"
description = "Master API key for indexing and search."
```

## Manifest Reference (`homebody-plugin.toml`)

Every plugin must include `[plugin]` and at least one of `[runtime]` or `[[hooks]]`.

### `[plugin]` (Required)

| Field | Required | Description |
| --- | --- | --- |
| `slug` | Yes | URL-safe lowercase identifier (letters, digits, hyphens, e.g. `meilisearch`) |
| `name` | Yes | Display name (1 to 80 characters) |
| `version` | Yes | SemVer string (e.g. `1.0.0`) used for upgrade comparisons |
| `author` | Yes | Author handle or organization |
| `description` | Yes | Short summary shown in the Plugin Hub |
| `category` | Yes | One of: `database`, `cache`, `networking`, `storage`, `runtime`, `observability`, `provider`, `community` |
| `icon` | No | Icon key (default `cube`) |
| `repository` | No | Public Git repository URL |
| `deprecated` | No | Set `true` to mark an older plugin as deprecated |
| `deprecated_by` | No | Replacement plugin slug (e.g. `postgres-18`) |

### `[runtime]` (Optional Container Blueprint)

| Field | Required | Description |
| --- | --- | --- |
| `image` | Yes | Valid OCI image reference (e.g. `nats:2.10-alpine`, `ghcr.io/org/app:1.2`) |
| `internal_port` | No | Container port `1..65535` (default `8080`) |
| `command` | No | Optional argv array overriding container `CMD` (e.g. `["redis-server", "--appendonly", "yes"]`) |
| `volumes` | No | List of container mount paths backed by persistent Docker volumes (e.g. `["/data"]`) |
| `healthcheck` | No | Shell healthcheck command run inside the container |
| `[runtime.default_env]` | No | Key-value map of initial container environment variables (supports `{{VAR}}` interpolation) |

### `[[config]]` (Optional Install Form Fields)

Define typed inputs rendered in the install form when a user adds your plugin to a project:

| Field | Default | Description |
| --- | --- | --- |
| `key` | (required) | Variable name available as `{{KEY}}` in `default_env` and `[[exports]]` |
| `label` | (required) | Human-readable form label |
| `field_type` | `"string"` | `"string"`, `"secret"`, or `"select"` |
| `default` | `""` | Default value if left blank |
| `required` | `false` | Require user input on install |
| `description` | `""` | Helper text shown under the input |
| `options` | `[]` | Allowed choices when `field_type = "select"` |

**Automatic secret generation:** Whenever `field_type = "secret"` and `default` is empty, Homebody generates a fresh `hb_<32-hex-chars>` random secret automatically on install.

### `[[exports]]` (Optional Wiring for Sibling Services)

Declare connection strings or credentials that appear on the service so sibling apps can reference them cleanly:

```toml
[[exports]]
key = "DATABASE_URL"
template = "postgres://homebody:{{DB_PASSWORD}}@{{INTERNAL_HOST}}:{{PORT}}/{{DB_NAME}}"
description = "Internal PostgreSQL connection string"
```

Built-in placeholders available in both `[runtime.default_env]` and `[[exports]]`:

- `{{INTERNAL_HOST}}`: Private Docker DNS name (`<service-slug>.homebody.internal`)
- `{{PORT}}`: Value of `runtime.internal_port`
- `{{<CONFIG_KEY>}}`: Value entered (or auto-generated) for any `[[config]]` entry

### `[[hooks]]` (Optional Lifecycle Extensions)

Plugins can run hybrid lifecycle hooks via **HTTPS webhooks** or **OCI WASM modules**:

```toml
[[hooks]]
event = "post_deploy"
runtime = "webhook"
target = "https://hooks.example.com/homebody/deploy"
timeout_secs = 15
```

Or with a WASM module:

```toml
[[hooks]]
event = "on_provision"
runtime = "wasm"
target = "oci://ghcr.io/yourname/homebody-hook:0.1.0"
timeout_secs = 20
```

Supported lifecycle events:

- `on_provision`: Fired when the plugin service is first created
- `pre_deploy`: Fired right before a deploy starts
- `post_deploy`: Fired after a deploy completes cleanly
- `health_check`: Fired during periodic health verification
- `on_teardown`: Fired before permanent service removal

### Security Rules

- Webhook hook targets must use `https://` (`http://` URLs are rejected).
- Private/loopback webhook destinations are blocked by SSRF validation.
- Container images are validated against strict OCI reference rules (no shell metacharacters).
- Never hardcode passwords or API keys in your manifest; use `field_type = "secret"` instead.

## Registering & Testing Your Plugin

1. Open **Plugins** (`/plugins`) on your Homebody instance.
2. Click **Register Plugin**.
3. Paste your `homebody-plugin.toml` manifest and optional Git or OCI source URL.
4. Click **Save**. Homebody validates the TOML, checks image and hook rules, and adds your plugin to the catalog immediately.
5. Open any project canvas, click **Add Plugin**, pick your new plugin, and verify its config form, persistent volume, and exported env vars.

## Sharing with the Community

- Publish your manifest as `homebody-plugin.toml` in a public Git repository so anyone can paste it into **Register Plugin**.
- Want your plugin featured as an official or community-verified entry in the Plugin Hub? Open a pull request against `bytebury/homebody` with your manifest and a short test note.
