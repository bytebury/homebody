use crate::domain::blog::Blog;
use crate::domain::plugin::Plugin;
use crate::infra::api::SharedContext;
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::markdown::escape_html;
use crate::infra::origin;
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Router;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::response::IntoResponse;
use axum::routing::get;

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/", get(homepage))
        .route("/privacy", get(privacy))
        .route("/terms", get(terms))
        .route("/robots.txt", get(robots_txt))
        .route("/sitemap.xml", get(sitemap_xml))
        .route("/site.webmanifest", get(site_webmanifest))
        .route("/service-worker.js", get(service_worker_js))
        .route("/install.sh", get(install_script))
        .route("/docker-compose.yml", get(docker_compose_yml))
}

#[derive(Template, WebTemplate)]
#[template(path = "homepage.html")]
struct HomepageTemplate {
    shared: SharedContext,
    plugins: Vec<Plugin>,
}

async fn homepage(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
) -> Result<impl IntoResponse> {
    let plugins = Plugin::list_enabled(state.db.as_ref()).await?;
    Ok(HomepageTemplate {
        shared: SharedContext::new(&state)
            .await
            .with_user(user)
            .with_canonical_path("/")
            .with_meta(PageMeta::new().description(
                "Run-it-yourself cloud orchestrator for self-hosted Docker, AWS, and GCP with first-class community plugins.",
            )),
        plugins,
    })
}

static_page!(
    privacy,
    "privacy.html",
    "/privacy",
    PageMeta::new().title("Privacy Policy")
);
static_page!(
    terms,
    "terms.html",
    "/terms",
    PageMeta::new().title("Terms of Service")
);

async fn robots_txt() -> impl IntoResponse {
    let site_url = origin::resolve(None);
    let body = format!("User-agent: *\nAllow: /\nSitemap: {site_url}/sitemap.xml\n");
    (
        [
            (CONTENT_TYPE, "text/plain; charset=utf-8"),
            (CACHE_CONTROL, "public, max-age=3600"),
        ],
        body,
    )
}

async fn sitemap_xml(State(state): State<SharedState>) -> Result<impl IntoResponse> {
    let site_url = origin::resolve(None);
    let mut urls = vec![
        sitemap_url(&site_url, "/", None),
        sitemap_url(&site_url, "/plugins", None),
        sitemap_url(&site_url, "/releases", None),
        sitemap_url(&site_url, "/sign-in", None),
        sitemap_url(&site_url, "/sign-up", None),
        sitemap_url(&site_url, "/privacy", None),
        sitemap_url(&site_url, "/terms", None),
    ];

    for release in Blog::find_all_for_sitemap(state.db.as_ref()).await? {
        urls.push(sitemap_url(
            &site_url,
            &format!("/releases/{}/{}", release.id, release.slug()),
            Some(release.updated_at),
        ));
    }

    let body = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
{}
</urlset>
"#,
        urls.join("")
    );
    Ok((
        [
            (CONTENT_TYPE, "application/xml; charset=utf-8"),
            (CACHE_CONTROL, "public, max-age=3600"),
        ],
        body,
    ))
}

async fn site_webmanifest(State(state): State<SharedState>) -> impl IntoResponse {
    let web_app = &state.web_app;
    let is_cloud = crate::infra::connect::is_relay_enabled();
    let start_url = if is_cloud { "/connect" } else { "/projects" };
    let icon_svg = state.assets.url("/assets/images/app-icon.svg");
    let icon_192 = state.assets.url("/assets/images/app-icon-192.png");
    let icon_512 = state.assets.url("/assets/images/app-icon-512.png");
    let icon_maskable_512 = state.assets.url("/assets/images/app-icon-maskable-512.png");
    let badge_96 = state.assets.url("/assets/images/notification-badge.png");
    let shortcuts = if is_cloud {
        serde_json::json!([
            {
                "name": "My Home Servers",
                "short_name": "Servers",
                "url": "/connect"
            },
            {
                "name": "Plugin Hub",
                "short_name": "Plugins",
                "url": "/plugins"
            }
        ])
    } else {
        serde_json::json!([
            {
                "name": "Projects",
                "short_name": "Projects",
                "url": "/projects"
            },
            {
                "name": "Node Security",
                "short_name": "Node",
                "url": "/node"
            },
            {
                "name": "Plugin Hub",
                "short_name": "Plugins",
                "url": "/plugins"
            }
        ])
    };
    let manifest = serde_json::json!({
        "name": web_app.name,
        "short_name": web_app.short_name,
        "description": "Zero-exposure self-hosted cloud orchestrator for Docker, AWS, GCP, and community plugins.",
        "start_url": start_url,
        "scope": "/",
        "display": web_app.display,
        "orientation": "portrait-primary",
        "background_color": web_app.background_color,
        "theme_color": web_app.theme_color,
        "icons": [
            {
                "src": icon_192,
                "sizes": "192x192",
                "type": "image/png",
                "purpose": "any"
            },
            {
                "src": icon_512,
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "any"
            },
            {
                "src": icon_maskable_512,
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "maskable"
            },
            {
                "src": badge_96,
                "sizes": "96x96",
                "type": "image/png",
                "purpose": "monochrome"
            },
            {
                "src": icon_svg,
                "sizes": "any",
                "type": "image/svg+xml",
                "purpose": "any"
            }
        ],
        "shortcuts": shortcuts
    });
    (
        [
            (CONTENT_TYPE, "application/manifest+json; charset=utf-8"),
            (CACHE_CONTROL, "public, max-age=3600"),
        ],
        manifest.to_string(),
    )
}

async fn service_worker_js(State(state): State<SharedState>) -> impl IntoResponse {
    let icon_url = state.assets.url("/assets/images/app-icon-192.png");
    let badge_url = state.assets.url("/assets/images/notification-badge.png");
    let default_url = if crate::infra::connect::is_relay_enabled() {
        "/connect"
    } else {
        "/projects"
    };
    let body = format!(
        r#"self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("push", (event) => {{
  let data = {{ title: "Homebody", body: "New home server update.", url: "{default_url}", tag: "homebody" }};
  if (event.data) {{
    try {{
      const parsed = event.data.json();
      data = Object.assign(data, parsed);
    }} catch (_) {{
      data.body = event.data.text() || data.body;
    }}
  }}
  event.waitUntil(
    self.registration.showNotification(data.title, {{
      body: data.body,
      icon: "{icon_url}",
      badge: "{badge_url}",
      tag: data.tag || "homebody",
      renotify: true,
      data: {{ url: data.url || "{default_url}" }},
    }})
  );
}});

self.addEventListener("notificationclick", (event) => {{
  event.notification.close();
  const target = (event.notification.data && event.notification.data.url) || "{default_url}";
  event.waitUntil(
    self.clients.matchAll({{ type: "window", includeUncontrolled: true }}).then((clients) => {{
      for (const client of clients) {{
        if ("focus" in client) {{
          client.navigate(target).catch(() => {{}});
          return client.focus();
        }}
      }}
      if (self.clients.openWindow) {{
        return self.clients.openWindow(target);
      }}
    }})
  );
}});
"#
    );
    (
        [
            (CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
}

const DOCKER_COMPOSE_TEMPLATE: &str = r#"services:
  postgres:
    image: postgres:17-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: homebody
      POSTGRES_USER: homebody
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    volumes:
      - homebody_pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U homebody -d homebody"]
      interval: 5s
      timeout: 5s
      retries: 10

  homebody:
    image: ${HOMEBODY_IMAGE:-ghcr.io/bytebury/homebody:latest}
    restart: unless-stopped
    depends_on:
      postgres:
        condition: service_healthy
    # Loopback-only by default — never expose Homebody directly to your home router.
    # Use Homebody Connect (*.homebody.nexus) from /node for private HTTPS + mobile PWA.
    ports:
      - "127.0.0.1:${HOMEBODY_PORT:-4480}:8080"
    group_add:
      - "${DOCKER_GID:-0}"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    environment:
      DATABASE_URL: postgres://homebody:${POSTGRES_PASSWORD}@postgres:5432/homebody
      ENCRYPTION_KEY: ${ENCRYPTION_KEY}
      HOMEBODY_BIND: 0.0.0.0
      HOMEBODY_CONTAINER: "1"
      HOMEBODY_HOST_PORT: ${HOMEBODY_PORT:-4480}
      PORT: "8080"
      BYTEBURY_VAULT_ENABLED: "false"
      HOMEBODY_CONNECT_URL: ${HOMEBODY_CONNECT_URL:-https://homebody.cloud}

volumes:
  homebody_pgdata:
"#;

async fn docker_compose_yml() -> impl IntoResponse {
    (
        [
            (CONTENT_TYPE, "text/yaml; charset=utf-8"),
            (CACHE_CONTROL, "public, max-age=300"),
        ],
        DOCKER_COMPOSE_TEMPLATE,
    )
}

async fn install_script() -> impl IntoResponse {
    let script = format!(
        r#"#!/usr/bin/env sh
# Homebody In-House Installer (https://homebody.cloud)
# Zero open router ports, loopback-only (127.0.0.1), auto-starts on boot via Docker.
set -eu

HOMEBODY_DIR="${{HOMEBODY_DIR:-$HOME/.homebody}}"
HOMEBODY_PORT="${{HOMEBODY_PORT:-4480}}"
HOMEBODY_IMAGE="${{HOMEBODY_IMAGE:-ghcr.io/bytebury/homebody:latest}}"

printf '\n  Homebody In-House Installer\n'
printf '  ---------------------------\n\n'

# 1. Verify Docker + Docker Compose v2
if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is required to run Homebody in-house."
  case "$(uname -s)" in
    Linux)
      echo "Install Docker on Linux with:"
      echo "  curl -fsSL https://get.docker.com | sh"
      echo "  sudo usermod -aG docker \"\$USER\" && newgrp docker"
      ;;
    Darwin)
      echo "Install Docker Desktop for macOS: https://www.docker.com/products/docker-desktop/"
      ;;
  esac
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "Docker Compose v2 ('docker compose') is required. Please update Docker and re-run."
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "Docker is installed, but the Docker daemon is not reachable."
  echo "Start Docker (or run 'sudo usermod -aG docker \$USER' on Linux) and re-run."
  exit 1
fi

# 2. Helper for cryptographically strong hex tokens
rand_hex() {{
  bytes="$1"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$bytes"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c "import secrets; print(secrets.token_hex($bytes))"
  else
    od -An -N "$bytes" -tx1 /dev/urandom | tr -d ' \n'
  fi
}}

mkdir -p "$HOMEBODY_DIR"
chmod 700 "$HOMEBODY_DIR"

ENV_FILE="$HOMEBODY_DIR/.env"
COMPOSE_FILE="$HOMEBODY_DIR/docker-compose.yml"

# 3. Generate encrypted local configuration on first install
if [ ! -f "$ENV_FILE" ]; then
  ENC_KEY="$(rand_hex 32)"
  PG_PASS="$(rand_hex 20)"
  DOCKER_GID="$(stat -c '%g' /var/run/docker.sock 2>/dev/null || stat -f '%g' /var/run/docker.sock 2>/dev/null || echo 0)"

  umask 077
  cat > "$ENV_FILE" <<EOF
POSTGRES_PASSWORD=$PG_PASS
ENCRYPTION_KEY=$ENC_KEY
HOMEBODY_PORT=$HOMEBODY_PORT
HOMEBODY_IMAGE=$HOMEBODY_IMAGE
DOCKER_GID=$DOCKER_GID
HOMEBODY_CONNECT_URL=https://homebody.cloud
EOF
  chmod 600 "$ENV_FILE"
  echo "Created encrypted config in $ENV_FILE (permissions 600)"
else
  echo "Keeping existing config in $ENV_FILE"
  EXISTING_PORT="$(grep -E '^HOMEBODY_PORT=' "$ENV_FILE" 2>/dev/null | head -n1 | cut -d= -f2- || true)"
  if [ -n "$EXISTING_PORT" ]; then
    HOMEBODY_PORT="$EXISTING_PORT"
  fi
fi

# 4. Write docker-compose.yml (loopback-only + auto-restart on boot)
cat > "$COMPOSE_FILE" <<'EOF'
{compose}EOF

# 5. Pull & start Homebody
echo "Starting Homebody on http://127.0.0.1:$HOMEBODY_PORT ..."
docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" pull || true
docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" up -d

# 6. Wait briefly for startup migrations, then auto-connect *.homebody.nexus
#    and print a clickable homebody.cloud link (works on headless VPS / droplets!)
i=0
while [ "$i" -lt 15 ]; do
  if curl -fsS "http://127.0.0.1:$HOMEBODY_PORT/sign-in" >/dev/null 2>&1; then
    break
  fi
  i=$((i + 1))
  sleep 1
done

HOST_NAME="$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo home-server)"
printf '\n  Homebody is running!\n'
printf '  --------------------\n'
printf '  Local URL:  http://127.0.0.1:%s\n\n' "$HOMEBODY_PORT"
docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" exec -T homebody ./app connect --name "$HOST_NAME" --port "$HOMEBODY_PORT" || true
printf '\n  Need a fresh link later? Run:\n'
printf '  docker compose -f %s exec homebody ./app link\n\n' "$COMPOSE_FILE"
"#,
        compose = DOCKER_COMPOSE_TEMPLATE
    );
    (
        [
            (CONTENT_TYPE, "text/plain; charset=utf-8"),
            (CACHE_CONTROL, "public, max-age=300"),
        ],
        script,
    )
}

fn sitemap_url(site_url: &str, path: &str, updated_at: Option<DateTime<Utc>>) -> String {
    let lastmod = updated_at
        .map(|updated_at| format!("    <lastmod>{}</lastmod>\n", updated_at.to_rfc3339()))
        .unwrap_or_default();
    format!(
        "  <url>\n    <loc>{}{}</loc>\n{}</url>\n",
        escape_html(site_url),
        escape_html(path),
        lastmod
    )
}
