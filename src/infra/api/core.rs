use crate::domain::plugin::Plugin;
use crate::domain::release_note::ReleaseNote;
use crate::infra::api::SharedContext;
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::markdown::escape_html;
use crate::infra::origin;
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::response::IntoResponse;
use axum::routing::get;
use std::sync::atomic::{AtomicBool, Ordering};

static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

/// Marks the process as draining so `/api/version` immediately returns `503`
/// while in-flight requests finish cleanly during zero-downtime redeploys.
pub fn mark_shutting_down() {
    SHUTTING_DOWN.store(true, Ordering::Release);
}

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/", get(homepage))
        .route("/privacy", get(privacy))
        .route("/terms", get(terms))
        .route("/license", get(license))
        .route("/robots.txt", get(robots_txt))
        .route("/sitemap.xml", get(sitemap_xml))
        .route("/site.webmanifest", get(site_webmanifest))
        .route("/service-worker.js", get(service_worker_js))
        .route("/install.sh", get(install_script))
        .route("/install.ps1", get(install_ps1_script))
        .route("/docker-compose.yml", get(docker_compose_yml))
        .route("/api/version", get(api_version))
}

async fn api_version() -> impl IntoResponse {
    let ready = !SHUTTING_DOWN.load(Ordering::Acquire);
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let body = serde_json::json!({
        "version": crate::infra::self_update::current_short_version(),
        "ready": ready
    });
    (
        status,
        [
            (CONTENT_TYPE, "application/json; charset=utf-8"),
            (CACHE_CONTROL, "no-store"),
        ],
        body.to_string(),
    )
}

#[derive(Template, WebTemplate)]
#[template(path = "homepage.html")]
struct HomepageTemplate {
    shared: SharedContext,
    plugins: Vec<Plugin>,
}

#[derive(Template, WebTemplate)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    shared: SharedContext,
    projects: Vec<crate::infra::api::projects::ProjectCard>,
    usage: crate::domain::usage::AccountUsageSummary,
    period_cost: crate::domain::billing::UsageCostBreakdown,
    remaining_credit: Option<String>,
    nodes: Vec<crate::infra::connect::ConnectNodeSummary>,
    personal_builders: Vec<crate::infra::build_worker::BuildWorkerInfo>,
    builders_href: &'static str,
    max_nodes: i64,
    domain: String,
    relay_enabled: bool,
    cloud_compute_enabled: bool,
    can_use_projects: bool,
    github_connected: bool,
}

async fn homepage(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
) -> Result<impl IntoResponse> {
    if let Some(user) = user {
        let db = state.db.as_ref();
        let caps = crate::infra::capabilities::current();
        let relay_enabled = crate::infra::connect::is_relay_enabled();
        let can_use_projects =
            caps.projects_enabled() && (caps.cloud_compute_enabled || user.is_admin());
        let allow_host_github = !caps.cloud_compute_enabled && user.is_admin();

        let (shared, projects_res, nodes_res, personal_builders, github_connected, pricing_res) = tokio::join!(
            SharedContext::new(&state),
            async {
                if can_use_projects {
                    crate::infra::api::projects::load_personal_project_cards_for_user(db, &user)
                        .await
                } else {
                    Ok(Vec::new())
                }
            },
            async {
                if relay_enabled {
                    crate::infra::connect::relay_list_user_nodes(db, &user).await
                } else {
                    Ok(Vec::new())
                }
            },
            crate::infra::build_worker::list_workers_visible_to_user(
                db,
                user.id,
                user.is_admin() && can_use_projects,
            ),
            async {
                if can_use_projects {
                    crate::infra::source_picker::is_github_connected_for_user(
                        db,
                        user.id,
                        allow_host_github,
                    )
                    .await
                } else {
                    false
                }
            },
            async {
                if can_use_projects {
                    crate::domain::billing::BillingPricingConfig::load(db)
                        .await
                        .unwrap_or_default()
                } else {
                    crate::domain::billing::BillingPricingConfig::default()
                }
            },
        );
        let projects = projects_res?;
        let (usage, remaining_credit) = if can_use_projects {
            let (since, until, period_label) =
                crate::domain::usage::current_month_window(Utc::now());
            let project_models: Vec<crate::domain::project::Project> =
                projects.iter().map(|c| c.project.clone()).collect();
            let team_ids: Vec<PrimaryKey> = crate::domain::team::Team::list_for_user(db, &user)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|t| t.id)
                .collect();
            let (usage_res, credit) = tokio::join!(
                crate::domain::usage::UsageBucket::summarize_for_user(
                    db,
                    user.id,
                    &project_models,
                    &team_ids,
                    (since, until),
                    "this-month",
                    period_label,
                ),
                async {
                    if caps.cloud_compute_enabled {
                        crate::domain::billing::load_account_billing_overview(
                            db,
                            user.id,
                            &user.role,
                            &pricing_res,
                            true,
                        )
                        .await
                        .ok()
                        .map(|b| b.remaining_credit_display())
                    } else {
                        None
                    }
                },
            );
            (usage_res?, credit)
        } else {
            (crate::domain::usage::AccountUsageSummary::default(), None)
        };
        let period_cost = pricing_res.estimate_cost(
            usage.vcpu_millis_seconds,
            usage.memory_mib_seconds,
            usage.disk_mib_seconds,
            usage.egress_bytes,
            usage.build_seconds,
        );
        let max_nodes = crate::infra::connect::max_nodes_for_user(&user);
        let builders_href = if !personal_builders.is_empty()
            && personal_builders.iter().all(|w| w.is_node_worker)
        {
            "/node#homebody_builds_card"
        } else if relay_enabled {
            "/connect#personal_builders_card"
        } else {
            "/settings?tab=builders"
        };
        return Ok(DashboardTemplate {
            shared: shared
                .with_user(Some(user))
                .with_canonical_path("/")
                .with_meta(PageMeta::private("Dashboard")),
            projects,
            usage,
            period_cost,
            remaining_credit,
            nodes: nodes_res?,
            personal_builders,
            builders_href,
            max_nodes,
            domain: crate::infra::connect::relay_domain(),
            relay_enabled,
            cloud_compute_enabled: caps.cloud_compute_enabled,
            can_use_projects,
            github_connected,
        }
        .into_response());
    }

    let (plugins_res, shared) = tokio::join!(
        Plugin::list_enabled(state.db.as_ref()),
        SharedContext::new(&state),
    );
    let plugins: Vec<Plugin> = plugins_res?
        .into_iter()
        .filter(|p| !p.is_deprecated())
        .collect();
    Ok(HomepageTemplate {
        shared: shared
            .with_user(None)
            .with_canonical_path("/")
            .with_meta(PageMeta::new().description(
                "Self-hosted Railway alternative in a 19 MB Rust binary. Ship Docker apps from GitHub with instant HTTPS, a built-in database viewer, serverless sleep, and encrypted backups.",
            )),
        plugins,
    }
    .into_response())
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

#[derive(Template, WebTemplate)]
#[template(path = "license.html")]
struct LicenseTemplate {
    shared: SharedContext,
    license_html: String,
}

async fn license(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
) -> impl IntoResponse {
    LicenseTemplate {
        shared: SharedContext::new(&state)
            .await
            .with_user(user)
            .with_canonical_path("/license")
            .with_meta(PageMeta::new().title("License")),
        license_html: crate::infra::markdown::render(include_str!("../../../LICENSE")),
    }
}

async fn robots_txt() -> impl IntoResponse {
    let site_url = origin::resolve(None);
    let body = format!(
        "User-agent: *\nAllow: /\nSitemap: {site_url}/sitemap.xml\n# LLMs: {site_url}/llms.txt\n"
    );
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
        sitemap_url(&site_url, "/docs", None),
        sitemap_url(&site_url, "/connect", None),
        sitemap_url(&site_url, "/plugins", None),
        sitemap_url(&site_url, "/releases", None),
        sitemap_url(&site_url, "/sign-in", None),
        sitemap_url(&site_url, "/sign-up", None),
        sitemap_url(&site_url, "/privacy", None),
        sitemap_url(&site_url, "/terms", None),
        sitemap_url(&site_url, "/license", None),
    ];

    for page in crate::infra::docs::all_pages() {
        urls.push(sitemap_url(
            &site_url,
            &format!("/docs/{}", page.slug),
            None,
        ));
    }

    for release in ReleaseNote::find_all_for_sitemap(state.db.as_ref()).await? {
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
    let active_theme_color = crate::infra::theme::current().theme_color();
    let manifest = serde_json::json!({
        "name": web_app.name,
        "short_name": web_app.short_name,
        "description": "Zero-exposure self-hosted cloud orchestrator for Docker and community plugins.",
        "start_url": start_url,
        "scope": "/",
        "display": web_app.display,
        "orientation": "portrait-primary",
        "background_color": active_theme_color,
        "theme_color": active_theme_color,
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
            (CACHE_CONTROL, "private, no-cache"),
            (axum::http::header::VARY, "Cookie"),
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
  const raw = (event.notification.data && event.notification.data.url) || "{default_url}";
  let target = "{default_url}";
  try {{
    const resolved = new URL(raw, self.location.origin);
    if (resolved.origin === self.location.origin) {{
      target = resolved.pathname + resolved.search + resolved.hash;
    }}
  }} catch (_) {{}}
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
    oom_score_adj: -500
    security_opt:
      - no-new-privileges:true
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
    oom_score_adj: -500
    security_opt:
      - no-new-privileges:true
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

fn render_install_script() -> String {
    format!(
        r#"#!/usr/bin/env sh
# Homebody In-House Installer (https://homebody.cloud)
# - Automatically installs Docker Engine on Linux if missing
# - Configures non-root Docker access + hardened daemon defaults (no-new-privileges)
# - Zero open router ports, loopback-only (127.0.0.1), auto-starts on boot
set -eu

HOMEBODY_PORT="${{HOMEBODY_PORT:-4480}}"
HOMEBODY_IMAGE="${{HOMEBODY_IMAGE:-ghcr.io/bytebury/homebody:latest}}"
OS="$(uname -s)"
CURRENT_UID="$(id -u)"

printf '\n  Homebody In-House Installer\n'
printf '  ---------------------------\n\n'

run_as_root() {{
  if [ "$CURRENT_UID" -eq 0 ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  elif command -v doas >/dev/null 2>&1; then
    doas "$@"
  else
    echo "Root privileges (sudo) are required to install or configure Docker." >&2
    echo "Install sudo or re-run this installer as root." >&2
    exit 1
  fi
}}

sh_quote() {{
  printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}}

# 1. Install Docker Engine on Linux automatically if missing
DOCKER_JUST_INSTALLED=0
if ! command -v docker >/dev/null 2>&1; then
  case "$OS" in
    Linux)
      echo "Docker not found — installing Docker Engine..."
      if command -v curl >/dev/null 2>&1; then
        curl -fsSL https://get.docker.com | run_as_root sh
      elif command -v wget >/dev/null 2>&1; then
        wget -qO- https://get.docker.com | run_as_root sh
      else
        echo "curl or wget is required to install Docker automatically." >&2
        exit 1
      fi
      DOCKER_JUST_INSTALLED=1
      ;;
    Darwin)
      echo "Docker is required to run Homebody on macOS."
      echo "Install Docker Desktop (https://www.docker.com/products/docker-desktop/) or OrbStack, then re-run."
      exit 1
      ;;
    *)
      echo "Docker is required on $OS. Please install Docker + Docker Compose v2 and re-run." >&2
      exit 1
      ;;
  esac
fi

# 2. Harden Docker daemon defaults (only if no daemon.json exists yet) & start Docker on Linux
if [ "$OS" = "Linux" ]; then
  DAEMON_CONFIGURED=0
  if [ ! -f /etc/docker/daemon.json ]; then
    echo "Applying hardened Docker daemon defaults (/etc/docker/daemon.json)..."
    run_as_root mkdir -p /etc/docker
    run_as_root tee /etc/docker/daemon.json >/dev/null <<'JSON'
{{
  "live-restore": true,
  "no-new-privileges": true,
  "log-driver": "json-file",
  "log-opts": {{
    "max-size": "10m",
    "max-file": "3"
  }}
}}
JSON
    DAEMON_CONFIGURED=1
  fi

  if command -v systemctl >/dev/null 2>&1; then
    run_as_root systemctl enable --now docker >/dev/null 2>&1 || true
    if [ "$DAEMON_CONFIGURED" -eq 1 ] && [ "$DOCKER_JUST_INSTALLED" -eq 1 ]; then
      run_as_root systemctl restart docker >/dev/null 2>&1 || true
    fi
  elif command -v service >/dev/null 2>&1; then
    run_as_root service docker start >/dev/null 2>&1 || true
    if [ "$DAEMON_CONFIGURED" -eq 1 ] && [ "$DOCKER_JUST_INSTALLED" -eq 1 ]; then
      run_as_root service docker restart >/dev/null 2>&1 || true
    fi
  fi

  # Wait briefly for Docker socket to come online
  _w=0
  while [ ! -S /var/run/docker.sock ] && [ "$_w" -lt 15 ]; do
    _w=$((_w + 1))
    sleep 1
  done
fi

# 2.5 Auto-configure a 2GB swapfile on low-RAM Linux servers & Raspberry Pis
#     (<4GB RAM and <1GB existing swap, with >3GB free disk) so Docker builds
#     never OOM-kill Homebody or the tunnel, while low swappiness protects SD cards.
if [ "$OS" = "Linux" ] && [ -r /proc/meminfo ] && [ ! -f /swapfile.homebody ]; then
  _mem_kb="$(awk '/^MemTotal:/ {{print $2}}' /proc/meminfo 2>/dev/null || echo 0)"
  _swap_kb="$(awk '/^SwapTotal:/ {{print $2}}' /proc/meminfo 2>/dev/null || echo 0)"
  _avail_kb="$(df -k / 2>/dev/null | awk 'NR==2 {{print $4}}' || echo 0)"
  if [ "$_mem_kb" -gt 0 ] && [ "$_mem_kb" -lt 4194304 ] && [ "$_swap_kb" -lt 1048576 ] && [ "$_avail_kb" -gt 3145728 ]; then
    echo "Low-RAM host detected (<4GB RAM, <1GB swap) — adding 2GB swapfile (/swapfile.homebody)..."
    if run_as_root fallocate -l 2G /swapfile.homebody 2>/dev/null || run_as_root dd if=/dev/zero of=/swapfile.homebody bs=1M count=2048 status=none 2>/dev/null; then
      run_as_root chmod 600 /swapfile.homebody
      run_as_root mkswap /swapfile.homebody >/dev/null 2>&1 || true
      run_as_root swapon /swapfile.homebody >/dev/null 2>&1 || true
      if ! grep -q '^/swapfile\.homebody ' /etc/fstab 2>/dev/null; then
        printf '/swapfile.homebody none swap sw 0 0\n' | run_as_root tee -a /etc/fstab >/dev/null
      fi
      run_as_root sysctl -w vm.swappiness=20 >/dev/null 2>&1 || true
      if [ -d /etc/sysctl.d ]; then
        printf 'vm.swappiness=20\n' | run_as_root tee /etc/sysctl.d/99-homebody-swap.conf >/dev/null 2>&1 || true
      fi
    fi
  fi
fi

# 3. Configure non-root user & 'docker' group access (Linux)
TARGET_USER="$(id -un)"
TARGET_HOME="$HOME"
RUN_AS_TARGET_USER=0
USE_SG_DOCKER=0
ADDED_TO_DOCKER_GROUP=0

if [ "$OS" = "Linux" ]; then
  if [ "$CURRENT_UID" -eq 0 ]; then
    # Preserve existing root installs on upgrade; fresh root installs run under a dedicated non-root 'homebody' user
    if [ -f "${{HOMEBODY_DIR:-$HOME/.homebody}}/.env" ]; then
      TARGET_USER="root"
      TARGET_HOME="$HOME"
    else
      if [ -n "${{SUDO_USER:-}}" ] && [ "$SUDO_USER" != "root" ]; then
        TARGET_USER="$SUDO_USER"
      else
        TARGET_USER="homebody"
        if ! id -u "$TARGET_USER" >/dev/null 2>&1; then
          echo "Creating dedicated non-root user '$TARGET_USER'..."
          useradd --create-home --shell /bin/sh "$TARGET_USER" 2>/dev/null \
            || adduser --disabled-password --gecos "" --shell /bin/sh "$TARGET_USER"
        fi
      fi
      groupadd -f docker >/dev/null 2>&1 || true
      if ! id -nG "$TARGET_USER" 2>/dev/null | tr ' ' '\n' | grep -qx docker; then
        echo "Granting non-root user '$TARGET_USER' access to the 'docker' group..."
        usermod -aG docker "$TARGET_USER"
        ADDED_TO_DOCKER_GROUP=1
      fi
      TARGET_HOME="$(getent passwd "$TARGET_USER" 2>/dev/null | cut -d: -f6 || true)"
      if [ -z "$TARGET_HOME" ]; then
        TARGET_HOME="/home/$TARGET_USER"
      fi
      RUN_AS_TARGET_USER=1
    fi
  else
    if ! docker info >/dev/null 2>&1; then
      run_as_root groupadd -f docker >/dev/null 2>&1 || true
      if ! id -nG "$TARGET_USER" 2>/dev/null | tr ' ' '\n' | grep -qx docker; then
        echo "Adding '$TARGET_USER' to the 'docker' group for non-root Docker access..."
        run_as_root usermod -aG docker "$TARGET_USER"
        ADDED_TO_DOCKER_GROUP=1
      fi
      USE_SG_DOCKER=1
    fi
  fi
fi

HOMEBODY_DIR="${{HOMEBODY_DIR:-$TARGET_HOME/.homebody}}"

run_docker() {{
  if [ "$RUN_AS_TARGET_USER" -eq 1 ]; then
    if command -v runuser >/dev/null 2>&1; then
      runuser -u "$TARGET_USER" -- "$@"
      return $?
    fi
    _cmd=""
    for _arg in "$@"; do
      _cmd="$_cmd $(sh_quote "$_arg")"
    done
    su -s /bin/sh "$TARGET_USER" -c "$_cmd"
  elif [ "$USE_SG_DOCKER" -eq 1 ] && command -v sg >/dev/null 2>&1; then
    _cmd=""
    for _arg in "$@"; do
      _cmd="$_cmd $(sh_quote "$_arg")"
    done
    sg docker -c "$_cmd"
  else
    "$@"
  fi
}}

# 4. Verify Docker Compose v2 & daemon reachability as the non-root user
if ! run_docker docker compose version >/dev/null 2>&1; then
  if [ "$OS" = "Linux" ] && command -v apt-get >/dev/null 2>&1; then
    echo "Installing docker-compose-plugin..."
    run_as_root apt-get update -qq >/dev/null 2>&1 || true
    run_as_root apt-get install -y -qq docker-compose-plugin >/dev/null 2>&1 || true
  fi
fi

if ! run_docker docker compose version >/dev/null 2>&1; then
  echo "Docker Compose v2 ('docker compose') is required. Please update Docker and re-run." >&2
  exit 1
fi

if ! run_docker docker info >/dev/null 2>&1; then
  echo "Docker is installed, but the Docker daemon is not reachable as '$TARGET_USER'." >&2
  echo "Start Docker (or log out and back in for the new 'docker' group to take effect) and re-run." >&2
  exit 1
fi

# 5. Helper for cryptographically strong hex tokens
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

# 6. Generate encrypted local configuration on first install
if [ ! -f "$ENV_FILE" ]; then
  ENC_KEY="$(rand_hex 32)"
  PG_PASS="$(rand_hex 20)"
  DOCKER_GID="$(stat -c '%g' /var/run/docker.sock 2>/dev/null || getent group docker 2>/dev/null | cut -d: -f3 || stat -f '%g' /var/run/docker.sock 2>/dev/null || echo 0)"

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

# 7. Write docker-compose.yml (loopback-only + non-root container + auto-restart on boot)
cat > "$COMPOSE_FILE" <<'EOF'
{compose}EOF

if [ "$RUN_AS_TARGET_USER" -eq 1 ]; then
  chown -R "$TARGET_USER:$TARGET_USER" "$HOMEBODY_DIR"
  chmod 700 "$HOMEBODY_DIR"
  chmod 600 "$ENV_FILE"
fi

# 8. Pull & start Homebody as the non-root user
echo "Starting Homebody on http://127.0.0.1:$HOMEBODY_PORT (user: $TARGET_USER) ..."
run_docker docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" pull || true
run_docker docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" up -d

# 9. Wait briefly for startup migrations, then auto-connect *.homebody.nexus
#    and print a clickable homebody.cloud link (works on headless VPS / droplets!)
i=0
while [ "$i" -lt 15 ]; do
  if command -v curl >/dev/null 2>&1; then
    if curl -fsS "http://127.0.0.1:$HOMEBODY_PORT/sign-in" >/dev/null 2>&1; then
      break
    fi
  elif command -v wget >/dev/null 2>&1; then
    if wget -qO- "http://127.0.0.1:$HOMEBODY_PORT/sign-in" >/dev/null 2>&1; then
      break
    fi
  fi
  i=$((i + 1))
  sleep 1
done

HOST_NAME="$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo home-server)"
printf '\n  Homebody is running!\n'
printf '  --------------------\n'
printf '  Local URL:  http://127.0.0.1:%s\n' "$HOMEBODY_PORT"
printf '  Host user:  %s (non-root container uid 10001)\n\n' "$TARGET_USER"
run_docker docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" exec -T homebody ./app connect --name "$HOST_NAME" --port "$HOMEBODY_PORT" || true
if [ "$ADDED_TO_DOCKER_GROUP" -eq 1 ] && [ "$RUN_AS_TARGET_USER" -eq 0 ]; then
  printf '\n  Note: added %s to the '\''docker'\'' group — log out/in (or run `newgrp docker`) for direct `docker` CLI access.\n' "$TARGET_USER"
fi
printf '\n  Need a fresh link later? Run:\n'
if [ "$RUN_AS_TARGET_USER" -eq 1 ]; then
  printf '  su - %s -c "docker compose -f %s exec homebody ./app link"\n\n' "$TARGET_USER" "$COMPOSE_FILE"
else
  printf '  docker compose -f %s exec homebody ./app link\n\n' "$COMPOSE_FILE"
fi
"#,
        compose = DOCKER_COMPOSE_TEMPLATE
    )
}

async fn install_script() -> impl IntoResponse {
    (
        [
            (CONTENT_TYPE, "text/plain; charset=utf-8"),
            (CACHE_CONTROL, "public, max-age=300"),
        ],
        render_install_script(),
    )
}

fn render_install_ps1() -> String {
    format!(
        r#"# Homebody Windows Installer (https://homebody.cloud)
# Requires Docker Desktop with the WSL2 backend.
# Run in PowerShell:
#   irm https://homebody.cloud/install.ps1 | iex
$ErrorActionPreference = "Stop"

$HomebodyPort = if ($env:HOMEBODY_PORT) {{ $env:HOMEBODY_PORT }} else {{ "4480" }}
$HomebodyImage = if ($env:HOMEBODY_IMAGE) {{ $env:HOMEBODY_IMAGE }} else {{ "ghcr.io/bytebury/homebody:latest" }}
$HomebodyDir = if ($env:HOMEBODY_DIR) {{ $env:HOMEBODY_DIR }} else {{ Join-Path $env:USERPROFILE ".homebody" }}

Write-Host ""
Write-Host "  Homebody Windows Installer"
Write-Host "  --------------------------"
Write-Host ""

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {{
    Write-Error "Docker Desktop is required to run Homebody on Windows. Install it from https://www.docker.com/products/docker-desktop/ (with WSL2 enabled) and re-run."
    exit 1
}}

& docker compose version *> $null
if ($LASTEXITCODE -ne 0) {{
    Write-Error "Docker Compose v2 ('docker compose') is required. Please update Docker Desktop and re-run."
    exit 1
}}

& docker info *> $null
if ($LASTEXITCODE -ne 0) {{
    Write-Error "Docker is installed, but the Docker daemon is not running. Start Docker Desktop and re-run."
    exit 1
}}

function New-RandomHex([int]$Bytes) {{
    $buf = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {{
        $rng.GetBytes($buf)
    }} finally {{
        $rng.Dispose()
    }}
    return ([System.BitConverter]::ToString($buf) -replace "-", "").ToLowerInvariant()
}}

New-Item -ItemType Directory -Path $HomebodyDir -Force | Out-Null
$EnvFile = Join-Path $HomebodyDir ".env"
$ComposeFile = Join-Path $HomebodyDir "docker-compose.yml"

if (-not (Test-Path $EnvFile)) {{
    $EncKey = New-RandomHex 32
    $PgPass = New-RandomHex 20
    $EnvContent = @"
POSTGRES_PASSWORD=$PgPass
ENCRYPTION_KEY=$EncKey
HOMEBODY_PORT=$HomebodyPort
HOMEBODY_IMAGE=$HomebodyImage
DOCKER_GID=0
HOMEBODY_CONNECT_URL=https://homebody.cloud
"@
    Set-Content -Path $EnvFile -Value $EnvContent -Encoding UTF8
    # Restrict .env permissions to the current Windows user
    & icacls $EnvFile /inheritance:r /grant:r "${{env:USERNAME}}:(R,W)" *> $null
    Write-Host "Created encrypted config in $EnvFile"
}} else {{
    Write-Host "Keeping existing config in $EnvFile"
    $PortLine = Get-Content $EnvFile | Where-Object {{ $_ -match '^HOMEBODY_PORT=' }} | Select-Object -First 1
    if ($PortLine) {{
        $HomebodyPort = ($PortLine -split '=', 2)[1].Trim()
    }}
}}

$ComposeContent = @'
{compose}'@
Set-Content -Path $ComposeFile -Value $ComposeContent -Encoding UTF8

Write-Host "Starting Homebody on http://127.0.0.1:$HomebodyPort ..."
& docker compose --env-file $EnvFile -f $ComposeFile pull
& docker compose --env-file $EnvFile -f $ComposeFile up -d
if ($LASTEXITCODE -ne 0) {{
    Write-Error "Failed to start Homebody containers."
    exit 1
}}

for ($i = 0; $i -lt 15; $i++) {{
    try {{
        $resp = Invoke-WebRequest -Uri "http://127.0.0.1:$HomebodyPort/sign-in" -UseBasicParsing -TimeoutSec 2
        if ($resp.StatusCode -eq 200) {{ break }}
    }} catch {{}}
    Start-Sleep -Seconds 1
}}

$HostName = $env:COMPUTERNAME.ToLowerInvariant()
Write-Host ""
Write-Host "  Homebody is running!"
Write-Host "  --------------------"
Write-Host "  Local URL:  http://127.0.0.1:$HomebodyPort"
Write-Host ""

& docker compose --env-file $EnvFile -f $ComposeFile exec -T homebody ./app connect --name $HostName --port $HomebodyPort

Write-Host ""
Write-Host "  Need a fresh link later? Run:"
Write-Host "  docker compose -f `"$ComposeFile`" exec homebody ./app link"
Write-Host ""
"#,
        compose = DOCKER_COMPOSE_TEMPLATE
    )
}

async fn install_ps1_script() -> impl IntoResponse {
    (
        [
            (CONTENT_TYPE, "text/plain; charset=utf-8"),
            (CACHE_CONTROL, "public, max-age=300"),
        ],
        render_install_ps1(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    #[test]
    fn install_script_is_valid_posix_sh_with_non_root_docker_setup() {
        let script = render_install_script();
        assert!(script.contains("https://get.docker.com"));
        assert!(script.contains("no-new-privileges"));
        assert!(script.contains("usermod -aG docker"));
        assert!(script.contains("TARGET_USER=\"homebody\""));

        let mut child = Command::new("sh")
            .arg("-n")
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sh -n");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "install.sh failed POSIX sh -n syntax check: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn install_ps1_generates_valid_windows_installer() {
        let script = render_install_ps1();
        assert!(script.contains("RandomNumberGenerator"));
        assert!(script.contains("icacls $EnvFile"));
        assert!(script.contains("docker compose --env-file $EnvFile"));
        assert!(script.contains("DOCKER_GID=0"));
        assert!(script.contains("ghcr.io/bytebury/homebody:latest"));
    }

    #[sqlx::test]
    async fn root_shows_marketing_to_guests_dashboard_to_signed_in_users_and_blocks_cross_tenant_idor(
        pool: sqlx::PgPool,
    ) {
        use crate::AppState;
        use crate::domain::project::{CreateProject, Project};
        use crate::domain::user::Role;
        use crate::domain::value_objects::slug::Slug;
        use crate::infra::api::auth::auth_cookie;
        use crate::test_support::insert_user;
        use std::sync::Arc;

        let state = Arc::new(AppState::new_for_test(Arc::new(pool.clone())).await);
        let admin = insert_user(&pool, "dash-admin@example.com", Role::Admin, "127.0.0.1").await;
        let bob = insert_user(&pool, "dash-bob@example.com", Role::Free, "127.0.0.1").await;

        let admin_proj = Project::create(
            &pool,
            &CreateProject {
                user_id: admin.id,
                name: "Orbit Control".to_string(),
                slug: Slug::parse("orbit-control").unwrap(),
                description: String::new(),
                logo: "rocket".to_string(),
                team_id: None,
                auto_deploy: false,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes()
            .merge(crate::infra::api::projects::routes())
            .with_state(state);
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        // 1. Guest visitor on `/` sees the public marketing homepage.
        let guest_body = client
            .get(format!("{base}/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(guest_body.contains("Your own cloud"));

        // 2. Signed-in user on `/` sees the Dashboard with their projects and NO marketing hero.
        let admin_cookie = auth_cookie(&admin).unwrap();
        let cookie_hdr = format!("{}={}", admin_cookie.name(), admin_cookie.value());
        let dash_resp = client
            .get(format!("{base}/"))
            .header(axum::http::header::COOKIE, &cookie_hdr)
            .send()
            .await
            .unwrap();
        assert_eq!(dash_resp.status(), StatusCode::OK);
        let dash_body = dash_resp.text().await.unwrap();
        assert!(dash_body.contains("Dashboard"));
        assert!(dash_body.contains("Orbit Control"));
        assert!(!dash_body.contains("Your own cloud"));

        // 3. Cross-tenant HTTP IDOR: Bob gets 403 Forbidden on Admin's project & usage detail.
        let bob_cookie = auth_cookie(&bob).unwrap();
        let bob_hdr = format!("{}={}", bob_cookie.name(), bob_cookie.value());
        for path in [
            format!("/projects/{}", admin_proj.id),
            format!("/usage/projects/{}", admin_proj.id),
        ] {
            let res = client
                .get(format!("{base}{path}"))
                .header(axum::http::header::COOKIE, &bob_hdr)
                .send()
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                StatusCode::FORBIDDEN,
                "expected 403 Forbidden on {path}"
            );
        }

        server.abort();
    }
}
