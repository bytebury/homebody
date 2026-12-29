//! Public & team-scoped Status Page endpoints (`/status/{slug}` and `/status/{slug}.json`).
//!
//! Public status pages are viewable without authentication. Private status
//! pages (`is_public = false`) require an authenticated member with read access
//! to the owning project and return 404 to everyone else to prevent slug leakage.

use crate::SharedState;
use crate::domain::project::Project;
use crate::domain::service::Service;
use crate::domain::status_page::{StatusPage, StatusPagePublicView};
use crate::domain::user::User;
use crate::infra::api::SharedContext;
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use askama::Template;
use askama_web::WebTemplate;
use axum::extract::{Path, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/status/{slug}", get(show_status_page))
        .route("/status/{slug}/json", get(show_status_json))
        .route("/status/{slug}/logo", get(show_status_logo))
        .route("/status/{slug}/badge.svg", get(show_status_badge))
}

use std::sync::Arc;

#[derive(Deserialize, Default)]
struct BadgeQuery {
    #[serde(default)]
    theme: String,
    #[serde(default)]
    label: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "status/show.html")]
struct StatusPageTemplate {
    shared: SharedContext,
    view: Arc<StatusPagePublicView>,
}

async fn load_authorized_status_page(
    state: &SharedState,
    user: Option<&User>,
    raw_slug: &str,
) -> Result<StatusPage> {
    let clean = raw_slug
        .trim()
        .strip_suffix(".json")
        .unwrap_or(raw_slug.trim());
    let Some(page) = StatusPage::find_by_public_slug(state.db.as_ref(), clean).await? else {
        return Err(AppError::NotFound("Status page not found.".into()));
    };

    if page.is_public {
        return Ok(page);
    }

    let Some(u) = user else {
        return Err(AppError::NotFound("Status page not found.".into()));
    };
    let svc = Service::find_by_id(state.db.as_ref(), page.service_id).await?;
    let project = Project::find_by_id(state.db.as_ref(), svc.project_id).await?;
    if Project::ensure_user_can_read(state.db.as_ref(), u, &project)
        .await
        .is_err()
    {
        return Err(AppError::NotFound("Status page not found.".into()));
    }
    Ok(page)
}

async fn show_status_page(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
) -> Result<impl IntoResponse> {
    if let Some(json_slug) = slug.strip_suffix(".json") {
        let page = load_authorized_status_page(&state, user.as_ref(), json_slug).await?;
        let view = StatusPage::cached_public_view(state.db.as_ref(), page).await?;
        return Ok(render_status_json(&view).into_response());
    }

    let page = load_authorized_status_page(&state, user.as_ref(), &slug).await?;
    let canonical = format!("/status/{}", page.public_slug);
    let meta = if page.is_public {
        PageMeta::new()
            .title(page.title.clone())
            .description(if page.subtitle.is_empty() {
                format!(
                    "Live service availability and uptime history for {}.",
                    page.title
                )
            } else {
                page.subtitle.clone()
            })
    } else {
        PageMeta::private(page.title.clone())
    };
    let (view_res, shared_base) = tokio::join!(
        StatusPage::cached_public_view(state.db.as_ref(), page),
        SharedContext::new(&state),
    );
    let view = view_res?;

    Ok(StatusPageTemplate {
        shared: shared_base
            .with_user(user)
            .with_canonical_path(&canonical)
            .with_meta(meta),
        view,
    }
    .into_response())
}

async fn show_status_json(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
) -> Result<impl IntoResponse> {
    let page = load_authorized_status_page(&state, user.as_ref(), &slug).await?;
    let view = StatusPage::cached_public_view(state.db.as_ref(), page).await?;
    Ok(render_status_json(&view))
}

async fn show_status_logo(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
) -> Result<impl IntoResponse> {
    let page = load_authorized_status_page(&state, user.as_ref(), &slug).await?;
    let svc = Service::find_by_id(state.db.as_ref(), page.service_id).await?;
    let Some((content_type, data, _hash)) =
        Project::load_custom_logo(state.db.as_ref(), svc.project_id).await?
    else {
        return Err(AppError::NotFound("Status page logo not found.".into()));
    };
    let cache_control = if page.is_public {
        "public, max-age=3600, immutable"
    } else {
        "private, no-store"
    };
    Ok((
        [
            (CONTENT_TYPE, content_type),
            (CACHE_CONTROL, cache_control.to_string()),
        ],
        data,
    ))
}

async fn show_status_badge(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    Query(query): Query<BadgeQuery>,
) -> Result<impl IntoResponse> {
    let page = load_authorized_status_page(&state, user.as_ref(), &slug).await?;
    let is_public = page.is_public;
    let view = StatusPage::cached_public_view(state.db.as_ref(), page).await?;
    let light = query.theme.trim().eq_ignore_ascii_case("light");
    let custom_label = query.label.trim();
    let label = if custom_label.is_empty() {
        "status"
    } else {
        custom_label
    };
    let svg = render_status_badge_svg(&view, label, light);
    let cache_control = if is_public {
        "public, max-age=30"
    } else {
        "private, no-store"
    };
    Ok((
        [
            (CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
            (CACHE_CONTROL, cache_control),
        ],
        svg,
    ))
}

fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn render_status_badge_svg(view: &StatusPagePublicView, raw_label: &str, light: bool) -> String {
    let label: String = raw_label.trim().chars().take(32).collect();
    let label = if label.is_empty() {
        "status".to_string()
    } else {
        label
    };

    let (status_text, dot_color, text_color) = match view.overall_state.as_str() {
        "operational" => {
            let txt = if view.overall_uptime_label != "Pending" {
                format!("operational {}", view.overall_uptime_label)
            } else {
                "operational".to_string()
            };
            let color = if light { "#15803d" } else { "#34d399" };
            (txt, "#34d399", color)
        }
        "pending" => {
            let color = if light { "#52525b" } else { "#a1a1aa" };
            ("pending".to_string(), "#71717a", color)
        }
        "degraded" => {
            let color = if light { "#b45309" } else { "#fbbf24" };
            ("degraded".to_string(), "#f59e0b", color)
        }
        "outage" => {
            let color = if light { "#be123c" } else { "#fb7185" };
            ("disruption".to_string(), "#f43f5e", color)
        }
        "paused" => {
            let color = if light { "#52525b" } else { "#a1a1aa" };
            ("paused".to_string(), "#71717a", color)
        }
        _ => {
            let color = if light { "#52525b" } else { "#a1a1aa" };
            ("pending".to_string(), "#71717a", color)
        }
    };

    let (bg_left, bg_right, border, label_color) = if light {
        ("#ede8df", "#f9f6f0", "#d6cfc2", "#44403c")
    } else {
        ("#18181f", "#0d0d11", "#2e2e38", "#a1a1aa")
    };

    // Approximate monospace character advance (6.6px at 11px font-size) with generous padding.
    let left_w = ((label.chars().count() as u32) * 7 + 18).max(48);
    let right_w = ((status_text.chars().count() as u32) * 7 + 28).max(76);
    let total_w = left_w + right_w;
    let label_x = left_w / 2;
    let dot_x = left_w + 10;
    let status_x = left_w + 22;

    let esc_label = xml_escape(&label);
    let esc_status = xml_escape(&status_text);
    let aria = xml_escape(&format!("{label}: {status_text}"));

    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="22" viewBox="0 0 {total_w} 22" role="img" aria-label="{aria}">
  <title>{aria}</title>
  <rect x="0.5" y="0.5" width="{inner_w}" height="21" rx="2" fill="{bg_right}" stroke="{border}"/>
  <rect x="1" y="1" width="{left_inner}" height="20" rx="1" fill="{bg_left}"/>
  <line x1="{left_w}" y1="1" x2="{left_w}" y2="21" stroke="{border}"/>
  <rect x="{dot_x}" y="8" width="6" height="6" shape-rendering="crispEdges" fill="{dot_color}"/>
  <g font-family="ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace" font-size="11" font-weight="600">
    <text x="{label_x}" y="14.5" text-anchor="middle" fill="{label_color}">{esc_label}</text>
    <text x="{status_x}" y="14.5" fill="{text_color}">{esc_status}</text>
  </g>
</svg>"##,
        inner_w = total_w - 1,
        left_inner = left_w - 1,
    )
}

fn render_status_json(view: &StatusPagePublicView) -> impl IntoResponse + use<> {
    let monitors: Vec<_> = view
        .monitors
        .iter()
        .map(|m| {
            json!({
                "label": m.monitor.label,
                "state": m.monitor.current_state,
                "uptime_30d": m.uptime_label,
                "avg_latency_ms": m.avg_latency_ms,
                "last_checked_at": m.monitor.last_checked_at.map(|t| t.to_rfc3339()),
            })
        })
        .collect();
    let incidents: Vec<_> = view
        .active_incidents
        .iter()
        .map(|i| {
            json!({
                "id": i.id,
                "title": i.title,
                "body": i.body,
                "status": i.status,
                "impact": i.impact,
                "created_at": i.created_at.to_rfc3339(),
                "updated_at": i.updated_at.to_rfc3339(),
            })
        })
        .collect();
    let cache_control = if view.page.is_public {
        "public, max-age=15"
    } else {
        "private, no-store"
    };
    (
        [
            (CONTENT_TYPE, "application/json; charset=utf-8"),
            (CACHE_CONTROL, cache_control),
        ],
        Json(json!({
            "slug": view.page.public_slug,
            "title": view.page.title,
            "subtitle": view.page.subtitle,
            "badge_path": format!("/status/{}/badge.svg", view.page.public_slug),
            "overall_state": view.overall_state,
            "overall_label": view.overall_label,
            "overall_uptime_30d": view.overall_uptime_label,
            "last_checked_at": view.last_checked_at.map(|t| t.to_rfc3339()),
            "monitors": monitors,
            "active_incidents": incidents,
        })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_escaped_flat_svg_badge_for_dark_and_light_themes() {
        let now = Utc::now();
        let view = StatusPagePublicView {
            page: StatusPage {
                service_id: 1,
                public_slug: "app".into(),
                title: "App Status".into(),
                subtitle: String::new(),
                is_public: true,
                check_interval_secs: 60,
                created_at: now,
                updated_at: now,
            },
            project_logo: "rocket".into(),
            project_custom_logo_url: String::new(),
            overall_state: "operational".into(),
            overall_label: "All Systems Operational".into(),
            overall_led_class: "led-running",
            overall_banner_class: "status-banner-ok",
            overall_uptime_label: "99.98%".into(),
            monitors: Vec::new(),
            active_incidents: Vec::new(),
            past_incidents: Vec::new(),
            last_checked_at: Some(now),
        };

        let dark = render_status_badge_svg(&view, "API <script>&\"", false);
        assert!(dark.contains("API &lt;script&gt;&amp;&quot;"));
        assert!(!dark.contains("<script>"));
        assert!(dark.contains("operational 99.98%"));
        assert!(dark.contains("#0d0d11"));

        let light = render_status_badge_svg(&view, "status", true);
        assert!(light.contains("#f9f6f0"));
        assert!(light.contains("#15803d"));
    }
}
