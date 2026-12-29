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
use axum::extract::{Path, State};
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
}

#[derive(Template, WebTemplate)]
#[template(path = "status/show.html")]
struct StatusPageTemplate {
    shared: SharedContext,
    view: StatusPagePublicView,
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
        let view = StatusPage::build_public_view(state.db.as_ref(), page).await?;
        return Ok(render_status_json(view).into_response());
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
    let view = StatusPage::build_public_view(state.db.as_ref(), page).await?;

    Ok(StatusPageTemplate {
        shared: SharedContext::new(&state)
            .await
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
    let view = StatusPage::build_public_view(state.db.as_ref(), page).await?;
    Ok(render_status_json(view))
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

fn render_status_json(view: StatusPagePublicView) -> impl IntoResponse {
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
            "overall_state": view.overall_state,
            "overall_label": view.overall_label,
            "overall_uptime_30d": view.overall_uptime_label,
            "last_checked_at": view.last_checked_at.map(|t| t.to_rfc3339()),
            "monitors": monitors,
            "active_incidents": incidents,
        })),
    )
}
