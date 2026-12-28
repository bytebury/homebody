use crate::domain::compute_provider::ComputeProvider;
use crate::domain::value_objects::orchestrator::ProviderKind;
use crate::infra::api::SharedContext;
use crate::infra::api::extract::current_user::CurrentUser;
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::node::{self, ActionOutcome, NodeAction, NodePosture};
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::IntoResponse;
use axum::routing::{get, post};

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/node", get(node_page))
        .route("/node/actions/{action}", post(run_node_action))
        .route("/node/actions/{action}/modal", get(action_modal))
        .route(
            "/node/download/homebody.service",
            get(download_systemd_unit),
        )
        .route(
            "/node/download/lockdown-firewall.sh",
            get(download_firewall_script),
        )
}

#[derive(Template, WebTemplate)]
#[template(path = "node/index.html")]
struct NodeIndexTemplate {
    shared: SharedContext,
    posture: Option<NodePosture>,
    port: String,
    is_admin: bool,
}

async fn node_page(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
) -> Result<impl IntoResponse> {
    let port = node::configured_port();
    let is_admin = user.as_ref().is_some_and(|u| u.is_admin());
    let (posture, meta) = match &user {
        Some(_) => (
            Some(node::inspect_node().await),
            PageMeta::private("Node & Security"),
        ),
        None => (
            None,
            PageMeta::new().title("Home Server Setup & Security").description(
                "Zero-exposure home server defaults: loopback-only binding, UFW + DOCKER-USER firewall lockdown, systemd auto-start on boot, and Tailscale private HTTPS for web & mobile PWA.",
            ),
        ),
    };

    Ok(NodeIndexTemplate {
        shared: SharedContext::new(&state)
            .await
            .with_user(user)
            .with_canonical_path("/node")
            .with_meta(meta),
        posture,
        port,
        is_admin,
    })
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_authorize_action.html")]
struct AuthorizeActionModal {
    action_slug: &'static str,
    title: &'static str,
    description: &'static str,
    preview_command: String,
    error: Option<String>,
}

async fn action_modal(
    CurrentUser(user): CurrentUser,
    Path(action_slug): Path<String>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to run host actions.".to_string(),
        ));
    }
    let action = NodeAction::parse(&action_slug)
        .ok_or_else(|| AppError::NotFound("Unknown host action.".to_string()))?;
    let os_user = node::current_os_user().await;
    let port = node::configured_port();
    Ok(AuthorizeActionModal {
        action_slug: action.slug(),
        title: action.title(),
        description: action.description(),
        preview_command: action.preview_command(&port, &os_user),
        error: None,
    })
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_tailscale_login.html")]
struct TailscaleLoginModal {
    login_url: String,
}

async fn run_node_action(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(action_slug): Path<String>,
    headers: HeaderMap,
    body: String,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to run host actions.".to_string(),
        ));
    }
    let action = NodeAction::parse(&action_slug)
        .ok_or_else(|| AppError::NotFound("Unknown host action.".to_string()))?;

    let pw = url::form_urlencoded::parse(body.as_bytes())
        .find(|(k, _)| k == "sudo_password")
        .map(|(_, v)| v.into_owned())
        .filter(|p| !p.is_empty());

    match node::execute_action(action, pw.as_deref()).await {
        ActionOutcome::Succeeded(_) => {
            if matches!(action, NodeAction::FixDocker | NodeAction::RunFullSetup)
                && let Ok(providers) =
                    ComputeProvider::list_for_user(state.db.as_ref(), user.id).await
            {
                for p in providers
                    .into_iter()
                    .filter(|p| p.kind == ProviderKind::SelfHosted)
                {
                    let _ = state.orchestrator.check_provider_health(&user, p.id).await;
                }
            }
            Ok(refresh!(&headers))
        }
        ActionOutcome::OpenLoginUrl { url } => {
            let modal = TailscaleLoginModal { login_url: url };
            Ok((
                [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
                modal,
            )
                .into_response())
        }
        ActionOutcome::NeedsPassword => {
            let os_user = node::current_os_user().await;
            let port = node::configured_port();
            let modal = AuthorizeActionModal {
                action_slug: action.slug(),
                title: action.title(),
                description: action.description(),
                preview_command: action.preview_command(&port, &os_user),
                error: None,
            };
            Ok((
                [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
                modal,
            )
                .into_response())
        }
        ActionOutcome::Failed(message) => {
            if pw.is_some() {
                let os_user = node::current_os_user().await;
                let port = node::configured_port();
                let modal = AuthorizeActionModal {
                    action_slug: action.slug(),
                    title: action.title(),
                    description: action.description(),
                    preview_command: action.preview_command(&port, &os_user),
                    error: Some(message),
                };
                Ok((
                    [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
                    modal,
                )
                    .into_response())
            } else {
                Err(AppError::BadRequest(message))
            }
        }
    }
}

async fn download_systemd_unit(CurrentUser(_user): CurrentUser) -> impl IntoResponse {
    let body = node::render_systemd_unit(&node::configured_port(), &node::configured_bind_host());
    (
        [
            (CONTENT_TYPE, "text/plain; charset=utf-8"),
            (
                CONTENT_DISPOSITION,
                "attachment; filename=\"homebody.service\"",
            ),
        ],
        body,
    )
}

async fn download_firewall_script(CurrentUser(_user): CurrentUser) -> impl IntoResponse {
    let body = node::render_firewall_script(&node::configured_port());
    (
        [
            (CONTENT_TYPE, "text/x-shellscript; charset=utf-8"),
            (
                CONTENT_DISPOSITION,
                "attachment; filename=\"lockdown-firewall.sh\"",
            ),
        ],
        body,
    )
}
