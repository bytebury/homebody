use crate::domain::compute_provider::ComputeProvider;
use crate::domain::value_objects::orchestrator::ProviderKind;
use crate::infra::api::SharedContext;
use crate::infra::api::extract::current_user::CurrentUser;
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::node::{
    self, ActionInput, ActionOutcome, NodeAction, NodePosture, NodeSectionDetails,
};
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
        .route("/node/inspect/{section}", get(inspect_section_modal))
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
                "Zero-exposure home server defaults: loopback-only binding, UFW + DOCKER-USER firewall lockdown, systemd auto-start on boot, and $0 pluggable remote access (WireGuard QR, Cloudflare Tunnel, or Tailscale).",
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
    tunnel_token: String,
    wg_host: String,
    error: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_cloudflare_tunnel.html")]
struct CloudflareTunnelModal {
    port: String,
    error: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_wireguard_setup.html")]
struct WireGuardSetupModal {
    error: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_tailscale_login.html")]
struct TailscaleLoginModal {
    login_url: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_inspect_section.html")]
struct InspectSectionModal {
    details: NodeSectionDetails,
    is_admin: bool,
}

async fn inspect_section_modal(
    CurrentUser(user): CurrentUser,
    Path(section): Path<String>,
) -> Result<impl IntoResponse> {
    let details = node::inspect_section(&section)
        .await
        .ok_or_else(|| AppError::NotFound("Unknown node section.".to_string()))?;
    Ok(InspectSectionModal {
        details,
        is_admin: user.is_admin(),
    })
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
    let port = node::configured_port();

    match action {
        NodeAction::StartCloudflareTunnel => {
            Ok(CloudflareTunnelModal { port, error: None }.into_response())
        }
        NodeAction::StartWireGuard => Ok(WireGuardSetupModal { error: None }.into_response()),
        _ => {
            let os_user = node::current_os_user().await;
            Ok(AuthorizeActionModal {
                action_slug: action.slug(),
                title: action.title(),
                description: action.description(),
                preview_command: action.preview_command(&port, &os_user),
                tunnel_token: String::new(),
                wg_host: String::new(),
                error: None,
            }
            .into_response())
        }
    }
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

    let mut pw = None;
    let mut tunnel_token = None;
    let mut wg_host = None;
    for (k, v) in url::form_urlencoded::parse(body.as_bytes()) {
        let val = v.into_owned();
        if val.is_empty() {
            continue;
        }
        match k.as_ref() {
            "sudo_password" => pw = Some(val),
            "tunnel_token" => tunnel_token = Some(val),
            "wg_host" => wg_host = Some(val),
            _ => {}
        }
    }

    // If user clicked the quick button for Cloudflare Tunnel without a token yet, open its config modal.
    if action == NodeAction::StartCloudflareTunnel && tunnel_token.is_none() {
        let modal = CloudflareTunnelModal {
            port: node::configured_port(),
            error: None,
        };
        return Ok((
            [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
            modal,
        )
            .into_response());
    }

    let outcome = node::execute_action(
        action,
        ActionInput {
            sudo_password: pw.as_deref(),
            tunnel_token: tunnel_token.as_deref(),
            wg_host: wg_host.as_deref(),
        },
    )
    .await;

    match outcome {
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
                tunnel_token: tunnel_token.unwrap_or_default(),
                wg_host: wg_host.unwrap_or_default(),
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
                    tunnel_token: tunnel_token.unwrap_or_default(),
                    wg_host: wg_host.unwrap_or_default(),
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
