use crate::infra::api::SharedContext;
use crate::infra::api::extract::current_user::CurrentUser;
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::node::{self, NodePosture};
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Router;
use axum::extract::State;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::IntoResponse;
use axum::routing::get;

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/node", get(node_page))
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
}

async fn node_page(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
) -> Result<impl IntoResponse> {
    let port = node::configured_port();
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
    })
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
