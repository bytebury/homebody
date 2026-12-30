use crate::domain::one_time_passcode;
use crate::domain::user::{CreateUser, SignUp, SignUpForm, User};
use crate::domain::value_objects::email::Email;
use crate::infra::api::SharedContext;
use crate::infra::api::auth_test;
#[cfg(debug_assertions)]
use crate::infra::api::extract::current_user::CurrentUser;
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::api::extract::real_ip::RealIp;
use crate::infra::auth::github;
use crate::infra::auth::google;
use crate::infra::auth::jwt::{Jwt, SESSION_DAYS, UserClaims};
use crate::infra::auth::local_auth;
use crate::infra::auth::oauth_state::{OAuthState, is_allowed_target};
use crate::infra::connect;
use crate::infra::origin;
use crate::infra::rate_limit;
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Router;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum_extra::extract::cookie::{self, Cookie};
use axum_extra::extract::{CookieJar, Form};
use std::net::{IpAddr, SocketAddr};

const OAUTH_NONCE_COOKIE: &str = "oauth_nonce";
const OAUTH_PKCE_COOKIE: &str = "oauth_pkce";
const SIGN_IN_NEXT_COOKIE: &str = "sign_in_next";
const OAUTH_COOKIE_MINUTES: i64 = 15;

#[derive(Template, WebTemplate)]
#[template(path = "finish_sign_in.html")]
struct FinishSignInTemplate {
    shared: SharedContext,
    provider_url: &'static str,
    provider_label: &'static str,
}

#[derive(Template, WebTemplate)]
#[template(path = "sign_in.html")]
struct SignInTemplate {
    shared: SharedContext,
    /// `true` once a code has (maybe) been emailed — swaps the email field
    /// for the code field.
    code_sent: bool,
    /// The code being entered verifies a new email sign-up rather than
    /// signing an existing account in — only the copy changes.
    sign_up: bool,
    email: String,
    error_message: Option<String>,
    resent: bool,
    ttl_minutes: i64,
    /// Shows the quick local dev sign-in panel on localhost in debug builds.
    show_dev_sign_in: bool,
    /// True when this self-hosted node is already linked to a `homebody.cloud` account.
    show_cloud_sso: bool,
    /// True when accessing a self-hosted Homebody server remotely (not localhost).
    remote_self_hosted: bool,
}

impl SignInTemplate {
    async fn new(state: &SharedState, show_dev_sign_in: bool, remote_self_hosted: bool) -> Self {
        let is_cloud = connect::is_relay_enabled();
        let show_cloud_sso = if is_cloud {
            false
        } else {
            connect::load_client(state.db.as_ref())
                .await
                .ok()
                .flatten()
                .is_some_and(|c| c.is_linked_to_cloud())
        };
        Self {
            shared: SharedContext::new(state)
                .await
                .with_canonical_path("/sign-in")
                .with_meta(PageMeta::new().title("Sign in")),
            code_sent: false,
            sign_up: false,
            email: String::new(),
            error_message: None,
            resent: false,
            ttl_minutes: one_time_passcode::TTL_MINUTES,
            show_dev_sign_in,
            show_cloud_sso,
            remote_self_hosted,
        }
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "sign_up.html")]
struct SignUpTemplate {
    shared: SharedContext,
    /// `true` once the account exists and a code has (maybe) been emailed —
    /// swaps the sign-up form for the code field.
    code_sent: bool,
    first_name: String,
    last_name: String,
    email: String,
    error_message: Option<String>,
    resent: bool,
    ttl_minutes: i64,
}

impl SignUpTemplate {
    async fn new(state: &SharedState) -> Self {
        Self {
            shared: SharedContext::new(state)
                .await
                .with_canonical_path("/sign-up")
                .with_meta(PageMeta::new().title("Sign up")),
            code_sent: false,
            first_name: String::new(),
            last_name: String::new(),
            email: String::new(),
            error_message: None,
            resent: false,
            ttl_minutes: one_time_passcode::TTL_MINUTES,
        }
    }
}

#[derive(Debug, Deserialize)]
struct SendCodeForm {
    email: String,
    #[serde(default)]
    sign_up: bool,
    #[serde(default)]
    resend: bool,
}

#[derive(Debug, Deserialize)]
struct VerifyCodeForm {
    email: String,
    code: String,
    #[serde(default)]
    sign_up: bool,
}

#[derive(Debug, Deserialize)]
struct AuthRequest {
    code: String,
    state: String,
}

#[derive(Debug, Deserialize)]
struct SignInQuery {
    #[serde(default)]
    next: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SignOutQuery {
    redirect: Option<String>,
}

#[cfg(debug_assertions)]
#[derive(Debug, Deserialize)]
struct DevSignInForm {
    email: String,
    #[serde(default)]
    role: String,
}

#[cfg(debug_assertions)]
#[derive(Debug, Deserialize)]
struct DevSwitchTierForm {
    role: String,
}

pub fn routes() -> Router<SharedState> {
    // Each of these sends an email or checks a code, so they're limited per
    // IP. Not while the test-auth shim is on: the Playwright suite sends
    // every request from one IP.
    let mut limited = Router::new()
        .route("/sign-in/code", post(send_sign_in_code))
        .route("/sign-in/code/verify", post(verify_sign_in_code))
        .route("/sign-up", post(sign_up_with_email));
    if !auth_test::is_enabled() {
        limited = limited.route_layer(axum::middleware::from_fn(rate_limit::limit_auth));
    }
    let router = Router::new()
        .merge(limited)
        .route("/sign-in", get(sign_in_page))
        .route("/sign-up", get(sign_up_page))
        .route("/auth/google", get(sign_in_with_google))
        .route("/auth/google/callback", get(sign_in_with_google_callback))
        .route("/auth/github", get(sign_in_with_github))
        .route("/auth/github/callback", get(sign_in_with_github_callback))
        .route("/settings/github/connect", get(connect_github_account))
        .route("/auth/cloud-sso/start", post(start_cloud_sso))
        .route("/auth/cloud-sso", get(complete_cloud_sso))
        .route("/auth/pair", get(complete_device_pair))
        .route("/auth", delete(sign_out));

    #[cfg(debug_assertions)]
    let router = router
        .route("/auth/dev", post(dev_sign_in))
        .route("/auth/dev/tier", post(dev_switch_tier));

    router
}

/// Returns `true` if the request carries proxy/tunnel forwarding headers
/// indicating it came through Cloudflare Tunnel or a reverse proxy rather than
/// directly from the local machine's browser.
fn has_proxy_forwarding_headers(headers: &HeaderMap) -> bool {
    if headers.contains_key("cf-connecting-ip")
        || headers.contains_key("cf-ray")
        || headers.contains_key("x-forwarded-for")
        || headers.contains_key("x-forwarded-host")
        || headers.contains_key("x-forwarded-proto")
        || headers.contains_key("forwarded")
    {
        return true;
    }
    if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok())
        && !real_ip
            .trim()
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    {
        return true;
    }
    false
}

fn detect_container_default_gateway() -> Option<IpAddr> {
    let raw = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3
            && cols[1] == "00000000"
            && let Ok(hex_le) = u32::from_str_radix(cols[2], 16)
            && hex_le != 0
        {
            let bytes = hex_le.to_ne_bytes();
            return Some(IpAddr::V4(std::net::Ipv4Addr::from(bytes)));
        }
    }
    None
}

fn container_default_gateway() -> Option<IpAddr> {
    static GATEWAY: std::sync::LazyLock<Option<IpAddr>> =
        std::sync::LazyLock::new(detect_container_default_gateway);
    *GATEWAY
}

/// True for loopback peers AND, when running inside Docker (`HOMEBODY_CONTAINER=1`),
/// the container's own default bridge gateway IP (e.g. `172.17.0.1` forwarding
/// `127.0.0.1:4480->8080/tcp`). Sibling app containers on attached `homebody-*`
/// bridge networks are NOT trusted as localhost.
fn is_local_or_docker_peer_for_mode(
    ip: IpAddr,
    container_mode: bool,
    docker_gateway: Option<IpAddr>,
) -> bool {
    let canonical = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        other => other,
    };
    if canonical.is_loopback() {
        return true;
    }
    if !container_mode {
        return false;
    }
    if let Some(gw) = docker_gateway {
        return canonical == gw;
    }
    // Fallback when `/proc/net/route` is unavailable: only trust `.1` private
    // bridge gateway addresses, never arbitrary sibling container IPs.
    matches!(canonical, IpAddr::V4(v4) if v4.is_private() && v4.octets()[3] == 1)
}

/// Whether the request is eligible for the localhost development sign-in
/// experience: requires a debug build, a loopback TCP peer, a direct localhost
/// `Host` header, and no proxy/tunnel forwarding headers.
fn is_local_dev_sign_in_allowed(headers: &HeaderMap, peer: SocketAddr) -> bool {
    cfg!(debug_assertions)
        && peer.ip().is_loopback()
        && !has_proxy_forwarding_headers(headers)
        && origin::is_local_request(headers)
}

/// True when a self-hosted Homebody server is being accessed remotely (e.g.
/// `https://my-node.homebody.nexus` from a laptop or phone) rather than locally
/// on `localhost`/`127.0.0.1`.
fn is_remote_self_hosted(headers: &HeaderMap) -> bool {
    !connect::is_relay_enabled() && !origin::is_local_request(headers)
}

/// Self-hosted Homebody servers have no outbound mailer or Google OAuth client,
/// so email OTP, sign-up, and Google OAuth are only served on `homebody.cloud`.
fn ensure_cloud_hub() -> Result<()> {
    if !connect::is_relay_enabled() {
        return Err(AppError::Forbidden(
            "Self-hosted Homebody servers sign in through homebody.cloud.".into(),
        ));
    }
    Ok(())
}

/// Extracts `("localhost" | "127.0.0.1", port)` strictly when the request arrived
/// directly from a local/Docker-bridge TCP peer with a loopback `Host` header
/// and NO proxy/tunnel headers, preventing remote attackers over Cloudflare
/// Tunnel from spoofing localhost to claim an unlinked home server.
fn extract_local_return_params(
    headers: &HeaderMap,
    peer: SocketAddr,
) -> Option<(&'static str, u16)> {
    let container_mode = crate::infra::node::is_container_mode();
    let gw = if container_mode {
        container_default_gateway()
    } else {
        None
    };
    extract_local_return_params_for_mode(headers, peer, container_mode, gw)
}

fn extract_local_return_params_for_mode(
    headers: &HeaderMap,
    peer: SocketAddr,
    container_mode: bool,
    docker_gateway: Option<IpAddr>,
) -> Option<(&'static str, u16)> {
    if !is_local_or_docker_peer_for_mode(peer.ip(), container_mode, docker_gateway)
        || has_proxy_forwarding_headers(headers)
    {
        return None;
    }
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())?;
    let (bare, port_str) = match host.rsplit_once(':') {
        Some((h, p)) if !host.starts_with('[') => (h, Some(p)),
        _ => (host, None),
    };
    let normalized_host = if bare.eq_ignore_ascii_case("localhost") {
        "localhost"
    } else if bare == "127.0.0.1" {
        "127.0.0.1"
    } else {
        return None;
    };
    let port = match port_str {
        Some(p) => p.parse::<u16>().ok().filter(|&n| n > 0)?,
        None => 80,
    };
    Some((normalized_host, port))
}

fn consume_sign_in_next(cookies: CookieJar, headers: &HeaderMap) -> (CookieJar, String) {
    let next = cookies
        .get(SIGN_IN_NEXT_COOKIE)
        .map(|c| c.value().to_string())
        .filter(|path| is_local_path(path))
        .unwrap_or_else(|| "/".to_string());
    let secure = origin::is_https(Some(headers));
    let cookies = cookies.remove(
        Cookie::build(SIGN_IN_NEXT_COOKIE)
            .path("/")
            .http_only(true)
            .same_site(cookie::SameSite::Lax)
            .secure(secure),
    );
    (cookies, next)
}

async fn sign_in_page(
    State(state): State<SharedState>,
    MaybeCurrentUser(user): MaybeCurrentUser,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Query(query): Query<SignInQuery>,
    headers: HeaderMap,
    mut cookies: CookieJar,
) -> impl IntoResponse {
    let valid_next = query.next.filter(|p| is_local_path(p));
    if user.is_some() {
        let dest = valid_next.unwrap_or_else(|| "/".to_string());
        return redirect!(&dest, &headers);
    }
    if let Some(next) = valid_next {
        let secure = origin::is_https(Some(&headers));
        let cookie = Cookie::build((SIGN_IN_NEXT_COOKIE, next))
            .path("/")
            .max_age(::cookie::time::Duration::minutes(OAUTH_COOKIE_MINUTES))
            .http_only(true)
            .same_site(cookie::SameSite::Lax)
            .secure(secure);
        cookies = cookies.add(cookie);
    }
    let remote = is_remote_self_hosted(&headers);
    let show_dev = !remote && is_local_dev_sign_in_allowed(&headers, peer);
    (cookies, SignInTemplate::new(&state, show_dev, remote).await).into_response()
}

#[derive(Debug, Deserialize)]
struct TokenQuery {
    #[serde(default)]
    token: String,
}

/// Starts 1-click federated SSO via `homebody.cloud`.
/// - If already linked: bounces through `homebody.cloud/connect/nodes/{id}/open`.
/// - On first-time localhost setup (not yet connected/linked): registers this
///   home server with `homebody.cloud` and sends the user straight to the
///   1-click Link & Sign In page so setup completes in one step with zero
///   local mailer or `ADMIN_EMAILS` configuration.
async fn start_cloud_sso(
    State(state): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    if connect::is_relay_enabled() {
        return Ok(redirect!("/sign-in", &headers));
    }

    let db = state.db.as_ref();
    let local_return = extract_local_return_params(&headers, peer);
    let show_dev = local_return.is_some() && is_local_dev_sign_in_allowed(&headers, peer);

    let mut cfg = connect::load_client(db).await?;
    if cfg.as_ref().is_some_and(|c| !c.is_linked_to_cloud()) {
        let _ = connect::sync_client_link_status(db).await;
        cfg = connect::load_client(db).await?;
    }

    if let Some(cfg) = cfg.as_ref().filter(|c| c.is_linked_to_cloud()) {
        let mut url = format!("{}/connect/nodes/{}/open", cfg.relay_url, cfg.node_id);
        if let Some((host, port)) = local_return {
            url.push_str(&format!("?local_host={host}&local_port={port}"));
        }
        return Ok(redirect!(&url, &headers));
    }

    // Security: only someone physically on localhost (or SSH-tunneled to the
    // Docker host's loopback port) can initialize and claim an unlinked server.
    let Some((local_host, local_port)) = local_return else {
        let mut tpl = SignInTemplate::new(&state, show_dev, is_remote_self_hosted(&headers)).await;
        tpl.error_message = Some(
            "Open http://localhost:<port>/sign-in directly on this server (or via an SSH tunnel) to link and sign in for the first time.".to_string(),
        );
        return Ok(tpl.into_response());
    };

    if cfg.is_none()
        && let Err(err) = connect::instant_client_connect(db, None, None, Some(local_port)).await
    {
        let mut tpl = SignInTemplate::new(&state, show_dev, false).await;
        tpl.error_message = Some(err.to_string());
        return Ok(tpl.into_response());
    }

    let claim = match connect::start_client_link(db).await {
        Ok(c) => c,
        Err(err) => {
            let mut tpl = SignInTemplate::new(&state, show_dev, false).await;
            tpl.error_message = Some(err.to_string());
            return Ok(tpl.into_response());
        }
    };

    let sep = if claim.claim_url.contains('?') {
        '&'
    } else {
        '?'
    };
    let url = format!(
        "{}{sep}local_host={local_host}&local_port={local_port}",
        claim.claim_url
    );
    Ok(redirect!(&url, &headers))
}

/// Completes 1-click federated SSO from `homebody.cloud` by verifying the
/// single-use 60-second handoff token with `homebody.cloud` using this node's
/// bearer token, then signing the verified owner in locally as Admin.
async fn complete_cloud_sso(
    State(state): State<SharedState>,
    RealIp(ip): RealIp,
    headers: HeaderMap,
    cookies: CookieJar,
    Query(query): Query<TokenQuery>,
) -> Result<impl IntoResponse> {
    use crate::domain::avatar;
    use crate::domain::sign_in::SignIn;
    use crate::domain::user::{AuthProvider, Role};

    if connect::is_relay_enabled() {
        return Err(AppError::NotFound("Not found.".into()));
    }

    let payload = connect::verify_client_sso_token(state.db.as_ref(), &query.token).await?;
    let db = state.db.as_ref();
    let email = Email::parse(&payload.email)?;
    let auth_provider = if payload.auth_provider.eq_ignore_ascii_case("google") {
        AuthProvider::Google
    } else if payload.auth_provider.eq_ignore_ascii_case("github") {
        AuthProvider::Github
    } else {
        AuthProvider::Email
    };
    let is_oauth = auth_provider.is_oauth();
    let synced_image_url = if payload.image_url.trim().is_empty() {
        avatar::random()
    } else {
        payload.image_url.clone()
    };

    let profile_snapshot = CreateUser {
        country_id: None,
        region_id: None,
        city_id: None,
        email: email.to_string(),
        first_name: payload.first_name.clone(),
        last_name: payload.last_name.clone(),
        full_name: payload.full_name.clone(),
        image_url: synced_image_url,
        role: Role::Admin,
        verified: true,
        auth_provider,
        locked: false,
        last_known_ip: ip.clone(),
    };

    let user = match User::find_by_email(db, email.as_str()).await {
        Ok(u) => {
            if is_oauth {
                User::convert_to_oauth(db, u.id, &profile_snapshot).await?;
                User::find_by_id(db, u.id).await?
            } else {
                if !u.verified {
                    User::mark_verified(db, u.id).await?;
                }
                u
            }
        }
        Err(AppError::NotFound(_)) => User::create(db, &profile_snapshot).await?,
        Err(err) => return Err(err),
    };

    // The verified linked owner or shared team member gets local admin access.
    if !user.is_admin() {
        User::set_role(db, user.id, &Role::Admin).await?;
    }
    // Mirror the user's homebody.cloud teams & members onto this self-hosted node
    // so local projects and teammates share the exact same teams.
    if !payload.teams.is_empty()
        && let Err(err) =
            crate::domain::team::Team::sync_from_cloud(db, &user, &payload.teams).await
    {
        warn!(user_id = user.id, %err, "failed to sync homebody.cloud teams during SSO");
    }
    let sign_in = CreateUser::from_existing(&user, ip);
    let user = User::update_sign_in_fields(db, user.id, &sign_in, false).await?;
    SignIn::record(db, user.id, &user.last_known_ip, None, None, None).await?;
    info!(user_id = user.id, "signed in via homebody.cloud SSO");
    crate::infra::alerts::emit_sign_in_for_user(
        state.db.clone(),
        user.id,
        "via homebody.cloud SSO",
        &user.last_known_ip,
        "sign-in-sso",
    );

    Ok((
        cookies.add(auth_cookie(&user)?),
        redirect!("/projects", &headers),
    ))
}

/// Completes 1-click QR phone pairing (single-use 5-minute cryptographic token).
async fn complete_device_pair(
    State(state): State<SharedState>,
    RealIp(ip): RealIp,
    headers: HeaderMap,
    cookies: CookieJar,
    Query(query): Query<TokenQuery>,
) -> Result<impl IntoResponse> {
    use crate::domain::sign_in::SignIn;

    let db = state.db.as_ref();
    let user = local_auth::consume_pair_token(db, &query.token).await?;
    let sign_in = CreateUser::from_existing(&user, ip);
    let user = User::update_sign_in_fields(db, user.id, &sign_in, false).await?;
    SignIn::record(db, user.id, &user.last_known_ip, None, None, None).await?;
    info!(user_id = user.id, "signed in via QR phone pairing");

    let dest = if user.is_admin() && !connect::is_relay_enabled() {
        "/projects"
    } else {
        "/"
    };
    Ok((cookies.add(auth_cookie(&user)?), redirect!(dest, &headers)))
}

async fn sign_up_page(
    State(state): State<SharedState>,
    MaybeCurrentUser(user): MaybeCurrentUser,
    headers: HeaderMap,
) -> impl IntoResponse {
    if user.is_some() {
        return redirect!("/", &headers);
    }
    if !connect::is_relay_enabled() {
        return redirect!("/sign-in", &headers);
    }
    SignUpTemplate::new(&state).await.into_response()
}

/// Instant local-development sign-in: debug builds on loopback only. Never
/// compiled into release builds.
#[cfg(debug_assertions)]
async fn dev_sign_in(
    State(state): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    cookies: CookieJar,
    Form(form): Form<DevSignInForm>,
) -> Result<impl IntoResponse> {
    use crate::domain::avatar;
    use crate::domain::sign_in::SignIn;
    use crate::domain::user::{AuthProvider, Role};

    if !is_local_dev_sign_in_allowed(&headers, peer) {
        return Err(AppError::Forbidden(
            "Local dev sign-in is only available on localhost in debug builds.".to_string(),
        ));
    }

    let db = state.db.as_ref();
    let email = Email::parse(&form.email)?;
    let role = Role::from(form.role);
    let ip = peer.ip().to_string();
    let local_part = email.as_str().split('@').next().unwrap_or("dev");
    let first_name = {
        let mut chars = local_part.chars();
        match chars.next() {
            Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
            None => "Local".to_string(),
        }
    };
    let full_name = format!("{first_name} Dev");

    let user = match User::find_by_email(db, email.as_str()).await {
        Ok(user) => {
            if !user.verified {
                User::mark_verified(db, user.id).await?;
            }
            user
        }
        Err(AppError::NotFound(_)) => {
            User::create(
                db,
                &CreateUser {
                    country_id: None,
                    region_id: None,
                    city_id: None,
                    email: email.to_string(),
                    first_name,
                    last_name: Some("Dev".to_string()),
                    full_name,
                    image_url: avatar::random(),
                    role: role.clone(),
                    verified: true,
                    auth_provider: AuthProvider::Email,
                    locked: false,
                    last_known_ip: ip.clone(),
                },
            )
            .await?
        }
        Err(error) => return Err(error),
    };

    User::set_role(db, user.id, &role).await?;
    let sign_in = CreateUser::from_existing(&user, ip);
    let user = User::update_sign_in_fields(db, user.id, &sign_in, false).await?;
    SignIn::record(db, user.id, &user.last_known_ip, None, None, None).await?;
    info!(user_id = user.id, role = %role, "local dev sign-in");
    crate::infra::alerts::emit_sign_in_for_user(
        state.db.clone(),
        user.id,
        format!("locally ({role})"),
        &user.last_known_ip,
        "sign-in-dev",
    );

    let (cookies, next) = consume_sign_in_next(cookies, &headers);
    Ok((cookies.add(auth_cookie(&user)?), redirect!(&next, &headers)))
}

/// Switches the signed-in user's tier in-place: debug builds on loopback only.
/// Never compiled into release builds.
#[cfg(debug_assertions)]
async fn dev_switch_tier(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    cookies: CookieJar,
    Form(form): Form<DevSwitchTierForm>,
) -> Result<impl IntoResponse> {
    use crate::domain::user::Role;

    if !is_local_dev_sign_in_allowed(&headers, peer) {
        return Err(AppError::Forbidden(
            "Local dev tier switcher is only available on localhost in debug builds.".to_string(),
        ));
    }

    let role = match form.role.trim().to_ascii_lowercase().as_str() {
        "free" => Role::Free,
        "professional" | "pro" => Role::Professional,
        "admin" => Role::Admin,
        _ => return Err(AppError::BadRequest("Invalid tier.".to_string())),
    };

    let db = state.db.as_ref();
    User::set_role(db, user.id, &role).await?;
    let updated = User::find_by_id(db, user.id).await?;
    info!(user_id = updated.id, role = %updated.role, "local dev tier switched");

    let dest = referer_local_path(&headers).unwrap_or_else(|| "/".to_string());
    Ok((
        cookies.add(auth_cookie(&updated)?),
        redirect!(&dest, &headers),
    ))
}

#[cfg(debug_assertions)]
fn referer_local_path(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(axum::http::header::REFERER)?.to_str().ok()?;
    let parsed = url::Url::parse(raw).ok()?;
    let path = match parsed.query() {
        Some(query) => format!("{}?{}", parsed.path(), query),
        None => parsed.path().to_string(),
    };
    is_local_path(&path).then_some(path)
}

/// Creates an unverified account and emails it a code. Entering the code on
/// `/sign-in/code/verify` verifies the account and signs it in. As with
/// `send_sign_in_code`, an address that already has an account gets the same
/// response, so this can't be used to probe for accounts.
///
/// A visitor from a locked country, or on an IP a locked account uses, is sent home before anything is validated,
/// created, or emailed, and with no message. The check keys on the IP alone,
/// so it can't be used to probe for accounts either.
async fn sign_up_with_email(
    State(state): State<SharedState>,
    RealIp(ip_addr): RealIp,
    headers: HeaderMap,
    Form(form): Form<SignUpForm>,
) -> Result<impl IntoResponse> {
    ensure_cloud_hub()?;
    if state
        .user_use_cases
        .register
        .blocks_sign_up(&ip_addr)
        .await?
    {
        return Ok(redirect!("/", &headers));
    }

    let page = SignUpTemplate {
        first_name: form.first_name.clone(),
        last_name: form.last_name.clone(),
        email: form.email.clone(),
        ..SignUpTemplate::new(&state).await
    };

    let sign_up = match SignUp::try_from(form) {
        Ok(sign_up) => sign_up,
        Err(AppError::BadRequest(message)) => {
            return Ok(SignUpTemplate {
                error_message: Some(message),
                ..page
            }
            .into_response());
        }
        Err(error) => return Err(error),
    };

    state
        .user_use_cases
        .sign_up_with_email
        .execute(&sign_up, &ip_addr)
        .await?;

    Ok(SignUpTemplate {
        code_sent: true,
        email: sign_up.email.to_string(),
        ..page
    }
    .into_response())
}

/// Emails a sign-in code. The response is the same whether or not the address
/// has an account, so this can't be used to probe for accounts.
async fn send_sign_in_code(
    State(state): State<SharedState>,
    RealIp(ip_addr): RealIp,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    cookies: CookieJar,
    Form(form): Form<SendCodeForm>,
) -> Result<impl IntoResponse> {
    ensure_cloud_hub()?;
    let show_dev = is_local_dev_sign_in_allowed(&headers, peer);
    let page = SignInTemplate {
        email: form.email.trim().to_string(),
        sign_up: form.sign_up,
        ..SignInTemplate::new(&state, show_dev, false).await
    };

    let email = match Email::parse(&form.email) {
        Ok(email) => email,
        Err(AppError::BadRequest(message)) => {
            return Ok(SignInTemplate {
                error_message: Some(message),
                ..page
            }
            .into_response());
        }
        Err(error) => return Err(error),
    };

    // An address on the "Reviewer sign-in" toggle's list is signed straight
    // in: its owner is an outside reviewer who can't read the inbox a code
    // would go to.
    if let Some(user) = state
        .user_use_cases
        .reviewer_sign_in
        .execute(&email, &ip_addr)
        .await?
    {
        let (cookies, next) = consume_sign_in_next(cookies, &headers);
        return Ok((cookies.add(auth_cookie(&user)?), redirect!(&next, &headers)).into_response());
    }

    state
        .user_use_cases
        .send_sign_in_code
        .execute(&email)
        .await?;

    Ok(SignInTemplate {
        code_sent: true,
        email: email.to_string(),
        resent: form.resend,
        ..page
    }
    .into_response())
}

async fn verify_sign_in_code(
    State(state): State<SharedState>,
    RealIp(ip_addr): RealIp,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    cookies: CookieJar,
    Form(form): Form<VerifyCodeForm>,
) -> Result<impl IntoResponse> {
    ensure_cloud_hub()?;
    let verified = match Email::parse(&form.email) {
        Ok(email) => {
            state
                .user_use_cases
                .verify_sign_in_code
                .execute(&email, &form.code)
                .await
        }
        Err(error) => Err(error),
    };
    let user = match verified {
        Ok(user) => user,
        Err(AppError::BadRequest(message)) => {
            let show_dev = is_local_dev_sign_in_allowed(&headers, peer);
            return Ok(SignInTemplate {
                code_sent: true,
                sign_up: form.sign_up,
                email: form.email.trim().to_string(),
                error_message: Some(message),
                ..SignInTemplate::new(&state, show_dev, false).await
            }
            .into_response());
        }
        Err(error) => return Err(error),
    };

    // Same path a Google sign-in takes, so the location and lock signals are
    // refreshed.
    let mut sign_in = CreateUser::from_existing(&user, ip_addr);
    let user = state
        .user_use_cases
        .register
        .sign_in(Some(user), &mut sign_in)
        .await?;

    if user.locked || !user.verified {
        return Ok(redirect!("/", &headers));
    }

    crate::infra::alerts::emit_sign_in_for_user(
        state.db.clone(),
        user.id,
        "with one-time code",
        &user.last_known_ip,
        "sign-in-otp",
    );

    let (cookies, next) = consume_sign_in_next(cookies, &headers);
    Ok((cookies.add(auth_cookie(&user)?), redirect!(&next, &headers)).into_response())
}

async fn sign_in_with_google(headers: HeaderMap, cookies: CookieJar) -> Result<impl IntoResponse> {
    ensure_cloud_hub()?;
    google::ensure_configured()?;
    let origin = origin::resolve(Some(&headers));
    let nonce = OAuthState::new_nonce();
    let (url, pkce_verifier) = google::auth_url(&origin, &nonce)?;

    // Pin this flow to this browser with both a nonce and a PKCE verifier.
    // If the callback lands in a different browser context (common on mobile),
    // the cookies won't match and we route through an interstitial; PKCE also
    // prevents a stolen/relayed authorization code from being redeemed by a
    // different browser session.
    let secure = origin::is_https(Some(&headers));
    let max_age = ::cookie::time::Duration::minutes(OAUTH_COOKIE_MINUTES);
    let nonce_cookie = Cookie::build((OAUTH_NONCE_COOKIE, nonce))
        .path("/")
        .max_age(max_age)
        .http_only(true)
        .same_site(cookie::SameSite::Lax)
        .secure(secure);
    let pkce_cookie = Cookie::build((OAUTH_PKCE_COOKIE, pkce_verifier))
        .path("/")
        .max_age(max_age)
        .http_only(true)
        .same_site(cookie::SameSite::Lax)
        .secure(secure);
    let cookies = cookies.add(nonce_cookie).add(pkce_cookie);

    Ok((cookies, redirect!(url.as_str(), &headers)))
}

async fn sign_in_with_google_callback(
    State(state): State<SharedState>,
    Query(params): Query<AuthRequest>,
    RealIp(ip_addr): RealIp,
    headers: HeaderMap,
    cookies: CookieJar,
) -> Result<impl IntoResponse> {
    ensure_cloud_hub()?;
    google::ensure_configured()?;
    let oauth_state = OAuthState::verify(&params.state)
        .map_err(|_| AppError::BadRequest("Invalid or expired OAuth state.".to_string()))?;

    let our_origin = origin::resolve(Some(&headers));

    // If state points elsewhere, we're the registered proxy — forward the
    // code+state onward without consuming them. Google's token endpoint only
    // checks that `redirect_uri` matches between authorize and exchange (a
    // string comparison, not a live callback), so the destination env can
    // complete the exchange using the same prod URL we used here.
    if oauth_state.target != our_origin {
        if !is_allowed_target(&oauth_state.target) {
            return Err(AppError::Forbidden("OAuth target not allowed.".to_string()));
        }
        let mut relay = url::Url::parse(&oauth_state.target)
            .and_then(|origin| origin.join("/auth/google/callback"))
            .map_err(|_| AppError::Forbidden("OAuth target not allowed.".to_string()))?;
        relay
            .query_pairs_mut()
            .append_pair("code", &params.code)
            .append_pair("state", &params.state);
        return Ok(redirect!(relay.as_str(), &headers).into_response());
    }

    // The browser that started this flow set `oauth_nonce` to `state.nonce`.
    // If it's missing/different, the callback landed in a different browser
    // (Custom Tabs handoff, in-app browser → system browser, etc.) — render
    // an interstitial that restarts the flow in *this* browser so the auth
    // cookie ends up where the user actually is.
    let nonce_matches = cookies
        .get(OAUTH_NONCE_COOKIE)
        .map(|c| c.value() == oauth_state.nonce)
        .unwrap_or(false);
    let pkce_verifier = cookies
        .get(OAUTH_PKCE_COOKIE)
        .map(|c| c.value().to_string());
    let Some(pkce_verifier) = pkce_verifier.filter(|_| nonce_matches) else {
        return Ok(FinishSignInTemplate {
            shared: SharedContext::new(&state)
                .await
                .with_canonical_path("/auth/google")
                .with_meta(PageMeta::private("Finish signing in")),
            provider_url: "/auth/google",
            provider_label: "Continue with Google",
        }
        .into_response());
    };

    let secure = origin::is_https(Some(&headers));
    let clear_oauth_cookies = |jar: CookieJar| {
        jar.remove(
            Cookie::build(OAUTH_NONCE_COOKIE)
                .path("/")
                .http_only(true)
                .same_site(cookie::SameSite::Lax)
                .secure(secure),
        )
        .remove(
            Cookie::build(OAUTH_PKCE_COOKIE)
                .path("/")
                .http_only(true)
                .same_site(cookie::SameSite::Lax)
                .secure(secure),
        )
    };

    let mut create_user = google::exchange_code(&params.code, &pkce_verifier).await?;
    create_user.last_known_ip = ip_addr;

    // An address Google hasn't verified proves nothing about who owns it.
    // Refuse before touching any existing account (otherwise an unverified
    // login from a locked IP/country could lock or mutate a victim's account).
    if !create_user.verified {
        return Ok((
            clear_oauth_cookies(cookies),
            redirect!("/sign-in", &headers),
        )
            .into_response());
    }

    // A first-time sign-in that trips a lock signal never creates an account.
    // Existing accounts fall through to `execute`, which locks them instead.
    if state
        .user_use_cases
        .register
        .blocks_new_account(&create_user.email, &create_user.last_known_ip)
        .await?
    {
        return Ok((clear_oauth_cookies(cookies), redirect!("/", &headers)).into_response());
    }

    let user = state
        .user_use_cases
        .register
        .execute(&mut create_user)
        .await?;

    // Locked or unverified accounts never get a session.
    if user.locked || !user.verified {
        let target = if user.locked { "/" } else { "/sign-in" };
        return Ok((clear_oauth_cookies(cookies), redirect!(target, &headers)).into_response());
    }

    let (cookies, next) = consume_sign_in_next(clear_oauth_cookies(cookies), &headers);
    let cookies = cookies.add(auth_cookie(&user)?);
    crate::infra::alerts::emit_sign_in_for_user(
        state.db.clone(),
        user.id,
        "with Google",
        &user.last_known_ip,
        "sign-in-google",
    );

    Ok((cookies, redirect!(&next, &headers)).into_response())
}

async fn sign_in_with_github(headers: HeaderMap, cookies: CookieJar) -> Result<impl IntoResponse> {
    ensure_cloud_hub()?;
    github::ensure_configured()?;
    let origin = origin::resolve(Some(&headers));
    let nonce = OAuthState::new_nonce();
    let (url, pkce_verifier) = github::auth_url(&origin, &nonce)?;

    let secure = origin::is_https(Some(&headers));
    let max_age = ::cookie::time::Duration::minutes(OAUTH_COOKIE_MINUTES);
    let nonce_cookie = Cookie::build((OAUTH_NONCE_COOKIE, nonce))
        .path("/")
        .max_age(max_age)
        .http_only(true)
        .same_site(cookie::SameSite::Lax)
        .secure(secure);
    let pkce_cookie = Cookie::build((OAUTH_PKCE_COOKIE, pkce_verifier))
        .path("/")
        .max_age(max_age)
        .http_only(true)
        .same_site(cookie::SameSite::Lax)
        .secure(secure);
    let cookies = cookies.add(nonce_cookie).add(pkce_cookie);

    Ok((cookies, redirect!(url.as_str(), &headers)))
}

#[derive(Deserialize, Default)]
struct ConnectGitHubQuery {
    #[serde(default)]
    next: String,
}

fn sanitize_github_connect_next(raw: &str) -> String {
    let trimmed = raw.trim();
    if is_local_path(trimmed) && trimmed.len() <= 200 {
        trimmed.to_string()
    } else {
        "/settings?tab=github".to_string()
    }
}

/// Starts a 1-click GitHub OAuth flow for ANY signed-in user to connect their
/// own GitHub repositories for deploying apps and auto-syncing webhooks.
async fn connect_github_account(
    CurrentUser(user): CurrentUser,
    Query(query): Query<ConnectGitHubQuery>,
    headers: HeaderMap,
    cookies: CookieJar,
) -> Result<impl IntoResponse> {
    github::ensure_configured()?;
    let next_path = sanitize_github_connect_next(&query.next);
    let target = format!("connect:{}:{next_path}", user.id);
    let nonce = OAuthState::new_nonce();
    let (url, pkce_verifier) = github::connect_auth_url(&target, &nonce)?;

    let secure = origin::is_https(Some(&headers));
    let max_age = ::cookie::time::Duration::minutes(OAUTH_COOKIE_MINUTES);
    let nonce_cookie = Cookie::build((OAUTH_NONCE_COOKIE, nonce))
        .path("/")
        .max_age(max_age)
        .http_only(true)
        .same_site(cookie::SameSite::Lax)
        .secure(secure);
    let pkce_cookie = Cookie::build((OAUTH_PKCE_COOKIE, pkce_verifier))
        .path("/")
        .max_age(max_age)
        .http_only(true)
        .same_site(cookie::SameSite::Lax)
        .secure(secure);
    let cookies = cookies.add(nonce_cookie).add(pkce_cookie);

    Ok((cookies, redirect!(url.as_str(), &headers)))
}

async fn sign_in_with_github_callback(
    State(state): State<SharedState>,
    MaybeCurrentUser(current_user): MaybeCurrentUser,
    Query(params): Query<AuthRequest>,
    RealIp(ip_addr): RealIp,
    headers: HeaderMap,
    cookies: CookieJar,
) -> Result<impl IntoResponse> {
    github::ensure_configured()?;
    let oauth_state = OAuthState::verify(&params.state)
        .map_err(|_| AppError::BadRequest("Invalid or expired OAuth state.".to_string()))?;

    let secure = origin::is_https(Some(&headers));
    let clear_oauth_cookies = |jar: CookieJar| {
        jar.remove(
            Cookie::build(OAUTH_NONCE_COOKIE)
                .path("/")
                .http_only(true)
                .same_site(cookie::SameSite::Lax)
                .secure(secure),
        )
        .remove(
            Cookie::build(OAUTH_PKCE_COOKIE)
                .path("/")
                .http_only(true)
                .same_site(cookie::SameSite::Lax)
                .secure(secure),
        )
    };

    // Per-user GitHub repo connection flow (`GET /settings/github/connect`).
    if let Some(rest) = oauth_state.target.strip_prefix("connect:") {
        let mut parts = rest.splitn(2, ':');
        let expected_user_id = parts
            .next()
            .and_then(|s| s.parse::<PrimaryKey>().ok())
            .ok_or_else(|| AppError::BadRequest("Invalid GitHub connect state.".to_string()))?;
        let next_path =
            sanitize_github_connect_next(parts.next().unwrap_or("/settings?tab=github"));

        let Some(user) = current_user else {
            return Ok((
                clear_oauth_cookies(cookies),
                redirect!("/sign-in?next=%2Fsettings%3Ftab%3Dgithub", &headers),
            )
                .into_response());
        };
        let nonce_matches = cookies
            .get(OAUTH_NONCE_COOKIE)
            .map(|c| c.value() == oauth_state.nonce)
            .unwrap_or(false);
        let pkce_verifier = cookies
            .get(OAUTH_PKCE_COOKIE)
            .map(|c| c.value().to_string());
        let Some(pkce_verifier) =
            pkce_verifier.filter(|_| nonce_matches && user.id == expected_user_id)
        else {
            return Ok((
                clear_oauth_cookies(cookies),
                redirect!("/settings?tab=github&github_err=state", &headers),
            )
                .into_response());
        };

        let (login, access_token) =
            match github::exchange_repo_code(&params.code, &pkce_verifier).await {
                Ok(pair) => pair,
                Err(_) => {
                    return Ok((
                        clear_oauth_cookies(cookies),
                        redirect!("/settings?tab=github&github_err=exchange", &headers),
                    )
                        .into_response());
                }
            };

        crate::infra::source_picker::save_user_github_auth(
            state.db.as_ref(),
            user.id,
            &login,
            &access_token,
        )
        .await?;

        let dest = if next_path == "/settings?tab=github" {
            "/settings?tab=github&connected=github".to_string()
        } else {
            next_path
        };
        return Ok((clear_oauth_cookies(cookies), redirect!(&dest, &headers)).into_response());
    }

    ensure_cloud_hub()?;
    let our_origin = origin::resolve(Some(&headers));

    if oauth_state.target != our_origin {
        if !is_allowed_target(&oauth_state.target) {
            return Err(AppError::Forbidden("OAuth target not allowed.".to_string()));
        }
        let mut relay = url::Url::parse(&oauth_state.target)
            .and_then(|origin| origin.join("/auth/github/callback"))
            .map_err(|_| AppError::Forbidden("OAuth target not allowed.".to_string()))?;
        relay
            .query_pairs_mut()
            .append_pair("code", &params.code)
            .append_pair("state", &params.state);
        return Ok(redirect!(relay.as_str(), &headers).into_response());
    }

    let nonce_matches = cookies
        .get(OAUTH_NONCE_COOKIE)
        .map(|c| c.value() == oauth_state.nonce)
        .unwrap_or(false);
    let pkce_verifier = cookies
        .get(OAUTH_PKCE_COOKIE)
        .map(|c| c.value().to_string());
    let Some(pkce_verifier) = pkce_verifier.filter(|_| nonce_matches) else {
        return Ok(FinishSignInTemplate {
            shared: SharedContext::new(&state)
                .await
                .with_canonical_path("/auth/github")
                .with_meta(PageMeta::private("Finish signing in")),
            provider_url: "/auth/github",
            provider_label: "Continue with GitHub",
        }
        .into_response());
    };

    let mut create_user = github::exchange_code(&params.code, &pkce_verifier).await?;
    create_user.last_known_ip = ip_addr;

    if !create_user.verified || create_user.email.is_empty() {
        return Ok((
            clear_oauth_cookies(cookies),
            redirect!("/sign-in", &headers),
        )
            .into_response());
    }

    if state
        .user_use_cases
        .register
        .blocks_new_account(&create_user.email, &create_user.last_known_ip)
        .await?
    {
        return Ok((clear_oauth_cookies(cookies), redirect!("/", &headers)).into_response());
    }

    let user = state
        .user_use_cases
        .register
        .execute(&mut create_user)
        .await?;

    if user.locked || !user.verified {
        let target = if user.locked { "/" } else { "/sign-in" };
        return Ok((clear_oauth_cookies(cookies), redirect!(target, &headers)).into_response());
    }

    let (cookies, next) = consume_sign_in_next(clear_oauth_cookies(cookies), &headers);
    let cookies = cookies.add(auth_cookie(&user)?);
    crate::infra::alerts::emit_sign_in_for_user(
        state.db.clone(),
        user.id,
        "with GitHub",
        &user.last_known_ip,
        "sign-in-github",
    );

    Ok((cookies, redirect!(&next, &headers)).into_response())
}

/// Whether `target` stays on this site and is safe as an HTTP `Location`
/// header value. Rejects protocol-relative URLs, backslashes (which browsers
/// normalize to `/`), ASCII control characters (including `\t`, which browsers
/// strip before URL parsing, and `\r`/`\n`), and non-ASCII bytes (which would
/// panic `axum::response::Redirect::to`).
fn is_local_path(target: &str) -> bool {
    target.starts_with('/')
        && !target.starts_with("//")
        && !target.contains('\\')
        && target.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// Whether the current request is served over HTTPS, so cookies get `Secure`.
fn is_https() -> bool {
    origin::is_https(None)
}

/// Mint the session cookie for `user`.
pub fn auth_cookie(user: &User) -> Result<Cookie<'static>> {
    let token = Jwt::generate(&UserClaims::from(user))?;
    // Without a Max-Age this is a session cookie, which browsers drop when
    // they close, long before the token itself expires.
    Ok(Cookie::build(("auth_token", token))
        .path("/")
        .max_age(::cookie::time::Duration::days(SESSION_DAYS))
        .http_only(true)
        .same_site(cookie::SameSite::Lax)
        .secure(is_https())
        .build())
}

/// Cookie removal matching `auth_cookie`'s attributes.
pub fn clear_auth_cookie() -> Cookie<'static> {
    Cookie::build("auth_token")
        .path("/")
        .http_only(true)
        .same_site(cookie::SameSite::Lax)
        .secure(is_https())
        .build()
}

async fn sign_out(
    Query(params): Query<SignOutQuery>,
    headers: HeaderMap,
    cookies: CookieJar,
) -> impl IntoResponse {
    let cookies = cookies.remove(clear_auth_cookie());
    let target = params
        .redirect
        .filter(|r| is_local_path(r))
        .unwrap_or_else(|| "/".to_string());
    (cookies, redirect!(&target, &headers))
}

#[cfg(test)]
mod tests {
    use super::{
        extract_local_return_params, extract_local_return_params_for_mode,
        is_local_dev_sign_in_allowed, is_local_path,
    };
    use axum::http::HeaderMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, value.parse().unwrap());
        }
        map
    }

    #[test]
    fn extract_local_return_params_only_accepts_loopback_hosts() {
        let local_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51234);
        let docker_bridge_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 18, 0, 1)), 51234);
        let remote_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 51234);
        assert_eq!(
            extract_local_return_params(&headers(&[("host", "localhost:9090")]), local_peer),
            Some(("localhost", 9090))
        );
        assert_eq!(
            extract_local_return_params(&headers(&[("host", "127.0.0.1:8080")]), local_peer),
            Some(("127.0.0.1", 8080))
        );
        let docker_gw = Some(docker_bridge_peer.ip());
        let sibling_container_peer =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 18, 0, 5)), 51234);
        // Bare-metal hosts reject non-loopback LAN/Docker peers even with a localhost Host header
        assert_eq!(
            extract_local_return_params_for_mode(
                &headers(&[("host", "localhost:4480")]),
                docker_bridge_peer,
                false,
                docker_gw,
            ),
            None
        );
        // Inside Docker (`HOMEBODY_CONTAINER=1`), bridge gateway forwarding 127.0.0.1:4480->8080/tcp
        // is allowed when no proxy headers are present, while sibling app containers are rejected.
        assert_eq!(
            extract_local_return_params_for_mode(
                &headers(&[("host", "localhost:4480")]),
                docker_bridge_peer,
                true,
                docker_gw,
            ),
            Some(("localhost", 4480))
        );
        assert_eq!(
            extract_local_return_params_for_mode(
                &headers(&[("host", "localhost:4480")]),
                sibling_container_peer,
                true,
                docker_gw,
            ),
            None
        );
        // Cloudflare Tunnel inside Docker is still rejected via proxy headers
        assert_eq!(
            extract_local_return_params_for_mode(
                &headers(&[
                    ("host", "localhost:4480"),
                    ("cf-connecting-ip", "203.0.113.5"),
                ]),
                docker_bridge_peer,
                true,
                docker_gw,
            ),
            None
        );
        assert_eq!(
            extract_local_return_params_for_mode(
                &headers(&[
                    ("host", "localhost:4480"),
                    ("x-forwarded-for", "203.0.113.5"),
                ]),
                docker_bridge_peer,
                true,
                docker_gw,
            ),
            None
        );
        // Remote TCP peer rejected even with spoofed Host header
        assert_eq!(
            extract_local_return_params(&headers(&[("host", "localhost:9090")]), remote_peer),
            None
        );
        // Cloudflare Tunnel / proxy headers rejected even from loopback cloudflared peer
        assert_eq!(
            extract_local_return_params(
                &headers(&[
                    ("host", "localhost:8080"),
                    ("cf-connecting-ip", "203.0.113.5"),
                ]),
                local_peer,
            ),
            None
        );
        assert_eq!(
            extract_local_return_params(
                &headers(&[("host", "omarchy.homebody.nexus")]),
                local_peer
            ),
            None
        );
        assert_eq!(
            extract_local_return_params(
                &headers(&[
                    ("host", "localhost:8080"),
                    ("x-forwarded-host", "omarchy.homebody.nexus"),
                ]),
                local_peer,
            ),
            None
        );
    }

    #[test]
    fn is_local_path_rejects_open_redirects_and_invalid_header_chars() {
        assert!(is_local_path("/"));
        assert!(is_local_path("/settings?tab=profile"));
        assert!(!is_local_path("//evil.com"));
        assert!(!is_local_path("/\\evil.com"));
        assert!(!is_local_path("/\t/evil.com"));
        assert!(!is_local_path("/\r\nSet-Cookie: a=b"));
        assert!(!is_local_path("/café"));
        assert!(!is_local_path("https://evil.com"));
    }

    #[test]
    fn sanitize_github_connect_next_blocks_open_redirects_and_backslash_tricks() {
        use super::sanitize_github_connect_next;

        assert_eq!(sanitize_github_connect_next("/projects/42"), "/projects/42");
        assert_eq!(
            sanitize_github_connect_next("//evil.com/phish"),
            "/settings?tab=github"
        );
        assert_eq!(
            sanitize_github_connect_next("/\\evil.com"),
            "/settings?tab=github"
        );
        assert_eq!(
            sanitize_github_connect_next("https://evil.com"),
            "/settings?tab=github"
        );
        assert_eq!(
            sanitize_github_connect_next("/ok\r\nX-Injected: 1"),
            "/settings?tab=github"
        );
    }

    #[test]
    fn local_dev_sign_in_requires_loopback_peer_and_local_host() {
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321);
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 54321);

        let local_headers = headers(&[("host", "localhost:8080")]);
        assert_eq!(
            is_local_dev_sign_in_allowed(&local_headers, loopback),
            cfg!(debug_assertions)
        );
        assert!(!is_local_dev_sign_in_allowed(&local_headers, remote));

        let public_host = headers(&[("host", "app.example.com")]);
        assert!(!is_local_dev_sign_in_allowed(&public_host, loopback));

        let proxied_remote = headers(&[("host", "localhost:8080"), ("x-real-ip", "203.0.113.10")]);
        assert!(!is_local_dev_sign_in_allowed(&proxied_remote, loopback));
    }

    #[cfg(debug_assertions)]
    #[test]
    fn referer_local_path_preserves_path_and_query_safely() {
        use super::referer_local_path;

        assert_eq!(
            referer_local_path(&headers(&[(
                "referer",
                "http://localhost:8080/settings?tab=profile"
            )])),
            Some("/settings?tab=profile".to_string())
        );
        assert_eq!(
            referer_local_path(&headers(&[("referer", "http://localhost:8080/releases")])),
            Some("/releases".to_string())
        );
        assert_eq!(
            referer_local_path(&headers(&[("referer", "not-a-url")])),
            None
        );
    }
}
