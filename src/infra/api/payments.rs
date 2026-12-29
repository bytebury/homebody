use crate::SharedState;
use crate::infra::api::SharedContext;
use crate::infra::api::extract::current_user::CurrentUser;
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use crate::use_cases::payments::checkout_use_case::Plan;
use axum::Form;
use axum::Router;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{get, post};

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/upgrade", get(upgrade_page))
        .route("/checkout", post(checkout))
        .route("/checkout/success", get(checkout_success))
        .route("/manage-subscriptions", post(manage_subscriptions))
        .route("/stripe", post(handle_stripe_event))
}

#[derive(Template, WebTemplate)]
#[template(path = "payments/upgrade.html")]
struct UpgradeTemplate {
    shared: SharedContext,
}

#[derive(Template, WebTemplate)]
#[template(path = "payments/subscription_success.html")]
struct SubscriptionSuccessTemplate {
    shared: SharedContext,
    features: Vec<(&'static str, &'static str)>,
}

fn can_upgrade(user: &crate::domain::user::User) -> bool {
    user.is_free()
        || (user.role == crate::domain::user::Role::Professional && user.plan_expiry_date.is_some())
}

async fn upgrade_page(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    state.payments()?;
    if !can_upgrade(&user) {
        return Ok(redirect!("/", &headers).into_response());
    }
    let shared = SharedContext::new(&state)
        .await
        .with_user(Some(user))
        .with_canonical_path("/upgrade")
        .with_meta(PageMeta::private("Upgrade"));
    Ok(UpgradeTemplate { shared }.into_response())
}

#[derive(Deserialize)]
struct CheckoutForm {
    plan: Plan,
}

async fn checkout(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    Form(form): Form<CheckoutForm>,
) -> Result<impl IntoResponse> {
    // Paid (non-expiring) and admin accounts already have their plan; a second
    // subscription would bill them twice. Expiring admin-granted Pro accounts
    // may subscribe to keep their access.
    if !can_upgrade(&user) {
        return Err(AppError::Conflict(
            "You already have a paid plan.".to_string(),
        ));
    }
    let payments = state.payments()?;
    let customer_id = payments.create_customer.execute(&user).await?;

    let checkout_url = payments
        .checkout
        .execute(customer_id, form.plan)
        .await?
        .url
        .unwrap_or("/".to_string());

    Ok(redirect!(&checkout_url, &headers))
}

async fn checkout_success(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    if user.is_free() {
        return Ok(redirect!("/upgrade", &headers).into_response());
    }
    let features = vec![
        (
            "20 Homebody Connect servers",
            "Connect up to 20 self-hosted servers over zero-open-port *.homebody.nexus HTTPS tunnels.",
        ),
        (
            "Teams & shared access",
            "Create Teams and collaborate on projects and connected servers with role-based permissions.",
        ),
        (
            "Supporting Homebody",
            "Thank you for funding ongoing open-source Homebody development.",
        ),
    ];
    let shared = SharedContext::new(&state)
        .await
        .with_user(Some(user))
        .with_canonical_path("/checkout/success")
        .with_meta(PageMeta::private("Welcome"));
    Ok(SubscriptionSuccessTemplate { shared, features }.into_response())
}

async fn manage_subscriptions(
    State(state): State<SharedState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let payments = state.payments()?;
    let customer_id = payments.create_customer.execute(&user).await?;

    let portal_url = payments.manage_subscription.execute(customer_id).await?.url;

    Ok(redirect!(&portal_url, &headers))
}

async fn handle_stripe_event(
    State(state): State<SharedState>,
    headers: HeaderMap,
    body: String,
) -> Result<impl IntoResponse> {
    state
        .payments()?
        .handle_stripe_event
        .execute(&headers, &body)
        .await
}
