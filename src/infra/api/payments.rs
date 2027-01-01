use crate::SharedState;
use crate::domain::billing::{BillingPricingConfig, UserBillingAccount, format_cents};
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
    cloud_compute_enabled: bool,
    pricing: BillingPricingConfig,
    user_credit_display: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "payments/subscription_success.html")]
struct SubscriptionSuccessTemplate {
    shared: SharedContext,
    features: Vec<(String, String)>,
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
    let caps = crate::infra::capabilities::current();
    let cloud_compute_enabled = caps.cloud_compute_enabled;
    let user_id = user.id;

    let (shared, pricing_res, account_res) = tokio::join!(
        SharedContext::new(&state),
        BillingPricingConfig::load(state.db.as_ref()),
        async {
            if cloud_compute_enabled {
                UserBillingAccount::find_for_user(state.db.as_ref(), user_id).await
            } else {
                Ok(None)
            }
        }
    );

    let pricing = pricing_res.unwrap_or_default();
    let ym = Utc::now().format("%Y-%m").to_string();
    let acct = account_res.ok().flatten();
    let persistent_cents = acct
        .as_ref()
        .map(|a| a.credit_balance_cents)
        .unwrap_or(pricing.free_trial_credit_cents);
    let pro_monthly_cents = acct
        .as_ref()
        .map(|a| a.remaining_pro_monthly_credit_cents(&user.role, &pricing, &ym))
        .unwrap_or_else(|| {
            if user.role == crate::domain::user::Role::Professional {
                pricing.pro_monthly_credit_cents.max(0)
            } else {
                0
            }
        });
    let credit_cents = persistent_cents.saturating_add(pro_monthly_cents);

    let shared = shared
        .with_user(Some(user))
        .with_canonical_path("/upgrade")
        .with_meta(PageMeta::private("Upgrade"));
    Ok(UpgradeTemplate {
        shared,
        cloud_compute_enabled,
        pricing,
        user_credit_display: format_cents(credit_cents),
    }
    .into_response())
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
    CurrentUser(mut user): CurrentUser,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    if user.is_free() || (user.is_pro() && user.plan_expiry_date.is_some()) {
        // Reconcile directly with Stripe in case the browser redirect beat the
        // `checkout.session.completed` webhook by a second or two.
        if let (Some(payments), Some(customer_id)) = (
            state.payments_use_cases.as_ref(),
            user.stripe_customer_id.as_ref(),
        ) && payments
            .checkout
            .has_active_subscription(customer_id)
            .await
            .unwrap_or(false)
            && crate::domain::user::User::set_role_if_not_admin(
                state.db.as_ref(),
                user.id,
                &crate::domain::user::Role::Professional,
            )
            .await
            .unwrap_or(false)
        {
            let _ = crate::domain::user::User::clear_plan_expiry(state.db.as_ref(), user.id).await;
            let _ =
                crate::domain::billing::UserBillingAccount::resume_if_starter_credits_exhausted(
                    state.db.as_ref(),
                    user.id,
                )
                .await;
            user.role = crate::domain::user::Role::Professional;
            user.plan_expiry_date = None;
        }
    }
    if user.is_free() {
        return Ok(redirect!("/upgrade", &headers).into_response());
    }
    let caps = crate::infra::capabilities::current();
    let (shared, pricing_res) = tokio::join!(
        SharedContext::new(&state),
        BillingPricingConfig::load(state.db.as_ref()),
    );
    let pricing = pricing_res.unwrap_or_default();

    let mut features = Vec::new();
    if caps.cloud_compute_enabled {
        let credit_note = if pricing.pro_monthly_credit_cents > 0 {
            format!(
                "Includes {}/month in Cloud Compute usage credit, plus ",
                pricing.pro_monthly_credit_display()
            )
        } else {
            String::new()
        };
        features.push((
            "Cloud Compute unlocked".to_string(),
            format!(
                "{credit_note}up to {} active cloud services (up to 4 replicas each) and {} cloud builds/hr with pay-as-you-go billing and custom spend caps.",
                pricing.max_cloud_services_pro, pricing.max_builds_per_hour_pro
            ),
        ));
    }
    features.push((
        "20 Homebody Connect servers".to_string(),
        "Connect up to 20 self-hosted servers over zero-open-port *.homebody.nexus HTTPS tunnels."
            .to_string(),
    ));
    features.push((
        "Teams & shared access".to_string(),
        "Create Teams and collaborate on projects and connected servers with role-based permissions and per-team usage tracking."
            .to_string(),
    ));
    features.push((
        "Supporting Homebody".to_string(),
        "Thank you for funding ongoing Homebody development.".to_string(),
    ));

    let shared = shared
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
