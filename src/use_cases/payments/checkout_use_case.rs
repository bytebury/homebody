use crate::domain::app_settings::AppSettings;
use crate::domain::user::Role;
use crate::infra::db::SharedDatabase;
use crate::infra::origin;
use crate::infra::payments::Stripe;
use crate::prelude::*;
use shima::checkout::{CheckoutSession, CreateCheckoutSession};
use shima::{CustomerId, PriceId};

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Plan {
    MonthlyPro,
    AnnualPro,
}

impl Plan {
    fn env_var(&self) -> &'static str {
        match self {
            Plan::MonthlyPro => "STRIPE_MONTHLY_PRO",
            Plan::AnnualPro => "STRIPE_ANNUAL_PRO",
        }
    }

    fn price_from(&self, settings: &AppSettings) -> Option<String> {
        let configured = match self {
            Plan::MonthlyPro => settings.stripe_monthly_pro.trim(),
            Plan::AnnualPro => settings.stripe_annual_pro.trim(),
        };
        if !configured.is_empty() {
            return Some(configured.to_string());
        }
        env::var(self.env_var())
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Plan::MonthlyPro => "monthly_pro",
            Plan::AnnualPro => "annual_pro",
        }
    }

    pub fn role(&self) -> Role {
        match self {
            Plan::MonthlyPro | Plan::AnnualPro => Role::Professional,
        }
    }
}

impl std::str::FromStr for Plan {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "monthly_pro" => Ok(Plan::MonthlyPro),
            "annual_pro" => Ok(Plan::AnnualPro),
            other => Err(AppError::BadRequest(format!("Unknown plan {other:?}."))),
        }
    }
}

pub struct CheckoutUseCase {
    stripe: Stripe,
    db: SharedDatabase,
}

impl CheckoutUseCase {
    pub fn new(stripe: &Stripe, db: SharedDatabase) -> Self {
        Self {
            stripe: stripe.clone(),
            db,
        }
    }

    pub async fn execute(&self, customer_id: CustomerId, plan: Plan) -> Result<CheckoutSession> {
        let settings = AppSettings::load(self.db.as_ref())
            .await
            .unwrap_or_default();
        let website_url = origin::resolve(&settings.site_url, None);
        let success_url = format!("{}/checkout/success", website_url);
        let price = plan.price_from(&settings).ok_or_else(|| {
            AppError::BadRequest(format!(
                "Plan {} is not configured. Set its Stripe price ID in Admin → App settings.",
                plan.as_str()
            ))
        })?;
        let price_id = PriceId::try_from(price)
            .map_err(|e| AppError::Internal(format!("Invalid Stripe price id: {e}")))?;

        let mut session = CreateCheckoutSession::new_subscription(
            customer_id,
            price_id,
            success_url.into(),
            website_url.into(),
        );
        session.client_reference_id = Some(plan.as_str().to_string());

        CheckoutSession::create(&self.stripe.client, session)
            .await
            .map_err(Into::into)
    }
}
