use crate::domain::app_settings::AppSettings;
use crate::infra::db::SharedDatabase;
use crate::infra::origin;
use crate::infra::payments::Stripe;
use crate::prelude::*;
use shima::billing::{CreateCustomerPortalSession, CustomerPortalSession};
use shima::{CustomerId, ReturnUrl, manage_subscriptions};

pub struct ManageSubscriptionUseCase {
    stripe: Stripe,
    db: SharedDatabase,
}

impl ManageSubscriptionUseCase {
    pub fn new(stripe: &Stripe, db: SharedDatabase) -> Self {
        Self {
            stripe: stripe.clone(),
            db,
        }
    }

    pub async fn execute(&self, customer_id: CustomerId) -> Result<CustomerPortalSession> {
        let settings = AppSettings::load(self.db.as_ref())
            .await
            .unwrap_or_default();
        let website_url = origin::resolve(&settings.site_url, None);
        let return_url = ReturnUrl::from(website_url);
        let session = CreateCustomerPortalSession::new(customer_id, return_url);
        manage_subscriptions!(&self.stripe.client, session).map_err(Into::into)
    }
}
