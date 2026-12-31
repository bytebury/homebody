use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::infra::payments::Stripe;
use crate::prelude::*;
use shima::customer::CreateCustomer;
use shima::{CustomerId, create_customer};

pub struct CreateCustomerUseCase {
    stripe: Stripe,
    db: SharedDatabase,
}

impl CreateCustomerUseCase {
    pub fn new(stripe: &Stripe, db: SharedDatabase) -> Self {
        Self {
            stripe: stripe.clone(),
            db,
        }
    }

    pub async fn execute(&self, user: &User) -> Result<CustomerId> {
        if let Some(existing) = &user.stripe_customer_id {
            return Ok(existing.clone());
        }
        let customer = CreateCustomer::new(&user.full_name, &user.email);
        let customer_id = create_customer!(&self.stripe.client, customer)?.id;
        if User::set_stripe_customer_id(self.db.as_ref(), user.id, &customer_id).await? {
            return Ok(customer_id);
        }
        // Lost a concurrent race to create the Stripe customer; clean up our
        // orphan best-effort before returning the winning customer id.
        let _ = shima::customer::Customer::delete(&self.stripe.client, &customer_id).await;
        User::find_by_id(self.db.as_ref(), user.id)
            .await?
            .stripe_customer_id
            .ok_or_else(|| {
                AppError::Internal("User missing stripe_customer_id after concurrent update".into())
            })
    }
}
