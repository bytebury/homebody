use crate::domain::user::{Role, User};
use crate::infra::db::SharedDatabase;
use crate::infra::payments::Stripe;
use crate::prelude::*;
use crate::use_cases::payments::checkout_use_case::Plan;
use axum::http::HeaderMap;
use shima::checkout::CheckoutSession;
use shima::subscription::{Subscription, SubscriptionStatus};
use shima::webhook::event::ShimaEvent;
use shima::{CustomerId, SubscriptionId};
use std::str::FromStr;

pub struct HandleStripeEventUseCase {
    stripe: Stripe,
    db: SharedDatabase,
}

impl HandleStripeEventUseCase {
    pub fn new(stripe: &Stripe, db: SharedDatabase) -> Self {
        Self {
            stripe: stripe.clone(),
            db,
        }
    }

    /// Applies a Stripe event to the account it belongs to.
    ///
    /// The subscription's status decides the plan: active or trialing keeps
    /// it, and canceled, unpaid, paused or expired takes it away. A failed
    /// invoice changes nothing by itself, since Stripe keeps retrying the card
    /// and only marks the subscription unpaid once it gives up. Admins keep
    /// their role whatever Stripe says, and events for customers this app
    /// doesn't know (e.g. one deleted along with its user) are acknowledged
    /// so Stripe stops retrying them.
    pub async fn execute(&self, headers: &HeaderMap, body: &str) -> Result<()> {
        let (customer, role, ended_subscription_id) =
            match self.stripe.listener.process(headers, body)? {
                // Delayed payment methods complete the session unpaid and settle
                // later via `async_payment_succeeded`, so only grant access once
                // fulfilled.
                ShimaEvent::CheckoutSessionCompleted(session)
                | ShimaEvent::CheckoutSessionAsyncPaymentSucceeded(session)
                    if session.is_fulfilled() =>
                {
                    let (customer, role) = fulfilled_plan(&session)?;
                    (customer, role, None)
                }
                ShimaEvent::CustomerSubscriptionUpdated(subscription) => {
                    match plan_change(subscription.status) {
                        // A subscription that recovered (e.g. the card was fixed
                        // after a failed payment) gets its plan back.
                        PlanChange::Grant => (subscription.customer, Role::Professional, None),
                        PlanChange::Revoke => {
                            (subscription.customer, Role::Free, Some(subscription.id))
                        }
                        PlanChange::Keep => return Ok(()),
                    }
                }
                ShimaEvent::CustomerSubscriptionDeleted(subscription) => {
                    (subscription.customer, Role::Free, Some(subscription.id))
                }
                _ => return Ok(()),
            };

        let user = match User::find_by_stripe_customer_id(self.db.as_ref(), &customer).await {
            Ok(user) => user,
            Err(AppError::NotFound(_)) => {
                warn!("ignoring a Stripe event for a customer with no account");
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        // Admins keep their role whatever Stripe says. An account already on
        // `role` with no admin-granted end date has nothing to change.
        if user.is_admin() || (user.role == role && user.plan_expiry_date.is_none()) {
            return Ok(());
        }

        // Confirm live subscription state with Stripe before changing roles so
        // out-of-order/retried grant webhooks cannot re-grant access after a
        // cancellation, and an expiring/deleted subscription cannot revoke
        // access while another active/trialing/past_due subscription remains.
        if let Some(ended_id) = ended_subscription_id {
            let subscriptions =
                Subscription::list_for_customer(&self.stripe.client, &customer).await?;
            if has_another_retaining_subscription(&subscriptions, &ended_id) {
                return Ok(());
            }
        } else if role == Role::Professional
            && Subscription::active_for_customer(&self.stripe.client, &customer)
                .await?
                .is_none()
        {
            return Ok(());
        }

        let mut tx = self.db.begin().await?;
        // Guard against a concurrent promotion to Admin while the Stripe API
        // call above was in flight.
        if !User::set_role_if_not_admin(&mut *tx, user.id, &role).await? {
            return Ok(());
        }
        // Stripe now owns this plan's lifecycle, so any admin-granted expiry
        // date must go — otherwise the scheduler would downgrade a paying
        // customer on the old deadline.
        User::clear_plan_expiry(&mut *tx, user.id).await?;
        tx.commit().await?;
        if role == Role::Professional {
            let _ =
                crate::domain::billing::UserBillingAccount::resume_if_starter_credits_exhausted(
                    self.db.as_ref(),
                    user.id,
                )
                .await;
        }
        Ok(())
    }
}

/// The customer and plan a fulfilled checkout grants.
fn fulfilled_plan(session: &CheckoutSession) -> Result<(CustomerId, Role)> {
    let customer = session.customer.clone().ok_or_else(|| {
        AppError::BadRequest("checkout.session.completed missing customer".into())
    })?;
    let plan = session.client_reference_id.as_deref().ok_or_else(|| {
        AppError::BadRequest("checkout.session.completed missing client_reference_id".into())
    })?;
    Ok((customer, Plan::from_str(plan)?.role()))
}

#[derive(Debug, PartialEq, Eq)]
enum PlanChange {
    Grant,
    Revoke,
    Keep,
}

/// What a subscription in `status` means for the customer's plan. `past_due`
/// keeps it while Stripe retries the payment, and `incomplete` is a first
/// payment still in progress; checkout grants the plan once it settles.
fn plan_change(status: SubscriptionStatus) -> PlanChange {
    match status {
        SubscriptionStatus::Active | SubscriptionStatus::Trialing => PlanChange::Grant,
        SubscriptionStatus::Canceled | SubscriptionStatus::Unpaid | SubscriptionStatus::Paused => {
            PlanChange::Revoke
        }
        SubscriptionStatus::PastDue
        | SubscriptionStatus::Incomplete
        | SubscriptionStatus::IncompleteExpired
        | SubscriptionStatus::Unknown => PlanChange::Keep,
    }
}

/// Whether any subscription other than `ended_id` still entitles the customer
/// to keep their paid plan (`active`, `trialing`, or `past_due`).
fn has_another_retaining_subscription(
    subscriptions: &[Subscription],
    ended_id: &SubscriptionId,
) -> bool {
    subscriptions.iter().any(|sub| {
        &sub.id != ended_id
            && matches!(
                sub.status,
                SubscriptionStatus::Active
                    | SubscriptionStatus::Trialing
                    | SubscriptionStatus::PastDue
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sub(id: &str, status: SubscriptionStatus) -> Subscription {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "customer": "cus_test123",
            "status": status,
        }))
        .unwrap()
    }

    #[test]
    fn another_active_or_past_due_subscription_prevents_revocation() {
        let ended: SubscriptionId = "sub_abandoned".parse().unwrap();
        assert!(has_another_retaining_subscription(
            &[
                sub("sub_abandoned", SubscriptionStatus::IncompleteExpired),
                sub("sub_live", SubscriptionStatus::Active),
            ],
            &ended,
        ));
        assert!(has_another_retaining_subscription(
            &[sub("sub_retrying", SubscriptionStatus::PastDue)],
            &ended,
        ));
        assert!(!has_another_retaining_subscription(
            &[
                sub("sub_abandoned", SubscriptionStatus::Active),
                sub("sub_other", SubscriptionStatus::Canceled),
            ],
            &ended,
        ));
    }

    #[test]
    fn a_retrying_or_abandoned_incomplete_payment_keeps_the_plan() {
        assert_eq!(plan_change(SubscriptionStatus::PastDue), PlanChange::Keep);
        assert_eq!(
            plan_change(SubscriptionStatus::IncompleteExpired),
            PlanChange::Keep
        );
    }

    #[test]
    fn a_recovered_subscription_gets_the_plan_back() {
        assert_eq!(plan_change(SubscriptionStatus::Active), PlanChange::Grant);
        assert_eq!(plan_change(SubscriptionStatus::Trialing), PlanChange::Grant);
    }

    #[test]
    fn an_unpaid_or_ended_subscription_loses_the_plan() {
        for status in [
            SubscriptionStatus::Unpaid,
            SubscriptionStatus::Canceled,
            SubscriptionStatus::Paused,
        ] {
            assert_eq!(plan_change(status), PlanChange::Revoke, "{status}");
        }
    }
}
