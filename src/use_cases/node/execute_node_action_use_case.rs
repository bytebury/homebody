use crate::domain::user::User;
use crate::infra::connect;
use crate::infra::node::{self, ActionInput, ActionOutcome, NodeAction};
use crate::prelude::*;

pub struct ExecuteNodeActionUseCase;

impl ExecuteNodeActionUseCase {
    pub fn new() -> Self {
        Self
    }

    pub fn parse_authorized_action(&self, user: &User, action_slug: &str) -> Result<NodeAction> {
        if connect::is_relay_enabled() {
            return Err(AppError::Forbidden(
                "Host-level node actions are only available on self-hosted Homebody servers."
                    .to_string(),
            ));
        }
        if !user.is_admin() {
            return Err(AppError::Forbidden(
                "Admin privileges are required to run host actions.".to_string(),
            ));
        }
        NodeAction::parse(action_slug)
            .ok_or_else(|| AppError::NotFound("Unknown host action.".to_string()))
    }

    pub async fn execute(
        &self,
        user: &User,
        action_slug: &str,
        input: ActionInput<'_>,
    ) -> Result<(NodeAction, ActionOutcome)> {
        let action = self.parse_authorized_action(user, action_slug)?;
        let outcome = node::execute_action(action, input).await;
        Ok((action, outcome))
    }
}

impl Default for ExecuteNodeActionUseCase {
    fn default() -> Self {
        Self::new()
    }
}
