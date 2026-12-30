use crate::infra::db::SharedDatabase;
use crate::use_cases::cloud::disconnect_aws_use_case::DisconnectAwsUseCase;
use crate::use_cases::cloud::provision_aws_stack_use_case::ProvisionAwsStackUseCase;
use crate::use_cases::cloud::save_billing_pricing_use_case::SaveBillingPricingUseCase;
use crate::use_cases::cloud::scale_aws_asg_use_case::ScaleAwsAsgUseCase;

pub mod disconnect_aws_use_case;
pub mod provision_aws_stack_use_case;
pub mod save_billing_pricing_use_case;
pub mod scale_aws_asg_use_case;

pub struct CloudUseCases {
    pub provision_aws: ProvisionAwsStackUseCase,
    pub scale_aws: ScaleAwsAsgUseCase,
    pub disconnect_aws: DisconnectAwsUseCase,
    pub save_pricing: SaveBillingPricingUseCase,
}

impl CloudUseCases {
    pub fn new(db: SharedDatabase) -> Self {
        Self {
            provision_aws: ProvisionAwsStackUseCase::new(db.clone()),
            scale_aws: ScaleAwsAsgUseCase::new(db.clone()),
            disconnect_aws: DisconnectAwsUseCase::new(db.clone()),
            save_pricing: SaveBillingPricingUseCase::new(db),
        }
    }
}
