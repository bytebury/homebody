use crate::domain::value_objects::admin_emails::AdminEmails;
use crate::infra::db::SharedDatabase;
use crate::infra::images::Images;
use crate::use_cases::user::change_profile_photo_use_case::ChangeProfilePhotoUseCase;
use crate::use_cases::user::cloud_sso_use_case::CloudSsoUseCase;
use crate::use_cases::user::delete_user_use_case::DeleteUserUseCase;
use crate::use_cases::user::manage_user_billing_use_case::ManageUserBillingUseCase;
use crate::use_cases::user::process_plan_expirations_use_case::ProcessPlanExpirationsUseCase;
use crate::use_cases::user::prune_sign_ins_use_case::PruneSignInsUseCase;
use crate::use_cases::user::register_user_use_case::RegisterUserUseCase;
use crate::use_cases::user::reviewer_sign_in_use_case::ReviewerSignInUseCase;
use crate::use_cases::user::search_use_case::SearchUseCase;
use crate::use_cases::user::send_sign_in_code_use_case::SendSignInCodeUseCase;
use crate::use_cases::user::sign_up_with_email_use_case::SignUpWithEmailUseCase;
use crate::use_cases::user::update_profile_use_case::UpdateProfileUseCase;
use crate::use_cases::user::update_user_use_case::UpdateUserUseCase;
use crate::use_cases::user::verify_sign_in_code_use_case::VerifySignInCodeUseCase;
use std::sync::Arc;

pub mod change_profile_photo_use_case;
pub mod cloud_sso_use_case;
pub mod delete_user_use_case;
pub mod manage_user_billing_use_case;
pub mod process_plan_expirations_use_case;
pub mod prune_sign_ins_use_case;
pub mod register_user_use_case;
pub mod reviewer_sign_in_use_case;
pub mod search_use_case;
pub mod send_sign_in_code_use_case;
pub mod sign_up_with_email_use_case;
pub mod update_profile_use_case;
pub mod update_user_use_case;
pub mod verify_sign_in_code_use_case;

pub struct UserUseCases {
    pub change_profile_photo: ChangeProfilePhotoUseCase,
    pub update_profile: UpdateProfileUseCase,
    pub update_user: UpdateUserUseCase,
    pub delete_user: DeleteUserUseCase,
    pub manage_billing: ManageUserBillingUseCase,
    pub cloud_sso: CloudSsoUseCase,
    pub register: RegisterUserUseCase,
    pub reviewer_sign_in: ReviewerSignInUseCase,
    pub search: SearchUseCase,
    pub send_sign_in_code: SendSignInCodeUseCase,
    pub sign_up_with_email: SignUpWithEmailUseCase,
    pub verify_sign_in_code: VerifySignInCodeUseCase,
    pub prune_sign_ins: PruneSignInsUseCase,
    pub process_plan_expirations: ProcessPlanExpirationsUseCase,
}

impl UserUseCases {
    pub fn new(db: SharedDatabase, admins: Arc<AdminEmails>, images: Images) -> Self {
        Self {
            change_profile_photo: ChangeProfilePhotoUseCase::new(db.clone(), images.clone()),
            update_profile: UpdateProfileUseCase::new(db.clone(), images.clone()),
            update_user: UpdateUserUseCase::new(db.clone()),
            delete_user: DeleteUserUseCase::new(db.clone(), images.clone()),
            manage_billing: ManageUserBillingUseCase::new(db.clone()),
            cloud_sso: CloudSsoUseCase::new(db.clone()),
            register: RegisterUserUseCase::new(db.clone(), admins.clone(), images.clone()),
            reviewer_sign_in: ReviewerSignInUseCase::new(
                db.clone(),
                admins.clone(),
                images.clone(),
            ),
            search: SearchUseCase::new(db.clone()),
            send_sign_in_code: SendSignInCodeUseCase::new(db.clone()),
            sign_up_with_email: SignUpWithEmailUseCase::new(db.clone(), admins.clone(), images),
            verify_sign_in_code: VerifySignInCodeUseCase::new(db.clone(), admins),
            prune_sign_ins: PruneSignInsUseCase::new(db.clone()),
            process_plan_expirations: ProcessPlanExpirationsUseCase::new(db),
        }
    }
}
