use crate::infra::db::SharedDatabase;
use crate::use_cases::team::create_team_use_case::CreateTeamUseCase;
use crate::use_cases::team::delete_team_use_case::DeleteTeamUseCase;
use crate::use_cases::team::manage_team_members_use_case::ManageTeamMembersUseCase;
use crate::use_cases::team::update_team_use_case::UpdateTeamUseCase;

pub mod create_team_use_case;
pub mod delete_team_use_case;
pub mod manage_team_members_use_case;
pub mod update_team_use_case;

pub struct TeamUseCases {
    pub create: CreateTeamUseCase,
    pub update: UpdateTeamUseCase,
    pub delete: DeleteTeamUseCase,
    pub members: ManageTeamMembersUseCase,
}

impl TeamUseCases {
    pub fn new(db: SharedDatabase) -> Self {
        Self {
            create: CreateTeamUseCase::new(db.clone()),
            update: UpdateTeamUseCase::new(db.clone()),
            delete: DeleteTeamUseCase::new(db.clone()),
            members: ManageTeamMembersUseCase::new(db),
        }
    }
}
