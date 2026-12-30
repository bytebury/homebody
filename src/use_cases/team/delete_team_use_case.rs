use crate::domain::team::Team;
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::prelude::*;
use crate::use_cases::team::update_team_use_case::ensure_locally_mutable;

pub struct DeleteTeamUseCase {
    db: SharedDatabase,
}

impl DeleteTeamUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn execute(&self, user: &User, team_id: PrimaryKey) -> Result<()> {
        let db = self.db.as_ref();
        let team = Team::find_by_id(db, team_id).await?;
        if !Team::is_owner(db, &team, user).await? {
            return Err(AppError::Forbidden(
                "Only the team owner can delete this team.".to_string(),
            ));
        }
        ensure_locally_mutable(&team)?;
        Team::delete(db, team.id).await
    }
}
