use crate::domain::team::Team;
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::prelude::*;

pub(super) fn ensure_locally_mutable(team: &Team) -> Result<()> {
    if team.cloud_team_id.is_some() {
        return Err(AppError::BadRequest(
            "This team is synced from Homebody Cloud. Manage it on homebody.cloud so changes stay in sync."
                .to_string(),
        ));
    }
    Ok(())
}

pub struct UpdateTeamUseCase {
    db: SharedDatabase,
}

impl UpdateTeamUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn execute(
        &self,
        user: &User,
        team_id: PrimaryKey,
        name: &str,
        logo: &str,
    ) -> Result<()> {
        let db = self.db.as_ref();
        let team = Team::find_by_id(db, team_id).await?;
        if !Team::can_manage(db, &team, user).await? {
            return Err(AppError::Forbidden(
                "Only team owners and admins can edit team settings.".to_string(),
            ));
        }
        ensure_locally_mutable(&team)?;
        Team::update(db, team.id, name, logo).await?;
        Ok(())
    }

    pub async fn upload_logo(&self, user: &User, team_id: PrimaryKey, bytes: &[u8]) -> Result<()> {
        let db = self.db.as_ref();
        let team = Team::find_by_id(db, team_id).await?;
        if !Team::can_manage(db, &team, user).await? {
            return Err(AppError::Forbidden(
                "Only team owners and admins can edit team settings.".to_string(),
            ));
        }
        ensure_locally_mutable(&team)?;
        Team::save_custom_logo(db, team.id, bytes).await?;
        Ok(())
    }

    pub async fn delete_logo(&self, user: &User, team_id: PrimaryKey) -> Result<()> {
        let db = self.db.as_ref();
        let team = Team::find_by_id(db, team_id).await?;
        if !Team::can_manage(db, &team, user).await? {
            return Err(AppError::Forbidden(
                "Only team owners and admins can edit team settings.".to_string(),
            ));
        }
        ensure_locally_mutable(&team)?;
        Team::clear_custom_logo(db, team.id).await
    }
}
