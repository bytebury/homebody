use crate::domain::team::Team;
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::prelude::*;
use crate::use_cases::team::update_team_use_case::ensure_locally_mutable;

pub struct ManageTeamMembersUseCase {
    db: SharedDatabase,
}

impl ManageTeamMembersUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn add_member(
        &self,
        user: &User,
        team_id: PrimaryKey,
        email: &str,
        role: &str,
    ) -> Result<()> {
        let db = self.db.as_ref();
        let team = Team::find_by_id(db, team_id).await?;
        if !Team::can_manage(db, &team, user).await? {
            return Err(AppError::Forbidden(
                "Only team owners and admins can invite members.".to_string(),
            ));
        }
        ensure_locally_mutable(&team)?;
        Team::add_member(db, team.id, email, role).await?;
        Ok(())
    }

    pub async fn update_member_role(
        &self,
        user: &User,
        team_id: PrimaryKey,
        member_id: PrimaryKey,
        role: &str,
    ) -> Result<()> {
        let db = self.db.as_ref();
        let team = Team::find_by_id(db, team_id).await?;
        if !Team::can_manage(db, &team, user).await? {
            return Err(AppError::Forbidden(
                "Only team owners and admins can update member roles.".to_string(),
            ));
        }
        ensure_locally_mutable(&team)?;

        let is_owner = Team::is_owner(db, &team, user).await?;
        let members = Team::list_members(db, team.id).await?;
        let target = members
            .iter()
            .find(|m| m.id == member_id)
            .ok_or_else(|| AppError::NotFound("Team member not found.".to_string()))?;
        if !is_owner && target.role == "admin" {
            return Err(AppError::Forbidden(
                "Only the team owner can change another admin's role.".to_string(),
            ));
        }

        Team::update_member_role(db, team.id, member_id, role).await
    }

    /// Removes a member from a team (or lets a member leave). Returns `true`
    /// when the caller removed themselves.
    pub async fn remove_member(
        &self,
        user: &User,
        team_id: PrimaryKey,
        member_id: PrimaryKey,
    ) -> Result<bool> {
        let db = self.db.as_ref();
        let team = Team::find_by_id(db, team_id).await?;

        // Check team membership BEFORE listing/decrypting members so outsiders
        // cannot probe member IDs or force PII decryption of arbitrary teams.
        let is_member = Team::is_member(db, team.id, user).await?;
        let can_manage = Team::can_manage(db, &team, user).await?;
        if !is_member && !can_manage {
            return Err(AppError::Forbidden(
                "You do not belong to this team.".to_string(),
            ));
        }
        ensure_locally_mutable(&team)?;

        let members = Team::list_members(db, team.id).await?;
        let target = members
            .iter()
            .find(|m| m.id == member_id)
            .ok_or_else(|| AppError::NotFound("Team member not found.".to_string()))?;

        let is_self = target.is_user(&user.id, &user.email);
        if !is_self && !can_manage {
            return Err(AppError::Forbidden(
                "Only team owners and admins can remove other members.".to_string(),
            ));
        }
        if !is_self && target.role == "admin" && !Team::is_owner(db, &team, user).await? {
            return Err(AppError::Forbidden(
                "Only the team owner can remove another team admin.".to_string(),
            ));
        }

        Team::remove_member(db, team.id, member_id).await?;
        Ok(is_self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::user::Role;
    use crate::test_support::insert_user;
    use sqlx::PgPool;
    use std::sync::Arc;

    #[sqlx::test]
    async fn outsider_cannot_probe_team_member_ids_via_remove(pool: PgPool) {
        let owner = insert_user(
            &pool,
            "team-own@example.com",
            Role::Professional,
            "127.0.0.1",
        )
        .await;
        let outsider = insert_user(&pool, "team-out@example.com", Role::Free, "127.0.0.2").await;
        let team = Team::create(&pool, &owner, "Alpha", "shield")
            .await
            .unwrap();
        let uc = ManageTeamMembersUseCase::new(Arc::new(pool.clone()));

        // Non-existent member ID must return Forbidden (not NotFound) for outsiders.
        let err = uc
            .remove_member(&outsider, team.id, 999_999)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Forbidden(_)));
    }
}
