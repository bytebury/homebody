use crate::domain::project::{MAX_PROJECT_LOGO_BYTES, detect_raster_image_mime};
use crate::domain::team::Team;
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::prelude::*;

pub struct CreateTeamInput<'a> {
    pub name: &'a str,
    pub logo: &'a str,
    pub logo_bytes: Option<&'a [u8]>,
}

pub struct CreateTeamUseCase {
    db: SharedDatabase,
}

impl CreateTeamUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn execute(&self, user: &User, input: CreateTeamInput<'_>) -> Result<Team> {
        if !user.can_create_teams() {
            return Err(AppError::Forbidden(
                "Teams are available on the Pro plan. Upgrade your account to create a team."
                    .to_string(),
            ));
        }

        let name = input.name.trim();
        if name.is_empty() {
            return Err(AppError::BadRequest("Team name is required.".to_string()));
        }

        if let Some(bytes) = input.logo_bytes {
            if bytes.len() > MAX_PROJECT_LOGO_BYTES {
                return Err(AppError::BadRequest(
                    "Team logo must be 2 MiB or smaller.".to_string(),
                ));
            }
            if detect_raster_image_mime(bytes).is_none() {
                return Err(AppError::BadRequest(
                    "Unsupported image format. Upload a PNG, JPEG, WebP, or GIF image.".to_string(),
                ));
            }
        }

        let team = Team::create(self.db.as_ref(), user, name, input.logo).await?;
        if let Some(bytes) = input.logo_bytes
            && let Err(err) = Team::save_custom_logo(self.db.as_ref(), team.id, bytes).await
        {
            let _ = Team::delete(self.db.as_ref(), team.id).await;
            return Err(err);
        }
        Ok(team)
    }
}
