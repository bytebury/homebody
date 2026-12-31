use crate::domain::project::{
    MAX_PROJECT_LOGO_BYTES, detect_raster_image_mime, normalize_logo,
    normalize_logo_preserving_custom,
};
use crate::domain::user::User;
use crate::domain::value_objects::email::Email;
use crate::domain::value_objects::slug::Slug;
use crate::prelude::*;
use rand::RngExt;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Team {
    pub id: PrimaryKey,
    pub owner_user_id: PrimaryKey,
    pub cloud_team_id: Option<PrimaryKey>,
    pub name: String,
    pub slug: Slug,
    pub logo: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TeamMember {
    pub id: PrimaryKey,
    pub team_id: PrimaryKey,
    pub user_id: Option<PrimaryKey>,
    pub email: String,
    pub role: String,
    pub created_at: DateTime<Utc>,
}

impl TeamMember {
    pub fn is_owner(&self) -> bool {
        self.role == "owner"
    }

    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }

    pub fn is_user(&self, user_id: &PrimaryKey, email: &str) -> bool {
        self.user_id == Some(*user_id)
            || (self.user_id.is_none() && self.email.eq_ignore_ascii_case(email.trim()))
    }
}

#[derive(Debug, Clone)]
pub struct TeamSummary {
    pub team: Team,
    pub member_count: i64,
    pub project_count: i64,
    pub my_role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncedCloudTeamMember {
    pub email: String,
    pub role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncedCloudTeam {
    pub cloud_id: PrimaryKey,
    pub name: String,
    pub slug: String,
    pub logo: String,
    #[serde(default)]
    pub members: Vec<SyncedCloudTeamMember>,
}

fn random_slug_suffix() -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::rng();
    (0..4)
        .map(|_| CHARS[rng.random_range(0..CHARS.len())] as char)
        .collect()
}

impl Team {
    pub fn is_custom_logo(&self) -> bool {
        self.logo.starts_with("custom:")
    }

    pub fn custom_logo_url(&self) -> String {
        if let Some(hash) = self.logo.strip_prefix("custom:")
            && !hash.is_empty()
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return format!("/teams/{}/logo?v={hash}", self.id);
        }
        String::new()
    }

    pub async fn find_by_id<'e, E>(exec: E, id: PrimaryKey) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let row = sqlx::query_as!(
            Team,
            r#"
            SELECT id, owner_user_id, cloud_team_id, name,
                   slug as "slug: Slug",
                   logo, created_at, updated_at
              FROM teams
             WHERE id = $1
            "#,
            id
        )
        .fetch_optional(exec)
        .await?
        .ok_or_else(|| AppError::NotFound("Team not found.".to_string()))?;
        Ok(row)
    }

    /// Creates a new team owned by `owner` and inserts the owner membership row.
    /// Requires a Professional (or Admin) account.
    pub async fn create(db: &PgPool, owner: &User, raw_name: &str, raw_logo: &str) -> Result<Self> {
        if !owner.can_create_teams() {
            return Err(AppError::Forbidden(
                "Creating teams requires a Professional plan.".to_string(),
            ));
        }
        let name = raw_name.trim();
        if name.is_empty() || name.chars().count() > 80 {
            return Err(AppError::BadRequest(
                "Team name must be between 1 and 80 characters.".to_string(),
            ));
        }
        let logo = normalize_logo(raw_logo, "bolt");
        let base_slug = Slug::from_name(name)?;
        let mut attempt_slug = base_slug.clone();
        let mut tx = db.begin().await?;
        let mut team = None;
        for attempt in 0..5 {
            let res = sqlx::query_as!(
                Team,
                r#"
                INSERT INTO teams (owner_user_id, name, slug, logo)
                VALUES ($1, $2, $3, $4)
                RETURNING id, owner_user_id, cloud_team_id, name,
                          slug as "slug: Slug",
                          logo, created_at, updated_at
                "#,
                owner.id,
                name,
                attempt_slug.as_str(),
                logo,
            )
            .fetch_one(&mut *tx)
            .await;
            match res {
                Ok(created) => {
                    team = Some(created);
                    break;
                }
                Err(sqlx::Error::Database(ref db_err))
                    if db_err.is_unique_violation() && attempt < 4 =>
                {
                    tx.rollback().await?;
                    tx = db.begin().await?;
                    attempt_slug =
                        Slug::parse(&format!("{}-{}", base_slug.as_str(), random_slug_suffix()))?;
                }
                Err(err) => return Err(err.into()),
            }
        }
        let team = team.ok_or_else(|| {
            AppError::Conflict("Could not allocate a unique team slug. Please try again.".into())
        })?;

        let owner_email = owner.email.trim().to_ascii_lowercase();
        let owner_email_hash = crate::infra::encryption::email_hash(&owner_email);
        let owner_email_enc = crate::infra::encryption::encrypt(&owner_email)?;
        sqlx::query!(
            r#"
            INSERT INTO team_members (team_id, user_id, email, email_hash, role)
            VALUES ($1, $2, $3, $4, 'owner')
            ON CONFLICT (team_id, email_hash) WHERE email_hash <> '' DO UPDATE
               SET user_id = EXCLUDED.user_id,
                   email = EXCLUDED.email,
                   role = 'owner'
            "#,
            team.id,
            owner.id,
            owner_email_enc,
            owner_email_hash,
        )
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(team)
    }

    pub async fn update(
        db: &PgPool,
        id: PrimaryKey,
        raw_name: &str,
        raw_logo: &str,
    ) -> Result<Self> {
        let name = raw_name.trim();
        if name.is_empty() || name.chars().count() > 80 {
            return Err(AppError::BadRequest(
                "Team name must be between 1 and 80 characters.".to_string(),
            ));
        }
        let logo = normalize_logo_preserving_custom(raw_logo, "bolt");
        let row = sqlx::query_as!(
            Team,
            r#"
            UPDATE teams
               SET name = $1,
                   logo = $2,
                   updated_at = NOW()
             WHERE id = $3
            RETURNING id, owner_user_id, cloud_team_id, name,
                      slug as "slug: Slug",
                      logo, created_at, updated_at
            "#,
            name,
            logo,
            id,
        )
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::NotFound("Team not found.".to_string()))?;
        Ok(row)
    }

    pub async fn save_custom_logo(
        db: &PgPool,
        team_id: PrimaryKey,
        bytes: &[u8],
    ) -> Result<String> {
        if bytes.is_empty() {
            return Err(AppError::BadRequest(
                "Please select an image file to upload.".to_string(),
            ));
        }
        if bytes.len() > MAX_PROJECT_LOGO_BYTES {
            return Err(AppError::BadRequest(
                "Team logo must be 2 MiB or smaller.".to_string(),
            ));
        }
        let Some(content_type) = detect_raster_image_mime(bytes) else {
            return Err(AppError::BadRequest(
                "Unsupported image format. Upload a PNG, JPEG, WebP, or GIF image.".to_string(),
            ));
        };

        let digest = Sha256::digest(bytes);
        let version_hash: String = digest[..6].iter().map(|b| format!("{b:02x}")).collect();
        let marker = format!("custom:{version_hash}");

        let mut tx = db.begin().await?;
        sqlx::query!(
            r#"
            INSERT INTO team_logos (team_id, content_type, data, version_hash, updated_at)
            VALUES ($1, $2, $3, $4, NOW())
            ON CONFLICT (team_id) DO UPDATE SET
                content_type = EXCLUDED.content_type,
                data = EXCLUDED.data,
                version_hash = EXCLUDED.version_hash,
                updated_at = NOW()
            "#,
            team_id,
            content_type,
            bytes,
            version_hash,
        )
        .execute(&mut *tx)
        .await?;

        sqlx::query!(
            "UPDATE teams SET logo = $1, updated_at = NOW() WHERE id = $2",
            marker,
            team_id,
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        Ok(version_hash)
    }

    pub async fn load_custom_logo(
        db: &PgPool,
        team_id: PrimaryKey,
    ) -> Result<Option<(String, Vec<u8>, String)>> {
        let row = sqlx::query!(
            "SELECT content_type, data, version_hash FROM team_logos WHERE team_id = $1",
            team_id,
        )
        .fetch_optional(db)
        .await?;
        Ok(row.map(|r| (r.content_type, r.data, r.version_hash)))
    }

    pub async fn clear_custom_logo(db: &PgPool, team_id: PrimaryKey) -> Result<()> {
        let mut tx = db.begin().await?;
        sqlx::query!("DELETE FROM team_logos WHERE team_id = $1", team_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query!(
            "UPDATE teams SET logo = 'bolt', updated_at = NOW() WHERE id = $1 AND logo LIKE 'custom:%'",
            team_id,
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn delete(db: &PgPool, id: PrimaryKey) -> Result<()> {
        sqlx::query!("DELETE FROM teams WHERE id = $1", id)
            .execute(db)
            .await?;
        Ok(())
    }

    /// Binds any pending email invitations matching `user.email` to `user.id`.
    /// Called on sign-in / verification rather than on hot read paths.
    pub async fn bind_pending_invites(db: &PgPool, user: &User) -> Result<()> {
        let email_hash = crate::infra::encryption::email_hash(&user.email);
        sqlx::query!(
            "UPDATE team_members SET user_id = $1 WHERE user_id IS NULL AND email_hash = $2",
            user.id,
            email_hash,
        )
        .execute(db)
        .await?;
        Ok(())
    }

    /// Updates `team_members.email` and `email_hash` whenever a user's email
    /// address changes, preventing stale email hashes from granting access to a
    /// future registrant of the old address.
    pub async fn update_member_email_for_user<'e, E>(
        exec: E,
        user_id: PrimaryKey,
        new_email: &str,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let normalized = new_email.trim().to_ascii_lowercase();
        let email_hash = crate::infra::encryption::email_hash(&normalized);
        let email_enc = crate::infra::encryption::encrypt(&normalized)?;
        sqlx::query!(
            r#"
            UPDATE team_members
               SET email = $2,
                   email_hash = $3
             WHERE user_id = $1
            "#,
            user_id,
            email_enc,
            email_hash,
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    /// Lightweight existence check for whether `user` owns or belongs to at
    /// least one team (used to decide whether to show the Teams nav link to
    /// Free accounts).
    pub async fn user_has_any(db: &PgPool, user: &User) -> bool {
        let email_hash = crate::infra::encryption::email_hash(&user.email);
        sqlx::query_scalar!(
            r#"
            SELECT EXISTS(
                SELECT 1
                  FROM teams t
                 WHERE t.cloud_team_id IS NULL AND t.owner_user_id = $1
                UNION ALL
                SELECT 1
                  FROM team_members m
                 WHERE m.user_id = $1 OR (m.user_id IS NULL AND m.email_hash = $2)
            ) AS "exists!"
            "#,
            user.id,
            email_hash,
        )
        .fetch_one(db)
        .await
        .unwrap_or(false)
    }

    /// Lists every team `user` owns or belongs to.
    pub async fn list_for_user(db: &PgPool, user: &User) -> Result<Vec<Self>> {
        let email_hash = crate::infra::encryption::email_hash(&user.email);

        let rows = sqlx::query_as!(
            Team,
            r#"
            SELECT DISTINCT t.id, t.owner_user_id, t.cloud_team_id, t.name,
                   t.slug as "slug: Slug",
                   t.logo, t.created_at, t.updated_at
              FROM teams t
              LEFT JOIN team_members m ON m.team_id = t.id
             WHERE (t.cloud_team_id IS NULL AND t.owner_user_id = $1)
                OR m.user_id = $1
                OR (m.user_id IS NULL AND m.email_hash = $2)
             ORDER BY t.updated_at DESC, t.id DESC
            "#,
            user.id,
            email_hash,
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn list_summaries_for_user(db: &PgPool, user: &User) -> Result<Vec<TeamSummary>> {
        let email_hash = crate::infra::encryption::email_hash(&user.email);

        let rows = sqlx::query!(
            r#"
            SELECT t.id,
                   t.owner_user_id,
                   t.cloud_team_id,
                   t.name,
                   t.slug as "slug: Slug",
                   t.logo,
                   t.created_at,
                   t.updated_at,
                   (SELECT COUNT(*) FROM team_members tm WHERE tm.team_id = t.id) AS "member_count!",
                   (SELECT COUNT(*) FROM projects p WHERE p.team_id = t.id) AS "project_count!",
                   COALESCE(
                       CASE WHEN t.cloud_team_id IS NULL AND t.owner_user_id = $1 THEN 'owner' ELSE NULL END,
                       (SELECT tm.role FROM team_members tm
                         WHERE tm.team_id = t.id
                           AND (tm.user_id = $1 OR (tm.user_id IS NULL AND tm.email_hash = $2))
                         LIMIT 1),
                       'member'
                   ) AS "my_role!"
              FROM teams t
             WHERE (t.cloud_team_id IS NULL AND t.owner_user_id = $1)
                OR EXISTS (
                    SELECT 1 FROM team_members m
                     WHERE m.team_id = t.id
                       AND (m.user_id = $1 OR (m.user_id IS NULL AND m.email_hash = $2))
                )
             ORDER BY t.updated_at DESC, t.id DESC
            "#,
            user.id,
            email_hash,
        )
        .fetch_all(db)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| TeamSummary {
                team: Team {
                    id: r.id,
                    owner_user_id: r.owner_user_id,
                    cloud_team_id: r.cloud_team_id,
                    name: r.name,
                    slug: r.slug,
                    logo: r.logo,
                    created_at: r.created_at,
                    updated_at: r.updated_at,
                },
                member_count: r.member_count,
                project_count: r.project_count,
                my_role: r.my_role,
            })
            .collect())
    }

    pub async fn list_members(db: &PgPool, team_id: PrimaryKey) -> Result<Vec<TeamMember>> {
        let rows = sqlx::query_as!(
            TeamMember,
            r#"
            SELECT id, team_id, user_id, email, role, created_at
              FROM team_members
             WHERE team_id = $1
             ORDER BY CASE role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, created_at ASC
            "#,
            team_id,
        )
        .fetch_all(db)
        .await?;
        rows.into_iter()
            .map(|mut m| {
                m.email = crate::infra::encryption::decrypt(&m.email)?;
                Ok(m)
            })
            .collect()
    }

    /// Packages all teams `user` owns or belongs to (with member lists) so
    /// `homebody.cloud` can mirror them automatically onto linked self-hosted nodes.
    pub async fn build_cloud_sync_payload(
        db: &PgPool,
        user: &User,
    ) -> Result<Vec<SyncedCloudTeam>> {
        let teams = Self::list_for_user(db, user).await?;
        Self::build_sync_payload_for_teams(db, teams).await
    }

    pub async fn build_sync_payload_for_teams(
        db: &PgPool,
        teams: Vec<Team>,
    ) -> Result<Vec<SyncedCloudTeam>> {
        if teams.is_empty() {
            return Ok(Vec::new());
        }
        let team_ids: Vec<PrimaryKey> = teams.iter().map(|t| t.id).collect();
        let member_rows = sqlx::query_as!(
            TeamMember,
            r#"
            SELECT id, team_id, user_id, email, role, created_at
              FROM team_members
             WHERE team_id = ANY($1)
             ORDER BY team_id ASC, CASE role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, created_at ASC
            "#,
            &team_ids,
        )
        .fetch_all(db)
        .await?;
        let mut members_by_team: std::collections::HashMap<PrimaryKey, Vec<SyncedCloudTeamMember>> =
            std::collections::HashMap::with_capacity(teams.len());
        for row in member_rows {
            let email = crate::infra::encryption::decrypt(&row.email)?
                .trim()
                .to_ascii_lowercase();
            members_by_team
                .entry(row.team_id)
                .or_default()
                .push(SyncedCloudTeamMember {
                    email,
                    role: row.role,
                });
        }
        let mut out = Vec::with_capacity(teams.len());
        for team in teams {
            let logo = if team.is_custom_logo() {
                "bolt".to_string()
            } else {
                team.logo.clone()
            };
            let members = members_by_team.remove(&team.id).unwrap_or_default();
            out.push(SyncedCloudTeam {
                cloud_id: team.id,
                name: team.name,
                slug: team.slug.to_string(),
                logo,
                members,
            });
        }
        Ok(out)
    }

    /// Upserts `homebody.cloud` teams & memberships into a self-hosted Homebody
    /// database so local projects and teammates share the exact same teams.
    pub async fn sync_from_cloud(
        db: &PgPool,
        acting_user: &User,
        cloud_teams: &[SyncedCloudTeam],
    ) -> Result<()> {
        for ct in cloud_teams {
            let name = ct.name.trim();
            if name.is_empty() {
                continue;
            }
            let safe_logo = normalize_logo(&ct.logo, "bolt");

            // Match by cloud_team_id first, then only adopt an unlinked local
            // team with the same slug if it is owned by the acting user so
            // syncing cannot hijack another local user's team.
            let existing_id: Option<PrimaryKey> =
                sqlx::query_scalar!("SELECT id FROM teams WHERE cloud_team_id = $1", ct.cloud_id)
                    .fetch_optional(db)
                    .await?;

            let existing_id = match existing_id {
                Some(id) => Some(id),
                None => {
                    sqlx::query_scalar!(
                        "SELECT id FROM teams WHERE slug = $1 AND cloud_team_id IS NULL AND owner_user_id = $2",
                        ct.slug,
                        acting_user.id,
                    )
                    .fetch_optional(db)
                    .await?
                }
            };

            let cloud_owner_uid = match ct
                .members
                .iter()
                .find(|m| m.role == "owner")
                .map(|m| m.email.trim().to_ascii_lowercase())
                .filter(|e| !e.is_empty())
            {
                Some(owner_email) => User::find_by_email(db, &owner_email)
                    .await
                    .ok()
                    .map(|u| u.id),
                None => None,
            };

            let local_team_id = if let Some(tid) = existing_id {
                sqlx::query!(
                    r#"
                    UPDATE teams
                       SET name = $1,
                           logo = CASE WHEN logo LIKE 'custom:%' THEN logo ELSE $2 END,
                           cloud_team_id = $3,
                           owner_user_id = COALESCE($5, owner_user_id),
                           updated_at = NOW()
                     WHERE id = $4
                    "#,
                    name,
                    safe_logo,
                    ct.cloud_id,
                    tid,
                    cloud_owner_uid,
                )
                .execute(db)
                .await?;
                tid
            } else {
                let desired_slug = Slug::parse(&ct.slug)
                    .or_else(|_| Slug::from_name(name))
                    .unwrap_or_else(|_| Slug::parse("team").expect("valid slug"));
                let slug_taken = sqlx::query_scalar!(
                    "SELECT EXISTS(SELECT 1 FROM teams WHERE slug = $1)",
                    desired_slug.as_str()
                )
                .fetch_one(db)
                .await?
                .unwrap_or(false);
                let final_slug = if slug_taken {
                    format!("{}-{}", desired_slug.as_str(), random_slug_suffix())
                } else {
                    desired_slug.to_string()
                };
                // Prefer the cloud team's real owner (if present locally), then
                // a local admin, rather than elevating a non-owner member to
                // `owner_user_id`. Cloud-synced teams also enforce membership
                // strictly via `team_members` rather than `owner_user_id`.
                let initial_owner_uid = match cloud_owner_uid {
                    Some(uid) => uid,
                    None => sqlx::query_scalar!(
                        "SELECT id FROM users WHERE role = 'admin' ORDER BY id ASC LIMIT 1"
                    )
                    .fetch_optional(db)
                    .await?
                    .unwrap_or(acting_user.id),
                };

                sqlx::query_scalar!(
                    r#"
                    INSERT INTO teams (owner_user_id, name, slug, logo, cloud_team_id)
                    VALUES ($1, $2, $3, $4, $5)
                    RETURNING id
                    "#,
                    initial_owner_uid,
                    name,
                    final_slug,
                    safe_logo,
                    ct.cloud_id,
                )
                .fetch_one(db)
                .await?
            };

            // Reconcile team members from homebody.cloud.
            let mut active_emails: Vec<String> = Vec::with_capacity(ct.members.len());
            for m in &ct.members {
                let email = m.email.trim().to_ascii_lowercase();
                if email.is_empty() {
                    continue;
                }
                let role = match m.role.as_str() {
                    "owner" | "admin" | "member" => m.role.as_str(),
                    _ => "member",
                };
                let matched_uid = User::find_by_email(db, &email).await.ok().map(|u| u.id);
                let email_hash = crate::infra::encryption::email_hash(&email);
                let email_enc = crate::infra::encryption::encrypt(&email)?;
                sqlx::query!(
                    r#"
                    INSERT INTO team_members (team_id, user_id, email, email_hash, role)
                    VALUES ($1, $2, $3, $4, $5)
                    ON CONFLICT (team_id, email_hash) WHERE email_hash <> '' DO UPDATE SET
                        user_id = COALESCE(EXCLUDED.user_id, team_members.user_id),
                        email = EXCLUDED.email,
                        role = EXCLUDED.role
                    "#,
                    local_team_id,
                    matched_uid,
                    email_enc,
                    email_hash,
                    role,
                )
                .execute(db)
                .await?;
                active_emails.push(email_hash);
            }

            if !active_emails.is_empty() {
                let _ = sqlx::query!(
                    r#"
                    DELETE FROM team_members
                     WHERE team_id = $1
                       AND email_hash <> ALL($2)
                    "#,
                    local_team_id,
                    &active_emails,
                )
                .execute(db)
                .await;
            }
        }
        Ok(())
    }

    pub async fn role_for_user(db: &PgPool, team: &Team, user: &User) -> Result<Option<String>> {
        if team.cloud_team_id.is_none() && team.owner_user_id == user.id {
            return Ok(Some("owner".to_string()));
        }
        let email_hash = crate::infra::encryption::email_hash(&user.email);
        let role = sqlx::query_scalar!(
            r#"
            SELECT role
              FROM team_members
             WHERE team_id = $1
               AND (user_id = $2 OR (user_id IS NULL AND email_hash = $3))
             LIMIT 1
            "#,
            team.id,
            user.id,
            email_hash,
        )
        .fetch_optional(db)
        .await?;
        Ok(role)
    }

    pub async fn is_member(db: &PgPool, team_id: PrimaryKey, user: &User) -> Result<bool> {
        let email_hash = crate::infra::encryption::email_hash(&user.email);
        let exists = sqlx::query_scalar!(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM teams t
                LEFT JOIN team_members m ON m.team_id = t.id
                WHERE t.id = $1
                  AND (
                      (t.cloud_team_id IS NULL AND t.owner_user_id = $2)
                      OR m.user_id = $2
                      OR (m.user_id IS NULL AND m.email_hash = $3)
                  )
            )
            "#,
            team_id,
            user.id,
            email_hash,
        )
        .fetch_one(db)
        .await?
        .unwrap_or(false);
        Ok(exists)
    }

    pub async fn is_owner(db: &PgPool, team: &Team, user: &User) -> Result<bool> {
        if team.cloud_team_id.is_none() && team.owner_user_id == user.id {
            return Ok(true);
        }
        Ok(Self::role_for_user(db, team, user).await?.as_deref() == Some("owner"))
    }

    pub async fn can_manage(db: &PgPool, team: &Team, user: &User) -> Result<bool> {
        if team.cloud_team_id.is_none() && team.owner_user_id == user.id {
            return Ok(true);
        }
        Ok(matches!(
            Self::role_for_user(db, team, user).await?.as_deref(),
            Some("owner" | "admin")
        ))
    }

    pub async fn add_member(
        db: &PgPool,
        team_id: PrimaryKey,
        raw_email: &str,
        raw_role: &str,
    ) -> Result<TeamMember> {
        let email = Email::parse(raw_email)?;
        let email_hash = crate::infra::encryption::email_hash(email.as_str());
        let email_enc = crate::infra::encryption::encrypt(email.as_str())?;
        let role = match raw_role.trim().to_ascii_lowercase().as_str() {
            "admin" => "admin",
            _ => "member",
        };
        let existing_user_id = User::find_by_email(db, email.as_str())
            .await
            .ok()
            .map(|u| u.id);

        let existing = sqlx::query_as!(
            TeamMember,
            r#"
            SELECT id, team_id, user_id, email, role, created_at
              FROM team_members
             WHERE team_id = $1 AND email_hash = $2
            "#,
            team_id,
            email_hash,
        )
        .fetch_optional(db)
        .await?;
        if let Some(m) = existing {
            if m.is_owner() {
                return Err(AppError::BadRequest(
                    "That user is already the team owner.".to_string(),
                ));
            }
            return Err(AppError::BadRequest(format!(
                "{} is already a member of this team.",
                email.as_str()
            )));
        }

        let mut member = sqlx::query_as!(
            TeamMember,
            r#"
            INSERT INTO team_members (team_id, user_id, email, email_hash, role)
            VALUES ($1, $2, $3, $4, $5)
            RETURNING id, team_id, user_id, email, role, created_at
            "#,
            team_id,
            existing_user_id,
            email_enc,
            email_hash,
            role,
        )
        .fetch_one(db)
        .await?;
        member.email = email.as_str().to_string();

        let _ = sqlx::query!("UPDATE teams SET updated_at = NOW() WHERE id = $1", team_id)
            .execute(db)
            .await;

        Ok(member)
    }

    pub async fn update_member_role(
        db: &PgPool,
        team_id: PrimaryKey,
        member_id: PrimaryKey,
        raw_role: &str,
    ) -> Result<()> {
        let role = match raw_role.trim().to_ascii_lowercase().as_str() {
            "admin" => "admin",
            "member" => "member",
            _ => return Err(AppError::BadRequest("Invalid member role.".to_string())),
        };
        let target = sqlx::query_as!(
            TeamMember,
            "SELECT id, team_id, user_id, email, role, created_at FROM team_members WHERE id = $1 AND team_id = $2",
            member_id,
            team_id,
        )
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::NotFound("Team member not found.".to_string()))?;

        if target.is_owner() {
            return Err(AppError::BadRequest(
                "Cannot change the team owner's role.".to_string(),
            ));
        }

        sqlx::query!(
            "UPDATE team_members SET role = $1 WHERE id = $2 AND team_id = $3",
            role,
            member_id,
            team_id,
        )
        .execute(db)
        .await?;
        Ok(())
    }

    pub async fn remove_member(
        db: &PgPool,
        team_id: PrimaryKey,
        member_id: PrimaryKey,
    ) -> Result<()> {
        let target = sqlx::query_as!(
            TeamMember,
            "SELECT id, team_id, user_id, email, role, created_at FROM team_members WHERE id = $1 AND team_id = $2",
            member_id,
            team_id,
        )
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::NotFound("Team member not found.".to_string()))?;

        if target.is_owner() {
            return Err(AppError::BadRequest(
                "The team owner cannot be removed. Delete the team instead.".to_string(),
            ));
        }

        sqlx::query!(
            "DELETE FROM team_members WHERE id = $1 AND team_id = $2",
            member_id,
            team_id,
        )
        .execute(db)
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::project::{CreateProject, Project};
    use crate::domain::user::Role;
    use crate::domain::value_objects::slug::Slug;
    use crate::test_support::insert_user;

    #[sqlx::test]
    async fn team_rbac_owner_protection_and_project_preservation_on_delete(pool: PgPool) {
        let owner = insert_user(
            &pool,
            "t-owner@example.com",
            Role::Professional,
            "127.0.0.1",
        )
        .await;
        let teammate = insert_user(&pool, "t-member@example.com", Role::Free, "127.0.0.1").await;
        let outsider = insert_user(&pool, "t-outsider@example.com", Role::Free, "127.0.0.1").await;

        let team = Team::create(&pool, &owner, "Platform Ops", "bolt")
            .await
            .unwrap();
        assert!(Team::is_owner(&pool, &team, &owner).await.unwrap());
        assert!(Team::can_manage(&pool, &team, &owner).await.unwrap());
        assert!(!Team::is_member(&pool, team.id, &outsider).await.unwrap());

        // Add member -> read access only (`can_manage == false`).
        let added = Team::add_member(&pool, team.id, &teammate.email, "member")
            .await
            .unwrap();
        assert!(Team::is_member(&pool, team.id, &teammate).await.unwrap());
        assert!(!Team::can_manage(&pool, &team, &teammate).await.unwrap());

        // Promote member to admin -> gains management rights.
        Team::update_member_role(&pool, team.id, added.id, "admin")
            .await
            .unwrap();
        assert!(Team::can_manage(&pool, &team, &teammate).await.unwrap());

        // Owner cannot be demoted or removed.
        let members = Team::list_members(&pool, team.id).await.unwrap();
        let owner_member = members.iter().find(|m| m.is_owner()).unwrap();
        assert!(
            Team::update_member_role(&pool, team.id, owner_member.id, "member")
                .await
                .is_err()
        );
        assert!(
            Team::remove_member(&pool, team.id, owner_member.id)
                .await
                .is_err()
        );

        // Assign a project to the team; deleting the team leaves the project intact as personal.
        let proj = Project::create(
            &pool,
            &CreateProject {
                user_id: owner.id,
                name: "Shared API".to_string(),
                slug: Slug::parse("shared-api").unwrap(),
                description: String::new(),
                logo: "rocket".to_string(),
                team_id: Some(team.id),
                auto_deploy: false,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();

        Team::delete(&pool, team.id).await.unwrap();
        let surviving = Project::find_by_id(&pool, proj.id).await.unwrap();
        assert_eq!(surviving.team_id, None);
    }
}
