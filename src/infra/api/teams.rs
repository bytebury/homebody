use crate::domain::project::{LogoChoice, PROJECT_LOGOS, Project};
use crate::domain::team::{Team, TeamMember, TeamSummary};
use crate::infra::api::SharedContext;
use crate::infra::api::extract::current_user::CurrentUser;
use crate::infra::api::extract::validated_form::ValidatedForm;
use crate::infra::connect;
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Router;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::HeaderMap;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route(
            "/teams",
            get(list_teams)
                .post(create_team)
                .layer(DefaultBodyLimit::max(3 * 1024 * 1024)),
        )
        .route("/teams/new", get(new_team_modal))
        .route(
            "/teams/{id}",
            get(show_team).post(update_team).delete(delete_team),
        )
        .route(
            "/teams/{id}/logo",
            get(serve_team_logo)
                .post(upload_team_logo)
                .delete(delete_team_logo)
                .layer(DefaultBodyLimit::max(3 * 1024 * 1024)),
        )
        .route("/teams/{id}/members", post(add_team_member))
        .route(
            "/teams/{id}/members/{member_id}/role",
            post(update_team_member_role),
        )
        .route(
            "/teams/{id}/members/{member_id}",
            delete(remove_team_member),
        )
}

struct TeamCardView {
    summary: TeamSummary,
    month_spend_display: String,
    has_month_usage: bool,
}

#[derive(Template, WebTemplate)]
#[template(path = "teams/index.html")]
struct TeamsIndexTemplate {
    shared: SharedContext,
    teams: Vec<TeamCardView>,
    can_create_teams: bool,
    cloud_synced: bool,
    shared_team_name: Option<String>,
    cloud_hub_url: String,
}

async fn list_teams(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
) -> Result<impl IntoResponse> {
    let mut cloud_synced = false;
    let mut shared_team_name = None;
    let mut cloud_hub_url = connect::DEFAULT_RELAY_URL.to_string();

    if !connect::is_relay_enabled()
        && let Ok(Some(cfg)) = connect::load_client(state.db.as_ref()).await
    {
        cloud_synced = true;
        cloud_hub_url = cfg.relay_url.trim_end_matches('/').to_string();
        shared_team_name = connect::sync_client_teams_cached(state.db.clone(), &user).await;
    }

    let (teams_res, pricing_res, shared) = tokio::join!(
        Team::list_summaries_for_user(state.db.as_ref(), &user),
        crate::domain::billing::BillingPricingConfig::load(state.db.as_ref()),
        SharedContext::new(&state),
    );
    let raw_teams = teams_res?;
    let pricing = pricing_res.unwrap_or_default();
    let team_ids: Vec<PrimaryKey> = raw_teams.iter().map(|t| t.team.id).collect();
    let usage_by_team = crate::domain::usage::UsageBucket::current_month_totals_by_teams(
        state.db.as_ref(),
        &team_ids,
    )
    .await
    .unwrap_or_default();

    let teams: Vec<TeamCardView> = raw_teams
        .into_iter()
        .map(|summary| {
            let (vcpu, mem, disk, egress, builds) = usage_by_team
                .get(&summary.team.id)
                .copied()
                .unwrap_or((0, 0, 0, 0, 0));
            let has_month_usage = vcpu > 0 || mem > 0 || disk > 0 || egress > 0 || builds > 0;
            let cost = pricing.estimate_cost(vcpu, mem, disk, egress, builds);
            TeamCardView {
                summary,
                month_spend_display: cost.total_display(),
                has_month_usage,
            }
        })
        .collect();
    let can_create_teams = user.can_create_teams();

    Ok(TeamsIndexTemplate {
        shared: shared
            .with_user(Some(user))
            .with_canonical_path("/teams")
            .with_meta(PageMeta::private("Teams")),
        teams,
        can_create_teams,
        cloud_synced,
        shared_team_name,
        cloud_hub_url,
    })
}

#[derive(Template, WebTemplate)]
#[template(path = "teams/_new_team.html")]
struct NewTeamModal {
    logos: &'static [LogoChoice],
}

async fn new_team_modal(CurrentUser(user): CurrentUser) -> Result<impl IntoResponse> {
    if !user.can_create_teams() {
        return Err(AppError::Forbidden(
            "Creating teams requires a Professional plan.".to_string(),
        ));
    }
    Ok(NewTeamModal {
        logos: &PROJECT_LOGOS,
    })
}

#[derive(Deserialize)]
struct TeamForm {
    name: String,
    #[serde(default)]
    logo: String,
}

impl Validate for TeamForm {
    fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(AppError::BadRequest("Team name is required.".to_string()));
        }
        Ok(())
    }
}

async fn create_team(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<impl IntoResponse> {
    let mut name = String::new();
    let mut logo = String::new();
    let mut logo_bytes: Option<Vec<u8>> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid form upload: {e}")))?
    {
        let field_name = field.name().unwrap_or_default().to_string();
        if field_name == "logo_file" {
            let bytes = field
                .bytes()
                .await
                .map_err(|e| AppError::BadRequest(format!("Failed reading logo upload: {e}")))?;
            if !bytes.is_empty() {
                if bytes.len() > crate::domain::project::MAX_PROJECT_LOGO_BYTES {
                    return Err(AppError::BadRequest(
                        "Team logo must be 2 MiB or smaller.".into(),
                    ));
                }
                if crate::domain::project::detect_raster_image_mime(&bytes).is_none() {
                    return Err(AppError::BadRequest(
                        "Unsupported image format. Upload a PNG, JPEG, WebP, or GIF image.".into(),
                    ));
                }
                logo_bytes = Some(bytes.to_vec());
            }
        } else {
            let text = field.text().await.unwrap_or_default();
            match field_name.as_str() {
                "name" => name = text,
                "logo" => logo = text,
                _ => {}
            }
        }
    }

    if name.trim().is_empty() {
        return Err(AppError::BadRequest("Team name is required.".to_string()));
    }

    let team = Team::create(state.db.as_ref(), &user, &name, &logo).await?;
    if let Some(bytes) = logo_bytes {
        Team::save_custom_logo(state.db.as_ref(), team.id, &bytes).await?;
    }
    let url = format!("/teams/{}", team.id);
    Ok(redirect!(&url, &headers))
}

async fn serve_team_logo(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let team = Team::find_by_id(db, id).await?;
    if !Team::is_member(db, team.id, &user).await? && !user.is_admin() {
        return Err(AppError::Forbidden(
            "You do not belong to this team.".to_string(),
        ));
    }
    let Some((content_type, data, _hash)) = Team::load_custom_logo(db, team.id).await? else {
        return Err(AppError::NotFound("Custom logo not found.".into()));
    };
    Ok((
        [
            (CONTENT_TYPE, content_type),
            (
                CACHE_CONTROL,
                "private, max-age=31536000, immutable".to_string(),
            ),
            (
                axum::http::header::X_CONTENT_TYPE_OPTIONS,
                "nosniff".to_string(),
            ),
        ],
        data,
    ))
}

async fn upload_team_logo(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let team = Team::find_by_id(db, id).await?;
    if !Team::can_manage(db, &team, &user).await? {
        return Err(AppError::Forbidden(
            "Only team owners and admins can edit team settings.".to_string(),
        ));
    }
    let mut uploaded: Option<Vec<u8>> = None;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid logo upload: {e}")))?
    {
        if field.name() == Some("logo_file") {
            let bytes = field
                .bytes()
                .await
                .map_err(|e| AppError::BadRequest(format!("Failed reading logo file: {e}")))?;
            if !bytes.is_empty() {
                uploaded = Some(bytes.to_vec());
            }
            break;
        }
    }
    let Some(bytes) = uploaded else {
        return Err(AppError::BadRequest(
            "Choose a PNG, JPEG, WebP, or GIF image to upload.".into(),
        ));
    };
    Team::save_custom_logo(db, team.id, &bytes).await?;
    Ok(refresh!(&headers))
}

async fn delete_team_logo(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let team = Team::find_by_id(db, id).await?;
    if !Team::can_manage(db, &team, &user).await? {
        return Err(AppError::Forbidden(
            "Only team owners and admins can edit team settings.".to_string(),
        ));
    }
    Team::clear_custom_logo(db, team.id).await?;
    Ok(refresh!(&headers))
}

#[derive(Deserialize, Default)]
struct TeamShowQuery {
    #[serde(default)]
    period: String,
}

struct TeamProjectUsageView {
    row: crate::domain::usage::ProjectUsagePeriodRow,
    cost_display: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "teams/show.html")]
struct TeamShowTemplate {
    shared: SharedContext,
    team: Team,
    members: Vec<TeamMember>,
    projects: Vec<Project>,
    team_usage: crate::domain::usage::AccountUsageSummary,
    team_project_usage: Vec<TeamProjectUsageView>,
    team_cost: crate::domain::billing::UsageCostBreakdown,
    pricing: crate::domain::billing::BillingPricingConfig,
    cloud_compute_enabled: bool,
    logos: &'static [LogoChoice],
    can_manage: bool,
    is_owner: bool,
    current_user_id: PrimaryKey,
    current_user_email: String,
}

async fn show_team(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Query(query): Query<TeamShowQuery>,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let team = Team::find_by_id(db, id).await?;
    let (members_res, projects_res, pricing_res, shared) = tokio::join!(
        Team::list_members(db, team.id),
        Project::list_for_team(db, team.id),
        crate::domain::billing::BillingPricingConfig::load(db),
        SharedContext::new(&state),
    );
    let members = members_res?;
    let is_local_owner = team.cloud_team_id.is_none() && team.owner_user_id == user.id;
    let member_role = if is_local_owner {
        Some("owner")
    } else {
        members
            .iter()
            .find(|m| m.is_user(&user.id, &user.email))
            .map(|m| m.role.as_str())
    };
    if member_role.is_none() && !user.is_admin() {
        return Err(AppError::Forbidden(
            "You do not belong to this team.".to_string(),
        ));
    }

    let projects = projects_res?;
    let pricing = pricing_res.unwrap_or_default();
    let (period_key, since, until, period_label) =
        crate::domain::usage::usage_period_window(&query.period, Utc::now());
    let mut team_usage = crate::domain::usage::UsageBucket::summarize_for_team(
        db,
        team.id,
        &projects,
        since,
        until,
        period_key,
        period_label,
    )
    .await?;
    let team_cost = pricing.estimate_cost(
        team_usage.vcpu_millis_seconds,
        team_usage.memory_mib_seconds,
        team_usage.disk_mib_seconds,
        team_usage.egress_bytes,
        team_usage.build_seconds,
    );
    let team_project_usage: Vec<TeamProjectUsageView> = std::mem::take(&mut team_usage.projects)
        .into_iter()
        .map(|row| {
            let c = pricing.estimate_cost(
                row.vcpu_millis_seconds,
                row.memory_mib_seconds,
                row.disk_mib_seconds,
                row.egress_bytes,
                row.build_seconds,
            );
            TeamProjectUsageView {
                row,
                cost_display: c.total_display(),
            }
        })
        .collect();

    let is_owner = member_role == Some("owner");
    let can_manage = matches!(member_role, Some("owner" | "admin"));
    let current_user_id = user.id;
    let current_user_email = user.email.clone();

    Ok(TeamShowTemplate {
        shared: shared
            .with_user(Some(user))
            .with_canonical_path(format!("/teams/{}", team.id))
            .with_meta(PageMeta::private(format!("{} Team", team.name))),
        team,
        members,
        projects,
        team_usage,
        team_project_usage,
        team_cost,
        pricing,
        cloud_compute_enabled: crate::infra::capabilities::current().cloud_compute_enabled,
        logos: &PROJECT_LOGOS,
        can_manage,
        is_owner,
        current_user_id,
        current_user_email,
    })
}

async fn update_team(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<TeamForm>,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let team = Team::find_by_id(db, id).await?;
    if !Team::can_manage(db, &team, &user).await? {
        return Err(AppError::Forbidden(
            "Only team owners and admins can edit team settings.".to_string(),
        ));
    }
    Team::update(db, team.id, &form.name, &form.logo).await?;
    Ok(refresh!(&headers))
}

async fn delete_team(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let team = Team::find_by_id(db, id).await?;
    if !Team::is_owner(db, &team, &user).await? {
        return Err(AppError::Forbidden(
            "Only the team owner can delete this team.".to_string(),
        ));
    }
    Team::delete(db, team.id).await?;
    Ok(redirect!("/teams", &headers))
}

#[derive(Deserialize)]
struct AddMemberForm {
    email: String,
    #[serde(default)]
    role: String,
}

impl Validate for AddMemberForm {
    fn validate(&self) -> Result<()> {
        if self.email.trim().is_empty() {
            return Err(AppError::BadRequest(
                "Member email is required.".to_string(),
            ));
        }
        Ok(())
    }
}

async fn add_team_member(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<AddMemberForm>,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let team = Team::find_by_id(db, id).await?;
    if !Team::can_manage(db, &team, &user).await? {
        return Err(AppError::Forbidden(
            "Only team owners and admins can invite members.".to_string(),
        ));
    }
    Team::add_member(db, team.id, &form.email, &form.role).await?;
    Ok(refresh!(&headers))
}

#[derive(Deserialize)]
struct UpdateMemberRoleForm {
    role: String,
}

async fn update_team_member_role(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((id, member_id)): Path<(PrimaryKey, PrimaryKey)>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<UpdateMemberRoleForm>,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let team = Team::find_by_id(db, id).await?;
    if !Team::can_manage(db, &team, &user).await? {
        return Err(AppError::Forbidden(
            "Only team owners and admins can update member roles.".to_string(),
        ));
    }
    Team::update_member_role(db, team.id, member_id, &form.role).await?;
    Ok(refresh!(&headers))
}

async fn remove_team_member(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path((id, member_id)): Path<(PrimaryKey, PrimaryKey)>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let team = Team::find_by_id(db, id).await?;
    let members = Team::list_members(db, team.id).await?;
    let target = members
        .iter()
        .find(|m| m.id == member_id)
        .ok_or_else(|| AppError::NotFound("Team member not found.".to_string()))?;

    let is_self =
        target.user_id == Some(user.id) || target.email.eq_ignore_ascii_case(user.email.trim());
    if !is_self && !Team::can_manage(db, &team, &user).await? {
        return Err(AppError::Forbidden(
            "Only team owners and admins can remove other members.".to_string(),
        ));
    }

    Team::remove_member(db, team.id, member_id).await?;
    if is_self {
        Ok(redirect!("/teams", &headers))
    } else {
        Ok(refresh!(&headers))
    }
}
