use crate::domain::release_note::ReleaseNote;
use crate::domain::sign_in::{SIGN_IN_RETENTION_DAYS, SharedIpAccount, SignIn, SignInLocation};
use crate::domain::user::{Role, User, UserForm, UserUpdate};
use crate::domain::user_activity::{ACTIVITY_WINDOW_DAYS, ActiveDay};
use crate::domain::user_flag::UserFlag;
use crate::domain::user_note::{UserNote, UserNoteForm};
use crate::infra::api::SharedContext;
use crate::infra::api::auth::auth_cookie;
use crate::infra::api::extract::admin::Admin;
use crate::infra::api::extract::validated_form::ValidatedForm;
use crate::infra::geolocation;
use crate::infra::pagination::{Paginated, PagingInfo};
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use crate::use_cases::user::search_use_case::RoleFilter;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum_extra::extract::{CookieJar, Form};
use std::collections::HashSet;

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/users", get(users))
        .route(
            "/users/{id}",
            get(user_page).patch(edit_user).delete(destroy_user),
        )
        .route("/users/{id}/edit", get(edit_user_modal))
        .route("/users/{id}/notes", post(create_note))
        .route("/users/{id}/notes/{note_id}", delete(destroy_note))
        .route("/users/{id}/sign-ins", get(sign_ins_card))
        .route("/users/{id}/map", get(location_map))
        .route("/users/{id}/flag", post(flag_user).delete(unflag_user))
        .route("/users/{id}/cloud-suspend", post(suspend_user_cloud))
        .route("/users/{id}/cloud-resume", post(resume_user_cloud))
        .route("/users/{id}/credits", post(adjust_user_credits))
}

#[derive(Template, WebTemplate)]
#[template(path = "users/users.html")]
struct ManageUsersTemplate {
    shared: SharedContext,
    users: Paginated<User>,
    search_query: String,
    role_filter: RoleFilter,
    role_filters: [RoleFilter; 4],
    pagination_base: String,
    flagged_only: bool,
    /// Which listed users are flagged.
    flagged: HashSet<PrimaryKey>,
}

#[derive(Template, WebTemplate)]
#[template(path = "users/user.html")]
struct UserPageTemplate {
    shared: SharedContext,
    user: User,
    activity: Vec<ActiveDay>,
    activity_window_days: i32,
    notes: Vec<UserNote>,
    flag: Option<UserFlag>,
    sign_ins: Paginated<SignInLocation>,
    sign_ins_base: String,
    sign_in_retention_days: i32,
    suggestions: Vec<SharedIpAccount>,
    suggestion_total: i64,
    billing: crate::domain::billing::AccountBillingOverview,
}

/// How many same-IP accounts the user page lists before summarising.
const SUGGESTION_LIMIT: i64 = 10;

impl UserPageTemplate {
    fn active_day_count(&self) -> usize {
        self.activity.iter().filter(|d| d.active).count()
    }
}

/// The "Sign-ins" card on its own, for paging through it over HTMX.
#[derive(Template, WebTemplate)]
#[template(path = "users/_sign_ins.html")]
struct SignInsPartial {
    sign_ins: Paginated<SignInLocation>,
    sign_ins_base: String,
    sign_in_retention_days: i32,
}

/// Rows per page on the Sign-ins card.
const SIGN_INS_PAGE_SIZE: i64 = 5;

#[derive(Deserialize)]
struct SignInsQuery {
    #[serde(default)]
    page: Option<i64>,
}

fn sign_ins_base(user_id: PrimaryKey) -> String {
    format!("/users/{user_id}/sign-ins?")
}

#[derive(Template, WebTemplate)]
#[template(path = "users/_notes.html")]
struct NotesPartial {
    user: User,
    notes: Vec<UserNote>,
}

#[derive(Template, WebTemplate)]
#[template(path = "users/_edit_user.html")]
struct EditUserModal {
    user: User,
}

#[derive(Deserialize, Default)]
struct UserSearchParams {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    role: Option<String>,
    /// Any non-empty value (the checkbox sends `on`) means "flagged only".
    #[serde(default)]
    flagged: Option<String>,
    #[serde(default)]
    page: Option<i64>,
    #[serde(default)]
    page_size: Option<i64>,
}

async fn users(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Query(params): Query<UserSearchParams>,
) -> Result<impl IntoResponse> {
    let search_query = params.q.unwrap_or_default();
    let role_filter = RoleFilter::parse(params.role.as_deref());
    let flagged_only = params.flagged.is_some_and(|v| !v.is_empty());
    let paging = PagingInfo {
        page: params.page.or(Some(1)),
        page_size: params.page_size.or(Some(15)),
    };
    let pagination_base = format!(
        "/users?q={}&role={}&{}",
        encode_query_value(&search_query),
        role_filter.as_str(),
        if flagged_only { "flagged=on&" } else { "" }
    );
    let users = state
        .user_use_cases
        .search
        .execute(&search_query, role_filter, flagged_only, &paging)
        .await?;
    let ids: Vec<PrimaryKey> = users.data.iter().map(|u| u.id).collect();
    let flagged = UserFlag::flagged_among(state.db.as_ref(), &ids).await;
    Ok(ManageUsersTemplate {
        shared: SharedContext::new(&state)
            .await
            .with_user(Some(user))
            .with_canonical_path("/users")
            .with_meta(PageMeta::private("Manage Users")),
        users,
        search_query,
        role_filter,
        role_filters: RoleFilter::ALL,
        pagination_base,
        flagged_only,
        flagged: flagged?,
    })
}

/// Percent-encodes a query-string value so a search like `a&b` survives the
/// round trip through the paginator links.
fn encode_query_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// The admin's one-stop view of an account: account facts, activity, sign-in
/// history, same-IP accounts, and private admin notes. Editing still happens
/// in the modal (`edit_user_modal`), opened from this page.
async fn user_page(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Admin(admin): Admin,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let user = User::find_by_id(db, id).await?;
    admin.ensure_can_read(&user)?;
    let (activity, notes, sign_ins, suggestions, flag, pricing_res) = tokio::join!(
        ActiveDay::recent_for_user(db, user.id),
        UserNote::find_by_user_id(db, user.id),
        SignIn::locations_for_user(db, user.id, 1, SIGN_INS_PAGE_SIZE),
        SignIn::accounts_sharing_ips(db, user.id, SUGGESTION_LIMIT),
        UserFlag::find(db, user.id),
        crate::domain::billing::BillingPricingConfig::load(db),
    );
    let pricing = pricing_res.unwrap_or_default();
    let billing =
        crate::domain::billing::load_account_billing_overview(db, user.id, &pricing, false).await?;
    let (suggestions, suggestion_total) = suggestions?;
    let page_title = user.full_name.clone();
    Ok(UserPageTemplate {
        shared: SharedContext::new(&state)
            .await
            .with_user(Some(admin))
            .with_canonical_path(format!("/users/{}", user.id))
            .with_meta(PageMeta::private(page_title)),
        sign_ins_base: sign_ins_base(user.id),
        user,
        activity: activity?,
        activity_window_days: ACTIVITY_WINDOW_DAYS,
        notes: notes?,
        flag: flag?,
        sign_ins: sign_ins?,
        sign_in_retention_days: SIGN_IN_RETENTION_DAYS,
        suggestions,
        suggestion_total,
        billing,
    })
}

#[derive(Deserialize)]
struct SuspendCloudForm {
    #[serde(default)]
    reason: String,
}

/// Phase 4 1-click admin tenant kill switch: immediately marks Cloud Compute
/// suspended and stops every running Fleet service owned by this user.
async fn suspend_user_cloud(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Admin(admin): Admin,
    headers: HeaderMap,
    Form(form): Form<SuspendCloudForm>,
) -> Result<impl IntoResponse> {
    let target = User::find_by_id(state.db.as_ref(), id).await?;
    admin.ensure_can_write(&target)?;
    if target.is_admin() {
        return Err(AppError::Forbidden(
            "Admin accounts cannot be suspended via the Cloud Compute kill switch.".into(),
        ));
    }
    crate::domain::billing::UserBillingAccount::set_suspended(
        state.db.as_ref(),
        target.id,
        true,
        &form.reason,
    )
    .await?;
    let stopped =
        crate::domain::billing::stop_all_user_cloud_services(state.db.as_ref(), target.id).await?;
    info!(
        admin_id = admin.id,
        target_user_id = target.id,
        stopped_services = stopped,
        "admin suspended tenant Cloud Compute workloads"
    );
    Ok(refresh!(headers))
}

async fn resume_user_cloud(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Admin(admin): Admin,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let target = User::find_by_id(state.db.as_ref(), id).await?;
    admin.ensure_can_write(&target)?;
    crate::domain::billing::UserBillingAccount::set_suspended(
        state.db.as_ref(),
        target.id,
        false,
        "",
    )
    .await?;
    info!(
        admin_id = admin.id,
        target_user_id = target.id,
        "admin resumed tenant Cloud Compute access"
    );
    Ok(refresh!(headers))
}

#[derive(Deserialize)]
struct AdjustCreditsForm {
    delta_dollars: i64,
    #[serde(default)]
    reason: String,
}

async fn adjust_user_credits(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Admin(admin): Admin,
    headers: HeaderMap,
    Form(form): Form<AdjustCreditsForm>,
) -> Result<impl IntoResponse> {
    let target = User::find_by_id(state.db.as_ref(), id).await?;
    admin.ensure_can_write(&target)?;
    let delta_cents = form.delta_dollars.clamp(-10_000, 10_000) * 100;
    crate::domain::billing::UserBillingAccount::adjust_credits(
        state.db.as_ref(),
        target.id,
        delta_cents,
        &form.reason,
    )
    .await?;
    info!(
        admin_id = admin.id,
        target_user_id = target.id,
        delta_cents,
        "admin adjusted user cloud credits"
    );
    Ok(refresh!(headers))
}

/// Flags an account to keep an eye on it. Purely informational — the account
/// keeps working — and only admins ever see it.
async fn flag_user(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Admin(admin): Admin,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let user = User::find_by_id(state.db.as_ref(), id).await?;
    admin.ensure_can_write(&user)?;
    UserFlag::flag(state.db.as_ref(), user.id, admin.id).await?;
    Ok(refresh!(headers))
}

async fn unflag_user(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Admin(admin): Admin,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let user = User::find_by_id(state.db.as_ref(), id).await?;
    admin.ensure_can_write(&user)?;
    UserFlag::unflag(state.db.as_ref(), user.id).await?;
    Ok(refresh!(headers))
}

async fn sign_ins_card(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Query(query): Query<SignInsQuery>,
    Admin(admin): Admin,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let user = User::find_by_id(db, id).await?;
    admin.ensure_can_read(&user)?;
    let page = query.page.unwrap_or(1);
    Ok(SignInsPartial {
        sign_ins: SignIn::locations_for_user(db, user.id, page, SIGN_INS_PAGE_SIZE).await?,
        sign_ins_base: sign_ins_base(user.id),
        sign_in_retention_days: SIGN_IN_RETENTION_DAYS,
    })
}

/// The map under the Account card's location, loaded after the page so a
/// slow Geo never holds it up.
#[derive(Template, WebTemplate)]
#[template(path = "users/_map.html")]
struct MapPartial {
    map: Option<String>,
}

/// Geo's map of the user's last known IP, or nothing when there's no IP,
/// Geo can't place it, or Geo isn't set up or fails (logged, never toasted:
/// the page is fine without it).
async fn location_map(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Admin(admin): Admin,
) -> Result<impl IntoResponse> {
    let user = User::find_by_id(state.db.as_ref(), id).await?;
    admin.ensure_can_read(&user)?;
    let map = match user.last_known_ip.parse() {
        Ok(ip) => geolocation::map(ip)
            .await
            .inspect_err(|error| warn!(%error, user_id = user.id, "no Geo map"))
            .unwrap_or_default(),
        Err(_) => None,
    };
    Ok(MapPartial { map })
}

async fn create_note(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Admin(admin): Admin,
    ValidatedForm(form): ValidatedForm<UserNoteForm>,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let user = User::find_by_id(db, id).await?;
    admin.ensure_can_write(&user)?;
    UserNote::create(db, user.id, admin.id, &form).await?;
    let notes = UserNote::find_by_user_id(db, user.id).await?;
    Ok(NotesPartial { user, notes })
}

async fn destroy_note(
    State(state): State<SharedState>,
    Path((id, note_id)): Path<(PrimaryKey, PrimaryKey)>,
    Admin(admin): Admin,
) -> Result<impl IntoResponse> {
    let db = state.db.as_ref();
    let user = User::find_by_id(db, id).await?;
    admin.ensure_can_write(&user)?;
    UserNote::destroy(db, user.id, note_id).await?;
    let notes = UserNote::find_by_user_id(db, user.id).await?;
    Ok(NotesPartial { user, notes })
}

async fn edit_user_modal(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Admin(admin): Admin,
) -> Result<impl IntoResponse> {
    let user = User::find_by_id(state.db.as_ref(), id).await?;
    admin.ensure_can_write(&user)?;
    Ok(EditUserModal { user })
}

/// Editing the email is how an admin swaps the login behind an existing
/// account: everything hangs off `users.id`, so the Stripe customer and the
/// rest of the account stay put while the address that signs in changes. The
/// old address stops working immediately — its JWT no longer resolves to a
/// row — and the new one picks the account up on its next sign-in.
async fn edit_user(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
    cookies: CookieJar,
    Form(form): Form<UserForm>,
) -> Result<impl IntoResponse> {
    let update = UserUpdate::try_from(form)?;
    if admin.id == id && update.locked {
        return Err(AppError::BadRequest(
            "You cannot lock your own account.".into(),
        ));
    }

    let mut tx = state.db.begin().await?;
    let existing = User::find_by_id(&mut *tx, id).await?;
    admin.ensure_can_write(&existing)?;

    // Never allow demoting or locking the last active admin — recovery would
    // otherwise require direct SQL access.
    if existing.is_admin() && (!matches!(update.role, Role::Admin) || update.locked) {
        let active_admins: Vec<PrimaryKey> = sqlx::query_scalar(
            "SELECT id FROM users WHERE role = 'admin' AND locked = false FOR UPDATE",
        )
        .fetch_all(&mut *tx)
        .await?;
        if active_admins.len() <= 1 && active_admins.contains(&existing.id) {
            return Err(AppError::BadRequest(
                "Cannot demote or lock the last active admin.".into(),
            ));
        }
    }

    User::update_row(&mut *tx, existing.id, &update).await?;
    let updated = User::find_by_id(&mut *tx, existing.id).await?;
    tx.commit().await?;

    // An admin editing their own row would otherwise be holding a cookie keyed
    // to the address they just replaced, and the redirect below would bounce
    // them out. Hand them a token for the new address instead.
    let cookies = if admin.id == updated.id && updated.email != existing.email && !updated.locked {
        cookies.add(auth_cookie(&updated)?)
    } else {
        cookies
    };

    Ok((cookies, redirect!(&format!("/users/{id}"), &headers)))
}

async fn destroy_user(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Admin(admin): Admin,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    // Lock the user row inside a transaction so a concurrent admin promotion,
    // avatar upload, or duplicate delete cannot race with deletion.
    let mut tx = state.db.begin().await?;
    let locked_row: Option<(String, String)> =
        sqlx::query_as("SELECT role, image_url FROM users WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((role, encrypted_image_url)) = locked_row else {
        return Ok(redirect!("/users", &headers));
    };
    if role == "admin" {
        return Err(AppError::Forbidden("Admins cannot be deleted.".into()));
    }

    let user = User::find_by_id(&mut *tx, id).await?;
    admin.ensure_can_write(&user)?;

    // The account goes first. Deleting the customer then cancels its
    // subscription, and the webhook that follows finds no account and is
    // acknowledged. A Stripe failure leaves an orphaned customer to clean up
    // in the dashboard rather than an account pointing at a dead one.
    // Their posts go with them (ON DELETE CASCADE), so their images do too,
    // and so does a profile photo they uploaded.
    let mut image_ids = ReleaseNote::image_ids_by_user(&mut *tx, user.id).await?;
    let decrypted_image_url = crate::infra::encryption::decrypt(&encrypted_image_url)?;
    image_ids.extend(crate::domain::avatar::uploaded_id(&decrypted_image_url).map(str::to_string));
    let deleted = sqlx::query("DELETE FROM users WHERE id = $1 AND role <> 'admin'")
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
    if deleted.rows_affected() == 0 {
        return Err(AppError::Forbidden("Admins cannot be deleted.".into()));
    }
    tx.commit().await?;

    crate::infra::webhooks::user_deleted(&user);
    for id in &image_ids {
        state.images.delete_or_log(id).await;
    }
    if let (Some(customer_id), Some(payments)) =
        (&user.stripe_customer_id, &state.payments_use_cases)
        && let Err(error) = payments.delete_customer.execute(customer_id).await
    {
        error!(%error, user_id = user.id, customer = customer_id.as_str(), "could not delete a deleted user's Stripe customer");
    }
    Ok(redirect!("/users", &headers))
}

#[cfg(test)]
mod tests {
    use super::encode_query_value;

    #[test]
    fn encodes_reserved_characters() {
        assert_eq!(encode_query_value("a&b c"), "a%26b%20c");
        assert_eq!(encode_query_value("ada@example.com"), "ada%40example.com");
    }
}
