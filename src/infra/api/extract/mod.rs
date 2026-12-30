pub mod admin;
pub mod current_user;
pub mod image_upload;
pub mod maybe_current_user;
pub mod real_ip;
pub mod validated_form;

use crate::domain::user::User;
use crate::infra::api::extract::real_ip::RealIp;
use crate::infra::auth::jwt::{Jwt, UserClaims};
use crate::prelude::*;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum_extra::extract::CookieJar;

/// Request-scoped cache so middleware (`require_local_host_admin`) and
/// downstream extractors (`CurrentUser` / `MaybeCurrentUser`) never repeat
/// JWT verification, DB lookup, or AES-GCM decryption on the same request.
#[derive(Clone)]
struct CachedSessionUser(Option<User>);

/// The signed-in user behind the request's `auth_token` cookie, or `None`.
/// The root of `CurrentUser`, `MaybeCurrentUser` and `Admin`.
///
/// Verifies the JWT and runs the per-request audit. A locked account, one that
/// hasn't verified its email, or a token for an older session (see
/// `User::end_all_sessions`) counts as signed out. The audit still records a
/// locked account's IP, so the shared-IP lock keeps propagating.
pub async fn session_user(parts: &mut Parts, state: &SharedState) -> Result<Option<User>> {
    if let Some(cached) = parts.extensions.get::<CachedSessionUser>() {
        return Ok(cached.0.clone());
    }

    let jar = CookieJar::from_headers(&parts.headers);
    let Some(token) = jar.get("auth_token").map(|c| c.value().to_string()) else {
        parts.extensions.insert(CachedSessionUser(None));
        return Ok(None);
    };
    let Ok(data) = Jwt::verify::<UserClaims>(&token) else {
        parts.extensions.insert(CachedSessionUser(None));
        return Ok(None);
    };
    let RealIp(ip) = RealIp::from_request_parts(parts, state).await?;
    let Ok(mut user) = User::audit_and_find_by_email(
        state.db.as_ref(),
        &data.claims.sub,
        &ip,
        data.claims.uid,
        data.claims.ver,
    )
    .await
    else {
        parts.extensions.insert(CachedSessionUser(None));
        return Ok(None);
    };
    let signed_in = !user.locked && user.verified && data.claims.is_current_for(&user);
    if signed_in && !user.can_create_teams() {
        user.has_team_membership =
            crate::domain::team::Team::user_has_any(state.db.as_ref(), &user).await;
    }
    let result = signed_in.then_some(user);
    parts.extensions.insert(CachedSessionUser(result.clone()));
    Ok(result)
}
