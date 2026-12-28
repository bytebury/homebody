//! GitHub OAuth sign-in. Optional: without `GITHUB_CLIENT_ID` and
//! `GITHUB_CLIENT_SECRET` the "Continue with GitHub" button is hidden and
//! `/auth/github` answers 404.
//!
//! `GITHUB_CALLBACK_URL` defaults to `{APP_ORIGIN}/auth/github/callback` (or
//! `https://homebody.cloud/auth/github/callback` if `APP_ORIGIN` is unset)
//! when not explicitly provided.

use crate::domain::user::{AuthProvider, CreateUser, Role};
use crate::infra::auth::oauth_state::OAuthState;
use crate::prelude::*;
use oauth2::basic::BasicClient;
use oauth2::*;
use std::sync::LazyLock;

#[derive(Deserialize)]
struct GithubUser {
    login: String,
    name: Option<String>,
    avatar_url: Option<String>,
    email: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubEmail {
    email: String,
    primary: bool,
    verified: bool,
}

type Client = BasicClient<EndpointSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointSet>;

fn configured_callback_url() -> Option<String> {
    if let Ok(explicit) = env::var("GITHUB_CALLBACK_URL") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let origin = env::var("APP_ORIGIN")
        .or_else(|_| env::var("PUBLIC_SITE_URL"))
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| s.starts_with("http://") || s.starts_with("https://"))?;
    Some(format!("{origin}/auth/github/callback"))
}

/// Whether GitHub OAuth sign-in is set up.
pub fn is_configured() -> bool {
    static CONFIGURED: LazyLock<bool> = LazyLock::new(|| {
        let set = |name: &str| env::var(name).is_ok_and(|v| !v.trim().is_empty());
        set("GITHUB_CLIENT_ID")
            && set("GITHUB_CLIENT_SECRET")
            && configured_callback_url().is_some_and(|url| RedirectUrl::new(url).is_ok())
    });
    *CONFIGURED
}

pub fn ensure_configured() -> Result<()> {
    if is_configured() {
        Ok(())
    } else {
        Err(AppError::NotFound(
            "GitHub sign-in isn't set up here.".to_string(),
        ))
    }
}

fn client() -> &'static Client {
    static CLIENT: LazyLock<Client> = LazyLock::new(|| {
        let callback = configured_callback_url().expect("GITHUB_CALLBACK_URL or APP_ORIGIN");
        BasicClient::new(ClientId::new(
            env::var("GITHUB_CLIENT_ID").unwrap_or_default(),
        ))
        .set_client_secret(ClientSecret::new(
            env::var("GITHUB_CLIENT_SECRET").unwrap_or_default(),
        ))
        .set_auth_uri(
            AuthUrl::new("https://github.com/login/oauth/authorize".to_string()).expect("auth URL"),
        )
        .set_token_uri(
            TokenUrl::new("https://github.com/login/oauth/access_token".to_string())
                .expect("token URL"),
        )
        .set_redirect_uri(RedirectUrl::new(callback).expect("valid GitHub callback URL"))
    });
    &CLIENT
}

/// Shared by token exchange and GitHub API calls. Redirects are disabled to
/// prevent SSRF, matching `oauth2` crate requirements.
fn http() -> &'static reqwest::Client {
    static HTTP: LazyLock<reqwest::Client> = LazyLock::new(|| {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(15))
            .user_agent("homebody-oauth/1")
            .build()
            .expect("HTTP client")
    });
    &HTTP
}

/// Builds the GitHub authorize URL and PKCE verifier with a signed `state`.
pub fn auth_url(target: &str, nonce: &str) -> Result<(String, String)> {
    let state = OAuthState::sign(target.to_string(), nonce.to_string())?;
    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let (url, _) = client()
        .authorize_url(|| CsrfToken::new(state))
        .set_pkce_challenge(pkce_challenge)
        .add_scope(Scope::new("read:user".to_string()))
        .add_scope(Scope::new("user:email".to_string()))
        .url();
    Ok((url.to_string(), pkce_verifier.secret().to_string()))
}

/// Exchanges the callback `code` + PKCE `verifier` for the user's GitHub
/// profile and verified primary email address.
pub async fn exchange_code(code: &str, verifier: &str) -> Result<CreateUser> {
    let token = client()
        .exchange_code(AuthorizationCode::new(code.to_string()))
        .set_pkce_verifier(PkceCodeVerifier::new(verifier.to_string()))
        .request_async(http())
        .await
        .map_err(|e| AppError::Internal(format!("GitHub token exchange failed: {e}")))?;

    let access_token = token.access_token().secret();

    let gh_user = http()
        .get("https://api.github.com/user")
        .header("Accept", "application/vnd.github+json")
        .bearer_auth(access_token)
        .send()
        .await?
        .error_for_status()?
        .json::<GithubUser>()
        .await?;

    let emails = http()
        .get("https://api.github.com/user/emails")
        .header("Accept", "application/vnd.github+json")
        .bearer_auth(access_token)
        .send()
        .await?
        .error_for_status()?
        .json::<Vec<GithubEmail>>()
        .await
        .unwrap_or_default();

    Ok(build_create_user(gh_user, &emails))
}

fn select_verified_email(
    emails: &[GithubEmail],
    fallback_profile_email: Option<&str>,
) -> (String, bool) {
    // 1. Primary + verified email (strongest signal of ownership)
    if let Some(e) = emails.iter().find(|e| e.primary && e.verified) {
        return (e.email.trim().to_ascii_lowercase(), true);
    }
    // 2. Any verified non-noreply email
    if let Some(e) = emails.iter().find(|e| {
        e.verified
            && !e
                .email
                .to_ascii_lowercase()
                .ends_with("users.noreply.github.com")
    }) {
        return (e.email.trim().to_ascii_lowercase(), true);
    }
    // 3. Any verified email (including GitHub noreply if user keeps email private)
    if let Some(e) = emails.iter().find(|e| e.verified) {
        return (e.email.trim().to_ascii_lowercase(), true);
    }
    // Unverified fallback: caller refuses to sign in unverified OAuth profiles.
    (
        fallback_profile_email
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase(),
        false,
    )
}

fn split_display_name(raw_name: Option<&str>, login: &str) -> (String, String, Option<String>) {
    let full = raw_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(login.trim());
    let mut parts = full.split_whitespace();
    let first = parts.next().unwrap_or(login.trim()).to_string();
    let rest: Vec<&str> = parts.collect();
    let last = if rest.is_empty() {
        None
    } else {
        Some(rest.join(" "))
    };
    (full.to_string(), first, last)
}

fn build_create_user(gh_user: GithubUser, emails: &[GithubEmail]) -> CreateUser {
    let (email, verified) = select_verified_email(emails, gh_user.email.as_deref());
    let (full_name, first_name, last_name) =
        split_display_name(gh_user.name.as_deref(), &gh_user.login);

    CreateUser {
        email,
        verified,
        auth_provider: AuthProvider::Github,
        first_name,
        last_name,
        full_name,
        image_url: gh_user.avatar_url.unwrap_or_default(),
        role: Role::Free,
        locked: false,
        country_id: None,
        region_id: None,
        city_id: None,
        last_known_ip: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_primary_verified_github_email_and_rejects_unverified() {
        let emails = vec![
            GithubEmail {
                email: "alt@example.com".into(),
                primary: false,
                verified: true,
            },
            GithubEmail {
                email: "Primary@Example.com".into(),
                primary: true,
                verified: true,
            },
        ];
        assert_eq!(
            select_verified_email(&emails, None),
            ("primary@example.com".to_string(), true)
        );

        let unverified = vec![GithubEmail {
            email: "spoof@example.com".into(),
            primary: true,
            verified: false,
        }];
        assert_eq!(
            select_verified_email(&unverified, Some("spoof@example.com")),
            ("spoof@example.com".to_string(), false)
        );
    }

    #[test]
    fn splits_github_display_name_with_login_fallback() {
        assert_eq!(
            split_display_name(Some("Ada Lovelace"), "ada"),
            (
                "Ada Lovelace".to_string(),
                "Ada".to_string(),
                Some("Lovelace".to_string())
            )
        );
        assert_eq!(
            split_display_name(None, "rustpls"),
            ("rustpls".to_string(), "rustpls".to_string(), None)
        );
    }
}
