//! GitHub OAuth sign-in. Optional: without `GITHUB_CLIENT_ID` and
//! `GITHUB_CLIENT_SECRET` the "Continue with GitHub" button is hidden and
//! `/auth/github` answers 404.
//!
//! `GITHUB_CALLBACK_URL` defaults to `{APP_ORIGIN}/auth/github/callback` (or
//! `https://homebody.cloud/auth/github/callback` if `APP_ORIGIN` is unset)
//! when not explicitly provided.

use crate::domain::user::{AuthProvider, CreateUser, Role};
use crate::infra::auth::oauth_state::{OAuthState, OAuthTokenResponse, new_pkce_s256};
use crate::prelude::*;
use std::sync::LazyLock;
use url::Url;

const GITHUB_AUTH_URL: &str = "https://github.com/login/oauth/authorize";
const GITHUB_TOKEN_URL: &str = "https://github.com/login/oauth/access_token";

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

struct GithubConfig {
    client_id: String,
    client_secret: String,
    redirect_uri: String,
}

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
            && configured_callback_url().is_some_and(|u| Url::parse(u.trim()).is_ok())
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

fn config() -> &'static GithubConfig {
    static CONFIG: LazyLock<GithubConfig> = LazyLock::new(|| GithubConfig {
        client_id: env::var("GITHUB_CLIENT_ID").unwrap_or_default(),
        client_secret: env::var("GITHUB_CLIENT_SECRET").unwrap_or_default(),
        redirect_uri: configured_callback_url().expect("GITHUB_CALLBACK_URL or APP_ORIGIN"),
    });
    &CONFIG
}

/// Shared by token exchange and GitHub API calls. Redirects are disabled to
/// prevent SSRF on OAuth token exchanges.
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
    build_authorize_url(target, nonce, "read:user user:email")
}

/// Builds the GitHub authorize URL for connecting a signed-in user's GitHub
/// account so they can browse/deploy their repositories and auto-sync webhooks.
pub fn connect_auth_url(target: &str, nonce: &str) -> Result<(String, String)> {
    build_authorize_url(
        target,
        nonce,
        "repo admin:repo_hook read:org read:packages write:packages",
    )
}

fn build_authorize_url(target: &str, nonce: &str, scope: &str) -> Result<(String, String)> {
    let cfg = config();
    let state = OAuthState::sign(target.to_string(), nonce.to_string())?;
    let (pkce_challenge, pkce_verifier) = new_pkce_s256();
    let url = Url::parse_with_params(
        GITHUB_AUTH_URL,
        [
            ("response_type", "code"),
            ("client_id", cfg.client_id.as_str()),
            ("redirect_uri", cfg.redirect_uri.as_str()),
            ("scope", scope),
            ("state", state.as_str()),
            ("code_challenge", pkce_challenge.as_str()),
            ("code_challenge_method", "S256"),
        ],
    )
    .map_err(|e| AppError::Internal(format!("Invalid GitHub auth URL: {e}")))?;
    Ok((url.to_string(), pkce_verifier))
}

/// Exchanges the callback `code` + PKCE `verifier` for a GitHub repository
/// access token and verified `@login` handle.
pub async fn exchange_repo_code(code: &str, verifier: &str) -> Result<(String, String)> {
    let cfg = config();
    let token: OAuthTokenResponse = http()
        .post(GITHUB_TOKEN_URL)
        .header("Accept", "application/json")
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", cfg.redirect_uri.as_str()),
            ("client_id", cfg.client_id.as_str()),
            ("client_secret", cfg.client_secret.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .map_err(|e| {
            AppError::Internal(format!("GitHub token exchange failed: {}", e.without_url()))
        })?
        .error_for_status()
        .map_err(|e| {
            AppError::Internal(format!(
                "GitHub token exchange rejected: {}",
                e.without_url()
            ))
        })?
        .json()
        .await
        .map_err(|e| AppError::Internal(format!("GitHub token response invalid: {e}")))?;

    let access_token = token.access_token.trim().to_string();
    if access_token.is_empty() {
        return Err(AppError::BadRequest(
            "GitHub did not return an access token.".to_string(),
        ));
    }

    let gh_user = http()
        .get("https://api.github.com/user")
        .header("Accept", "application/vnd.github+json")
        .bearer_auth(&access_token)
        .send()
        .await?
        .error_for_status()?
        .json::<GithubUser>()
        .await?;

    Ok((gh_user.login, access_token))
}

/// Exchanges the callback `code` + PKCE `verifier` for the user's GitHub
/// profile and verified primary email address.
pub async fn exchange_code(code: &str, verifier: &str) -> Result<CreateUser> {
    let cfg = config();
    let token: OAuthTokenResponse = http()
        .post(GITHUB_TOKEN_URL)
        .header("Accept", "application/json")
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", cfg.redirect_uri.as_str()),
            ("client_id", cfg.client_id.as_str()),
            ("client_secret", cfg.client_secret.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .map_err(|e| {
            AppError::Internal(format!("GitHub token exchange failed: {}", e.without_url()))
        })?
        .error_for_status()
        .map_err(|e| {
            AppError::Internal(format!(
                "GitHub token exchange rejected: {}",
                e.without_url()
            ))
        })?
        .json()
        .await
        .map_err(|e| AppError::Internal(format!("GitHub token response invalid: {e}")))?;

    let access_token = token.access_token.as_str();

    let (gh_user_res, emails_res) = tokio::join!(
        async {
            http()
                .get("https://api.github.com/user")
                .header("Accept", "application/vnd.github+json")
                .bearer_auth(access_token)
                .send()
                .await?
                .error_for_status()?
                .json::<GithubUser>()
                .await
        },
        async {
            http()
                .get("https://api.github.com/user/emails")
                .header("Accept", "application/vnd.github+json")
                .bearer_auth(access_token)
                .send()
                .await?
                .error_for_status()?
                .json::<Vec<GithubEmail>>()
                .await
        }
    );
    let gh_user = gh_user_res?;
    let emails = emails_res.unwrap_or_default();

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
