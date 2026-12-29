//! Google sign-in. Optional: without `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`
//! and `GOOGLE_CALLBACK_URL` the "Continue with Google" button is hidden and
//! `/auth/google` answers 404.

use crate::domain::user::{AuthProvider, CreateUser, Role};
use crate::infra::auth::oauth_state::{OAuthState, OAuthTokenResponse, new_pkce_s256};
use crate::prelude::*;
use std::sync::LazyLock;
use url::Url;

const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL: &str = "https://www.googleapis.com/oauth2/v3/token";

#[derive(Deserialize)]
struct GoogleUser {
    email: String,
    email_verified: bool,
    #[serde(default)]
    name: String,
    #[serde(default)]
    picture: String,
    given_name: Option<String>,
    family_name: Option<String>,
}

struct GoogleConfig {
    client_id: String,
    client_secret: String,
    redirect_uri: String,
}

/// Whether Google sign-in is set up. Every page asks (for the button), so the
/// environment is read once.
pub fn is_configured() -> bool {
    static CONFIGURED: LazyLock<bool> = LazyLock::new(|| {
        let set = |name: &str| env::var(name).is_ok_and(|v| !v.trim().is_empty());
        set("GOOGLE_CLIENT_ID")
            && set("GOOGLE_CLIENT_SECRET")
            && env::var("GOOGLE_CALLBACK_URL").is_ok_and(|u| Url::parse(u.trim()).is_ok())
    });
    *CONFIGURED
}

pub fn ensure_configured() -> Result<()> {
    if is_configured() {
        Ok(())
    } else {
        Err(AppError::NotFound(
            "Google sign-in isn't set up here.".to_string(),
        ))
    }
}

fn config() -> &'static GoogleConfig {
    static CONFIG: LazyLock<GoogleConfig> = LazyLock::new(|| GoogleConfig {
        client_id: env::var("GOOGLE_CLIENT_ID").unwrap_or_default(),
        client_secret: env::var("GOOGLE_CLIENT_SECRET").unwrap_or_default(),
        redirect_uri: env::var("GOOGLE_CALLBACK_URL").unwrap_or_default(),
    });
    &CONFIG
}

/// Shared by the token exchange and the profile fetch. Redirects are disabled
/// to avoid SSRF on OAuth token exchanges.
fn http() -> &'static reqwest::Client {
    static HTTP: LazyLock<reqwest::Client> = LazyLock::new(|| {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .expect("HTTP client")
    });
    &HTTP
}

/// The authorize URL and PKCE verifier, with a signed `state` naming the env
/// this flow should land back on. The single registered `GOOGLE_CALLBACK_URL`
/// (prod) is the redirect_uri for every env; the state is what lets the proxy
/// decide where to forward the code.
pub fn auth_url(target: &str, nonce: &str) -> Result<(String, String)> {
    let cfg = config();
    let state = OAuthState::sign(target.to_string(), nonce.to_string())?;
    let (pkce_challenge, pkce_verifier) = new_pkce_s256();
    let url = Url::parse_with_params(
        GOOGLE_AUTH_URL,
        [
            ("response_type", "code"),
            ("client_id", cfg.client_id.as_str()),
            ("redirect_uri", cfg.redirect_uri.as_str()),
            (
                "scope",
                "https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile",
            ),
            ("state", state.as_str()),
            ("code_challenge", pkce_challenge.as_str()),
            ("code_challenge_method", "S256"),
        ],
    )
    .map_err(|e| AppError::Internal(format!("Invalid Google auth URL: {e}")))?;
    Ok((url.to_string(), pkce_verifier))
}

/// Trades the callback's `code` and PKCE `verifier` for the Google profile.
pub async fn exchange_code(code: &str, verifier: &str) -> Result<CreateUser> {
    let cfg = config();
    let token: OAuthTokenResponse = http()
        .post(GOOGLE_TOKEN_URL)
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
            AppError::Internal(format!("Google token exchange failed: {}", e.without_url()))
        })?
        .error_for_status()
        .map_err(|e| {
            AppError::Internal(format!(
                "Google token exchange rejected: {}",
                e.without_url()
            ))
        })?
        .json()
        .await
        .map_err(|e| AppError::Internal(format!("Google token response invalid: {e}")))?;

    let google_user = http()
        .get("https://www.googleapis.com/oauth2/v3/userinfo")
        .bearer_auth(&token.access_token)
        .send()
        .await?
        .error_for_status()?
        .json::<GoogleUser>()
        .await?;
    Ok(CreateUser::from(google_user))
}

impl From<GoogleUser> for CreateUser {
    fn from(google_user: GoogleUser) -> Self {
        let email = google_user.email.trim().to_ascii_lowercase();
        let display_name = if google_user.name.trim().is_empty() {
            email.split('@').next().unwrap_or("User").to_string()
        } else {
            google_user.name.trim().to_string()
        };
        Self {
            email,
            // Only an address Google has verified proves who owns it; an
            // unverified one can still verify itself with an emailed code.
            verified: google_user.email_verified,
            auth_provider: AuthProvider::Google,
            first_name: google_user
                .given_name
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| display_name.clone()),
            last_name: google_user.family_name,
            full_name: display_name,
            image_url: google_user.picture,
            role: Role::Free,
            locked: false,
            country_id: None,
            region_id: None,
            city_id: None,
            last_known_ip: "".to_string(),
        }
    }
}
