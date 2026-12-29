use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credentials {
    pub url: String,
    pub token: String,
}

pub fn credentials_path() -> Result<PathBuf, String> {
    if let Ok(explicit) = std::env::var("HOMEBODY_CONFIG_DIR")
        && !explicit.trim().is_empty()
    {
        return Ok(PathBuf::from(explicit.trim()).join("credentials.json"));
    }

    #[cfg(target_os = "windows")]
    let base = std::env::var("APPDATA")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .map_err(|_| {
            "Could not determine config directory (APPDATA/USERPROFILE unset).".to_string()
        })?;

    #[cfg(not(target_os = "windows"))]
    let base = if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        PathBuf::from(xdg.trim())
    } else {
        let home = std::env::var("HOME")
            .map_err(|_| "Could not determine home directory (HOME unset).".to_string())?;
        PathBuf::from(home).join(".config")
    };

    Ok(base.join("homebody").join("credentials.json"))
}

pub fn normalize_server_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("Server URL cannot be empty.".to_string());
    }
    let with_scheme = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else if trimmed.starts_with("localhost")
        || trimmed.starts_with("127.0.0.1")
        || trimmed.starts_with("[::1]")
    {
        format!("http://{trimmed}")
    } else {
        format!("https://{trimmed}")
    };
    let clean = with_scheme
        .strip_suffix("/mcp")
        .unwrap_or(&with_scheme)
        .trim_end_matches('/')
        .to_string();
    Ok(clean)
}

pub fn load_credentials() -> Result<Option<Credentials>, String> {
    let path = credentials_path()?;
    if !path.exists() {
        return Ok(None);
    }
    let raw =
        fs::read_to_string(&path).map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    let creds: Credentials = serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid credentials file {}: {e}", path.display()))?;
    Ok(Some(creds))
}

pub fn save_credentials(creds: &Credentials) -> Result<PathBuf, String> {
    let path = credentials_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating {}: {e}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(creds)
        .map_err(|e| format!("Failed serializing credentials: {e}"))?;
    fs::write(&path, format!("{json}\n"))
        .map_err(|e| format!("Failed writing {}: {e}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }

    Ok(path)
}

pub fn delete_credentials() -> Result<bool, String> {
    let path = credentials_path()?;
    if !path.exists() {
        return Ok(false);
    }
    fs::remove_file(&path).map_err(|e| format!("Failed removing {}: {e}", path.display()))?;
    Ok(true)
}

pub fn resolve_auth(
    url_override: Option<&str>,
    token_override: Option<&str>,
) -> Result<Credentials, String> {
    let saved = load_credentials()?;
    let raw_url = url_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| saved.as_ref().map(|c| c.url.clone()))
        .ok_or_else(|| {
            "Not logged in. Run `homebody login --url <SERVER_URL> --token <hb_pat_...>` or set HOMEBODY_URL and HOMEBODY_TOKEN."
                .to_string()
        })?;
    let token = token_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| saved.map(|c| c.token))
        .ok_or_else(|| {
            "Missing API token. Run `homebody login` or set HOMEBODY_TOKEN (create a token in Settings > API & MCP)."
                .to_string()
        })?;

    Ok(Credentials {
        url: normalize_server_url(&raw_url)?,
        token,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_urls_and_strips_mcp_suffix() {
        assert_eq!(
            normalize_server_url("localhost:9090/").unwrap(),
            "http://localhost:9090"
        );
        assert_eq!(
            normalize_server_url("127.0.0.1:4480/mcp").unwrap(),
            "http://127.0.0.1:4480"
        );
        assert_eq!(
            normalize_server_url("my-box.homebody.nexus/mcp/").unwrap(),
            "https://my-box.homebody.nexus"
        );
        assert_eq!(
            normalize_server_url("https://homebody.cloud/").unwrap(),
            "https://homebody.cloud"
        );
        assert!(normalize_server_url("   ").is_err());
    }
}
