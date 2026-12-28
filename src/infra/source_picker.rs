//! Guided source pickers for Homebody services:
//! - Native desktop folder picker (`zenity` / `kdialog`) when a local GUI session is active
//! - Built-in server directory browser with automatic project-stack detection
//! - Guided GitHub sign-in (OAuth device flow via `gh`) and clickable repository picker
//!
//! All host-filesystem and `gh` CLI endpoints must be gated to authenticated admins.

use crate::prelude::*;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

#[derive(Debug, Clone)]
pub struct DirEntryItem {
    pub name: String,
    pub path: String,
    pub encoded_path: String,
    pub stack_tags: Vec<&'static str>,
    pub is_project: bool,
}

#[derive(Debug, Clone)]
pub struct DirListing {
    pub current_path: String,
    pub current_name: String,
    pub current_tags: Vec<&'static str>,
    pub parent_path: Option<String>,
    pub encoded_parent_path: Option<String>,
    pub home_path: String,
    pub encoded_home_path: String,
    pub entries: Vec<DirEntryItem>,
}

fn encode_query_value(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes()).collect()
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum NativePickOutcome {
    Selected {
        path: String,
        name: String,
        tags: Vec<&'static str>,
    },
    Cancelled,
    Unavailable,
}

#[derive(Debug, Clone)]
pub struct GitHubRepo {
    pub name: String,
    pub full_name: String,
    pub url: String,
    pub default_branch: String,
    pub is_private: bool,
    pub description: String,
}

#[derive(Debug, Clone, Default)]
pub struct GitHubReposState {
    pub gh_installed: bool,
    pub authenticated: bool,
    pub account: Option<String>,
    pub repos: Vec<GitHubRepo>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct GitHubLoginChallenge {
    pub user_code: String,
    pub verification_uri: String,
}

pub fn home_directory() -> PathBuf {
    env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Detects common application stack markers inside a folder so users can spot
/// deployable projects at a glance.
pub fn detect_project_tags(dir: &Path) -> Vec<&'static str> {
    let mut tags = Vec::new();
    if dir.join("Dockerfile").is_file() {
        tags.push("Dockerfile");
    }
    if dir.join("Cargo.toml").is_file() {
        tags.push("Rust");
    }
    if dir.join("package.json").is_file() {
        tags.push("Node");
    }
    if dir.join("go.mod").is_file() {
        tags.push("Go");
    }
    if dir.join("pyproject.toml").is_file() || dir.join("requirements.txt").is_file() {
        tags.push("Python");
    }
    if dir.join("index.html").is_file() && tags.is_empty() {
        tags.push("Static");
    }
    if dir.join(".git").exists() && tags.len() < 3 {
        tags.push("Git");
    }
    tags
}

pub fn folder_basename(path: &Path) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("app")
        .to_string()
}

/// Lists subdirectories of `requested` (defaulting to `$HOME`), sorting detected
/// code projects first.
pub fn list_directory(requested: Option<&str>) -> Result<DirListing> {
    let home = home_directory();
    let raw = requested
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.clone());

    let canonical = std::fs::canonicalize(&raw)
        .map_err(|_| AppError::BadRequest(format!("Folder '{}' does not exist.", raw.display())))?;
    if !canonical.is_dir() {
        return Err(AppError::BadRequest(format!(
            "'{}' is not a folder.",
            canonical.display()
        )));
    }

    let read_dir = std::fs::read_dir(&canonical).map_err(|err| {
        AppError::BadRequest(format!(
            "Cannot read folder '{}': {err}",
            canonical.display()
        ))
    })?;

    let mut entries = Vec::new();
    for item in read_dir.flatten() {
        let Ok(file_type) = item.file_type() else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let name = item.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let path = item.path();
        let path_str = path.to_string_lossy().to_string();
        let stack_tags = detect_project_tags(&path);
        let is_project = !stack_tags.is_empty();
        entries.push(DirEntryItem {
            name,
            encoded_path: encode_query_value(&path_str),
            path: path_str,
            stack_tags,
            is_project,
        });
    }

    entries.sort_by(|a, b| {
        b.is_project
            .cmp(&a.is_project)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    entries.truncate(120);

    let current_tags = detect_project_tags(&canonical);
    let parent_path = canonical
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .filter(|p| !p.is_empty());
    let encoded_parent_path = parent_path.as_deref().map(encode_query_value);
    let home_path = home.to_string_lossy().to_string();
    let encoded_home_path = encode_query_value(&home_path);

    Ok(DirListing {
        current_path: canonical.to_string_lossy().to_string(),
        current_name: folder_basename(&canonical),
        current_tags,
        parent_path,
        encoded_parent_path,
        home_path,
        encoded_home_path,
        entries,
    })
}

/// Attempts to open the host OS's native folder picker (`zenity` or `kdialog`)
/// when a desktop display session is present.
pub async fn pick_native_folder(start_dir: Option<&str>) -> NativePickOutcome {
    let has_display = env::var_os("DISPLAY").is_some() || env::var_os("WAYLAND_DISPLAY").is_some();
    if !has_display {
        return NativePickOutcome::Unavailable;
    }

    let start = start_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(home_directory);

    let mut start_with_slash = start.to_string_lossy().to_string();
    if !start_with_slash.ends_with('/') {
        start_with_slash.push('/');
    }

    // Try zenity first (GTK / GNOME / Hyprland / Omarchy)
    if let Ok(fut) = tokio::time::timeout(
        Duration::from_secs(120),
        Command::new("zenity")
            .args([
                "--file-selection",
                "--directory",
                "--title=Choose Project Folder — Homebody",
                &format!("--filename={start_with_slash}"),
            ])
            .output(),
    )
    .await
    {
        match fut {
            Ok(out) if out.status.success() => {
                let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !chosen.is_empty() {
                    let path = PathBuf::from(&chosen);
                    return NativePickOutcome::Selected {
                        name: folder_basename(&path),
                        tags: detect_project_tags(&path),
                        path: chosen,
                    };
                }
                return NativePickOutcome::Cancelled;
            }
            Ok(out) if out.status.code() == Some(1) => return NativePickOutcome::Cancelled,
            _ => {}
        }
    }

    // Fallback to kdialog (KDE)
    if let Ok(Ok(out)) = tokio::time::timeout(
        Duration::from_secs(120),
        Command::new("kdialog")
            .args([
                "--getexistingdirectory",
                &start.to_string_lossy(),
                "--title",
                "Choose Project Folder — Homebody",
            ])
            .output(),
    )
    .await
    {
        if out.status.success() {
            let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !chosen.is_empty() {
                let path = PathBuf::from(&chosen);
                return NativePickOutcome::Selected {
                    name: folder_basename(&path),
                    tags: detect_project_tags(&path),
                    path: chosen,
                };
            }
            return NativePickOutcome::Cancelled;
        }
        if out.status.code() == Some(1) {
            return NativePickOutcome::Cancelled;
        }
    }

    NativePickOutcome::Unavailable
}

/// Checks host `gh` CLI authentication and lists the user's GitHub repositories.
pub async fn fetch_github_repos() -> GitHubReposState {
    let mut state = GitHubReposState::default();

    let status_out = match tokio::time::timeout(
        Duration::from_secs(4),
        Command::new("gh").args(["auth", "status"]).output(),
    )
    .await
    {
        Ok(Ok(out)) => out,
        _ => return state,
    };

    state.gh_installed = true;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&status_out.stdout),
        String::from_utf8_lossy(&status_out.stderr)
    );
    if !status_out.status.success() {
        return state;
    }

    state.authenticated = true;
    state.account = parse_gh_active_account(&combined);

    let list_out = tokio::time::timeout(
        Duration::from_secs(10),
        Command::new("gh")
            .args([
                "repo",
                "list",
                "--limit",
                "50",
                "--json",
                "name,nameWithOwner,url,defaultBranchRef,isPrivate,description",
            ])
            .output(),
    )
    .await;

    match list_out {
        Ok(Ok(out)) if out.status.success() => {
            if let Ok(items) = serde_json::from_slice::<Vec<serde_json::Value>>(&out.stdout) {
                for item in items {
                    let name = item
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let full_name = item
                        .get("nameWithOwner")
                        .and_then(|v| v.as_str())
                        .unwrap_or(&name)
                        .to_string();
                    let url = item
                        .get("url")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let default_branch = item
                        .get("defaultBranchRef")
                        .and_then(|v| v.get("name"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("main")
                        .to_string();
                    let is_private = item
                        .get("isPrivate")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let description = item
                        .get("description")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    if !url.is_empty() {
                        state.repos.push(GitHubRepo {
                            name,
                            full_name,
                            url,
                            default_branch,
                            is_private,
                            description,
                        });
                    }
                }
            }
        }
        Ok(Ok(out)) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if !err.is_empty() {
                state.error = Some(err.lines().next().unwrap_or("GitHub CLI error").to_string());
            }
        }
        _ => {
            state.error = Some("Timed out loading GitHub repositories.".to_string());
        }
    }

    state
}

fn parse_gh_active_account(output: &str) -> Option<String> {
    let mut current: Option<String> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.split("account ").nth(1) {
            let acct = rest
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
                .to_string();
            if !acct.is_empty() {
                current = Some(acct);
            }
        }
        if trimmed.contains("Active account: true") && current.is_some() {
            return current;
        }
    }
    current
}

/// Starts a GitHub OAuth device-code login via `gh auth login --web` without
/// opening a terminal, returning the one-time code and verification URL while
/// keeping `gh` running in the background until login completes.
pub async fn start_github_device_login() -> Result<GitHubLoginChallenge> {
    let mut child = Command::new("gh")
        .args([
            "auth",
            "login",
            "--hostname",
            "github.com",
            "--git-protocol",
            "https",
            "--web",
            "--scopes",
            "repo,read:org",
        ])
        .env("BROWSER", "true")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| {
            AppError::BadRequest(
                "GitHub CLI (`gh`) is not installed on this host. You can still paste any public Git URL directly."
                    .to_string(),
            )
        })?;

    // Send a newline so `gh` proceeds past "Press Enter to open github.com in your browser..."
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"\n").await;
    }

    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| AppError::Internal("Could not read GitHub login output.".into()))?;
    let mut lines = BufReader::new(stderr).lines();

    let mut user_code: Option<String> = None;
    let mut verification_uri = "https://github.com/login/device".to_string();

    let read_result = tokio::time::timeout(Duration::from_secs(10), async {
        while let Ok(Some(line)) = lines.next_line().await {
            if let Some(code) = extract_device_code(&line) {
                user_code = Some(code);
            }
            if let Some(url) = line
                .split_whitespace()
                .find(|t| t.starts_with("https://github.com/login/device"))
            {
                verification_uri = url.trim_end_matches(&['.', ',', ')'][..]).to_string();
            }
            if user_code.is_some() {
                break;
            }
        }
    })
    .await;

    if read_result.is_err() || user_code.is_none() {
        let _ = child.kill().await;
        return Err(AppError::BadRequest(
            "Could not start GitHub device login. Try pasting a public Git URL or signing in with `gh auth login`."
                .to_string(),
        ));
    }

    // Keep `gh auth login` alive in the background (max 5 minutes) until the user finishes browser auth.
    tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(300), child.wait()).await;
    });

    Ok(GitHubLoginChallenge {
        user_code: user_code.unwrap_or_default(),
        verification_uri,
    })
}

fn extract_device_code(line: &str) -> Option<String> {
    for tok in line.split_whitespace() {
        let clean = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
        if clean.len() == 9 {
            let bytes = clean.as_bytes();
            if bytes[4] == b'-'
                && bytes[0..4]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                && bytes[5..9]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return Some(clean.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_github_device_code() {
        assert_eq!(
            extract_device_code("! First copy your one-time code: A1B2-C3D4"),
            Some("A1B2-C3D4".to_string())
        );
        assert_eq!(extract_device_code("Press Enter to open github.com"), None);
    }

    #[test]
    fn parses_active_gh_account() {
        let sample = "\
github.com
  ✓ Logged in to github.com account marchsabino (keyring)
  - Active account: false
  ✓ Logged in to github.com account rustpls (keyring)
  - Active account: true
";
        assert_eq!(parse_gh_active_account(sample), Some("rustpls".to_string()));
    }

    #[test]
    fn detects_rust_project_in_workspace() {
        let tags = detect_project_tags(Path::new(env!("CARGO_MANIFEST_DIR")));
        assert!(tags.contains(&"Rust"));
    }
}
