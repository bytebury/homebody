//! Draft release notes and GitHub contributor credits directly from GitHub commits.
//!
//! Used by both the web "Draft from GitHub" button on `/releases/new` and the
//! admin-only MCP `draft_release_from_github` tool so publishing a changelog
//! with grouped changes and contributor GitHub avatars takes one click.

use crate::domain::blog::{ReleaseContributor, sanitize_contributors};
use crate::prelude::*;
use std::collections::BTreeMap;

const DEFAULT_RELEASES_REPO: &str = "bytebury/homebody";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DraftedRelease {
    pub repo: String,
    pub compare_range: String,
    pub head_commit_sha: String,
    pub title: String,
    pub content: String,
    pub commit_count: usize,
    pub contributors: Vec<ReleaseContributor>,
    pub contributors_json: String,
}

#[derive(Debug, Deserialize)]
struct GhTag {
    name: String,
}

#[derive(Debug, Deserialize)]
struct GhCompareResponse {
    #[serde(default)]
    status: String,
    #[serde(default)]
    commits: Vec<GhCommitItem>,
}

#[derive(Debug, Deserialize)]
struct GhCommitItem {
    sha: String,
    #[serde(default)]
    html_url: String,
    commit: GhCommitDetail,
    author: Option<GhAuthor>,
}

#[derive(Debug, Deserialize)]
struct GhCommitDetail {
    message: String,
    author: Option<GhGitAuthor>,
}

#[derive(Debug, Deserialize)]
struct GhGitAuthor {
    #[serde(default)]
    name: String,
    #[serde(default)]
    email: String,
}

#[derive(Debug, Deserialize)]
struct GhAuthor {
    login: String,
    #[serde(default)]
    avatar_url: String,
    #[serde(default)]
    html_url: String,
}

/// Resolves the default GitHub `owner/repo` used for release drafting.
pub fn default_releases_repo() -> String {
    std::env::var("HOMEBODY_RELEASES_REPO")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_RELEASES_REPO.to_string())
}

fn validate_repo_slug(repo: &str) -> Result<String> {
    let trimmed = repo.trim().trim_matches('/');
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err(AppError::BadRequest(
            "GitHub repo must be in `owner/repo` format (e.g. `bytebury/homebody`).".into(),
        ));
    };
    let valid_part = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s != "."
            && s != ".."
            && !s.contains("..")
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if !valid_part(owner) || !valid_part(name) || name.contains('/') {
        return Err(AppError::BadRequest(
            "Invalid GitHub repository slug.".into(),
        ));
    }
    Ok(format!("{owner}/{name}"))
}

fn validate_git_ref(git_ref: &str) -> Result<String> {
    let trimmed = git_ref.trim();
    if trimmed.is_empty()
        || trimmed.len() > 120
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
    {
        return Err(AppError::BadRequest(format!(
            "Invalid Git ref `{trimmed}`."
        )));
    }
    Ok(trimmed.to_string())
}

fn github_client() -> Result<reqwest::Client> {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::USER_AGENT,
        reqwest::header::HeaderValue::from_static("homebody-release-drafter"),
    );
    headers.insert(
        reqwest::header::ACCEPT,
        reqwest::header::HeaderValue::from_static("application/vnd.github+json"),
    );
    if let Ok(token) = std::env::var("GITHUB_TOKEN")
        .or_else(|_| std::env::var("GH_TOKEN"))
        .map(|s| s.trim().to_string())
        && !token.is_empty()
        && let Ok(val) = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
    {
        headers.insert(reqwest::header::AUTHORIZATION, val);
    }
    reqwest::Client::builder()
        .default_headers(headers)
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| AppError::Internal(format!("Failed to build GitHub HTTP client: {e}")))
}

/// Fetches commits and contributors from GitHub and drafts structured Markdown
/// release notes with grouped changes, GitHub avatar metadata, and the head
/// commit SHA for automatic diffing on the next release.
///
/// Base ref resolution order when `from_ref` is omitted:
/// 1. `previous_release_sha` (the recorded head commit SHA of the last release)
/// 2. Latest Git tag on the repository (if present)
/// 3. Most recent `limit` commits on `to_ref`
pub async fn draft_release_from_github(
    repo: Option<&str>,
    from_ref: Option<&str>,
    to_ref: Option<&str>,
    version: Option<&str>,
    previous_release_sha: Option<&str>,
    limit: usize,
) -> Result<DraftedRelease> {
    let default_repo = default_releases_repo();
    let repo_slug = validate_repo_slug(repo.unwrap_or(&default_repo))?;
    let to = match to_ref.map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) => validate_git_ref(r)?,
        None => "main".to_string(),
    };
    let max_commits = limit.clamp(1, 100);
    let client = github_client()?;

    let explicit_from = from_ref
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_git_ref)
        .transpose()?;

    let recorded_prev = previous_release_sha
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_git_ref)
        .transpose()?;

    let mut compare_range = format!("latest {max_commits} commits on {to}");
    let mut commits: Vec<GhCommitItem> = Vec::new();

    let (from_candidate, strict_base) = if let Some(explicit) = explicit_from {
        (Some(explicit), true)
    } else if let Some(prev_sha) = recorded_prev {
        (Some(prev_sha), true)
    } else {
        let tags_url = format!("https://api.github.com/repos/{repo_slug}/tags?per_page=1");
        let latest_tag = if let Ok(resp) = client.get(&tags_url).send().await
            && resp.status().is_success()
            && let Ok(tags) = resp.json::<Vec<GhTag>>().await
        {
            tags.into_iter().next().map(|t| t.name)
        } else {
            None
        };
        (latest_tag, false)
    };

    if let Some(base) = from_candidate.as_deref() {
        let compare_url = format!("https://api.github.com/repos/{repo_slug}/compare/{base}...{to}");
        let resp = client
            .get(&compare_url)
            .send()
            .await
            .map_err(|e| AppError::BadRequest(format!("Could not reach GitHub API: {e}")))?;
        if resp.status().is_success() {
            let cmp: GhCompareResponse = resp.json().await.map_err(|e| {
                AppError::BadRequest(format!("Unexpected GitHub compare response: {e}"))
            })?;
            if cmp.commits.is_empty() {
                if strict_base || cmp.status == "identical" {
                    let short_base: String = base.chars().take(7).collect();
                    return Err(AppError::BadRequest(format!(
                        "No new commits on `{to}` since `{short_base}`."
                    )));
                }
            } else {
                let short_base: String =
                    if base.len() == 40 && base.bytes().all(|b| b.is_ascii_hexdigit()) {
                        base.chars().take(7).collect()
                    } else {
                        base.to_string()
                    };
                compare_range = format!("{short_base}...{to}");
                // GitHub compare returns oldest-first; reverse so newest highlights come first.
                commits = cmp.commits.into_iter().rev().take(max_commits).collect();
            }
        } else if from_ref.is_some() {
            let status = resp.status();
            return Err(AppError::BadRequest(format!(
                "GitHub could not compare `{base}...{to}` on `{repo_slug}` (HTTP {status})."
            )));
        }
    }

    if commits.is_empty() {
        let list_url = format!(
            "https://api.github.com/repos/{repo_slug}/commits?sha={to}&per_page={max_commits}"
        );
        let resp = client
            .get(&list_url)
            .send()
            .await
            .map_err(|e| AppError::BadRequest(format!("Could not reach GitHub API: {e}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            return Err(AppError::BadRequest(format!(
                "GitHub returned HTTP {status} when listing commits for `{repo_slug}`."
            )));
        }
        commits = resp.json().await.map_err(|e| {
            AppError::BadRequest(format!("Unexpected GitHub commits response: {e}"))
        })?;
        compare_range = format!("last {} commits on {to}", commits.len());
    }

    Ok(build_draft(&repo_slug, &compare_range, version, &commits))
}

fn build_draft(
    repo: &str,
    compare_range: &str,
    version: Option<&str>,
    commits: &[GhCommitItem],
) -> DraftedRelease {
    let mut features: Vec<String> = Vec::new();
    let mut fixes: Vec<String> = Vec::new();
    let mut contributor_map: BTreeMap<String, ReleaseContributor> = BTreeMap::new();

    for item in commits {
        let first_line = item.commit.message.lines().next().unwrap_or("").trim();
        if first_line.is_empty() || first_line.starts_with("Merge branch ") {
            continue;
        }

        // Collect primary author
        let mut primary_login: Option<String> = None;
        if let Some(author) = &item.author
            && !author.login.is_empty()
            && !author.login.ends_with("[bot]")
        {
            let key = author.login.to_ascii_lowercase();
            primary_login = Some(author.login.clone());
            let entry = contributor_map
                .entry(key)
                .or_insert_with(|| ReleaseContributor {
                    login: author.login.clone(),
                    name: item
                        .commit
                        .author
                        .as_ref()
                        .map(|a| a.name.clone())
                        .unwrap_or_default(),
                    avatar_url: if author.avatar_url.is_empty() {
                        format!("https://github.com/{}.png?size=64", author.login)
                    } else {
                        author.avatar_url.clone()
                    },
                    profile_url: if author.html_url.is_empty() {
                        format!("https://github.com/{}", author.login)
                    } else {
                        author.html_url.clone()
                    },
                    commits: 0,
                });
            entry.commits = entry.commits.saturating_add(1);
        } else if let Some(git_author) = &item.commit.author
            && let Some(login) = extract_github_noreply_login(&git_author.email)
        {
            let key = login.to_ascii_lowercase();
            primary_login = Some(login.clone());
            let entry = contributor_map
                .entry(key)
                .or_insert_with(|| ReleaseContributor {
                    login: login.clone(),
                    name: git_author.name.clone(),
                    avatar_url: format!("https://github.com/{login}.png?size=64"),
                    profile_url: format!("https://github.com/{login}"),
                    commits: 0,
                });
            entry.commits = entry.commits.saturating_add(1);
        }

        // Collect GitHub Co-authored-by trailers
        for co_login in extract_coauthor_logins(&item.commit.message) {
            if primary_login
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(&co_login))
            {
                continue;
            }
            let key = co_login.to_ascii_lowercase();
            let entry = contributor_map
                .entry(key)
                .or_insert_with(|| ReleaseContributor {
                    login: co_login.clone(),
                    name: String::new(),
                    avatar_url: format!("https://github.com/{co_login}.png?size=64"),
                    profile_url: format!("https://github.com/{co_login}"),
                    commits: 0,
                });
            entry.commits = entry.commits.saturating_add(1);
        }

        let short_sha: String = item.sha.chars().take(7).collect();
        let commit_url = if !item.html_url.is_empty() {
            item.html_url.clone()
        } else {
            format!("https://github.com/{repo}/commit/{}", item.sha)
        };
        let (is_fix, clean_subject) = classify_commit_subject(first_line);
        let credit = primary_login
            .as_deref()
            .map(|l| format!(" by [@{l}](https://github.com/{l})"))
            .unwrap_or_default();
        let bullet = format!("- {clean_subject} ([`{short_sha}`]({commit_url})){credit}");
        if is_fix {
            fixes.push(bullet);
        } else {
            features.push(bullet);
        }
    }

    let contributors = sanitize_contributors(&contributor_map.into_values().collect::<Vec<_>>());
    let contributors_json =
        serde_json::to_string(&contributors).unwrap_or_else(|_| "[]".to_string());

    let today = Utc::now().format("%b %-d, %Y");
    let title = match version.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => v.to_string(),
        None => format!("Homebody Update ({today})"),
    };

    let mut md = String::new();
    let total_shown = features.len() + fixes.len();
    md.push_str(&format!(
        "What shipped in this release ({total_shown} changes from `{compare_range}`).\n\n"
    ));

    if !features.is_empty() {
        md.push_str("## What's New\n\n");
        for line in &features {
            md.push_str(line);
            md.push('\n');
        }
        md.push('\n');
    }

    if !fixes.is_empty() {
        md.push_str("## Fixes & Polish\n\n");
        for line in &fixes {
            md.push_str(line);
            md.push('\n');
        }
        md.push('\n');
    }

    if features.is_empty() && fixes.is_empty() {
        md.push_str("## Changes\n\n- Maintenance and stability improvements.\n");
    }

    let head_commit_sha = commits
        .first()
        .map(|c| crate::domain::blog::sanitize_commit_sha(&c.sha))
        .unwrap_or_default();

    DraftedRelease {
        repo: repo.to_string(),
        compare_range: compare_range.to_string(),
        head_commit_sha,
        title,
        content: md.trim_end().to_string(),
        commit_count: total_shown,
        contributors,
        contributors_json,
    }
}

fn classify_commit_subject(subject: &str) -> (bool, String) {
    let lower = subject.to_ascii_lowercase();
    let stripped = if let Some((prefix, rest)) = subject.split_once(':') {
        let p = prefix.trim().to_ascii_lowercase();
        let base = p.split('(').next().unwrap_or(&p);
        if matches!(
            base,
            "feat"
                | "fix"
                | "chore"
                | "docs"
                | "refactor"
                | "style"
                | "perf"
                | "test"
                | "ci"
                | "build"
        ) {
            rest.trim().to_string()
        } else {
            subject.to_string()
        }
    } else {
        subject.to_string()
    };

    let is_fix = lower.starts_with("fix")
        || lower.starts_with("bug")
        || lower.starts_with("patch")
        || lower.starts_with("chore")
        || lower.starts_with("docs")
        || lower.starts_with("style")
        || lower.starts_with("refactor")
        || lower.starts_with("ci")
        || lower.starts_with("test");

    // Capitalize first letter nicely for changelog readability.
    let mut chars = stripped.chars();
    let formatted = match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
        None => stripped,
    };
    (is_fix, formatted)
}

fn extract_github_noreply_login(email: &str) -> Option<String> {
    let local = email.trim().strip_suffix("@users.noreply.github.com")?;
    let login = local
        .rsplit_once('+')
        .map(|(_, l)| l)
        .unwrap_or(local)
        .trim();
    if !login.is_empty() && !login.ends_with("[bot]") {
        Some(login.to_string())
    } else {
        None
    }
}

fn extract_coauthor_logins(message: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in message.lines() {
        let trimmed = line.trim();
        if trimmed.len() > 15
            && trimmed[..15].eq_ignore_ascii_case("co-authored-by:")
            && let Some(start) = trimmed.find('<')
            && let Some(end) = trimmed[start + 1..].find('>')
        {
            let email = &trimmed[start + 1..start + 1 + end];
            if let Some(login) = extract_github_noreply_login(email) {
                out.push(login);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_commits_and_extracts_github_contributors() {
        let commits = vec![
            GhCommitItem {
                sha: "abcdef1234567890".into(),
                html_url: "https://github.com/bytebury/homebody/commit/abcdef1234567890".into(),
                commit: GhCommitDetail {
                    message: "feat(mcp): add plugin approval bucket\n\nCo-authored-by: Alice <42+alice-dev@users.noreply.github.com>".into(),
                    author: Some(GhGitAuthor {
                        name: "Marcello".into(),
                        email: "m@example.com".into(),
                    }),
                },
                author: Some(GhAuthor {
                    login: "rustpls".into(),
                    avatar_url: "https://avatars.githubusercontent.com/u/1?v=4".into(),
                    html_url: "https://github.com/rustpls".into(),
                }),
            },
            GhCommitItem {
                sha: "1122334455667788".into(),
                html_url: String::new(),
                commit: GhCommitDetail {
                    message: "fix: keep notification bell badge visible".into(),
                    author: None,
                },
                author: Some(GhAuthor {
                    login: "rustpls".into(),
                    avatar_url: String::new(),
                    html_url: String::new(),
                }),
            },
        ];

        let draft = build_draft(
            "bytebury/homebody",
            "v0.1.0...main",
            Some("v0.2.0"),
            &commits,
        );
        assert_eq!(draft.title, "v0.2.0");
        assert_eq!(draft.head_commit_sha, "abcdef1234567890");
        assert_eq!(draft.commit_count, 2);
        assert!(draft.content.contains("## What's New"));
        assert!(draft.content.contains("## Fixes & Polish"));
        assert!(draft.content.contains("Add plugin approval bucket"));
        assert!(
            draft
                .content
                .contains("Keep notification bell badge visible")
        );
        assert_eq!(draft.contributors.len(), 2);
        assert_eq!(draft.contributors[0].login, "rustpls");
        assert_eq!(draft.contributors[0].commits, 2);
        assert_eq!(draft.contributors[1].login, "alice-dev");
        assert_eq!(draft.contributors[1].commits, 1);
    }

    #[test]
    fn rejects_malformed_repo_slugs() {
        assert!(validate_repo_slug("bytebury/homebody").is_ok());
        assert!(validate_repo_slug("invalid").is_err());
        assert!(validate_repo_slug("a/b/c").is_err());
        assert!(validate_repo_slug("../etc").is_err());
    }
}
