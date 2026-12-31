//! Draft release notes and GitHub contributor credits directly from GitHub commits.
//!
//! Used by both the web "Draft from GitHub" button on `/releases/new` and the
//! admin-only MCP `draft_release_from_github` tool so publishing a changelog
//! with grouped changes and contributor GitHub avatars takes one click.

use crate::domain::release_note::{ReleaseContributor, ReleaseNote, sanitize_contributors};
use crate::prelude::*;
use base64::Engine as _;
use std::collections::BTreeMap;

const DEFAULT_RELEASES_REPO: &str = "bytebury/homebody";

/// Metadata from the most recent release already published in Homebody's DB.
/// Used to automatically determine both the diff baseline and the next version
/// without requiring manual input or GitHub tags.
#[derive(Debug, Clone, Default)]
pub struct PreviousReleaseRef {
    pub title: Option<String>,
    pub commit_sha: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
}

impl PreviousReleaseRef {
    pub fn from_release_note(blog: &ReleaseNote) -> Self {
        let title = blog.title.trim();
        let sha = blog.commit_sha.trim();
        Self {
            title: (!title.is_empty()).then(|| title.to_string()),
            commit_sha: (!sha.is_empty()).then(|| sha.to_string()),
            created_at: Some(blog.created_at),
        }
    }

    /// Short human-readable label for the UI, e.g. `v0.1.0 · a79ead7` or `v0.1.0`.
    pub fn display_label(&self) -> Option<String> {
        let ver = self
            .title
            .as_deref()
            .and_then(extract_tag_candidate)
            .or_else(|| self.title.as_deref().map(|t| t.chars().take(24).collect()));
        let short_sha = self
            .commit_sha
            .as_deref()
            .filter(|s| s.len() >= 7)
            .map(|s| s.chars().take(7).collect::<String>());
        match (ver, short_sha) {
            (Some(v), Some(s)) => Some(format!("{v} · {s}")),
            (Some(v), None) => Some(v),
            (None, Some(s)) => Some(s),
            (None, None) => None,
        }
    }

    /// Suggested next version placeholder (patch bump) shown before pulling from GitHub.
    pub fn next_version_hint(&self) -> Option<String> {
        let sv = self.title.as_deref().and_then(extract_semver)?;
        Some(format_semver((sv.0, sv.1, sv.2 + 1)))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DraftedRelease {
    pub repo: String,
    pub compare_range: String,
    pub head_commit_sha: String,
    pub title: String,
    /// Where `title` came from: `explicit`, `github_release`, `github_tag`,
    /// `cargo_toml`, `semver_bump`, or `date`.
    pub version_source: String,
    /// Short label of the previous Homebody release used as baseline, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_release: Option<String>,
    pub content: String,
    pub commit_count: usize,
    pub contributors: Vec<ReleaseContributor>,
    pub contributors_json: String,
}

#[derive(Debug, Deserialize)]
struct GhRelease {
    #[serde(default)]
    tag_name: String,
}

#[derive(Debug, Deserialize)]
struct GhTag {
    name: String,
}

#[derive(Debug, Deserialize)]
struct GhContentFile {
    #[serde(default)]
    content: String,
    #[serde(default)]
    encoding: String,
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

fn validate_repo_parts(repo: &str) -> Result<(String, String)> {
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
    Ok((owner.to_string(), name.to_string()))
}

#[cfg(test)]
fn validate_repo_slug(repo: &str) -> Result<String> {
    let (owner, name) = validate_repo_parts(repo)?;
    Ok(format!("{owner}/{name}"))
}

fn github_api_url(
    owner: &str,
    name: &str,
    segments: &[&str],
    query: &[(&str, &str)],
) -> Result<reqwest::Url> {
    let mut url = reqwest::Url::parse("https://api.github.com")
        .map_err(|e| AppError::Internal(format!("Invalid GitHub API base URL: {e}")))?;
    {
        let mut path = url
            .path_segments_mut()
            .map_err(|_| AppError::Internal("GitHub API URL cannot be a base".to_string()))?;
        path.push("repos");
        path.push(owner);
        path.push(name);
        for seg in segments {
            path.push(seg);
        }
    }
    if !query.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in query {
            pairs.append_pair(k, v);
        }
    }
    if url.scheme() != "https" || url.host_str() != Some("api.github.com") {
        return Err(AppError::BadRequest("Invalid GitHub API URL.".into()));
    }
    Ok(url)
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

const MAX_GITHUB_COMMITS_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_GITHUB_META_JSON_BYTES: usize = 512 * 1024;

async fn read_github_json<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
    max_bytes: usize,
) -> std::result::Result<T, String> {
    let bytes = crate::infra::plugins::hooks::read_response_capped(resp, max_bytes).await?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

fn github_client() -> Result<reqwest::Client> {
    static CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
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
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .expect("failed to build GitHub release HTTP client")
    });
    Ok(CLIENT.clone())
}

/// Fetches commits and contributors from GitHub and drafts structured Markdown
/// release notes with grouped changes, GitHub avatar metadata, detected version,
/// and the head commit SHA for automatic diffing on the next release.
///
/// Base ref resolution order when `from_ref` is omitted:
/// 1. `previous_release.commit_sha` (recorded head SHA of the last Homebody release)
/// 2. `previous_release.title` tag (if it starts with a semver tag like `v0.1.0`)
/// 3. `previous_release.created_at` timestamp (commits since that release was published)
/// 4. Latest GitHub Release tag / Git tag on the repository (if present)
/// 5. Most recent `limit` commits on `to_ref`
///
/// Release version resolution order when `version` is omitted:
/// 1. Latest GitHub Release tag or Git tag (if newer than `previous_release`)
/// 2. `Cargo.toml` package version on `to_ref` (if newer than `previous_release`)
/// 3. Smart semver bump from `previous_release` (minor on features, patch on fixes)
/// 4. GitHub Release/Tag or `Cargo.toml` version as-is, else dated title fallback
pub async fn draft_release_from_github(
    repo: Option<&str>,
    from_ref: Option<&str>,
    to_ref: Option<&str>,
    version: Option<&str>,
    previous_release: Option<&PreviousReleaseRef>,
    limit: usize,
) -> Result<DraftedRelease> {
    let default_repo = default_releases_repo();
    let (owner, name) = validate_repo_parts(repo.unwrap_or(&default_repo))?;
    let repo_slug = format!("{owner}/{name}");
    let to = match to_ref.map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) => validate_git_ref(r)?,
        None => "main".to_string(),
    };
    let max_commits = limit.clamp(1, 100);
    let max_commits_str = max_commits.to_string();
    let client = github_client()?;

    let explicit_from = from_ref
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_git_ref)
        .transpose()?;

    let explicit_version = version.map(str::trim).filter(|s| !s.is_empty());

    // Fetch GitHub's latest release/tag and Cargo.toml version concurrently so
    // we can both auto-detect the current version and fall back to tags if needed.
    let (gh_tag_info, cargo_version) =
        tokio::join!(fetch_latest_github_tag(&client, &owner, &name), async {
            if explicit_version.is_some() {
                None
            } else {
                fetch_cargo_toml_version(&client, &owner, &name, &to).await
            }
        });

    let recorded_prev_sha = previous_release
        .and_then(|p| p.commit_sha.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_git_ref)
        .transpose()?;

    let prev_title_tag = previous_release
        .and_then(|p| p.title.as_deref())
        .and_then(extract_tag_candidate)
        .and_then(|t| validate_git_ref(&t).ok());

    let mut compare_range = format!("latest {max_commits} commits on {to}");
    let mut commits: Vec<GhCommitItem> = Vec::new();

    // 1. Try commit compare using: explicit `from_ref` -> last release SHA -> last release tag -> GitHub tag.
    let mut compare_candidates: Vec<(String, bool)> = Vec::new();
    if let Some(explicit) = explicit_from {
        compare_candidates.push((explicit, true));
    } else {
        if let Some(prev_sha) = recorded_prev_sha {
            compare_candidates.push((prev_sha, true));
        }
        if let Some(tag) = prev_title_tag {
            compare_candidates.push((tag, false));
        }
        if previous_release.is_none()
            && let Some((gh_tag, _)) = &gh_tag_info
        {
            compare_candidates.push((gh_tag.clone(), false));
        }
    }

    for (base, strict_base) in compare_candidates {
        let compare_spec = format!("{base}...{to}");
        let compare_url = github_api_url(&owner, &name, &["compare", &compare_spec], &[])?;
        let resp = client
            .get(compare_url)
            .send()
            .await
            .map_err(|e| AppError::BadRequest(format!("Could not reach GitHub API: {e}")))?;
        if resp.status().is_success() {
            let cmp: GhCompareResponse = read_github_json(resp, MAX_GITHUB_COMMITS_JSON_BYTES)
                .await
                .map_err(|e| {
                    AppError::BadRequest(format!("Unexpected GitHub compare response: {e}"))
                })?;
            if cmp.commits.is_empty() {
                if strict_base || cmp.status == "identical" {
                    let short_base = short_ref_display(&base);
                    return Err(AppError::BadRequest(format!(
                        "No new commits on `{to}` since `{short_base}`."
                    )));
                }
            } else {
                let short_base = short_ref_display(&base);
                compare_range = format!("{short_base}...{to}");
                // GitHub compare returns oldest-first; reverse so newest highlights come first.
                commits = cmp.commits.into_iter().rev().take(max_commits).collect();
                break;
            }
        } else if from_ref.is_some() {
            let status = resp.status();
            return Err(AppError::BadRequest(format!(
                "GitHub could not compare `{base}...{to}` on `{repo_slug}` (HTTP {status})."
            )));
        }
    }

    // 2. If the last Homebody release didn't record a SHA and its title wasn't a Git tag,
    //    filter GitHub commits by its publish timestamp (`?since=...`).
    if commits.is_empty()
        && from_ref.map(str::trim).unwrap_or("").is_empty()
        && let Some(prev) = previous_release
        && let Some(since_ts) = prev.created_at
    {
        let since_iso = since_ts.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let since_url = github_api_url(
            &owner,
            &name,
            &["commits"],
            &[
                ("sha", &to),
                ("since", &since_iso),
                ("per_page", &max_commits_str),
            ],
        )?;
        if let Ok(resp) = client.get(since_url).send().await
            && resp.status().is_success()
            && let Ok(since_commits) =
                read_github_json::<Vec<GhCommitItem>>(resp, MAX_GITHUB_COMMITS_JSON_BYTES).await
            && !since_commits.is_empty()
        {
            let label = prev
                .display_label()
                .unwrap_or_else(|| since_ts.format("%Y-%m-%d").to_string());
            compare_range = format!("since {label}");
            commits = since_commits;
        }
    }

    // 3. Final fallback: pull the latest `max_commits` commits on `to_ref`.
    if commits.is_empty() {
        let list_url = github_api_url(
            &owner,
            &name,
            &["commits"],
            &[("sha", &to), ("per_page", &max_commits_str)],
        )?;
        let resp = client
            .get(list_url)
            .send()
            .await
            .map_err(|e| AppError::BadRequest(format!("Could not reach GitHub API: {e}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            return Err(AppError::BadRequest(format!(
                "GitHub returned HTTP {status} when listing commits for `{repo_slug}`."
            )));
        }
        commits = read_github_json(resp, MAX_GITHUB_COMMITS_JSON_BYTES)
            .await
            .map_err(|e| {
                AppError::BadRequest(format!("Unexpected GitHub commits response: {e}"))
            })?;
        compare_range = format!("last {} commits on {to}", commits.len());
    }

    Ok(build_draft(
        &repo_slug,
        &compare_range,
        explicit_version,
        previous_release,
        gh_tag_info.as_ref().map(|(t, s)| (t.as_str(), *s)),
        cargo_version.as_deref(),
        &commits,
    ))
}

fn short_ref_display(git_ref: &str) -> String {
    if git_ref.len() == 40 && git_ref.bytes().all(|b| b.is_ascii_hexdigit()) {
        git_ref.chars().take(7).collect()
    } else {
        git_ref.to_string()
    }
}

async fn fetch_latest_github_tag(
    client: &reqwest::Client,
    owner: &str,
    name: &str,
) -> Option<(String, &'static str)> {
    let release_url = github_api_url(owner, name, &["releases", "latest"], &[]).ok()?;
    if let Ok(resp) = client.get(release_url).send().await
        && resp.status().is_success()
        && let Ok(rel) = read_github_json::<GhRelease>(resp, MAX_GITHUB_META_JSON_BYTES).await
    {
        let tag = rel.tag_name.trim();
        if !tag.is_empty() {
            return Some((tag.to_string(), "github_release"));
        }
    }

    let tags_url = github_api_url(owner, name, &["tags"], &[("per_page", "1")]).ok()?;
    if let Ok(resp) = client.get(tags_url).send().await
        && resp.status().is_success()
        && let Ok(tags) = read_github_json::<Vec<GhTag>>(resp, MAX_GITHUB_META_JSON_BYTES).await
        && let Some(tag) = tags.into_iter().next()
    {
        let name = tag.name.trim();
        if !name.is_empty() {
            return Some((name.to_string(), "github_tag"));
        }
    }
    None
}

async fn fetch_cargo_toml_version(
    client: &reqwest::Client,
    owner: &str,
    name: &str,
    git_ref: &str,
) -> Option<String> {
    let url = github_api_url(
        owner,
        name,
        &["contents", "Cargo.toml"],
        &[("ref", git_ref)],
    )
    .ok()?;
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let file: GhContentFile = read_github_json(resp, MAX_GITHUB_META_JSON_BYTES)
        .await
        .ok()?;
    if file.encoding != "base64" || file.content.is_empty() {
        return None;
    }
    let compact: String = file
        .content
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let raw = base64::engine::general_purpose::STANDARD
        .decode(compact)
        .ok()?;
    let text = String::from_utf8(raw).ok()?;
    parse_cargo_toml_version(&text)
}

fn parse_cargo_toml_version(cargo_toml: &str) -> Option<String> {
    let parsed: toml::Value = toml::from_str(cargo_toml).ok()?;
    let ver = parsed
        .get("package")
        .and_then(|p| p.get("version"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            parsed
                .get("workspace")
                .and_then(|w| w.get("package"))
                .and_then(|p| p.get("version"))
                .and_then(|v| v.as_str())
        })?
        .trim();
    if ver.is_empty() {
        return None;
    }
    if ver.starts_with('v') || ver.starts_with('V') {
        Some(ver.to_string())
    } else {
        Some(format!("v{ver}"))
    }
}

fn extract_tag_candidate(title: &str) -> Option<String> {
    let first = title
        .split(|c: char| c.is_whitespace() || matches!(c, ':' | '|' | ','))
        .find(|s| !s.is_empty())?;
    let trimmed = first.trim_end_matches(['.', ';', ')']);
    if extract_semver(trimmed).is_some() {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn extract_semver(raw: &str) -> Option<(u64, u64, u64)> {
    for token in raw.split(|c: char| c.is_whitespace() || matches!(c, ':' | '|' | ',' | '(' | ')'))
    {
        let t = token.trim().trim_start_matches(['v', 'V']);
        let core = t.split(['-', '+']).next().unwrap_or(t);
        let mut parts = core.split('.');
        let (Some(maj), Some(min), Some(pat)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if parts.next().is_some() {
            continue;
        }
        if let (Ok(a), Ok(b), Ok(c)) = (maj.parse::<u64>(), min.parse::<u64>(), pat.parse::<u64>())
        {
            return Some((a, b, c));
        }
    }
    None
}

fn format_semver((maj, min, pat): (u64, u64, u64)) -> String {
    format!("v{maj}.{min}.{pat}")
}

fn is_newer_version(candidate: &str, previous: Option<&str>) -> bool {
    let Some(prev) = previous else {
        return true;
    };
    match (extract_semver(candidate), extract_semver(prev)) {
        (Some(c), Some(p)) => c > p,
        _ => !candidate.trim().eq_ignore_ascii_case(prev.trim()),
    }
}

fn resolve_release_version(
    explicit_version: Option<&str>,
    previous_release: Option<&PreviousReleaseRef>,
    github_tag: Option<(&str, &'static str)>,
    cargo_version: Option<&str>,
    has_features: bool,
) -> (String, &'static str) {
    if let Some(v) = explicit_version.map(str::trim).filter(|s| !s.is_empty()) {
        return (v.to_string(), "explicit");
    }

    let prev_title = previous_release.and_then(|p| p.title.as_deref());

    // 1. Prefer GitHub's latest release/tag if it's newer than what Homebody last published.
    if let Some((tag, source)) = github_tag
        && is_newer_version(tag, prev_title)
    {
        return (tag.to_string(), source);
    }

    // 2. Next prefer Cargo.toml's package version if it's newer than what Homebody last published.
    if let Some(cv) = cargo_version
        && is_newer_version(cv, prev_title)
    {
        return (cv.to_string(), "cargo_toml");
    }

    // 3. If Homebody already published that version, suggest the next semver automatically.
    if let Some(prev_sv) = prev_title.and_then(extract_semver) {
        let next = if has_features {
            (prev_sv.0, prev_sv.1 + 1, 0)
        } else {
            (prev_sv.0, prev_sv.1, prev_sv.2 + 1)
        };
        return (format_semver(next), "semver_bump");
    }

    // 4. Otherwise use whatever version GitHub reported, or fall back to a dated title.
    if let Some((tag, source)) = github_tag {
        return (tag.to_string(), source);
    }
    if let Some(cv) = cargo_version {
        return (cv.to_string(), "cargo_toml");
    }

    let today = Utc::now().format("%b %-d, %Y");
    (format!("Homebody Update ({today})"), "date")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommitCategory {
    Feature,
    Security,
    Performance,
    Fix,
}

fn is_changelog_noise(first_line: &str) -> bool {
    if first_line.is_empty()
        || first_line.starts_with("Merge branch ")
        || first_line.starts_with("Merge pull request #")
        || first_line.starts_with("Merge remote-tracking branch ")
        || first_line.starts_with("Merge tag ")
    {
        return true;
    }
    let lower = first_line.to_ascii_lowercase();
    lower.starts_with("chore(release):")
        || lower.starts_with("chore: release ")
        || lower.starts_with("release v")
}

fn build_draft(
    repo: &str,
    compare_range: &str,
    explicit_version: Option<&str>,
    previous_release: Option<&PreviousReleaseRef>,
    github_tag: Option<(&str, &'static str)>,
    cargo_version: Option<&str>,
    commits: &[GhCommitItem],
) -> DraftedRelease {
    let mut features: Vec<String> = Vec::new();
    let mut security: Vec<String> = Vec::new();
    let mut performance: Vec<String> = Vec::new();
    let mut fixes: Vec<String> = Vec::new();
    let mut contributor_map: BTreeMap<String, ReleaseContributor> = BTreeMap::new();

    for item in commits {
        let first_line = item.commit.message.lines().next().unwrap_or("").trim();
        if is_changelog_noise(first_line) {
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
        let (category, clean_subject) = classify_commit_subject(first_line);
        let credit = primary_login
            .as_deref()
            .map(|l| format!(" by [@{l}](https://github.com/{l})"))
            .unwrap_or_default();
        let bullet = format!("- {clean_subject} ([`{short_sha}`]({commit_url})){credit}");
        match category {
            CommitCategory::Feature => features.push(bullet),
            CommitCategory::Security => security.push(bullet),
            CommitCategory::Performance => performance.push(bullet),
            CommitCategory::Fix => fixes.push(bullet),
        }
    }

    let contributors = sanitize_contributors(&contributor_map.into_values().collect::<Vec<_>>());
    let contributors_json =
        serde_json::to_string(&contributors).unwrap_or_else(|_| "[]".to_string());

    let (title, version_source) = resolve_release_version(
        explicit_version,
        previous_release,
        github_tag,
        cargo_version,
        !features.is_empty(),
    );

    let mut md = String::new();
    let total_shown = features.len() + security.len() + performance.len() + fixes.len();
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

    if !security.is_empty() {
        md.push_str("## Security\n\n");
        for line in &security {
            md.push_str(line);
            md.push('\n');
        }
        md.push('\n');
    }

    if !performance.is_empty() {
        md.push_str("## Performance\n\n");
        for line in &performance {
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

    if total_shown == 0 {
        md.push_str("## Changes\n\n- Maintenance and stability improvements.\n");
    }

    let head_commit_sha = commits
        .first()
        .map(|c| crate::domain::release_note::sanitize_commit_sha(&c.sha))
        .unwrap_or_default();

    DraftedRelease {
        repo: repo.to_string(),
        compare_range: compare_range.to_string(),
        head_commit_sha,
        title,
        version_source: version_source.to_string(),
        previous_release: previous_release.and_then(|p| p.display_label()),
        content: md.trim_end().to_string(),
        commit_count: total_shown,
        contributors,
        contributors_json,
    }
}

fn classify_commit_subject(subject: &str) -> (CommitCategory, String) {
    let lower = subject.to_ascii_lowercase();
    let (category, stripped) = if let Some((prefix, rest)) = subject.split_once(':') {
        let p = prefix.trim().to_ascii_lowercase();
        let p_no_bang = p.trim_end_matches('!');
        let (base, scope) = match p_no_bang.split_once('(') {
            Some((b, s)) => (b.trim(), s.trim_end_matches(')').trim()),
            None => (p_no_bang, ""),
        };
        let recognized = matches!(
            base,
            "feat"
                | "feature"
                | "fix"
                | "security"
                | "sec"
                | "perf"
                | "chore"
                | "docs"
                | "refactor"
                | "style"
                | "test"
                | "ci"
                | "build"
                | "revert"
        );
        if recognized {
            let cat = if matches!(base, "security" | "sec")
                || matches!(
                    scope,
                    "security" | "sec" | "auth" | "csrf" | "csp" | "ssrf" | "rbac" | "idor"
                ) {
                CommitCategory::Security
            } else if base == "perf" || matches!(scope, "perf" | "performance") {
                CommitCategory::Performance
            } else if matches!(base, "feat" | "feature") {
                CommitCategory::Feature
            } else {
                CommitCategory::Fix
            };
            (cat, rest.trim().to_string())
        } else {
            (classify_unprefixed(&lower), subject.to_string())
        }
    } else {
        (classify_unprefixed(&lower), subject.to_string())
    };

    // Capitalize first letter nicely for changelog readability.
    let mut chars = stripped.chars();
    let formatted = match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
        None => stripped,
    };
    (category, formatted)
}

fn classify_unprefixed(lower: &str) -> CommitCategory {
    if lower.starts_with("security") || lower.starts_with("harden") {
        CommitCategory::Security
    } else if lower.starts_with("perf") || lower.starts_with("optimize") {
        CommitCategory::Performance
    } else if lower.starts_with("fix")
        || lower.starts_with("bug")
        || lower.starts_with("patch")
        || lower.starts_with("chore")
        || lower.starts_with("docs")
        || lower.starts_with("style")
        || lower.starts_with("refactor")
        || lower.starts_with("ci")
        || lower.starts_with("test")
    {
        CommitCategory::Fix
    } else {
        CommitCategory::Feature
    }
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
        if trimmed
            .as_bytes()
            .get(..15)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"co-authored-by:"))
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
            GhCommitItem {
                sha: "2233445566778899".into(),
                html_url: String::new(),
                commit: GhCommitDetail {
                    message: "fix(security): scrub webhook error URLs".into(),
                    author: None,
                },
                author: None,
            },
            GhCommitItem {
                sha: "3344556677889900".into(),
                html_url: String::new(),
                commit: GhCommitDetail {
                    message: "perf(proxy): batch docker port lookups".into(),
                    author: None,
                },
                author: None,
            },
            GhCommitItem {
                sha: "4455667788990011".into(),
                html_url: String::new(),
                commit: GhCommitDetail {
                    message: "Merge pull request #12 from bytebury/dev".into(),
                    author: None,
                },
                author: None,
            },
            GhCommitItem {
                sha: "5566778899001122".into(),
                html_url: String::new(),
                commit: GhCommitDetail {
                    message: "chore(release): v0.3.0".into(),
                    author: None,
                },
                author: None,
            },
        ];

        let draft = build_draft(
            "bytebury/homebody",
            "v0.1.0...main",
            Some("v0.2.0"),
            None,
            None,
            None,
            &commits,
        );
        assert_eq!(draft.title, "v0.2.0");
        assert_eq!(draft.version_source, "explicit");
        assert_eq!(draft.head_commit_sha, "abcdef1234567890");
        assert_eq!(draft.commit_count, 4);
        assert!(draft.content.contains("## What's New"));
        assert!(draft.content.contains("## Security"));
        assert!(draft.content.contains("## Performance"));
        assert!(draft.content.contains("## Fixes & Polish"));
        assert!(draft.content.contains("Add plugin approval bucket"));
        assert!(draft.content.contains("Scrub webhook error URLs"));
        assert!(draft.content.contains("Batch docker port lookups"));
        assert!(
            draft
                .content
                .contains("Keep notification bell badge visible")
        );
        assert!(!draft.content.contains("Merge pull request #12"));
        assert!(!draft.content.contains("v0.3.0"));
        assert_eq!(draft.contributors.len(), 2);
        assert_eq!(draft.contributors[0].login, "rustpls");
        assert_eq!(draft.contributors[0].commits, 2);
        assert_eq!(draft.contributors[1].login, "alice-dev");
        assert_eq!(draft.contributors[1].commits, 1);
    }

    #[test]
    fn resolves_version_from_github_cargo_toml_and_semver_bump() {
        let prev = PreviousReleaseRef {
            title: Some("v0.1.0: Initial".into()),
            commit_sha: Some("a79ead7000000000".into()),
            created_at: None,
        };
        assert_eq!(prev.display_label().as_deref(), Some("v0.1.0 · a79ead7"));
        assert_eq!(prev.next_version_hint().as_deref(), Some("v0.1.1"));

        // Newer GitHub release wins over Cargo.toml and bump.
        assert_eq!(
            resolve_release_version(
                None,
                Some(&prev),
                Some(("v0.3.0", "github_release")),
                Some("v0.2.0"),
                true
            ),
            ("v0.3.0".to_string(), "github_release")
        );

        // Newer Cargo.toml wins when GitHub has no newer tag.
        assert_eq!(
            resolve_release_version(
                None,
                Some(&prev),
                Some(("v0.1.0", "github_tag")),
                Some("v0.2.0"),
                false
            ),
            ("v0.2.0".to_string(), "cargo_toml")
        );

        // When GitHub/Cargo.toml match the last release, auto-bump minor on features or patch on fixes.
        assert_eq!(
            resolve_release_version(None, Some(&prev), None, Some("v0.1.0"), true),
            ("v0.2.0".to_string(), "semver_bump")
        );
        assert_eq!(
            resolve_release_version(None, Some(&prev), None, Some("v0.1.0"), false),
            ("v0.1.1".to_string(), "semver_bump")
        );

        // First release with no previous DB row picks Cargo.toml directly.
        assert_eq!(
            resolve_release_version(None, None, None, Some("v0.1.0"), true),
            ("v0.1.0".to_string(), "cargo_toml")
        );
    }

    #[test]
    fn parses_cargo_toml_version() {
        let toml = "[package]\nname = \"homebody-server\"\nversion = \"0.4.2\"\n";
        assert_eq!(parse_cargo_toml_version(toml).as_deref(), Some("v0.4.2"));
    }

    #[test]
    fn rejects_malformed_repo_slugs() {
        assert!(validate_repo_slug("bytebury/homebody").is_ok());
        assert!(validate_repo_slug("invalid").is_err());
        assert!(validate_repo_slug("a/b/c").is_err());
        assert!(validate_repo_slug("../etc").is_err());
    }

    #[test]
    fn extract_coauthor_logins_handles_multibyte_utf8_without_panicking() {
        let msg = "feat: ship update\n\n日本語テスト文字列がここにあります\nCo-authored-by: Alice <12345+alice-dev@users.noreply.github.com>";
        let logins = extract_coauthor_logins(msg);
        assert_eq!(logins, vec!["alice-dev".to_string()]);
    }
}
