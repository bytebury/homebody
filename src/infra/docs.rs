//! Embedded documentation catalog for humans (`/docs`, `/docs/{slug}`) and
//! AI coding agents (`/llms.txt`, `/llms-full.txt`, `/docs/{slug}.md`, and
//! MCP `homebody://docs/{slug}` resources).

#[derive(Debug, Clone, Copy)]
pub struct DocPage {
    pub slug: &'static str,
    pub title: &'static str,
    pub short_title: &'static str,
    pub section: &'static str,
    pub description: &'static str,
    pub markdown: &'static str,
}

pub const DOC_PAGES: &[DocPage] = &[
    DocPage {
        slug: "getting-started",
        title: "Quick Start & Self-Hosting",
        short_title: "Quick Start",
        section: "Getting Started",
        description: "Install Homebody, configure ENCRYPTION_KEY, start the single binary, and pair *.homebody.nexus HTTPS.",
        markdown: include_str!("../../docs/getting-started.md"),
    },
    DocPage {
        slug: "projects-and-deploys",
        title: "Projects, Environments & Deploys",
        short_title: "Projects & Deploys",
        section: "Core Platform",
        description: "Deploy from local folders, Git repos, or Docker images with blue/green swaps, serverless sleep-on-idle, and teams.",
        markdown: include_str!("../../docs/projects-and-deploys.md"),
    },
    DocPage {
        slug: "databases-and-backups",
        title: "Databases, Viewer & Encrypted Backups",
        short_title: "Databases & Backups",
        section: "Core Platform",
        description: "Built-in PostgreSQL, SQLite, and Redis viewer, 1-click SQL dumps and imports, AES-256-GCM backups, and pre-delete snapshots.",
        markdown: include_str!("../../docs/databases-and-backups.md"),
    },
    DocPage {
        slug: "networking-and-security",
        title: "Networking, Domains & Security",
        short_title: "Networking & Security",
        section: "Core Platform",
        description: "Zero open ports, *.homebody.nexus domains, Cloudflare Tunnel CNAME automation, WireGuard, Tailscale, and encryption at rest.",
        markdown: include_str!("../../docs/networking-and-security.md"),
    },
    DocPage {
        slug: "homebody-insurance",
        title: "Homebody Insurance (Cloud Failover)",
        short_title: "Homebody Insurance",
        section: "Core Platform",
        description: "Automatic cloud failover for self-hosted servers: encrypted DB snapshots, instant cloud takeover after an outage, and smooth DB hand-off back home.",
        markdown: include_str!("../../docs/homebody-insurance.md"),
    },
    DocPage {
        slug: "notifications",
        title: "Alerts & Notification Channels",
        short_title: "Alerts & Channels",
        section: "Core Platform",
        description: "Configure the in-app bell, Web Push, Discord, Slack, and HMAC-signed custom webhooks with threshold alert rules.",
        markdown: include_str!("../../docs/notifications.md"),
    },
    DocPage {
        slug: "plugins",
        title: "Plugins & Plugin Hub",
        short_title: "Plugin Hub",
        section: "Built-In Plugins",
        description: "Overview of official 1-click Homebody plugins (databases, storage, networking, and zero-container native plugins) and auto-upgrade policies.",
        markdown: include_str!("../../docs/plugins.md"),
    },
    DocPage {
        slug: "worm-audit",
        title: "Audit Log (WORM)",
        short_title: "Audit Log (WORM)",
        section: "Built-In Plugins",
        description: "Permanent Write-Once Read-Many legal audit ledger with automatic event capture, write-only webhook ingest, SHA-256 hash chaining, search, and legal exports.",
        markdown: include_str!("../../docs/worm-audit.md"),
    },
    DocPage {
        slug: "load-balancer",
        title: "Load Balancer",
        short_title: "Load Balancer",
        section: "Built-In Plugins",
        description: "Zero-container native L7 load balancer with weighted/canary splits, path-prefix routing, active health checks, and automatic failover.",
        markdown: include_str!("../../docs/load-balancer.md"),
    },
    DocPage {
        slug: "cron-scheduler",
        title: "Cron Scheduler",
        short_title: "Cron Scheduler",
        section: "Built-In Plugins",
        description: "Zero-container native UTC cron scheduler for one-shot service commands and internal or external HTTPS requests with encrypted headers.",
        markdown: include_str!("../../docs/cron-scheduler.md"),
    },
    DocPage {
        slug: "status-page",
        title: "Status Page & Uptime",
        short_title: "Status Page & Uptime",
        section: "Built-In Plugins",
        description: "Zero-container uptime monitoring, 30-day status bars, sleep-safe probes, incident management, and dark/light SVG badges.",
        markdown: include_str!("../../docs/status-page.md"),
    },
    DocPage {
        slug: "telemetry",
        title: "Traffic & Latency Telemetry",
        short_title: "Telemetry",
        section: "Built-In Plugins",
        description: "Real-user HTTP latency (avg & p95), requests/min, and 2xx/4xx/5xx tracking through Homebody's proxy with zero synthetic polling.",
        markdown: include_str!("../../docs/telemetry.md"),
    },
    DocPage {
        slug: "homebody-builds",
        title: "Homebody Builds",
        short_title: "Homebody Builds",
        section: "Built-In Plugins",
        description: "Offload Docker image builds to remote builder workers or GitHub Actions runners and zero-downtime deploy onto small servers.",
        markdown: include_str!("../../docs/homebody-builds.md"),
    },
    DocPage {
        slug: "creating-plugins",
        title: "Building Community Plugins",
        short_title: "Create a Plugin",
        section: "Extending Homebody",
        description: "Write a declarative homebody-plugin.toml manifest with container runtimes, config forms, secret generation, env exports, and lifecycle hooks.",
        markdown: include_str!("../../docs/creating-plugins.md"),
    },
    DocPage {
        slug: "templates",
        title: "Project Templates",
        short_title: "Templates",
        section: "Extending Homebody",
        description: "Spin up or share multi-service homebody-template.toml stacks with Postgres, backups, status pages, and community blueprints.",
        markdown: include_str!("../../docs/templates.md"),
    },
    DocPage {
        slug: "mcp",
        title: "MCP Server (AI Agents)",
        short_title: "MCP Server",
        section: "Agents & Automation",
        description: "Connect Claude Code, Cursor, Windsurf, Codex, and Antigravity to your Homebody server over Streamable HTTP (/mcp).",
        markdown: include_str!("../../docs/mcp.md"),
    },
    DocPage {
        slug: "cli",
        title: "CLI Reference",
        short_title: "CLI Reference",
        section: "Agents & Automation",
        description: "Manage Homebody servers, tunnels, sign-in links, and remote build workers from the terminal.",
        markdown: include_str!("../../docs/cli.md"),
    },
];

pub fn all_pages() -> &'static [DocPage] {
    DOC_PAGES
}

pub fn default_page() -> &'static DocPage {
    &DOC_PAGES[0]
}

pub fn find_page(slug: &str) -> Option<&'static DocPage> {
    let clean = slug.trim().trim_end_matches(".md");
    DOC_PAGES.iter().find(|p| p.slug == clean)
}

pub fn neighbors(slug: &str) -> (Option<&'static DocPage>, Option<&'static DocPage>) {
    let Some(idx) = DOC_PAGES.iter().position(|p| p.slug == slug) else {
        return (None, None);
    };
    let prev = idx.checked_sub(1).and_then(|i| DOC_PAGES.get(i));
    let next = DOC_PAGES.get(idx + 1);
    (prev, next)
}

/// Renders the llmstxt.org index at `/llms.txt`.
pub fn render_llms_txt(site_url: &str) -> String {
    let base = site_url.trim_end_matches('/');
    let mut out = String::from(
        "# Homebody\n\n\
> Self-hosted cloud orchestrator in a single Rust binary. Docker deploys, instant HTTPS with zero open ports, a built-in database viewer, AES-256-GCM backups, declarative community plugins, and a built-in MCP server.\n\n\
## Agent Endpoints\n\n",
    );
    out.push_str(&format!(
        "- [Complete Documentation (Markdown)]({base}/llms-full.txt): All documentation pages concatenated into one clean Markdown file.\n"
    ));
    out.push_str(&format!(
        "- [MCP Server Endpoint]({base}/mcp): Streamable HTTP JSON-RPC 2.0 MCP server authenticated with a Personal Access Token (`Authorization: Bearer hb_pat_...`).\n\n"
    ));

    let mut current_section = "";
    for page in DOC_PAGES {
        if page.section != current_section {
            current_section = page.section;
            out.push_str(&format!("## {current_section}\n\n"));
        }
        out.push_str(&format!(
            "- [{}]({base}/docs/{}.md): {}\n",
            page.title, page.slug, page.description
        ));
    }
    out
}

/// Renders the complete Markdown documentation bundle at `/llms-full.txt`.
pub fn render_llms_full_txt(site_url: &str) -> String {
    let base = site_url.trim_end_matches('/');
    let mut out = format!(
        "# Homebody Documentation (Full)\n\n\
Source: {base}/docs\n\
Index: {base}/llms.txt\n\
MCP Server: {base}/mcp\n\n"
    );
    for (i, page) in DOC_PAGES.iter().enumerate() {
        if i > 0 {
            out.push_str("\n---\n\n");
        }
        out.push_str(&format!("<!-- url: {base}/docs/{} -->\n\n", page.slug));
        out.push_str(page.markdown.trim());
        out.push('\n');
    }
    out
}

#[derive(Debug, Clone)]
pub struct DocSearchHit {
    pub slug: &'static str,
    pub title: &'static str,
    pub section: &'static str,
    pub excerpt: String,
    pub score: usize,
}

/// Case-insensitive keyword search across all documentation pages, returning
/// ranked hits with surrounding Markdown context.
pub fn search_pages(query: &str, limit: usize) -> Vec<DocSearchHit> {
    let terms: Vec<String> = query
        .split_whitespace()
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    if terms.is_empty() {
        return DOC_PAGES
            .iter()
            .take(limit)
            .map(|p| DocSearchHit {
                slug: p.slug,
                title: p.title,
                section: p.section,
                excerpt: p.description.to_string(),
                score: 1,
            })
            .collect();
    }

    let mut hits = Vec::new();
    for page in DOC_PAGES {
        let title_lc = page.title.to_ascii_lowercase();
        let desc_lc = page.description.to_ascii_lowercase();
        let body_lc = page.markdown.to_ascii_lowercase();

        let mut score = 0usize;
        for term in &terms {
            if title_lc.contains(term) {
                score += 10;
            }
            if page.slug.contains(term.as_str()) {
                score += 6;
            }
            if desc_lc.contains(term) {
                score += 4;
            }
            score += body_lc.matches(term.as_str()).count().min(10);
        }

        if score == 0 {
            continue;
        }

        // Extract the first matching paragraph/lines as a concise excerpt.
        let excerpt = page
            .markdown
            .split("\n\n")
            .find(|para| {
                let p_lc = para.to_ascii_lowercase();
                terms.iter().any(|t| p_lc.contains(t))
            })
            .map(|para| {
                let trimmed = para.trim();
                if trimmed.len() > 360 {
                    format!("{}...", &trimmed[..trimmed.floor_char_boundary(360)])
                } else {
                    trimmed.to_string()
                }
            })
            .unwrap_or_else(|| page.description.to_string());

        hits.push(DocSearchHit {
            slug: page.slug,
            title: page.title,
            section: page.section,
            excerpt,
            score,
        });
    }

    hits.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.slug.cmp(b.slug)));
    hits.truncate(limit);
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_docs_have_unique_slugs_and_non_empty_markdown() {
        let mut slugs = std::collections::HashSet::new();
        for page in DOC_PAGES {
            assert!(slugs.insert(page.slug), "duplicate doc slug {}", page.slug);
            assert!(!page.markdown.trim().is_empty());
            assert!(
                !page.markdown.contains('—'),
                "doc {} should not contain em-dashes",
                page.slug
            );
        }
    }

    #[test]
    fn llms_txt_lists_every_doc_and_mcp() {
        let txt = render_llms_txt("https://homebody.cloud");
        assert!(txt.contains("https://homebody.cloud/llms-full.txt"));
        assert!(txt.contains("https://homebody.cloud/mcp"));
        for page in DOC_PAGES {
            assert!(txt.contains(&format!("/docs/{}.md", page.slug)));
        }
    }

    #[test]
    fn search_ranks_plugin_authoring_guide_for_toml_queries() {
        let hits = search_pages("homebody-plugin.toml hooks", 5);
        assert!(!hits.is_empty());
        assert_eq!(hits[0].slug, "creating-plugins");
    }
}
