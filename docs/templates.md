# Project Templates

**Project Templates** (`/templates`) let you spin up complete, pre-wired multi-service stacks in one click (databases, caches, encrypted backups, HTTP latency telemetry, public Status Pages, custom plugins, Docker images, or public HTTPS Git starter repos).

## Official Starter Templates

Every Homebody server ships with 5 built-in official starter templates:

- **`cozy-postgres-stack`**: PostgreSQL 18 + Encrypted Backups + Traffic & Latency Telemetry + Status Page.
- **`realtime-api-stack`**: PostgreSQL 18 + Redis 7 + Encrypted Backups + Telemetry + Status Page.
- **`sqlite-edge-stack`**: SQLite + Encrypted Backups + Status Page.
- **`self-hosted-storage-stack`**: MinIO S3 Storage + PostgreSQL 18 + Encrypted Backups.
- **`observability-starter`**: Traffic & Latency Telemetry + Status Page + Cron Scheduler.

## Creating or Updating Projects from a Template

1. **New Project**: Open **Projects > New Project** and choose any template in **Start from Template**, or open `/templates/{slug}` and submit **Create New Project**.
2. **Existing Project / Environment**: Open `/templates/{slug}` and use **Add to Existing Project** to drop the template's services onto any existing environment canvas.
3. **Secret Prompts & Auto-Deploy**: If a template declares blank environment variables (`KEY = ""`), Homebody prompts for them right in the form. Toggle **Auto-deploy all services** (or click **Deploy All** on the environment bar) to start backing plugins and databases before app containers.

## Saving Any Environment as a Template

Click **Save as Template** on any project environment (or in **Settings > Reusable Project Template**):

- Exports plugins, Docker images, public HTTPS Git repos, and native plugin attachments (`attach_to`). Local folder services are skipped automatically.
- Literal secrets and plugin-generated credentials are stripped/blanked automatically while pure `${{service.KEY}}` sibling references and safe runtime settings (`PORT`, `NODE_ENV`, `RUST_LOG`, etc.) are preserved.
- Download your template anytime via **Download .toml** (`/templates/{slug}/manifest.toml`) or edit it in place.

## `homebody-template.toml` Format

```toml
[template]
slug = "my-fullstack-starter"
name = "Postgres + Redis + Status Monitor"
version = "1.0.0"
author = "community"
description = "Starter stack with PostgreSQL 18, Redis 7, encrypted backups, and a public Status Page."
category = "fullstack"
logo = "rocket"

[[services]]
name = "PostgreSQL 18"
plugin = "postgres-18"

[[services]]
name = "Redis 7"
plugin = "redis"

[[services]]
name = "Encrypted Backups"
plugin = "homebody-backups"
attach_to = ["PostgreSQL 18"]

[[services]]
name = "Status Page"
plugin = "status-page"
```

Each `[[services]]` entry must specify exactly one of `plugin`, `image`, or a public `https://` `git_repo`.

## Community Gallery & Registry Sync

- Submit community templates on `homebody.cloud/templates` (or via MCP `submit_template` / CLI `homebody templates submit`).
- Community submissions are checked for duplicates, SSRF/image safety, and unknown plugins, then enter the **Admin Approval Bucket** before appearing publicly.
- Self-hosted Homebody servers sync approved official and community templates hourly from `https://homebody.cloud/api/templates/registry` (or on demand via **Sync Community Registry** on `/templates`) without overwriting your own locally saved templates.
