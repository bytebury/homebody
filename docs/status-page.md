# Status Page & Uptime

Homebody's **Status Page & Uptime** plugin (`status-page`) provides zero-container uptime monitoring, 30-day history bars, incident publishing, and embeddable Hearth/Daylight SVG status badges.

## Key Capabilities

- **Application services automatically filtered**: Monitors eligible web and API services while excluding databases and internal infrastructure plugins.
- **Multi-path & external URL checks**: Add multiple health paths per attached service (such as `/`, `/api/health`, `/readyz`) plus external HTTPS endpoints (strictly SSRF-guarded).
- **Sleep-safe & blip-resistant**: Serverless sleeping apps are reported as `Sleeping` without waking them up. Isolated single-probe network blips are absorbed, requiring consecutive failures before marking a monitor down or sending `ServiceDown` alerts.
- **Public or private status page**: Share `/status/<slug>` publicly with customers or keep it private to your team.
- **Embeddable SVG badges**: Copy live Dark (Hearth) or Light (Daylight) SVG badges from `/status/<slug>/badge.svg` for READMEs and dashboards.

## Quickstart

1. Click **+ Add Service** -> **Plugin Hub** -> **Status Page & Uptime** on any environment canvas.
2. Attach the application services you want to monitor and customize probe paths or check intervals in the inspector.
3. Copy your public `/status/<slug>` URL or SVG badge snippet, and publish or resolve incidents directly from the inspector, MCP (`get_status_page`, `manage_status_incident`), or CLI (`homebody status-page`).
