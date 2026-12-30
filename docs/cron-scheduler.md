# Cron Scheduler

Homebody's **Cron Scheduler** plugin (`cron-runner`) is a zero-container native UTC scheduler built straight into the Homebody binary. Drop it onto any environment canvas to run recurring one-shot service commands (no HTTP server required) or call internal and external HTTP endpoints on a schedule.

## Two Job Modes

1. **Run Service (`service_command`)**: Launches a fresh ephemeral `docker run --rm` container using any sibling service's latest built image, resolved environment variables (including `${{ ... }}` references), private environment network, and persistent volumes. By default it executes the service's configured **Start Command**, or you can specify a one-off command override (for example `npm run sync` or `python scripts/cleanup.py`). Ideal for scripts, ETL jobs, report generators, and database maintenance that do not expose an HTTP API.
2. **HTTP Request (`http_request`)**: Sends a scheduled `GET`, `POST`, `PUT`, `PATCH`, or `DELETE` request to either an internal service in the same environment (over its local loopback address) or an external `https://` URL. Supports custom request headers (encrypted at rest) and raw JSON or text request bodies.

## Quickstart

1. Open your project canvas and click **+ Add Service** -> **Plugin Hub** -> **Cron Scheduler**.
2. Open the **Cron Scheduler** inspector and expand **+ Add Scheduled Job**.
3. Pick **Run Service** or **HTTP Request**, select a schedule preset (or enter a 5-field UTC cron expression), and click **Add Job**.
4. Click **Run Now** on any job to test it immediately and inspect live stdout, stderr, exit code, and duration.

You can add up to 32 scheduled jobs per Cron Scheduler plugin (and install multiple Cron Scheduler instances per project if you want separate schedules per subsystem).

## Schedule Syntax (UTC)

All schedules are evaluated in **UTC** using standard 5-field Vixie cron syntax (`minute hour day-of-month month day-of-week`):

```text
┌───────────── minute (0 - 59)
│ ┌─────────── hour (0 - 23)
│ │ ┌───────── day of month (1 - 31)
│ │ │ ┌─────── month (1 - 12)
│ │ │ │ ┌───── day of week (0 - 6, Sunday = 0 or 7)
│ │ │ │ │
* * * * *
```

Supported operators include lists (`1,15`), ranges (`1-5`), steps (`*/5`, `0-30/10`), and these shorthand aliases:

| Alias | Equivalent | Description |
| --- | --- | --- |
| `@every_5m` | `*/5 * * * *` | Every 5 minutes |
| `@every_15m` | `*/15 * * * *` | Every 15 minutes |
| `@hourly` | `0 * * * *` | Top of every hour |
| `@daily` / `@midnight` | `0 0 * * *` | Every day at 00:00 UTC |
| `@weekly` | `0 0 * * 0` | Every Sunday at 00:00 UTC |
| `@monthly` | `0 0 1 * *` | First day of every month at 00:00 UTC |

## Running a Non-API Service on a Schedule

If a service is just a batch script or CLI worker with a **Start Command** (not a web server):

1. Open the service's **Settings** tab (or **Advanced options** when creating it) and enable **One-Shot / Cron Job (Build Only)**.
2. Click **Build** (or push to GitHub): Homebody builds the Docker image (locally or via Homebody Builds) and marks the service **ready** without starting a long-running container or running HTTP port readiness checks.
3. In the **Cron Scheduler** inspector, choose **Run Service**, pick that service, and leave **Command Override** blank to run its Start Command (or enter a custom command).
4. On every tick, Homebody spins up a clean `--rm` container on the environment's private Docker network with the service's volumes and resolved env vars, captures combined stdout/stderr, and removes the container automatically when it exits.

## HTTP Headers & Request Body

For **HTTP Request** jobs, expand **Headers & Body (optional)** to attach:

- **Headers**: One `Header-Name: value` pair per line (up to 20 headers, 4 KB total). Header values (such as `Authorization: Bearer ...` or `X-API-Key: ...`) are encrypted at rest with AES-256-GCM and never echoed back into the UI.
- **Request Body**: Up to 64 KB of JSON or plain text for `POST`, `PUT`, `PATCH`, or `DELETE` calls. If no `Content-Type` header is set, Homebody automatically defaults to `application/json` when the body starts with `{` or `[`, and `text/plain; charset=utf-8` otherwise.

## Reliability & Security

- **Overlap protection**: A slow job will never stack on itself; subsequent ticks and concurrent **Run Now** clicks are skipped while a run is already in flight.
- **Bounded concurrency & timeouts**: Up to 8 cron runs execute concurrently per node, and every job enforces a configurable timeout between `5s` and `1800s` (30 minutes).
- **Run history**: Homebody keeps the latest 20 runs per job (with up to 16 KB of captured output per run), plus automatic recovery if the server restarts mid-run.
- **SSRF & secret isolation**: External HTTP targets must use `https://` and are DNS-resolved and pinned against private, loopback, and link-local IP ranges before connecting (with HTTP redirects disabled). Service command env vars are passed via a `0600` temporary `--env-file` that is deleted immediately after the run finishes.
