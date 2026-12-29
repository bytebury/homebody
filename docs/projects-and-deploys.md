# Projects, Environments & Deploys

Homebody organizes workloads into **Projects** and **Environments** (starting with `Production`), visualized on an interactive canvas showing service status and internal connections.

## Creating a Project & Adding Services

1. Open **Projects** and click **New Project**.
2. Open the project canvas and click **New Service** or **Add Plugin**.
3. Choose where your app lives:
   - **Local Folder**: Point directly at a directory on the host. Homebody builds with a `Dockerfile` (or auto-detects common runtimes) and runs it on the environment's private Docker network.
   - **Git Repo**: Provide a GitHub or Git URL and branch. Connect GitHub in **Settings > GitHub** for private repositories and automatic push-to-deploy webhooks.
   - **Docker Image**: Pull and run any OCI image (for example `ghcr.io/org/app:latest` or `nginx:alpine`).

## Environments & Service Linking

Every environment gets its own isolated Docker bridge network. Services inside the same environment communicate privately over internal DNS hostnames (for example `postgresql-18.homebody.internal:5432`) without exposing ports to the host or internet.

Reference sibling service variables directly inside your app's environment variables (such as `DATABASE_URL` or `REDIS_URL`). Homebody draws live arrows on the canvas between linked services and detects missing references before deploy.

## Zero-Downtime Blue/Green Deploys

When you click **Deploy** (or push to a linked Git branch):

1. Homebody builds or pulls the new image.
2. Starts the replacement container alongside the running slot (`blue` / `green`).
3. Waits for the container health check to pass.
4. Atomically flips the built-in reverse proxy route to the new container and retires the old slot.

## Serverless Sleep-on-Idle

Any HTTP service can enable **Serverless (scale to zero when idle)** in its **Settings** tab:

- After the configured idle timeout with no HTTP requests, Homebody stops the container to save CPU and power.
- When a new HTTP request arrives at the service's published domain, Homebody's proxy transparently wakes the container, waits for it to accept connections, and forwards the request.

## Scheduled Deletion (7-Day Grace Period)

Deleting a service moves it to **Scheduled for Deletion** instead of destroying it immediately:

- The service keeps running during the 7-day grace period so accidental clicks never cause downtime.
- Click **Restore** anytime to move it straight back onto the canvas.
- Click **Delete Now** to permanently purge it immediately. If **Homebody Backups** is attached, Homebody takes one final encrypted backup snapshot before teardown.

## Teams & Access Control

Create teams under **Teams** to collaborate on projects and share servers with role-based permissions (`owner`, `admin`, `member`, `viewer`). Upload custom logos for both projects and teams.
