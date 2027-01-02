# Homebody Insurance (Cloud Failover)

Self-hosting gives you $0 compute and full ownership of your hardware, until a power outage, tripped breaker, or ISP drop takes your home server offline.

**Homebody Insurance** is an automatic cloud failover shield for linked self-hosted Homebody servers (included with Homebody Pro). While your home box is online, it stays in $0 standby, quietly syncing an encrypted manifest and encrypted database snapshots. If your home server goes offline past your grace window, Homebody Cloud spins up your apps with your latest database snapshot and routes traffic seamlessly. When your home server comes back online, Homebody captures all data written in the cloud, imports it back into your home database, restarts your local apps, and flips traffic home automatically.

## How It Works

### 1. Quiet Standby ($0 Cloud Compute)
- Your self-hosted server sends a lightweight heartbeat every **15 seconds** over Homebody Connect.
- Whenever your running services or environment variables change, it uploads an **AES-256-GCM encrypted standby manifest** to Homebody Cloud.
- For stateful databases (**PostgreSQL**, **SQLite**, **Redis**, and mounted volumes), your home server overwrites a single rolling encrypted snapshot per database (configurable from **Near real-time (15s on write)** to **Every 60 mins**, skipping idle databases automatically via lightweight write-fingerprint checks).
- On a graceful shutdown (`SIGTERM` or UPS shutdown script), your home server flushes final snapshots for all databases concurrently before powering down.

### 2. Automatic Failover After the Grace Window
- If Homebody Cloud stops receiving heartbeats past your configured **Grace Window** (1 to 10 minutes), it double-checks your live tunnel status so brief network blips never cause false failovers.
- Once confirmed offline, Homebody Cloud:
  1. Boots your backing databases first on a Cloud Fleet server, restores each database from its latest encrypted standby snapshot, reboots each database cleanly, and verifies readiness (`pg_isready` + `SELECT 1`, `redis-cli PING`, SQLite `PRAGMA quick_check`).
  2. Boots your web and app services on the same Cloud node, automatically rewriting internal database hostnames so apps connect straight to their restored Cloud databases.
  3. Flips your `*.homebody.nexus` routes to the live Cloud tunnel and sends you a push, Discord, Slack, or webhook alert.

### 3. Automatic Smooth Hand-Off Back Home (Zero Data Loss)
- When power or internet returns, your home server reconnects automatically. While Cloud is active, your home server never overwrites newer Cloud state with stale local snapshots.
- After **90 seconds** of steady heartbeats, Homebody marks your home server **Home Back Online** and automatically starts the hand-off (you can also click **Hand Off & Sync DB Home** at any time).
- During the hand-off:
  1. Homebody Cloud removes temporary Cloud ingress routes and confirms all Cloud app containers are stopped so zero new writes land mid-dump (automatically rolling Cloud apps back online if a dump fails).
  2. Homebody Cloud dumps every Cloud database to an encrypted failback snapshot with a **SHA-256 integrity hash**.
  3. Your home server pre-downloads and verifies every SHA-256 hash, pauses the affected local app containers, starts any stopped local database containers, imports each Cloud dump, reboots each database cleanly, verifies readiness, and restarts your local apps.
  4. Only after every database imports cleanly does your home server acknowledge the hand-off, flipping traffic back home, deleting the temporary failback dump, and stopping all Cloud containers ($0 standby again).

## Enabling Homebody Insurance

1. Link your self-hosted server via **Homebody Connect** (`homebody connect` and claim on `/connect`).
2. Open **Self-Host** (`/connect`) on Homebody Cloud.
3. Under **Homebody Insurance** on your server card:
   - Flip **Enable Homebody Insurance** on.
   - Choose your **Grace Window** (default `2 mins`) and **DB Snapshot Sync** cadence (e.g., `Near real-time (15s on write)` or `Every 5 mins`).
4. Click **Save Settings**, wait ~15 seconds for the first standby sync, and optionally click **Test Failover** to verify end-to-end.

## Security & Privacy

- **Encrypted at rest:** Synced manifests (including environment variables) and database snapshots are encrypted with AES-256-GCM.
- **Automatic cleanup:** Disabling Homebody Insurance, removing a database service, or unlinking/disconnecting a server automatically deletes stored failover snapshot blobs.
- **Strict route isolation:** Cloud failover only ever re-routes hostnames verified as owned by your linked Connect node.
- **No accidental overwrites:** SHA-256 checksums are verified before importing failback dumps, and if a Cloud DB dump cannot be captured, Homebody rolls Cloud apps back online rather than discarding Cloud writes.

## Billing

- **Standing by:** $0 compute while your home server is online (included with Homebody Pro).
- **During an outage:** Standard pay-as-you-go Cloud Compute rates apply only while your standby containers are actually running in the cloud, covered by your Pro monthly credit and spend caps.
- **After hand-off:** Cloud failover containers stop automatically, returning Cloud compute spend to $0.
