# Databases, Viewer & Encrypted Backups

Homebody runs PostgreSQL, SQLite, and Redis directly on your project's private Docker network with a built-in database viewer, 1-click SQL dumps/imports, and encrypted automated backups.

## Built-In Database Viewer

Click any PostgreSQL, SQLite, or Redis service on the canvas and open the **Database** tab:

- **Tables / Keys Overview**: Browse tables with row estimates and sizes (or Redis keys with types and TTLs) and filter instantly.
- **Row Browser**: Click any table to inspect paginated rows with null highlighting.
- **SQL / Command Runner**: Run arbitrary SQL queries (`SELECT`, `INSERT`, `CREATE TABLE`, `EXPLAIN`) or Redis commands (`GET`, `INFO`, `DBSIZE`) without opening a single database port.
- **Quick Connect**: Expand **Connect** to copy the private internal connection URI for your app services.

## 1-Click Dump & Import

Inside the **Database** tab for PostgreSQL and SQLite services:

- **Dump `.sql` / `.sql.gz`**: Click **Dump .sql** in the toolbar (or open **Dump & Import** for compressed `.sql.gz`) to download a portable SQL dump (`pg_dump --no-owner --no-privileges --clean --if-exists` or `sqlite3 .dump`).
- **Import File**: Upload a `.sql`, `.sql.gz`, `pg_dump -Fc` `.dump`, or SQLite `.db` file (up to 100 MB). Homebody auto-detects the format via magic bytes and streams it directly into the container.
- **Reset database before import**: Toggle on to wipe and recreate the `public` schema (PostgreSQL) or replace the SQLite file cleanly before importing.

### Upgrading PostgreSQL 17 to PostgreSQL 18

PostgreSQL major upgrades (such as 17 to 18) require a logical dump because on-disk binary formats differ:

1. Add **PostgreSQL 18** (`postgres-18`) from the Plugin Hub onto your canvas.
2. Open your existing **PostgreSQL 17** service > **Database** > click **Dump .sql**.
3. Open your new **PostgreSQL 18** service > **Database** > **Dump & Import** > upload the `.sql` file and click **Import Dump**.
4. Point your app's `DATABASE_URL` to the new PostgreSQL 18 service and redeploy.

## Homebody Backups (AES-256-GCM)

Attach the **Homebody Backups** plugin to any environment to enable automated encrypted snapshots:

- **Engines**: Native `pg_dump --format=custom` for PostgreSQL, consistent `.backup` snapshots for SQLite, `SAVE` + `dump.rdb` for Redis, and `.tar.gz` archives for general container volumes.
- **Encryption**: Every snapshot is encrypted with AES-256-GCM using `ENCRYPTION_KEY` before touching disk or leaving the server.
- **Storage**: Store on **Local Encrypted Disk** (default, `$0`) or any S3-compatible bucket (**Cloudflare R2**, **AWS S3**, **Backblaze B2**, **MinIO**) configured under **Node & Security**.
- **Schedules & Retention**: Choose `Every 6 hours`, `Daily`, `Weekly`, or `Manual only`, and set how many recent snapshots to retain per service.

## Pre-Delete Backups That Outlast Services

When **Final backup before destroying any database or service** is enabled (on by default):

- Right before an attached database or service is permanently destroyed (via service purge, scheduled-deletion expiry, environment deletion, or project deletion), Homebody captures one final encrypted `pre_delete` snapshot.
- Backup records outlast deleted services, environments, and projects (`ON DELETE SET NULL`).
- Snapshots of deleted services stay downloadable inside the project's **Homebody Backups** plugin (marked `deleted`), and admins can also download or prune archived snapshots from deleted projects on **Node & Security**.
