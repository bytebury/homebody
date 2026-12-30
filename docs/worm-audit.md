# Audit Log (WORM)

Homebody's **Audit Log (WORM)** plugin (`worm-audit`) is a zero-container Write-Once Read-Many legal audit ledger that you drop straight onto any project canvas.

Every record written to a WORM vault is **kept forever** (there is no retention expiration or pruning), protected at the PostgreSQL trigger level against `UPDATE`, `DELETE`, and `TRUNCATE`, and chained cryptographically with both a public **SHA-256 hash chain** and a server-keyed **HMAC-SHA256 seal**.

## How It Works

Think of Audit Log (WORM) as two things working together in one plugin:

1. **Automatic recording (zero code)**: Homebody automatically records environment lifecycle events (deployments, env var key changes, scaling, stops, scheduled deletes, restores, and backups), plus optional proxy-level HTTP mutation logging (`POST`, `PUT`, `PATCH`, `DELETE`).
2. **Write-Once Webhook Sink (1 HTTP call)**: Your application (or any external webhook emitter like Stripe, GitHub, or Clerk) sends JSON events to your vault's `POST`-only ingest URL using a write-only token (`WORM_WRITE_TOKEN`). Even if an application container is compromised, that token can only append new entries and can never read, edit, or delete historical records.

## Step 1: Add Audit Log (WORM) to Your Project

1. Open your project canvas in Homebody and click **+ Add Service**.
2. Choose **Plugin Hub** and install **Audit Log (WORM)** (`worm-audit`).
3. Homebody activates the vault immediately with zero extra Docker containers and seals record `#1` (`vault.created`).

## Step 2: Wire Your Application in One Click

Open the **Audit Log (WORM)** service on your canvas and switch to the **Setup & Tutorial** tab:

1. Under **Attach & Wire Into Project Services**, click **Wire Env Vars** next to any service in the environment.
2. Homebody injects two encrypted environment variables into that service:
   - `WORM_INGEST_URL`: your vault's `POST`-only ingest endpoint (`https://<your-homebody>/api/worm/<vault-slug>/events`)
   - `WORM_WRITE_TOKEN`: your vault's scoped write-only token (`hb_worm_w_...`)
3. If the service is already running, Homebody triggers a rolling redeploy automatically.

## Step 3: Record Application Events

Whenever an important business or compliance action happens in your app (an invoice is paid, a user's permissions change, a contract is signed, an admin exports customer data), send a `POST` request to `WORM_INGEST_URL`.

Pass an `Idempotency-Key` header whenever possible so network retries never create duplicate audit rows.

### Structured Event Schema

```json
{
  "event": "invoice.paid",
  "actor": "user_42",
  "resource": "inv_9941",
  "severity": "info",
  "service": "billing-api",
  "metadata": {
    "amount_cents": 4900,
    "currency": "USD"
  }
}
```

- `event` (string): Dotted action name (for example `user.role_changed`, `invoice.paid`, `document.signed`).
- `actor` (string): Who performed the action (user ID, API key ID, or system worker name).
- `resource` (string): What was affected (record ID, account ID, or document path).
- `severity` (optional): `info` (default), `notice`, `warning`, or `critical`.
- `metadata` (optional JSON object): Arbitrary structured details. Keys are sorted canonically before hashing so verification is deterministic.

### curl

```sh
curl -X POST "$WORM_INGEST_URL" \
  -H "Authorization: Bearer $WORM_WRITE_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: inv-9941-paid" \
  -d '{
    "event": "invoice.paid",
    "actor": "user_42",
    "resource": "inv_9941",
    "severity": "info",
    "metadata": { "amount_cents": 4900, "currency": "USD" }
  }'
```

### JavaScript / TypeScript

```ts
export async function recordAudit(input: {
  event: string;
  actor: string;
  resource: string;
  severity?: "info" | "notice" | "warning" | "critical";
  idempotencyKey?: string;
  metadata?: Record<string, unknown>;
}) {
  const url = process.env.WORM_INGEST_URL;
  const token = process.env.WORM_WRITE_TOKEN;
  if (!url || !token) return;

  const headers: Record<string, string> = {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
  };
  if (input.idempotencyKey) {
    headers["Idempotency-Key"] = input.idempotencyKey;
  }

  const res = await fetch(url, {
    method: "POST",
    headers,
    body: JSON.stringify({
      event: input.event,
      actor: input.actor,
      resource: input.resource,
      severity: input.severity ?? "info",
      metadata: input.metadata ?? {},
    }),
  });
  if (!res.ok) {
    throw new Error(`WORM audit ingest failed: ${res.status}`);
  }
}
```

### Python

```python
import os
import requests

def record_audit(event: str, actor: str, resource: str, metadata: dict | None = None, idempotency_key: str | None = None):
    headers = {"Authorization": f"Bearer {os.environ['WORM_WRITE_TOKEN']}"}
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key

    resp = requests.post(
        os.environ["WORM_INGEST_URL"],
        headers=headers,
        json={
            "event": event,
            "actor": actor,
            "resource": resource,
            "severity": "info",
            "metadata": metadata or {},
        },
        timeout=5,
    )
    resp.raise_for_status()
    return resp.json()
```

### Rust

```rust
let receipt: serde_json::Value = reqwest::Client::new()
    .post(std::env::var("WORM_INGEST_URL")?)
    .bearer_auth(std::env::var("WORM_WRITE_TOKEN")?)
    .header("Idempotency-Key", &event_id)
    .json(&serde_json::json!({
        "event": "payout.approved",
        "actor": format!("user:{user_id}"),
        "resource": format!("payout:{payout_id}"),
        "severity": "notice",
        "metadata": { "amount_cents": 12500 }
    }))
    .send()
    .await?
    .error_for_status()?
    .json()
    .await?;
```

### Drop-In Immutable Webhook Sink

You can also point third-party or internal webhooks directly at `WORM_INGEST_URL` using `Authorization: Bearer <token>` or `X-Worm-Token: <token>`. When a JSON payload does not use the structured `{ event, actor, resource, metadata }` envelope, Homebody automatically extracts the event type from headers (`X-Webhook-Event`, `X-GitHub-Event`, `X-Event-Type`) or top-level JSON fields (`type`, `event`) and seals the entire raw JSON body permanently under `source = "webhook"`.

## Automatic Capture Policy

Open the **Auto-Capture** tab in the inspector to control zero-code recording:

- **Automatic Platform Audit Events (enabled by default)**: Records deploys (`deploy.succeeded`, `deploy.failed`), env var key changes (`env.updated`, recording key names only and never secret values), scaling (`service.scaled`), stops (`service.stopped`), scheduled deletes, restores, and manual backups (`backup.created`).
- **Automatic HTTP Mutation Capture (opt-in)**: Records `POST`, `PUT`, `PATCH`, and `DELETE` requests routed through Homebody's proxy to attached services. Captures method, host, path, HTTP status, latency, and a hashed client fingerprint. Never stores cookies, `Authorization` headers, or request bodies. You can restrict capture to specific path prefixes (for example `/api/admin, /billing`).

## Searching & Legal Discovery Exports

The **Audit Log** tab supports legal discovery queries across the entire permanent ledger:

- **Full-text & substring search**: Match event types, actors, resources, service names, JSON metadata values, or SHA-256 hash prefixes.
- **Structured filters**: Narrow by source (`platform`, `app`, `webhook`, `http`, `vault`), severity, actor, and UTC `From` / `To` date bounds.
- **Legal Exports**: All three export formats honor your active search and date filters:
  - **JSONL (`.jsonl`)**: One canonical JSON record per line in ascending sequence order, including `payload_json`, `payload_hash`, `prev_hash`, and `entry_hash`.
  - **CSV (`.csv`)**: Spreadsheet-ready export with formula-injection protection and all cryptographic digests.
  - **Legal Bundle (`.json`)**: Self-contained evidence package including vault metadata, filter criteria, a fresh cryptographic verification certificate, the exact SHA-256 formula, and all matching entries.

## Verifying Integrity (Online & Offline)

Click **Verify Chain Integrity** in the inspector (or call the `verify_worm_chain` MCP tool) to verify every record from `#1` to the chain tip against both the SHA-256 hash chain and Homebody's HMAC-SHA256 server seal.

Auditors and legal teams can also verify an exported `.jsonl` file completely offline without access to your Homebody server:

```python
import hashlib, json, sys

GENESIS = "0" * 64
prev = GENESIS
expected_seq = 1

with open(sys.argv[1], "r", encoding="utf-8") as f:
    for line in f:
        row = json.loads(line)
        assert row["sequence_no"] == expected_seq, f"Gap at {row['sequence_no']}"
        assert row["prev_hash"] == prev, f"Broken prev_hash at #{expected_seq}"

        payload_hash = hashlib.sha256(row["payload_json"].encode("utf-8")).hexdigest()
        assert payload_hash == row["payload_hash"], f"Payload mismatch at #{expected_seq}"

        preimage = "\n".join([
            "homebody-worm-v1",
            row["vault_slug"],
            str(row["sequence_no"]),
            row["occurred_at"],
            row["source"],
            row["event_type"],
            row["severity"],
            row["actor"],
            row["resource"],
            row["service_name"],
            row["payload_hash"],
            row["prev_hash"],
        ])
        entry_hash = hashlib.sha256(preimage.encode("utf-8")).hexdigest()
        assert entry_hash == row["entry_hash"], f"Entry hash mismatch at #{expected_seq}"

        prev = entry_hash
        expected_seq += 1

print(f"Verified {expected_seq - 1} WORM entries cleanly. Tip: {prev}")
```

## Token Rotation & Permanence

- **Rotating `WORM_WRITE_TOKEN`**: Click **Rotate Write Token** on the **Setup & Tutorial** tab at any time. Existing entries remain untouched, and the rotation itself is logged permanently as a `vault.token_rotated` event.
- **Survives service deletion**: Because `worm_vaults.service_id` uses `ON DELETE SET NULL` and `worm_events.vault_id` uses `ON DELETE RESTRICT`, your permanent legal ledger is never wiped even if a service is removed from the canvas.
