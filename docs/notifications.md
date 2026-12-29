# Alerts & Notification Channels

Homebody delivers real-time operational alerts to your browser bell, Web Push notifications, and external chat/webhook channels.

## Notification Channels

Configure delivery targets under **Settings > Channels** (`/settings?tab=channels`):

- **In-App Bell**: Always enabled in the top navigation bar with unread counts and full alert history under **Settings > History**.
- **Web Push**: Subscribe your desktop or mobile browser directly from Settings.
- **Discord**: Choose the **Discord** channel type, paste your Discord Incoming Webhook URL, and click **Test** to verify delivery.
- **Slack**: Choose the **Slack** channel type, paste your Slack Incoming Webhook URL, and click **Test**.
- **Custom Webhook**: Sends structured JSON payloads signed with `X-Homebody-Signature: sha256=<hex>` using your optional HMAC-SHA256 signing secret. SSRF protection blocks private/loopback webhook destinations.

## Alert Rules & Thresholds

Customize which events notify you under **Settings > Alert Rules** (`/settings?tab=rules`):

- **Deployments**: Deploy succeeded, deploy failed, service crashed / unhealthy.
- **Lifecycle**: Service moved to Scheduled for Deletion, backup failed.
- **Host Resources**: High CPU usage, high memory usage, low disk space (with configurable percentage thresholds and automatic cooldown windows to prevent alert storms).
