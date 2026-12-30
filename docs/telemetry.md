# Traffic & Latency Telemetry

Homebody's **Traffic & Latency Telemetry** plugin (`telemetry`) measures real-user HTTP traffic flowing through Homebody's proxy with zero synthetic polling and zero extra containers.

## What It Measures

- **Request throughput**: Live requests per minute across every attached published service.
- **Latency percentiles**: Average and p95 upstream response latency in milliseconds.
- **Status code breakdown**: Real-time `2xx`, `4xx`, and `5xx` counts and error rates.
- **Threshold alerts**: Integrates with Homebody's [Alerts & Notification Channels](/docs/notifications) to notify you on `HighLatency` or `Http5xxSpike` conditions.

## Quickstart

1. Click **+ Add Service** -> **Plugin Hub** -> **Traffic & Latency Telemetry** on your environment canvas.
2. Homebody automatically attaches published HTTPS services in that environment (and lets you toggle individual services in the inspector).
3. View live latency, error rate, and traffic charts in the project **Usage** tab and each service's **Usage** panel.
