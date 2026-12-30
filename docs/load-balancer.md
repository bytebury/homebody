# Load Balancer

Homebody's **Load Balancer** plugin (`load-balancer`) is a zero-container native L7 HTTP load balancer that runs inside Homebody's built-in proxy. Drop it onto any environment canvas to split traffic across replicas, run canary rollouts, route by URL path prefix, and fail over automatically.

## Features

- **Zero extra containers**: Runs natively inside Homebody's reverse proxy with minimal RAM overhead.
- **Routing algorithms**: Round Robin, Least Connections, IP Hash (sticky by client IP), and Weighted / Canary splits.
- **Path-prefix routing**: Route `/api` to one backend and `/` to another using longest-prefix-wins matching.
- **Active health checks & circuit breaking**: Probes each backend on a configurable path and interval, automatically ejecting unhealthy targets after consecutive failures and re-admitting them once healthy.
- **Backup backends**: Mark any local service or external HTTPS URL as a passive backup that receives traffic only when primary backends are unavailable.
- **Sticky sessions**: Optional cookie-based session affinity for stateful web apps.

## Quickstart

1. Open your project canvas and click **+ Add Service** -> **Plugin Hub** -> **Load Balancer**.
2. Open the **Load Balancer** inspector and add one or more application services (or external HTTPS endpoints) as backends, setting weights and path prefixes.
3. Switch to the **Domains** tab on the Load Balancer service and publish a `.homebody.nexus` or custom HTTPS domain to serve routed traffic.

## Canary & Path Routing Example

- Primary app (`web-v1`): path `/`, weight `90`
- Canary app (`web-v2`): path `/`, weight `10`
- API service (`api`): path `/api`, weight `100`

Requests to `/api/*` always route to `api` (longest prefix wins). All other traffic splits 90/10 between `web-v1` and `web-v2`.

## Automation via MCP

Use the `get_load_balancer` and `configure_load_balancer` MCP tools to inspect live backend health, adjust canary weights, or add/remove backends programmatically.
