# homebody

Official CLI and local stdio MCP bridge for [Homebody](https://homebody.cloud), the self-hosted cloud orchestrator.

## Install

```bash
cargo install homebody
```

## Quick Start

1. Create a Personal Access Token in your Homebody dashboard under **Settings > API & MCP**.
2. Sign in from your terminal:

```bash
homebody login --url https://your-server.homebody.nexus --token hb_pat_...
```

3. Manage projects, deploys, logs, databases, and backups:

```bash
homebody status
homebody projects
homebody project 2
homebody logs 5 --limit 100
homebody deploy 5
homebody env 5 --set LOG_LEVEL=info
homebody db query 6 "SELECT count(*) FROM users;"
homebody db dump 6 --gz -o backup.sql.gz
homebody backup 6
homebody plugins postgres
homebody docs creating-plugins
```

Add `--json` to any command for machine-readable JSON output.

## Stdio MCP Bridge (`homebody mcp`)

For AI coding agents or desktop clients that prefer a local stdio MCP server:

```json
{
  "mcpServers": {
    "homebody": {
      "command": "homebody",
      "args": ["mcp"]
    }
  }
}
```

`homebody mcp` forwards newline-delimited JSON-RPC 2.0 messages over stdio straight to your configured server's `/mcp` endpoint using the credentials saved by `homebody login`.

## License

MIT License. Copyright (c) 2026 Bytebury LLC. See [LICENSE](LICENSE).
