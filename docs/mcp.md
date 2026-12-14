# DNS-UI MCP Server

DNS-UI includes a built-in **Model Context Protocol (MCP)** server (`2025-03-26`, JSON-RPC 2.0 over Streamable HTTP) plus an optional `dns-ui mcp` stdio bridge, allowing AI clients such as Claude Code, Claude Desktop, Cursor, and Antigravity to inspect logs, diagnose routing, discover game domains, and manage DNS groups or clients.

## Security Model
- **Off by default**: Enable in **Settings > API > MCP server**. Both `API` and `MCP server` must be enabled.
- **Read-only by default**: `Read-only mode` hides mutating tools from `tools/list` and rejects mutating `tools/call` requests with JSON-RPC error `-32001`.
- **Bearer tokens only**: `POST /api/v1/mcp` requires `Authorization: Bearer <API token>` and refuses browser session cookies and cross-origin requests.
- **Secret redaction**: `get_settings` redacts Cloudflare tokens, Telegram tokens, backup passwords, SSL key paths, and the panel's secret URI path.
- **Audit logging**: Failed MCP auth attempts and all write tool invocations are recorded in the panel audit log.

## Connecting an AI Client

### Streamable HTTP (Claude Code / Cursor / Antigravity)
Copy the snippet from **Settings > API > Client config**:

```json
{
  "mcpServers": {
    "dns-ui": {
      "url": "https://panel.example.com:2053/secret/api/v1/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_TOKEN"
      }
    }
  }
}
```

### Stdio Bridge (Claude Desktop / local stdio clients)
```json
{
  "mcpServers": {
    "dns-ui": {
      "command": "dns-ui",
      "args": ["mcp", "--url", "https://panel.example.com:2053/secret/api/v1/mcp"],
      "env": {
        "DNS_UI_TOKEN": "YOUR_TOKEN"
      }
    }
  }
}
```

## Capabilities

### Read-Only Tools
- `get_status` — Version, whitelist mode, DNS server state, node health counts
- `get_node_diagnostics` — Management health and sanitized production traces for one or all remote nodes
- `run_node_diagnostics` — Run bounded non-destructive tests (`single`, `repeated`, `persistent`, `protocol_compare`, `payload`, `config_dryrun`) against a saved, joined remote node
- `list_nodes` — Forwarding servers (including local panel), live status, roles (`L7`/`L4`/`DNS`/`Xray`), pool IPs, 24h traffic
- `list_groups` — DNS groups in priority order with domains, geosite categories, layer, routing targets, and 24h query counts
- `list_templates` — Reusable commercial plan templates available to the account
- `search_geosite` — Search `geosite.dat` categories
- `list_clients` — Whitelisted clients, IP ranges, allowed groups, limits, usage, expiry
- `get_dns_status` — DNS listeners, `panel_dns` mode, upstreams, cache, TTL
- `search_dns_logs` — Search DNS query logs by text, client IP, mode (`L7`/`L4`/`DIRECT`), group, or time window
- `get_live_dns_logs` — Newest in-memory DNS queries
- `search_conn_logs` — Search L7/L4 connection logs by destination, client IP, or result
- `check_l4_ports` — Check Layer 4 port collisions before saving
- `get_settings` — Redacted panel settings
- `diagnose_client_domains` — Correlate a client's recent DNS queries and L7/L4 connections to diagnose routing misses and download CDNs (available to superadmins and resellers for their own clients)
- `list_domain_traffic` — Per-domain traffic analytics filtered by time range, node, group, layer, or search query
- `list_discovered_domains` — List domains discovered by dual-vantage probing filtered by status, review state, source, or search query
- `probe_domain` — Run a live dual-vantage (Iran vs Foreign) reachability, filtering, and sanction probe for a domain

### Write Tools (when Read-Only mode is off)
- `save_group`, `toggle_group`, `delete_group`
- `save_client`, `apply_template`, `delete_client`, `reset_client_usage`
- `save_node`, `toggle_node`
- `dns_action` (`start`, `stop`, `restart`, `panel_dns`)
- `save_dns_settings` (`global_bypass_domains`, `add_bypass_domains`, `remove_bypass_domains`, `upstreams`, `cache`, `ttl`, `auto_learn_ttl_h`, `panel_dns`, `flush_cache`)
- `review_discovered_domain` (`add_to_group`, `exclude_from_group`, `global_bypass`, `ignore`)

### Resources
- `dns-ui://status`, `dns-ui://groups`, `dns-ui://nodes`, `dns-ui://clients`

### Prompts
- `discover-game-domains` — Analyze a client's recent DNS logs to separate sanctioned auth/matchmaking domains from heavy download CDNs
- `diagnose-domain` — Trace why a domain is or is not matching a DNS group
- `audit-health` — Produce a concise server, node, and certificate health report
