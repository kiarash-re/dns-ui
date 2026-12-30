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
- `list_nodes` — Forwarding servers (including local panel), live status, roles (`L7`/`L4`/`DNS`/`Xray`), per-DNS-node Edge affinity status (`edge_affinity`), L4 pool utilization summary (`pool_summary`), pool IPs, and 24h traffic
- `list_groups` — DNS groups in priority order with domains, geosite categories, layer, routing targets, and 24h query counts
- `list_templates` — Reusable commercial plan templates available to the account
- `search_geosite` — Search `geosite.dat` categories
- `list_clients` — Whitelisted clients, IP ranges, allowed groups, limits, usage, expiry
- `get_dns_status` — DNS listeners, `panel_dns` mode, upstreams, cache, TTL
- `list_node_dns_upstreams` — Global upstreams, inheritance counts and settings for every node
- `get_node_dns_upstreams` — Configured, effective and reported upstreams, sync status, diagnostics support and latest health for one `node_id`
- `test_node_dns_upstreams` — Run uncached DNS diagnostics on the requested node
- `get_node_dns_health` — Read the last saved diagnostic, its `stale` flag and current sync status
- `search_dns_logs` — Search DNS query logs by text, client IP, mode (`L7`/`L4`/`DIRECT`), group, or time window
- `get_live_dns_logs` — Newest in-memory DNS queries
- `search_conn_logs` — Search L7/L4 connection logs by destination, client IP, or result
- `check_l4_ports` — Check Layer 4 port collisions before saving
- `get_settings` — Redacted panel settings
- `diagnose_client_domains` — Correlate a client's recent DNS queries and L7/L4 connections to diagnose routing misses and download CDNs (available to superadmins and resellers for their own clients)
- `list_domain_traffic` — Per-domain traffic analytics filtered by time range, node, group, layer, or search query
- `list_discovered_domains` — List domains discovered by dual-vantage probing filtered by status, review state, source, or search query
- `probe_domain` — Compare reachability from Iran and abroad or run a single probe from a specific node
- `preview_domain_policy` — Preview a proposed decision or rollback without changing policy (superadmins only).

### Write Tools (when Read-Only mode is off)
- `save_group`, `toggle_group`, `delete_group`
- `save_client`, `apply_template`, `delete_client`, `reset_client_usage`
- `save_node` (supports `preferred_edge_id`, per-group `edge_overrides`, and compact IPv4 CIDR pool inputs such as `/28`), `toggle_node`
- `save_node_dns_upstreams`, `reset_node_dns_upstreams` — Replace or clear node and engine overrides
- `dns_action` (`start`, `stop`, `restart`, `panel_dns`)
- `save_dns_settings` (`global_bypass_domains`, `add_bypass_domains`, `remove_bypass_domains`, `upstreams`, `cache`, `ttl`, `auto_learn_ttl_h`, `panel_dns`, `flush_cache`)
- `review_discovered_domain` — Validate, apply, retry or roll back a policy decision (superadmins only).

### WatTunnel

Only superadmins can list or call WatTunnel tools. Read-only mode hides and blocks all nine write tools. The panel audits write calls and omits pre-shared keys and WireGuard private keys from results. `has_psk` indicates whether a key is set.

| Tool | Access | Arguments and behavior |
| --- | --- | --- |
| `wattunnel_overview` | Read | Returns panel core status, tunnel counts, throughput, latency, loss and up to 30 recent events. |
| `wattunnel_capabilities` | Read | Lists verified upstream v5.0.2 carriers, presets, commit and capability matrix. |
| `list_wattunnel_tunnels` | Read | Lists managed tunnels with deployment and health snapshots. |
| `get_wattunnel_tunnel` | Read | Takes a tunnel `id` and returns its configuration and deployment stages. |
| `list_wattunnel_exits` | Read | Lists managed Exits, their Entries, connection health, exit IP, traffic and available core versions. |
| `get_wattunnel_core_status` | Read | Checks installation and versions on the panel and remote nodes. |
| `get_node_wattunnel_mgmt` | Read | Takes `node_id` and reports management configuration and runtime on both endpoints. |
| `run_wattunnel_diagnostics` | Read | Takes `tunnel_id` and `type`. Speed tests also accept `dir` and `mb`. |
| `save_wattunnel_tunnel` | Write | Omit `id` to create or supply it to update. Enabled tunnels provision automatically with rollback on failure. |
| `delete_wattunnel_tunnel` | Write | Tears down and removes the tunnel by `id`. Remove DNS group references first. |
| `toggle_wattunnel_tunnel` | Write | Takes `id` and a boolean `enabled`. |
| `restart_wattunnel_tunnel` | Write | Restarts an enabled tunnel by `id`. |
| `apply_node_wattunnel_mgmt` | Write | Takes `node_id` and optional `carrier`, `reverse`, ports, `advanced` and `fallback_mode`. Runs the six-stage cutover with verification and rollback. |
| `disconnect_node_wattunnel_mgmt` | Write | Takes `node_id` and an explicit `fallback_mode` of `direct` or `xray`. Verifies fallback before disconnecting and keeps the configuration. |
| `delete_node_wattunnel_mgmt` | Write | Takes `node_id` and optional `fallback_mode`. Switches to fallback and clears the configuration. Both disconnect and delete accept `mgmt_xray_tag` for Xray. |
| `install_wattunnel_core` | Write | Installs a verified release using the pinned version unless `version` is supplied. |
| `rollback_wattunnel_core` | Write | Restores the previous binary. Both core operations default to the panel. Use `target` set to `node` with a positive `node_id` for a remote node. |

For `save_wattunnel_tunnel`, supply a `name` and distinct positive `entry_node_id` and `exit_node_id` values for the default `edge_traffic` purpose. For `mgmt`, the panel is the Entry (omit `entry_node_id` or use zero) and `exit_node_id` identifies the remote node. Changing purpose or endpoints requires a new tunnel. Set `enabled` to false to save without provisioning.

Diagnostics support `connectivity`, `carrier`, `mtu` and `speedtest` on enabled tunnels. Edge traffic tunnels also support `wg_handshake`, `routing`, `exit_ip` and `firewall`. A speed test transfers 1–256 MiB even in read-only mode. It defaults to 8 MiB and `dir` set to `down`. Use `up` for upload.

### Per-node DNS upstreams

All six upstream tools require a superadmin token. Use the positive `node_id` from `list_nodes`, including for the local panel. Only `list_node_dns_upstreams` takes no arguments.

To try a candidate before saving it, call `test_node_dns_upstreams` with an ordered list of up to eight endpoints.

```json
{"node_id":2,"target":"candidate","upstreams":["1.1.1.1","tls://dns.example.com"],"mode":"effective","domain":"example.com","qtype":"A","timeout_ms":3000}
```

- `mode` defaults to `individual` to check each endpoint. Use `effective` to follow the configured failover order and see the selected upstream.
- Omit `upstreams` and use `target` set to `dns` (default) or `engine` to check the local panel's effective list or a remote node's active list. An explicit list always tests candidates.
- `domain` defaults to `example.com`. Choose `A` (default) or `AAAA` for `qtype`. The per-upstream timeout defaults to 3000 ms and is bounded to 500–10000 ms.
- A test can update the latest health snapshot even in read-only mode. `save_health` defaults to false for candidates and true for other tests. Set it to false to leave the snapshot unchanged. Health becomes stale after 24 hours.

Only one test can run on a node at a time. Check `execution_origin`, `resolver_source`, `status` and the individual `results`. An offline node produces an error and an older node may return `status` equal to `unsupported`. Remote requests never fall back to the panel.

To replace a node's settings, call `save_node_dns_upstreams` with arguments like these.

```json
{"node_id":2,"mode":"custom","upstreams":["1.1.1.1","9.9.9.9"],"engine":{"mode":"inherit"}}
```

Node mode `inherit` uses global DNS. The engine inherits the node list unless given its own `custom` mode and nonempty `upstreams`. Use `reset_node_dns_upstreams` with just `node_id` to restore both inheritance settings. Check `sync_status` after saving. Only `applied` confirms matching runtime lists for all enabled roles. Other possible states are `pending`, `failed`, `unknown` and `offline`.

### Domain reachability

The superadmin tool `probe_domain` requires only `domain`. By default it compares Iran and foreign vantage points. Set `node_id` to a positive node ID for a single probe, or to `0` for the panel. Set `tcp_only` to true to skip TLS and HTTP checks. A TCP-only request without a node ID runs locally. The optional `timeout_ms` accepts 100–30000 ms and defaults to 5000 ms.

```json
{"domain":"example.com","node_id":2,"timeout_ms":5000,"tcp_only":true}
```

Saving with `save` set to true requires write access and a full dual-vantage probe. Omit `node_id` and `tcp_only` when saving.

### Reviewing a domain

Both MCP tools share the service used by `POST /api/v1/discovery/review`. For a read-only preview, call `preview_domain_policy` with arguments like these.

```json
{"domain":"api.example.com","action":"exclude_from_group","group_id":3}
```

REST callers include `"mode":"preview"`. The MCP preview tool always forces this mode. Check `before`, `after`, their matching rules, `scope`, `warnings` and `rollback_hint`. An exclusion may route through another group.

- `add_to_group` and `exclude_from_group` take `group_id`. For `move_to_l4`, supply the source in `group_id` and an existing destination in `target_group_id`.
- `global_bypass` affects all groups. The optional `pattern` defaults to the exact domain. Obtain separate operator approval for each requested confirmation before setting `confirm_global` or `confirm_wildcard`.
- `ignore` dismisses a finding and `restore` returns it to pending review.

To apply, send the same arguments to `review_discovered_domain` with a fresh `operation_id` and the preview's `revision` as `expected_revision`. The default mode is `apply`. Use `validate` to check the proposal without committing. Reuse the same ID only for the same decision and actor. A revision conflict (HTTP 409 in REST) calls for a new preview.

Check `persisted`, `applied`, `partial`, `nodes` and `reconcile_error` even on HTTP 200 or MCP success. For a persisted change that failed to apply, send `mode` set to `retry` and the original `operation_id`. To reverse a change, preview with `rollback_of` set to the original ID, then submit `mode` set to `rollback` with that reference, a fresh operation ID, the new preview revision and any required confirmations.

### Resources
- `dns-ui://status`, `dns-ui://groups`, `dns-ui://nodes`, `dns-ui://clients`

### Prompts
- `discover-game-domains` — Analyze a client's recent DNS logs to separate sanctioned auth/matchmaking domains from heavy download CDNs
- `diagnose-domain` — Trace why a domain is or is not matching a DNS group
- `audit-health` — Produce a concise server, node, and certificate health report

### `get_domain_detail`

Superadmin-only, read-only exact-hostname detail. Arguments are `domain` (required), `kind` (`all`, `dns`, `connection`, `probe`, or `decision`), optional nonnegative `group_id` and `node_id`, and timeline `limit` (default 25, maximum 100) and `offset`. An empty kind also selects all events. The seven-day timeline is paginated. Kind filters only the timeline. Each domain retains up to 100 saved probe observations. A partial warning appears when the window reaches this limit, even on later pages. Traffic and scoped diagnostics cover the same historical window, while the effective route is current. Global probe and decision events are excluded when a scope filter is set. `partial`, `stale`, and `warnings` identify incomplete or unavailable evidence. This tool never starts a probe.

### Controlled automation

Automation tools are available only to superadmins and share the same service as
`/api/v1/automation/*`. The read-only tools are `automation_config`,
`automation_status`, `automation_recommendations`, `automation_detail`,
`automation_active`, `automation_history`, and `automation_preview`. The list
tools accept flattened `domain`, `state`, `group_id`, `node_id`, `limit`, and
`offset` filters; detail accepts `id`. Preview accepts `id` and `version`; for
an owned applied or partial change it previews rollback.

Mutating tools are `automation_configure`, `automation_disable`,
`automation_evaluate`, `automation_approve`, `automation_reject`,
`automation_dismiss`, `automation_restore`, `automation_retry`, and
`automation_rollback`. Configuration is supplied as `config` with its version;
evaluation accepts filters in `query`. Record actions accept `id`, `version`,
`operation_id`, and `expected_revision` as applicable. Use the revision from
preview for approval or rollback. The MCP read-only setting blocks mutating tools.
