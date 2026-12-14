# GRE4 & GRE6 Management Tunnels

DNS-UI supports native, Web-UI-managed **GRE4** (GRE over IPv4, `ip_gre`) and **GRE6** (GRE over IPv6, `ip6_gre`) tunnels for panel-to-node management traffic alongside **Direct** and **Via Panel Xray**.

> **Scope:** GRE management tunnels carry **only** panel-to-node management API traffic (health checks, polling, config sync, diagnostics, cert renewal). DNS answers, L4, L7, and Xray user traffic paths are not modified.

---

## Supported Modes & Addressing Limits

| Mode | Outer Transport | Kernel Module | Inner IP Support | MTU Range (Default) |
| --- | --- | --- | --- | --- |
| `gre4` | IPv4 (IP protocol `47`) | `ip_gre` | IPv4 or IPv6 | Inner IPv4: `576–1476` (`1400`)<br>Inner IPv6: `1280–1476` (`1400`) |
| `gre6` | IPv6 (Next Header `47`) | `ip6_gre` | IPv4 or IPv6 | Inner IPv4: `576–1448` (`1380`)<br>Inner IPv6: `1280–1448` (`1380`) |

- **Outer IPs** must strictly match the tunnel mode (`gre4` = IPv4, `gre6` = IPv6), must be distinct, and cannot be loopback, unspecified, multicast, or IPv6 link-local.
- **Inner IPs** (`panel_inner_ip`, `node_inner_ip`) must share the same IP family, belong to the same `prefix_len` subnet, and be distinct (for IPv4 with `prefix_len <= 30`, network and broadcast addresses are rejected).
- **Routing-loop protection:** Outer IPs are rejected if they fall inside the inner subnet CIDR. DNS-UI never adds a default route through a GRE interface — only the point-to-point inner subnet route is attached to the interface (optionally with `advmss`).
- **Interface safety:** Interface names default to `dnsgre<node_id>` (max 15 chars), must be unique across nodes, and `Apply` refuses to delete any pre-existing non-GRE interface (such as `ens3`, `wg0`, `tailscale0`).

---

## Prerequisites & Limitations

1. **Linux + `iproute2` + `CAP_NET_ADMIN` (root)** on both Panel and Node hosts (`network_mode: host` + `cap_add: [NET_ADMIN]` when running in Docker).
2. **Kernel modules:** `ip_gre` (for GRE4) or `ip6_gre` (for GRE6, plus IPv6 enabled on the host). DNS-UI attempts `modprobe` automatically when available.
3. **Firewall & Network (IP Protocol 47):** Both hosts and any intermediate cloud/datacenter/ISP firewalls must allow **IP protocol 47 (GRE)** between `panel_outer_ip` and `node_outer_ip`. DNS-UI does **not** mutate unknown host firewall tables automatically; example scoped rules:
   - **nftables:**
     - GRE4: `ip protocol gre ip saddr <peer_outer_v4> accept`
     - GRE6: `ip6 nexthdr gre ip6 saddr <peer_outer_v6> accept`
   - **ufw / iptables:**
     - GRE4: `iptables -I INPUT -p gre -s <peer_outer_v4> -j ACCEPT`
     - GRE6: `ip6tables -I INPUT -p gre -s <peer_outer_v6> -j ACCEPT`
4. **Initial remote provisioning requires an active management path:** To configure the remote node without SSH, the panel must currently reach the node via **Direct** or **Xray** (and the node must run a DNS-UI version that supports `/v1/mgmt/gre*`). If the node is unreachable, restore Direct/Xray reachability first.

---

## Lockout-Proof 6-Stage Cutover & Rollback

When clicking **Setup & Activate Tunnel** in **Nodes → GRE Tunnel** (`POST /api/v1/nodes/{id}/gre/apply`), DNS-UI keeps the existing management path untouched until verification succeeds:

1. **Validate & Snapshot:** Validates parameters, checks interface/CIDR collisions across nodes, checks panel preflight, confirms current reachability to the node, and snapshots previous state.
2. **Panel Setup:** Creates the GRE4/GRE6 interface on the panel host (`ip link add`, MTU, `up`, `rp_filter=0` / `disable_ipv6=0`, `ip addr replace`, optional `advmss`).
3. **Node Setup (Staged + Dead-Man's-Switch):** Pushes the mirrored GRE spec to the node over the **current working management path** (`PUT /v1/mgmt/gre` with `staged: true` and a 45s dead-man's-switch timer). If the panel crashes or disconnects before commit, the node automatically tears down the staged interface and restores any prior committed GRE tunnel.
4. **Verify Inside Tunnel (mTLS + 4 KB MTU):** Opens a fresh temporary mTLS client directly to `<node_inner_ip>:<mgmt_port>` (bypassing Xray) and verifies both `GET /v1/hello` and a 4 KB `POST /v1/diag/echo` payload to catch MTU/PMTU blackholes.
   - **On failure:** Rolls back the remote node via `POST /v1/mgmt/gre/rollback`, rolls back the panel interface, keeps `mgmt_mode` unchanged, and returns a structured stage report with troubleshooting guidance.
5. **Commit & Persist:** Calls `POST /v1/mgmt/gre/commit` on the node (atomically persists `<dataDir>/node/gre.json` **before** cancelling the dead-man's-switch timer) and saves the new `mgmt_mode` (`gre4`/`gre6`) and GRE config in PostgreSQL.
6. **Cutover:** Rebuilds the live node client to manage the node over `<node_inner_ip>:<mgmt_port>` and records an audit log entry.

### Persistence & Recovery
- **Node restart / reboot:** `node.Run` loads `<dataDir>/node/gre.json` on boot (`LoadAndEnsure`) and runs a 30s watchdog to self-heal if the interface vanishes after a network flap.
- **Panel restart / reboot:** `nodeManager` ensures panel-side GRE interfaces on sync and reconciles them every 30s.
- **Disconnect / Delete:** Persists the chosen fallback mode (`direct` or `xray`) to PostgreSQL and switches the live client **first**, then tears down the remote node GRE interface (preferring the fallback transport so the HTTP response is not severed) and deletes the panel interface.

---

## Security

- **End-to-end TLS 1.3 mTLS is preserved:** GRE itself is unencrypted, and GRE `key` is a 32-bit demultiplexer (not cryptographic authentication). All management API calls over GRE continue to use DNS-UI's private CA and TLS 1.3 mutual authentication (`CN=dns-ui-panel` / `node-<id>`), without requiring node certificate re-issuance.
- **RBAC & Audit:** All `/api/v1/nodes/{id}/gre*` endpoints and corresponding MCP tools (`get_node_gre`, `apply_node_gre`, `reconnect_node_gre`, `disconnect_node_gre`, `delete_node_gre`) are **superadmin-only** and record audit events (`gre_apply`, `gre_reconnect`, `gre_disconnect`, `gre_delete`).
- **Backup & Restore:** `mgmt_gre`, `mgmt_gre_state`, and `mgmt_settings` are included in PostgreSQL snapshots (`backup.json` v2) and remain backward-compatible with older backups.
