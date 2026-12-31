# WatTunnel & Managed Exit Tunnels

DNS-UI natively integrates **WatTunnel** as a private, SHA-256-verified transport engine for two independent purposes:

1. **Use Case A — Management Plane Transport (`mgmt_mode = "wattunnel"`):** Encapsulates panel-to-node mTLS API traffic over censorship-resistant WatTunnel carriers with a lockout-proof 6-stage cutover and dead-man's-switch rollback.
2. **Use Case B — Edge Traffic Transport (`WireGuard over WatTunnel UDP → Managed Exit`):** Routes selected DNS groups' Layer 7 and Layer 4 egress from Entry nodes through kernel WireGuard (`dnswt*`) over WatTunnel UDP to an isolated **Managed Exit** node with NAT and a multi-layer fail-closed kill switch.

> **Binary & UI Isolation:** DNS-UI stores its managed binary exclusively at `<dataDir>/wattunnel/bin/wattun` (mode `0755`, inside `0700` directories). It **never** overwrites `/usr/local/bin/wattun`, **never** installs or starts `wattun-panel.service`, **never** invokes `wattun -panel`, and always renders `pairing: false`, `latch-port: 0`, and loopback-only `metrics: 127.0.0.1:<port>`.

---

## Upstream Reference & Provenance

| Property | Value |
| --- | --- |
| **Upstream Repository** | `JohnWatsoon/WatTunnel` (`https://github.com/JohnWatsoon/WatTunnel`) |
| **Default Pinned Release** | `v5.0.2` |
| **Pinned Commit SHA** | `b4fe4534d55e5932a5a7efd14ddb94468520acb9` |
| **License** | MIT |
| **Binary Verification** | Mandatory SHA-256 check against release `SHA256SUMS` (or `<asset>.sha256`), `\x7fELF` header check, and `wattun -version` tag check |
| **Supported Platforms** | Linux `amd64` (`wattun-linux-amd64`), Linux `arm64` (`wattun-linux-arm64`) |

### Why Upstream (`JohnWatsoon/WatTunnel`) Over the `kiarash-re/WatTunnel` Fork

DNS-UI intentionally pins upstream `JohnWatsoon/WatTunnel` (`v5.0.2`) rather than the `kiarash-re/WatTunnel` (`v5.0.2-custom.6`) fork:

1. **Identical Transport Engine:** The core `wat/` engine — all 28 wire carriers, X25519 + AEAD cryptography, congestion control, bonding, reverse mode, `-src-ip` binding, and config parsing — is 100% identical between upstream and the fork.
2. **No Control-Plane Duplication:** The fork's additions (`feat/multi-entry-panel`, `feat/telegram-alerts`, `feat/mcp-server`, `feat/multi-ip-select` UI, and `feat/bbrv3-optional`) extend WatTunnel's standalone Web Panel and host kernel utilities. DNS-UI already provides multi-node federation, alerting, MCP tooling, and NIC management — and explicitly keeps WatTunnel's embedded Web Panel disabled.
3. **Cleaner Supply Chain & Faster Upstream Security Fixes:** Upstream releases carry smaller static binaries (~17.16 MB vs ~17.58 MB), standard upstream version tags without custom suffixes, and immediate upstream carrier/censorship fixes with zero rebase lag.

---

## Two Independent Use Cases

### Use Case A: Management Plane over WatTunnel (TCP + TLS 1.3 mTLS)

Management WatTunnel (`purpose = "mgmt"`) sits alongside **Direct**, **Via Panel Xray**, **GRE4**, and **GRE6**. It carries **only** panel-to-node control-plane calls (health checks, polling, config sync, L4 mapping relay, diagnostics, and certificate renewal). User DNS, L4, and L7 traffic paths are unaffected.

```mermaid
flowchart LR
    P["DNS-UI Panel<br/>(mTLS Client)"] -->|"TCP 127.0.0.1:&lt;local_bind_port&gt;"| WC["Panel wattun<br/>(mode: client)"]
    WC -->|"WatTunnel Carrier<br/>(TCP / TLS / WSS / UDP / ICMP / Bond / Reverse)<br/>X25519 + AEAD"| WS["Node wattun<br/>(mode: server)<br/>bind: 127.0.0.1"]
    WS -->|"TCP 127.0.0.1:&lt;mgmt_port&gt;<br/>Allowlisted port only"| N["DNS-UI Node Agent<br/>(TLS 1.3 mTLS API)"]
```

- **Double Encryption Preserved:** WatTunnel provides X25519 + AES-128-GCM/ChaCha20-Poly1305 outer transport encryption, while DNS-UI's private CA and TLS 1.3 mutual authentication (`CN=dns-ui-panel` ↔ `node-<id>`) remain intact end-to-end with zero certificate re-issuance.
- **Strict Server-Side Port Lock:** The node's `wtMgmtController` forces `mode: server`, `bind: 127.0.0.1`, and `ports: ["<node_mgmt_port>/tcp"]`, preventing the tunnel from ever forwarding to SSH or any other local TCP/UDP service.

### Use Case B: Edge Traffic over WireGuard-over-WatTunnel UDP → Managed Exit → NAT

Edge Traffic WatTunnel (`purpose = "edge_traffic"`) connects an Entry node (`wt_entry = true`) to a Managed Exit node (`wt_exit = true`). Selected DNS groups (`groups.wt_tunnel_id`) route both Layer 7 and Layer 4 egress through an isolated kernel WireGuard interface (`dnswt<tunnel_id>`) tunneled inside WatTunnel UDP (`udp-idle: 180s`).

```mermaid
flowchart LR
    C["Client"] -->|"L7 (80/443) or L4 (pool IP)"| E["Entry Node (DNS-UI Engine)<br/>L7 SO_MARK / L4 nftables ct mark<br/>0x0d610000..0x0d6f0000"]
    E -->|"ip rule pref 1101..1115<br/>table 261..275 (proto 147)<br/>unreachable default kill switch"| WG1["Entry WireGuard<br/>dnswt&lt;id&gt; (10.214.x.y/30)<br/>MTU 1360, GSO/GRO/TSO off"]
    WG1 -->|"WG UDP → 127.0.0.1:&lt;local_bind_port&gt;"| WC["Entry wattun<br/>(mode: client, UDP forward)<br/>udp-idle: 180s"]
    WC -->|"WatTunnel Carrier<br/>(Direct / Reverse / Bonded)"| WS["Managed Exit wattun<br/>(mode: server)<br/>ports: &lt;wg_listen_port&gt;/udp"]
    WS -->|"UDP → 127.0.0.1:&lt;wg_listen_port&gt;"| WG2["Exit WireGuard<br/>dnswt&lt;id&gt; (10.214.x.z/30)"]
    WG2 -->|"inet dns_ui_wt_exit<br/>Peer & Private/IMDS Drop<br/>MSS Clamp + Masquerade"| WAN["Internet"]
```

- **L7 Routing:** `WTTunnelDialer` resolves IPv4 destinations, verifies the `dnswt<id>` interface is up, binds the local WireGuard IPv4 address, and sets `SO_MARK` to the tunnel's slot mark (`0x0d6S0000`) before dialing.
- **L4 Routing:** DNS-UI's `table ip dns_ui` nftables rules stamp `ct mark` and `meta mark` with `slot_mark | (group_id & 0xffff)` and enforce strict per-group egress guards when `wt_fail_open=false`.
- **MTU & Offload Discipline:** WireGuard defaults to MTU `1360` (configurable `1280–1420`), disables `gso`, `gro`, and `tso` via `ethtool -K` on `dnswt*` interfaces only (never physical WAN NICs), and applies bidirectional TCP MSS clamping (`tcp option maxseg size set rt mtu`) at `forward priority -150`.

---

## Complete Capability Matrix

### Wire Carriers (28 Carriers + 7 Reverse Pool Legs + `fortress` Alias)

Verified against `internal/wattunnel/capabilities.go` and upstream `v5.0.2`:

| Carrier | Category | Default MTU (Max) | Raw Cap (`CAP_NET_RAW`) | Default Port | Reverse (`-reverse`) | Bondable (`+`) | Stability | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `icmp` | Core | 640 (1400) | Yes | — | Yes | Yes | Stable | ICMP requests/replies (bare IP peer, no listen) |
| `udp` | Core | 1400 (1400) | No | 4443 | Yes | Yes | Stable | UDP datagrams |
| `tcp` | Core | 4096 (16384) | No | 4443 | Yes (`tcp-rev`) | Yes | Stable | TCP connection pool (`fake-sni` needs `CAP_NET_RAW`) |
| `tls` | Core | 4096 (16384) | No | 4443 | Yes (`tls-rev`) | Yes | Stable | TLS 1.3 pool with uTLS fingerprint, SNI, ECH |
| `ws` | Core | 4096 (16384) | No | 4443 | Yes (`ws-rev`) | Yes | Stable | WebSocket over HTTP (`path`, `host`, `decoy`, `probe-guard`) |
| `wss` | Core | 4096 (16384) | No | 4443 | Yes (`wss-rev`) | Yes | Stable | WebSocket over TLS (CDN & ECH compatible) |
| `h2` | Core | 4096 (16384) | No | 4443 | Yes (`h2-rev`) | Yes | Stable | HTTP/2 over TLS |
| `h2c` | Core | 4096 (16384) | No | 4443 | Yes (`h2c-rev`) | Yes | Stable | Cleartext HTTP/2 |
| `grpc` | Core | 4096 (16384) | No | 4443 | Yes (`grpc-rev`) | Yes | Stable | gRPC stream pool (CDN compatible) |
| `gre` | Core | 1364 (1364) | Yes | — | No | Yes | Stable | Raw GRE, IP protocol 47 (Linux) |
| `ipip` | Core | 1372 (1372) | Yes | — | No | Yes | Stable | Raw IP-in-IP, IP protocol 4 (Linux) |
| `gre-tcp` | Core | 4096 (16384) | Yes (+ `NET_ADMIN`) | — | No | No | Experimental | TCP over Linux GRE device |
| `ipip-tcp` | Core | 4096 (16384) | Yes (+ `NET_ADMIN`) | — | No | No | Experimental | TCP over Linux IPIP device |
| `ptcp` | Hop | 1340 (1340) | Yes | 443 | No | No | Field-tested | Raw TCP with source-port rotation |
| `spray` | Hop | 1372 (1372) | Yes | 41000 | No | No | Field-tested | Raw UDP with src+dst port range rotation |
| `sit` | Shaped Raw | 1360 (1360) | Yes | — | No | No | Experimental | SIT (IP proto 41) framing |
| `6to4` | Shaped Raw | 1360 (1360) | Yes | — | No | No | Experimental | 6to4 (IP proto 41) framing |
| `xfrm-ipsec` | Shaped Raw | 1392 (1392) | Yes | — | No | No | Experimental | ESP (IP proto 50) framing |
| `etherip` | Shaped Raw | 1384 (1384) | Yes | — | No | No | Experimental | EtherIP (IP proto 97) framing |
| `l2tpv3` | Shaped Raw | 1396 (1396) | Yes | — | No | No | Experimental | L2TPv3 (IP proto 115) framing |
| `fou-gre` | Shaped UDP | 1392 (1392) | No | 5555 | No | No | Experimental | GRE-over-UDP framing |
| `gue-ipip` | Shaped UDP | 1392 (1392) | No | 6080 | No | No | Experimental | GUE-over-UDP framing |
| `vxlan` | Shaped UDP | 1392 (1392) | No | 4789 | No | No | Experimental | VXLAN framing |
| `geneve` | Shaped UDP | 1392 (1392) | No | 6081 | No | No | Experimental | Geneve framing |
| `dnscrypt-udp` | Shaped UDP | 1326 (1326) | No | 443 | No | No | Experimental | Padded DNSCrypt framing |
| `ntp-direct` | Shaped UDP | 1336 (1336) | No | 123 | No | No | Experimental | NTPv4 + NTS framing |
| `openvpn-dco` | Shaped UDP | 1396 (1396) | No | 1194 | No | No | Experimental | OpenVPN DCO data framing |
| `srtp-direct` | Shaped UDP | 1388 (1388) | No | 5004 | No | No | Experimental | RTP/SRTP framing |

### Anti-Censorship Presets

Presets inject default engine parameters (any explicitly set tunnel field takes precedence):

| Preset | Effective Defaults |
| --- | --- |
| `rst-fast` | `fake-sni=www.cloudflare.com`, `fake-mode=rst`, `pool-rotate=30m`, `sessions=4`, `conns=4` |
| `cf` | `fake-sni=www.cloudflare.com`, `fake-mode=rst` |
| `mci` | `fake-sni=mci.ir`, `fake-mode=rst`, `pool-rotate=30m`, `pool-rotate-bytes=500MB`, `ech=ladder`, `governor=true` |
| `irancell` | `fake-sni=irancell.ir`, `fake-mode=seq`, `pool-rotate=20m`, `pool-rotate-bytes=300MB`, `ech=ladder`, `governor=true` |
| `blackout` | `fake-sni=mci.ir`, `fake-mode=rst`, `pool-rotate=90s`, `pool-rotate-bytes=100MB`, `ech=ladder`, `governor=true` |
| `low-churn` | `fake-sni=mci.ir`, `fake-mode=seq`, `pool-rotate=4h`, `pool-rotate-bytes=4GB`, `ech=auto`, `governor=true` |
| `stealth` | `shape-data=8`, `noise=med` |
| `plain` | No preset overrides |

### Bonding & Reverse Mode Rules

- **Bonding (`+` expressions):** Combine bondable carriers into a single resilient session (e.g., `tls+udp`, `tls+tls-rev`, `udp:up+tcp:down`, or the `fortress` alias which expands to `icmp+tcp+tls+wss+udp`).
  - Supported `bond-mode` values: `balanced`, `active-backup`, `replicate`, `adaptive`.
  - Per-leg overrides: `per_leg_peers` (`peer-<id>`), `per_leg_listens` (`listen-<id>`), `per_leg_src_ips` (`src-ip-<id>`).
  - Restrictions: Requires single session (`sessions <= 1`); `gre-tcp`, `ipip-tcp`, `ptcp`, `spray`, and all 13 shaped carriers cannot be bonded.
- **Reverse Mode (`reverse: true`):** Exit dials Entry (useful when Entry is behind asymmetric filtering or NAT). Supported on `icmp`, `udp`, and the 7 pool carriers (`tcp`, `tls`, `ws`, `wss`, `h2`, `h2c`, `grpc`). Requires `sessions = 1` and cannot use `allow-clients` or `fake-mode` `sum`/`seqsum`. Reverse pool legs (`<carrier>-rev`) can be mixed with forward legs inside a `+` bond.

### DNS-UI Feature Status Matrix

| Feature | Upstream (`v5.0.2`) | DNS-UI Status | Notes |
| --- | --- | --- | --- |
| 28 Wire Carriers | Supported | **Supported** | Raw/kernel carriers require Linux + `CAP_NET_RAW` / `CAP_NET_ADMIN` |
| Reverse Mode | Supported | **Supported** | `icmp`, `udp`, and 7 pool carriers (`sessions=1`) |
| TCP Forwarding | Supported | **Supported** | Single ports, ranges, and remapping (Use Case A & general) |
| UDP Forwarding | Supported | **Supported** | `udp-idle: 180s` default for WireGuard keepalive/rekey safety |
| Bonding (`+`) | Supported | **Supported** | `balanced`, `active-backup`, `replicate`, `adaptive` |
| Reconnection & Auto-Heal | Supported | **Supported** | Engine session recovery + supervised exponential backoff (`2s→5s→15s→30s`) + 30s watchdog |
| Hardware Auto-Tuning | Supported | **Supported** | Automatic `conns`/`sessions`/window sizing when left `0` |
| Health, Metrics, History & Controls | Supported | **Supported** | Loopback `127.0.0.1:<port>` `/stats`, 5-min `/stats/history` sparklines, `/carrier/toggle` per-leg controls, `/speedtest` (1–256 MiB), and `POST /api/v1/wattunnel/benchmark` |
| Automatic Carrier Testing (`auto-test`) | Supported | **Deferred** | Belongs to upstream CLI manager; operators select carriers explicitly |
| Scepter RPC / Pairing | Supported | **Disabled** | `pairing: false` forced; DNS-UI mTLS control plane manages both ends |
| Latch Fallback Listener | Supported | **Disabled** | `latch-port: 0` forced |
| Embedded WatTunnel Web Panel | Supported | **Disabled** | Never installed, started, or exposed by DNS-UI |

---

## Resource Ownership & Collision-Free Allocation

DNS-UI reserves dedicated, non-overlapping Linux networking namespaces for WatTunnel so it coexists cleanly with DNS-UI Layer 4 (`table ip dns_ui`), GRE (`dnsgre*`), Xray, Docker, and `ufw`:

| Resource | Reserved Allocation | Enforcement / Safety Guard |
| --- | --- | --- |
| **Tunnel Slots** | `1 .. 15` (`MaxTunnelSlots = 15`) | Unique per Entry node; validated before apply |
| **FWMarks (Class / Slot)** | Class `0x0d600000` (mask `0xfff00000`)<br>Slots `0x0d610000 .. 0x0d6f0000` (mask `0xffff0000`)<br>L4 group bits: `0x0d6SGGGG` (`group.ID & 0xffff`) | Disjoint from DNS-UI L4 direct (`markBase`) and Xray (`markXray`) marks |
| **Policy Route Tables** | `261 .. 275` (`260 + slot`) | Routes tagged `proto 147`; refuses to touch tables with foreign routes |
| **IP Policy Rule Priorities** | `1101 .. 1115` (`1100 + slot`) | Matches `fwmark 0x0d6S0000/0xffff0000 lookup <260+slot>`; rejects foreign rules at same priority |
| **WireGuard Interfaces** | `dnswt<tunnel_id>` (prefix `dnswt`, positive ID, max 15 chars) | `inspectWG` verifies `link/none` + `wireguard` link kind; refuses to alter non-WireGuard interfaces |
| **Inner IPv4 Subnets** | `10.214.0.0/16` carved into `/30` per tunnel ID (`1..16383`)<br>Exit = `.1`, Entry = `.2` (subnet `0` reserved)<br>Example: Tunnel 1 → `10.214.0.4/30` (Exit `.5`, Entry `.6`) | Strict host validation (rejects network, broadcast, non-unicast, or duplicate peer IPs) |
| **Entry nftables Table** | `table inet dns_ui_wt_edge` | Atomic self-contained table (`mss`, `guard_forward`, `guard_output`, `postrouting`); never flushes foreign tables |
| **Exit nftables Table** | `table inet dns_ui_wt_exit` | Atomic self-contained table (`mss`, `forward`, `postrouting`, `input`); never flushes foreign tables |
| **On-Disk State (`0700`/`0600`)** | `<dataDir>/wattunnel/bin/{wattun,wattun.prev,meta.json}`<br>`<dataDir>/wattunnel/tunnels/<name>.yml`<br>`<dataDir>/wattunnel/wg/<iface>.key`<br>`<dataDir>/wattunnel/{wg-state.json,traffic.json}`<br>`<dataDir>/node/mgmt-wattunnel.json` | Atomic temp-file + fsync + rename writes; private keys never returned over HTTP APIs |

---

## Lockout-Proof 6-Stage Management Cutover (Use Case A)

Switching a remote node's management transport to **WatTunnel** keeps the existing working path (**Direct** or **Xray**) untouched until end-to-end verification inside the WatTunnel succeeds:

1. **Validate & Snapshot:** Validates carrier expression, PSK, transport/local/metrics ports, and confirms the verified `wattun` core binary is installed on both Panel and Node. Snapshots the previous `mgmt_mode` and config.
2. **Staged Node Setup + Dead-Man's-Switch:** Over the **existing working management path**, the Panel sends `PUT /v1/mgmt/wattunnel` with `staged: true` and `commit_timeout_sec` (default `45s`, clamped to `15–180s`). The Node locks the spec to `mode: server`, `bind: 127.0.0.1`, `ports: ["<mgmt_port>/tcp"]`, starts the candidate tunnel, and arms a rollback timer. If the Panel crashes or loses connectivity before commit, the timer fires and automatically tears down the candidate tunnel while restoring any previously committed management tunnel.
3. **Panel Client Setup:** Starts the Panel-side WatTunnel `client` listening on `127.0.0.1:<local_bind_port>` (or listening on the outer transport port in reverse mode).
4. **In-Tunnel Verification (mTLS + 4 KB Echo):** Opens a fresh temporary TLS 1.3 mTLS client directly to `127.0.0.1:<local_bind_port>` (bypassing Direct/Xray) and verifies both `GET /v1/hello` and a 4 KB `POST /v1/diag/echo` payload to catch MTU or carrier blackholes.
   - **On any failure:** Calls `POST /v1/mgmt/wattunnel/rollback` on the Node, stops the Panel client, preserves the previous `mgmt_mode`, and returns per-stage failure details.
5. **Atomic Commit & Persist:** Calls `POST /v1/mgmt/wattunnel/commit` on the Node. The Node verifies the staged tunnel is running and **atomically writes + fsyncs `<dataDir>/node/mgmt-wattunnel.json` (`0600`) before cancelling the dead-man's-switch timer**. The Panel then persists `mgmt_mode = "wattunnel"`, `mgmt_wt`, and `mgmt_wt_state` to PostgreSQL.
6. **Cutover & Self-Healing:** Rebuilds the live node client to route through `127.0.0.1:<local_bind_port>`. On node restart, `LoadAndEnsure` restores the committed tunnel immediately, backed by a 30-second watchdog. Disconnecting switches the live Panel client to the chosen fallback (`direct` or `xray`) **first**, then calls `DELETE /v1/mgmt/wattunnel`.

---

## Fail-Closed Kill Switch (Use Case B)

Edge Traffic WatTunnel enforces a **four-layer fail-closed design** so traffic assigned to a WatTunnel group never silently leaks out the Entry node's WAN when the tunnel or WireGuard link drops:

1. **Kernel Policy Table Fallback (`unreachable default metric 4294967295`):**
   Every Entry routing table (`261..275`) receives `ip route replace unreachable default table <T> proto 147 metric 4294967295` **before** the `ip rule` is inserted, and keeps it permanently across updates and link flaps. If `dnswt<id>` goes down and its `default dev dnswt<id>` route disappears or goes `linkdown`, marked packets immediately hit `unreachable` instead of falling through to `main`.
2. **nftables Class-Mark Egress Guards (`table inet dns_ui_wt_edge`):**
   Both `guard_forward` (L4 forwarded traffic) and `guard_output` (L7 locally originated sockets) enforce:
   ```nft
   meta mark & 0xfff00000 == 0x0d600000 oifname != "dnswt*" drop
   ```
   This guarantees that even IPv6 packets or transient route races cannot egress via any non-`dnswt*` interface. Outer WatTunnel UDP/TCP carrier sockets remain unmarked and use the host's normal `main` table.
3. **Layer 4 Engine Strict Rules (`internal/engine/l4.go`):**
   When `wt_fail_open = false` (default):
   - If the tunnel slot or interface is unavailable, matching original-direction L4 packets are dropped in prerouting before DNAT.
   - Pre-existing direct DNAT conntrack flows whose `ct mark` does not match the tunnel mark are dropped on transition.
   - A per-group guard drops any original-direction packet with `ct mark & 0xffff0000 == <slot_mark>` exiting an interface other than `dnswt<id>`.
4. **Layer 7 Engine Fail-Closed Default (`internal/engine/l7.go`):**
   `groups.wt_fail_open` defaults to **`false`**. When `WTTunnelDialer` fails (interface down, handshake stale, or dial timeout), the L7 proxy terminates the connection with `fail_stage = "wt_dial_failed"` and does **not** fall back to direct WAN egress. Operators may explicitly opt in to `wt_fail_open = true` per group if they want L7 connections to fall back to direct dial (recorded as `outbound_tag = "direct_fallback"`).

---

## Managed Exit Setup, Peer Isolation & Egress Hardening

### Enrolling a Pure Managed Exit Node (Without DNS/L4/L7/Xray)

A Managed Exit server does not need to bind ports 53, 80, or 443:

1. **Create the node in the Panel:** Open **Nodes → Add node**, enable **WatTunnel Managed Exit (`wt_exit`)**, and leave **DNS**, **Layer 7**, **Layer 4**, and **Xray** disabled.
2. **Prepare host prerequisites (optional standalone step):** Run as root on the Exit server:
   ```bash
   bash install.sh --exit-node
   ```
   This checks/installs `wireguard-tools`, `iproute2`, `nftables`, and `ethtool`, verifies kernel WireGuard support, and confirms `/usr/local/bin/wattun` and `wattun-panel.service` are untouched.
3. **Enroll over mTLS:** Run the `node.sh --join <TOKEN>` command (or `docker run ... -e DNS_UI_JOIN=...` with `--network host --cap-add NET_ADMIN`) generated by the Panel's **Add node** dialog.
4. **Install WatTunnel core binary:** From the Panel's WatTunnel view, install `v5.0.2` (or upload offline) onto both the Entry and Managed Exit nodes.

### Multi-Edge Peer Isolation & Exit Firewall (`table inet dns_ui_wt_exit`)

A single Managed Exit can terminate tunnels from multiple Entry nodes while strictly isolating them from one another, from the Exit host itself, and from private/cloud-internal networks. DNS-UI installs `table inet dns_ui_wt_exit` **before** enabling `net.ipv4.ip_forward=1`:

- **Multi-Edge Peer Isolation:** `iifname "dnswt*" oifname "dnswt*" drop` blocks lateral movement between Entry nodes sharing the same Managed Exit.
- **Private & Cloud-Metadata Egress Blocking:** Drops any forwarded traffic from `dnswt*` to:
  - IPv4: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16` (cloud IMDS), `100.64.0.0/10` (CGNAT), `0.0.0.0/8`, `224.0.0.0/4`, `240.0.0.0/4`
  - IPv6: `::1`, `fc00::/7`, `fe80::/10`, `ff00::/8`
- **Unsolicited WAN → Tunnel Ingress Drop:** Accepts `ct state established,related` from WAN to `dnswt*` and explicitly drops `ct state new` (and any other non-established packets), remaining safe even when the host's default `FORWARD` policy is `accept`.
- **Exit Host `input` Lockout:** Drops all traffic arriving from `dnswt*` to the Exit host itself except `ct state established,related` and validated per-peer `/32` ICMP echo requests (health pings). Routed clients cannot reach Exit SSH, management port `2097`, or localhost services.
- **IPv6 Forwarding Safety (`v2.0.0` Dual-Stack Opt-In):** When a tunnel leaves `ipv6_enabled = false` (default), DNS-UI does not touch `net.ipv6.conf.all.forwarding`. When `ipv6_enabled = true` (ULA `/112`–`/126`, e.g., `fd14:214:<hex>::/126`), `EnsureIPv6ForwardingSafe` detects the default IPv6 uplink (`ip -6 route show default`), aborts if none is found, sets `net.ipv6.conf.<uplink>.accept_ra=2` and `net.ipv6.conf.default.accept_ra=2` **before** enabling `net.ipv6.conf.all.forwarding=1`, and installs parallel `ip -6 rule`/`route` (`unreachable default metric 4294967295`), `table ip6 dns_ui_wt_edge6` fail-closed kill-switch rules, and `table ip6 dns_ui_wt_exit6` NAT66. *(Status: unit-tested with mocked `CmdRunner` & Linux `amd64`/`arm64` cross-compile; live dual-stack Linux kernel lab & L7/L4 engine IPv6 proxy forwarding remain `Unverified / Pending Live Dual-Stack Linux Lab`.)*
- **External Unmanaged Exits (`v2.0.0`, Migration 23):** Tunnels may set `exit_mode = "external"` with `external_endpoint` (`host:port`), optional `wat1:` URI import (`POST /api/v1/wattunnel/parse-uri`), and `external_wg_pub`. DNS-UI deploys and monitors only the Entry node, preserves the Entry WG identity across failed activation attempts, and generates a POSIX shell-quoted copyable server setup snippet (`GET /api/v1/wattunnel/tunnels/{id}/external-snippet`, with `<YOUR_WATTUNNEL_PSK>` redaction). `RemoveExitNetworking` leaves `net.ipv4.ip_forward` untouched so Docker or Layer 4 services on the same host are unaffected.

---

## Installation, Offline Upload, Upgrade, Rollback, Backup & Restore

### Host Prerequisites

- **Bare-metal / VM (`install.sh`):** Linux `amd64`/`arm64`, kernel WireGuard (`wireguard` module, built into Linux ≥ 5.6), `wireguard-tools` (`wg`), `iproute2` (`ip`), `nftables` (`nft`), and `ethtool` (recommended for disabling `gso`/`gro`/`tso` on `dnswt*`). `install.sh` checks/installs these non-fatally on Debian/Ubuntu, Alpine, and RHEL/Fedora.
- **Docker (`Dockerfile` / `compose.yaml`):** The official `ghcr.io/kiarash-re/dns-ui` image bundles `nftables`, `iproute2`, `wireguard-tools`, and `ethtool`. Run with `network_mode: host` and `cap_add: [NET_ADMIN]` (add `NET_RAW` if using raw-IP carriers such as `icmp`, `gre`, `ipip`, `ptcp`, `spray`, or raw shaped carriers).

### Online Install, Mirror/Proxy & Offline Upload

- **Online / Release Mirror / Proxy:** DNS-UI downloads `wattun-linux-<arch>` and `SHA256SUMS` from `JohnWatsoon/WatTunnel` (pinned `v5.0.2`), supporting optional HTTPS prefix mirrors or `http://`/`socks5://`/`socks5h://` proxies.
- **Offline / Air-Gapped Upload:** Pre-download the official upstream binary and upload it through the Panel UI/API (`POST /v1/wattunnel/core/upload` on nodes) along with its SHA-256 hex digest. DNS-UI rejects mismatched digests, non-ELF payloads, and unexpected `wattun -version` output.

### Atomic Upgrade & Automatic Rollback

When upgrading `<dataDir>/wattunnel/bin/wattun`:

1. Probes the staged binary (`wattun.new -version`) and verifies its SHA-256 digest.
2. Hard-links the running `wattun` inode to `wattun.old`.
3. Gracefully stops active tunnels (`SIGTERM`, 5s timeout before `SIGKILL`), atomically renames `wattun.new` → `wattun`, and restarts all previously active tunnels.
4. Waits `250ms` to catch synchronous startup/config failures (since `wattun` has no `--dry-run` flag).
5. **On success:** Atomically writes `bin/meta.json` and promotes `wattun.old` → `wattun.prev`.
6. **On failure:** Automatically restores `wattun.old` → `wattun` and resumes all previously active tunnels.

Operators can also manually trigger rollback (`RollbackBinary` / `POST /v1/wattunnel/core/rollback`), which verifies `wattun.prev` against `meta.json`'s `rollback_sha256` before activating it.

### Backup & Restore

- **Included in PostgreSQL Snapshots (`backup.json`):** `wattunnel_tunnels` (including Migration 22 `per_leg_ports` with collision validation and backward compatibility for legacy empty maps), `wattunnel_events`, node fields (`wt_entry`, `wt_exit`, `mgmt_wt`, `mgmt_wt_state`), and group fields (`wt_tunnel_id`, `wt_fail_open`) are backed up and restored atomically.
- **Local Node Key Material:** Curve25519 WireGuard private keys reside strictly on each node at `<dataDir>/wattunnel/wg/<iface>.key` (`0600`) and are never exported in API responses or panel backups. Re-provisioning a rebuilt node generates a fresh key pair and syncs the new public key to its peer automatically.

---

## Troubleshooting

| Symptom | Diagnostic Commands / Checks | Resolution |
| --- | --- | --- |
| **Preflight fails on Entry/Exit** | Check Panel WatTunnel status (`wg_preflight`) or run `which wg ip nft ethtool` and `modprobe -n wireguard` | Run `bash install.sh --exit-node` or install `wireguard-tools`, `iproute2`, `nftables`, `ethtool`; load `wireguard` kernel module; ensure `NET_ADMIN` in Docker |
| **Raw carrier (`icmp`, `gre`, `ptcp`, etc.) fails to start** | Inspect tunnel logs (`/v1/wattunnel/tunnels/<name>/logs`) for `operation not permitted` | Raw-IP carriers require `CAP_NET_RAW` (add `NET_RAW` to `cap_add` in Docker or ensure root/ambient caps on systemd) |
| **L7 connections fail with `wt_dial_failed`** | Check `wg show dnswt<id>` handshake age, `ip route show table <260+slot>`, and run Exit IP probe (`POST /v1/wattunnel/diag/exit-ip`) | Confirm WatTunnel `alive: true` in `/stats`, verify Entry/Exit clocks and WireGuard UDP port match, check outer carrier reachability; remember `wt_fail_open=false` fails closed by design |
| **Exit IP probe fails or returns Entry WAN IP** | Inspect `ip rule list` (look for `pref 1101..1115`), `nft list table inet dns_ui_wt_edge`, and `nft list table inet dns_ui_wt_exit` | Re-apply tunnel from Panel to reconcile policy rules, `unreachable` fallback, and isolated nftables tables |
| **Low throughput / stalled TLS uploads** | Check `ip -d link show dev dnswt<id>` (MTU) and `ethtool -k dnswt<id> \| grep -E 'generic-segmentation\|generic-receive\|tcp-segmentation'` | Verify `gso`/`gro`/`tso` are `off` on `dnswt*` (install `ethtool` if missing), confirm `mss` chain exists in `dns_ui_wt_edge` and `dns_ui_wt_exit`, or lower WG MTU within `1280–1360` |
| **Foreign `wattun-panel.service` running on host** | `systemctl status wattun-panel` | Stop/disable standalone WatTunnel services if they bind conflicting transport ports; DNS-UI uses only `<dataDir>/wattunnel/bin/wattun` |
| **Management cutover fails at Stage 4 (Verify)** | Review per-stage report returned by apply (`GET /v1/hello` vs 4 KB `/v1/diag/echo`) | Existing Direct/Xray path stays active automatically; fix carrier firewall/MTU and retry |

---

## Phase 1 (`v1.12.0`) Enhancements

- **Per-Leg Port Allocation (Migration 22):** `wattunnel_tunnels.per_leg_ports JSONB` allocates distinct listening ports for multi-TCP bonded carriers (`fortress`, `tcp+tls`, `tls+wss`, `tls+wss+udp`) and reserves explicit reverse-UDP listeners on shared Exits, preserving allocations across management recovery, restart, rollback, and v2 backups (`Tested`).
- **Live 5-Minute History & Per-Leg Controls:** Node mTLS (`GET /v1/wattunnel/tunnels/{name}/history`, `POST /v1/wattunnel/tunnels/{name}/carrier-toggle`), Panel REST (`GET /api/v1/wattunnel/tunnels/{id}/history`, `POST /api/v1/wattunnel/tunnels/{id}/carrier-toggle`), and superadmin MCP tools (`get_wattunnel_history`, `toggle_wattunnel_carrier`) power timestamped sparklines and per-leg Mute/Unmute/Toggle controls on `/wattunnel` (`Tested`).
- **Accurate Management Diagnostics Mode & Transport Benchmark:** `ClientOptions.ModeLabel` reports `"wattunnel"` / `"gre4"` / `"gre6"` in diagnostics traces instead of `"direct"`, and `POST /api/v1/wattunnel/benchmark` (`benchmark_wattunnel` MCP tool + Diagnostics tab UI) compares real Direct/Xray latency against WatTunnel WG egress latency/exit IP and labeled engine stream throughput without fabricating unavailable paths (`Tested`; live Linux field benchmark `Unverified`).

---

## Explicitly Deferred Features

The following upstream or alternative capabilities are intentionally **out of scope / deferred** in this release:

1. **Native TUN Mode:** Deferred. DNS-UI uses kernel WireGuard over WatTunnel UDP for kernel-space IP routing, standard `wg` diagnostics, and zero extra userspace TUN overhead.
2. **Native Stream / Direct L7-over-WatTunnel SOCKS Bypass:** Deferred. Both L7 (`SO_MARK`) and L4 (`nftables` marks) share the unified WireGuard-over-WatTunnel routing table and kill-switch model.
3. **External Unmanaged Exit (SSH-Only / Non-Agent Exits):** Deferred. Exits must be enrolled as lightweight DNS-UI Managed Exit nodes over mTLS to guarantee automated key management, firewall enforcement, health probes, and atomic upgrades.
4. **Scepter / Latch / Upstream `auto-test` Replacement:** Explicitly disabled (`pairing: false`, `latch-port: 0`, embedded panel never started). DNS-UI's own mTLS control plane manages Entry and Exit hosts directly without delegating control-plane RPCs to Scepter.
