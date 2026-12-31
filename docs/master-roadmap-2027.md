# DNS-UI Master Roadmap & Phased Execution Plan (`v1.12` → `v2.0`)

> **Baseline:** `v1.11.2` (`ccc8729`, 2026-12-31) — Full WatTunnel Integration, Managed Exit, Mixed-L7 WatTunnel Support, GitHub Actions Auto-Release CI, and WatTunnel-Inspired Obsidian/Editorial UI Redesign.
> **Live Fleet Verified:** `dns-panel` + 5 Linux nodes (`dns-miz-01`, `dns-pars-01`, `edge-pars-01`, `gcore-tr-01`, `de-02`), with live Use Case A (`mgmt-5`, `mgmt-6`) and Use Case B (`pars-to-gcore-tr`, verified Exit IP `95.85.76.14`, L4 + L7 SNI active).

---

## Executive Phase Overview

| Phase | Target Release | Focus | Primary Value | Status |
| --- | --- | --- | --- | --- |
| **Phase 1** | `v1.12.0` | WatTunnel Bonding, Live History, Diagnostics & Benchmark | Full multi-leg bonding (`fortress`/`tcp+tls`), live `/carrier/toggle`, 5-min `/stats/history` sparklines, `Diagnostics.mode = "wattunnel"`, Direct vs Xray vs WatTunnel benchmark | Implemented (`Tested`; Live Linux Pending) |
| **Phase 2** | `v1.13.0` | 3-Way Analytics (`Direct`/`Xray`/`WatTunnel`), Alerts & Test Hygiene | Accurate WatTunnel traffic & cost attribution, Prometheus metrics, Telegram disconnect/handshake alerts, fix `TestMCPNodeDNSTransport`, Monitoring Hardening (9090/3000) | Implemented (`Tested`; Live Linux Pending) |
| **Phase 3** | `v1.14.0` | Smart DNS Intelligence & Anti-Abuse Rollout | Automatic L7 Blackhole (non-80/443) detection + 1-click Exclude/L4 move, PacketWay A1/A2 public rate-limit & abuse protection, B1/B2 service-aware edge & sticky exit country | Planned |
| **Phase 4** | `v1.15.0` | Client Self-Service Portal (`/connect`), Public Status & Commercial API | Live "Am I Connected?" DNS check in `/connect`, 1-click setup guides (PS5/Xbox/Win/Mac/iOS/Android), usage/expiry view, user domain-issue reporting, `/public` status page, Telegram shop bot webhooks | Planned |
| **Phase 5** | `v1.16.0` | Zero-SSH Fleet Operations & Disaster Recovery | Scheduled encrypted (`DNSUIENC1`) off-site backups to S3/Telegram, health-gated rolling node updates with automatic `.prev` rollback, `release.yml` → `docker.yml` auto-chain | Planned |
| **Phase 6** | `v1.17.0` | Codebase Maintainability (M8), Scale & DoQ | Modularize oversized files (`mcp.go`, `api_xray.go`, `wattunnel.ts`, `nodes.ts`), PG/TimescaleDB 10k-client query-plan optimization, DNS-over-QUIC (DoQ) + HTTP/3 DoH | Planned |
| **Phase 7** | `v2.0.0` | Strategic Next-Gen Architecture | External Unmanaged WatTunnel Exits, dual-stack IPv6 WireGuard-over-WatTunnel (Linux-verified), multi-panel commercial federation (`100k+` clients) | Planned |

---

## Detailed Phase Breakdown

### Phase 1 (`v1.12.0`) — WatTunnel Production Hardening, Bonding & Benchmarking
- [x] **1.1 Per-Leg Port Allocation (Migration 22):** Add `per_leg_ports JSONB` on `wattunnel_tunnels`; allocate distinct listening ports for multi-TCP bonded carriers (`fortress`, `tcp+tls`, `tls+wss`) and reverse UDP listeners with full `backup.go` v2 coverage and collision/rollback guards (`Tested`).
- [x] **1.2 Live 5-Minute History & Per-Leg Controls:** Proxy WatTunnel loopback `/stats/history` (60×5s ring buffer) and `/carrier/toggle` through Node mTLS → Panel REST/MCP → `/wattunnel` UI (honest timestamped sparklines on load + 1-click leg Mute/Unmute/Toggle controls) (`Tested`).
- [x] **1.3 Accurate Management Diagnostics Label:** Add `ClientOptions.ModeLabel` so node diagnostics report `"wattunnel"` / `"gre4"` / `"gre6"` instead of `"direct"` (`Tested`).
- [x] **1.4 Built-in Transport Benchmark:** Add `POST /api/v1/wattunnel/benchmark` comparing real Direct vs Xray (latency) vs WatTunnel (WG egress latency/exit IP + labeled engine stream throughput) from the same Edge node without fabricating unavailable metrics (`Tested`; live Linux field benchmark `Unverified`).

**Acceptance Gate:** `go test -race` across core packages (`Tested`), `76/76` web tests (`Tested`), Linux `amd64`/`arm64` cross-compile (`Tested`), independent security & regression review (`Tested`, all Critical/Important/Minor findings resolved); live bonded tunnel & benchmark field test on `edge-pars-01` ↔ `gcore-tr-01` (`Unverified / Pending Live Linux`).

---

### Phase 2 (`v1.13.0`) — 3-Way Analytics, Observability & Monitoring Hardening
- [x] **2.1 3-Way Transport Attribution:** Classify `outbound_tag` prefix `"wt:"` as `wattunnel` separately from `direct` and `xray` in `internal/logs/analytics.go`, `internal/store/analytics.go`, `internal/store/analytics_qoe.go`, `internal/panel/download_evidence.go`, and `web/src/pages/analytics.ts` (including 1x Iran/tunnel vs 0x foreign cost calculation, Transport/Outbound-Tag timeline toggle, and honest legacy/partial unknown handling) (`Tested`). *(Note: `roll_domain_traffic` / `node_traffic_totals` PK migration for per-domain WatTunnel attribution remains scoped to Phase 6 M8 PG audit.)*
- [x] **2.2 Prometheus Metrics & Telegram Alerts:** Export `dnsui_wattunnel_up`, `dnsui_wattunnel_rtt_ms`, `dnsui_wattunnel_loss_pct`, `dnsui_wattunnel_wg_handshake_age_sec` on `/metrics` (omitting unmeasured/unknown values); add cooldown-guarded (15m) Telegram alerts for tunnel disconnect / stale WireGuard handshake (>180s) + recovery with independent alert context (`Tested`; live Telegram delivery `Unverified / Pending Live Linux`).
- [x] **2.3 Test & Repo Hygiene:** Fixed pre-existing `TestMCPNodeDNSTransport` (`internal/panel/api_node_dns_test.go`), reconciled & committed pending `internal/panel/update.go` (+ `update_test.go`) and `internal/store/automation.go` (+ `automation_test.go`) changes (`Tested`).
- [x] **2.4 Monitoring Hardening Checklist:** Added WatTunnel observability panels to `deploy/grafana/dns-ui-dashboard.json`, Grafana→Telegram alert rules in `deploy/grafana/telegram-alerts.yml`, and idempotent localhost-binding script `deploy/harden-monitoring.sh` (`127.0.0.1:9090` / `127.0.0.1:3000`) (`Tested` via dry-run/fixtures; live server rollout `Unverified / Pending Live Linux`).

**Acceptance Gate:** Full `go test -race ./...` (`PASS`), PostgreSQL 16-backed `-race` analytics/panel/MCP tests (`PASS`; unrelated pre-existing `TestEdgeQualityAutoAndObserve` reproduced on baseline `e695b0e`), `99/99` web tests (`PASS`), Linux `amd64`/`arm64` cross-compile (`PASS`); live `/metrics`, Telegram delivery, and Grafana hardening on production servers (`Unverified / Pending Live Linux`).

---

### Phase 3 (`v1.14.0`) — Smart DNS Intelligence & Public-Mode Anti-Abuse
- [ ] **3.1 Automatic L7 Blackhole Detection (`internal/panel/monitor_analysis.go`):** Correlate `dns_logs` (repeated L7 replies) with zero `conn_logs` + bounded TCP 443/80 confirmation probe to flag non-HTTP game endpoints (e.g., EA Blaze, Riot Chat, Blizzard) with 1-click **Exclude from L7** or **Move to L4**.
- [ ] **3.2 Dual-Vantage Domain Reachability Badges:** Periodic Iran-Direct vs Foreign-Edge reachability classification (`Open` / `Sanctioned` / `Filtered` / `Non-HTTP`) surfaced alongside Top Domains bandwidth to highlight high-GB `Open` CDNs safe to bypass.
- [ ] **3.3 PacketWay A1/A2 Public Protection:** Enable per-IP DNS query rate limiting (A1: observe → enforce, shared-NAT safe) and temporary abuse containment (A2) for Public mode resolvers.
- [ ] **3.4 PacketWay B1/B2 Production Rollout:** Activate service-aware edge ranking (B1) and sticky exit-country leases (B2) so gaming/banking sessions never hop exit countries mid-session.

**Acceptance Gate:** Synthetic replay tests for L7 blackholes, shared-NAT A1/A2 burst protection, and B2 sticky country stability across resolver switches.

---

### Phase 4 (`v1.15.0`) — Self-Service Portal (`/connect`), Public Status & Commercial API
- [ ] **4.1 Live "Am I Connected?" Diagnostic in `/connect`:** Real-time check showing whether the user's device is actively using DNS-UI, which DNS resolver and Edge are serving them, and instant troubleshooting hints.
- [ ] **4.2 1-Click Device Setup Guides:** Clean, visual EN/FA RTL setup cards for Windows, macOS, Android (Private DNS), iOS (`.mobileconfig`), PS5, Xbox, and MikroTik/OpenWrt.
- [ ] **4.3 Client Self-Service & Issue Reporting:** Show active plan, remaining quota/days, auto-learn IP button, and a "Report Broken Site/Game" form feeding directly into the Panel's domain investigation queue.
- [ ] **4.4 Public Service Status (`/public`) & Telegram Shop Webhooks:** Anonymized real-time status page for supported services (Xbox, PS, Steam, AI, ...) + clean webhook/API contract for automated Telegram sales bots (instant provision, renew, IP bind, usage query).

**Acceptance Gate:** Mobile + desktop EN/FA RTL verification of `/connect` and `/public`, reseller isolation tests, and signed webhook delivery tests.

---

### Phase 5 (`v1.16.0`) — Zero-SSH Fleet Operations & Disaster Recovery
- [ ] **5.1 Scheduled Encrypted Off-Site Backups:** Configurable daily/weekly `DNSUIENC1` encrypted backups uploaded automatically to S3-compatible storage (R2/MinIO/Backblaze) or Telegram channel with retention pruning and restore-verification test.
- [ ] **5.2 Health-Gated Rolling Node Updates:** Preserve `dns-ui.prev` on nodes during self-update; if the updated binary fails health/mTLS check within 60s, automatically roll back to `.prev` and alert via Telegram.
- [ ] **5.3 Automated CI Release → Docker Chain:** Add `workflow_call` to `.github/workflows/docker.yml` and invoke it directly from `.github/workflows/release.yml` so every `v*` tag push publishes both Linux binaries (`sha256sums.txt`) and multi-arch `ghcr.io` Docker images in one automated pipeline.

**Acceptance Gate:** Simulated failed node update triggers automatic rollback; scheduled encrypted backup restores cleanly into an isolated PostgreSQL instance.

---

### Phase 6 (`v1.17.0`) — Codebase Maintainability (M8), Scale & Next-Gen DNS Protocols
- [ ] **6.1 Modularize Oversized Monolith Files:**
  - Split `internal/panel/mcp.go` (1,746 LOC) into `mcp.go`, `mcp_groups.go`, `mcp_nodes.go`, `mcp_clients.go`, `mcp_diagnostics.go`.
  - Split `internal/panel/api_xray.go` (1,719 LOC) into focused core/outbounds/subs/runtime handlers.
  - Split `web/src/pages/wattunnel.ts` (2,689 LOC) and `web/src/pages/nodes.ts` (2,166 LOC) into clean sub-modules.
- [ ] **6.2 PostgreSQL / TimescaleDB 10k-Client Scale Audit (M8):** Capture `EXPLAIN ANALYZE` plans on `dns_logs` / `conn_logs` under representative load, bound sync fanout for slow/offline nodes, verify memory ceilings.
- [ ] **6.3 DNS-over-QUIC (DoQ, RFC 9250) & HTTP/3 DoH:** Add UDP/QUIC encrypted DNS listeners for lower latency and higher resilience on Iranian mobile networks.

**Acceptance Gate:** Zero behavior regressions across full Go + Web suites; documented before/after query-plan and memory benchmarks.

---

### Phase 7 (`v2.0.0`) — Strategic Next-Gen Architecture
- [ ] **7.1 External Unmanaged WatTunnel Exits:** Support third-party standalone WatTunnel servers without requiring full DNS-UI node enrollment.
- [ ] **7.2 Dual-Stack IPv6 WireGuard-over-WatTunnel:** Full `ip6` policy routing, `accept_ra=2` guard, and `ip6` nftables NAT/isolation verified in a live dual-stack Linux lab.
- [ ] **7.3 Multi-Panel Federation & Billing API:** Control multiple sharded DNS-UI panels (`100k+` clients) from one unified reseller/commercial API.
