# DNS-UI Master Roadmap & Phased Execution Plan (`v1.12` → `v2.0`)

> **Baseline:** `v1.11.2` (`ccc8729`, 2026-12-31) — Full WatTunnel Integration, Managed Exit, Mixed-L7 WatTunnel Support, GitHub Actions Auto-Release CI, and WatTunnel-Inspired Obsidian/Editorial UI Redesign.
> **Live Fleet Verified:** `dns-panel` + 5 Linux nodes (`dns-miz-01`, `dns-pars-01`, `edge-pars-01`, `gcore-tr-01`, `de-02`), with live Use Case A (`mgmt-5`, `mgmt-6`) and Use Case B (`pars-to-gcore-tr`, verified Exit IP `95.85.76.14`, L4 + L7 SNI active).

---

## Executive Phase Overview

| Phase | Target Release | Focus | Primary Value | Status |
| --- | --- | --- | --- | --- |
| **Phase 1** | `v1.12.0` | WatTunnel Bonding, Live History, Diagnostics & Benchmark | Full multi-leg bonding (`fortress`/`tcp+tls`), live `/carrier/toggle`, 5-min `/stats/history` sparklines, `Diagnostics.mode = "wattunnel"`, Direct vs Xray vs WatTunnel benchmark | Implemented (`Tested`; Live Linux Pending) |
| **Phase 2** | `v1.13.0` | 3-Way Analytics (`Direct`/`Xray`/`WatTunnel`), Alerts & Test Hygiene | Accurate WatTunnel traffic & cost attribution, Prometheus metrics, Telegram disconnect/handshake alerts, fix `TestMCPNodeDNSTransport`, Monitoring Hardening (9090/3000) | Implemented (`Tested`; Live Linux Pending) |
| **Phase 3** | `v1.14.0` | Smart DNS Intelligence & Anti-Abuse Rollout | Automatic L7 Blackhole (non-80/443) detection + 1-click Exclude/L4 move, PacketWay A1/A2 public rate-limit & abuse protection, B1/B2 service-aware edge & sticky exit country | Implemented (`Tested`; Live Field Test Pending) |
| **Phase 4** | `v1.15.0` | Client Self-Service Portal (`/connect`), Public Status & Commercial API | Live "Am I Connected?" DNS check in `/connect`, 1-click setup guides (PS5/Xbox/Win/Mac/iOS/Android), usage/expiry view, user domain-issue reporting, `/public` status page, Telegram shop bot webhooks | Implemented (`Tested`; Live Field Test Pending) |
| **Phase 5** | `v1.16.0` | Zero-SSH Fleet Operations & Disaster Recovery | Scheduled encrypted (`DNSUIENC1`) off-site backups to S3/Telegram, health-gated rolling node updates with automatic `.prev` rollback, `release.yml` → `docker.yml` auto-chain | Implemented (`Tested`; Live Field Test Pending) |
| **Phase 6** | `v1.17.0` | Codebase Maintainability (M8), Scale & DoQ | Modularize oversized files (`mcp.go`, `api_xray.go`, `wattunnel.ts`, `nodes.ts`), PG/TimescaleDB 10k-client query-plan audit + bounded sync fanout, DNS-over-QUIC (DoQ RFC 9250) + HTTP/3 DoH | Implemented (`Tested`; Live Field Test Pending) |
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
- [x] **3.1 Automatic L7 Blackhole Detection (`internal/panel/monitor_evidence.go`, `web/src/probes.ts`):** Enriched `DiagCatL7NoConn` + `TCPUnreachable` findings with `FoldWildcardDomain` wildcard hints, runtime-eligible `fallthrough_groups` M5 safety warnings, group-wide active-stream non-false-positive protection, and explicit `recommended_actions` (`exclude_l7`, `move_l4`, `dismiss`) routed through M5 policy preview (`Tested`).
- [x] **3.2 Dual-Vantage Domain Reachability Badges (`internal/probe/dual_vantage.go`, `internal/panel/api_probes.go`, `internal/panel/api_analytics.go`, `web/src/pages/analytics.ts`):** Added deterministic Iran-Direct vs Foreign-Edge classification (`open` / `sanctioned` / `filtered` / `non_http` [TCP 443/80 unreachable, protocol unconfirmed] / `unknown`), bounded 500-entry/6h cache with single-flight coalescing & bounded backlog, stale-cache overwrite on `unknown`, Top Domains & paginated `/api/v1/analytics/domains` badge attachment, manual Re-check button, and download-evidence-gated CDN bypass highlight (`Tested`; live Iran/Foreign production probes `Unverified / Pending Live Field Test`).
- [x] **3.3 PacketWay A1/A2 Public Protection (`internal/dnssrv/admission.go`, `internal/dnssrv/containment.go`, `internal/abuse/`, `internal/panel/packetway.go`):** Audited and hardened existing A1/A2 foundations (fixed shared-budget saturation attribution, fractional refill, missed windows, interrupted evidence, learned-client attribution, mapped exclusions, duplicate throttle resets, unaligned panel evidence) with full fake-clock & synthetic replay coverage (`Tested`).
- [x] **3.4 PacketWay B1/B2 Production Rollout (`internal/panel/packetway_routing*.go`, `internal/packetway/leases.go`, `internal/dnssrv/policy.go`, `internal/dnssrv/packetway.go`, `internal/dnssrv/server.go`, `web/src/packetway-monitoring.ts`):** Audited and hardened B1/B2 (resolved strict B2 cold-start SERVFAIL deadlock, direct authenticated client ID propagation across NAT/roaming, per-edge Xray/WatTunnel revision accuracy, stale-decision renewal guard, per-country cooldown, amortized `LeaseBook` pruning, B2 UI affinity & strict controls) with full dual-resolver sticky-country & cache-isolation synthetic replay tests (`Tested`; live production rollout `Unverified / Pending Live Field Test`).

**Acceptance Gate:** Full `go test -race ./...` (`PASS`), PostgreSQL 16-backed `-race` A1/A2 & B1/B2 replay tests (`PASS`), `119/119` web tests (`PASS`), Linux `amd64`/`arm64` cross-compile (`PASS`), independent security & regression review (`Tested`, Critical C1 + Important/Minor findings resolved); live production field test (`Unverified / Pending Live Production Field Test`).

---

### Phase 4 (`v1.15.0`) — Self-Service Portal (`/connect`), Public Status & Commercial API
- [x] **4.1 Live "Am I Connected?" Diagnostic in `/connect` (`internal/panel/portal.go`, `web/src/pages/portal.ts`):** Added `POST /connect/api/check` with per-client rate limiting, public-only resolver/edge labels, structured troubleshooting hints, and bounded pre-auth failure tracking (`web.go`) (`Tested`).
- [x] **4.2 1-Click Device Setup Guides & Hardened `.mobileconfig` (`web/pages/portal.html`, `web/src/pages/portal.ts`, `internal/panel/portal.go`):** Visual EN/FA RTL setup tabs for Windows, macOS, Android (Private DNS), iOS (authenticated POST `.mobileconfig` Blob download with XML escaping & zero key-in-URL exposure), PS5, Xbox, MikroTik, and OpenWrt (`Tested`).
- [x] **4.3 Client Self-Service & Issue Reporting (`internal/panel/portal.go`, `web/src/pages/portal.ts`):** Added real `plan_name` and UTC `remaining_days` summary, 1-click Auto-Learn IP, and `POST /connect/api/report` feeding into the private B5 investigation queue with case-insensitive credential filtering, rate limiting, and opaque receipt IDs (`Tested`).
- [x] **4.4 Public Service Status (`/public`) & Commercial Telegram Shop API/Webhooks (`internal/panel/packetway_public.go`, `internal/panel/packetway_public.html`, `internal/panel/api_commercial.go`, `internal/panel/api_clients.go`, `internal/webhook/webhook.go`):** Hardened B4 independent-network aggregation, 404 snapshot revocation clearing, and WatTunnel obsidian `/public` UI; added tenant-isolated Commercial Bot API (`/api/v1/commercial/clients/{provision,renew,ip,usage}`) with SHA-256 request-fingerprinted per-tenant idempotency, automatic `AuthKey` rotation on client ownership transfer, mandatory HMAC-SHA256 signing for `commercial.*` webhooks, `VerifyTimestamped` anti-replay helper, and SSRF-safe delivery (`Tested`; live production rollout `Unverified / Pending Live Field Test`).

**Acceptance Gate:** Full `go test -race ./...` (`PASS`), PostgreSQL 16-backed `-race` commercial/portal/public/webhook tests (`PASS`), `139/139` web tests (`PASS`), Linux `amd64`/`arm64` cross-compile (`PASS`), independent security & reseller-isolation review (`Tested`, Critical C1 + Important/Minor findings resolved); live production mobile/desktop RTL & Telegram bot field test (`Unverified / Pending Live Production Field Test`).

---

### Phase 5 (`v1.16.0`) — Zero-SSH Fleet Operations & Disaster Recovery
- [x] **5.1 Scheduled Encrypted Off-Site Backups (`internal/config/backup_schedule.go`, `internal/panel/backup_schedule.go`, `internal/panel/backup.go`, `web/src/pages/settings.ts`):** Configurable daily/weekly `DNSUIENC1` encrypted backups (mandatory passphrase, plaintext export strips backup credentials) uploaded to S3-compatible storage (stdlib AWS SigV4, HTTPS-only in production, safe timestamped-basename retention pruning protecting the uploaded key) and/or Telegram (`sendDocument` with 49 MiB guard + failure alerts), serialized config/status writes, plus **Test Destination** and **Run Backup Now** UI/API (`Tested`; live S3/Telegram delivery `Unverified / Pending Live Field Test`).
- [x] **5.2 Health-Gated Rolling Node Updates (`internal/node/selfupdate_rollback.go`, `internal/node/node.go`, `internal/panel/nodeupdate.go`, `web/src/pages/nodes.ts`):** Unique-temp staged binary verification, atomic `dns-ui.prev` preservation, 60s startup health-gate watchdog restoring `.prev` cleanly even after repeated startup crashes (`Attempts >= 2`), sequential fleet updater with 15s rollback reconciliation, immediate fleet halt + Telegram alert on failure/rollback, and live Rolling Update UI (`Tested`; live systemd/Linux rollout `Unverified / Pending Live Field Test`).
- [x] **5.3 Automated CI Release → Docker Chain (`.github/workflows/docker.yml`, `.github/workflows/release.yml`):** Added `workflow_call:` to `docker.yml` and dependent `docker` job in `release.yml` with least-privilege permissions (`contents: read`, `packages: write`, no `secrets: inherit`), consistent `--prerelease` handling, and stable-only `:latest` tagging (`Tested` via YAML/Bash/contract checks; live GitHub Actions run `Unverified / Pending Tag Push`).

**Acceptance Gate:** Full `go test -race ./...` (`PASS`), PostgreSQL 16-backed `-race` backup round-trip restore & rolling update tests (`PASS`), `156/156` web tests (`PASS`), YAML/Bash validation (`PASS`), Linux `amd64`/`arm64` cross-compile (`PASS`), independent security & rollback-safety review (`Tested`, all 3 Criticals + Important/Minor findings resolved); live production rollout (`Unverified / Pending Live Production Field Test`).

---

### Phase 6 (`v1.17.0`) — Codebase Maintainability (M8), Scale & Next-Gen DNS Protocols
- [x] **6.1 Modularize Oversized Monolith Files:** Pure structural refactor with zero behavior/API/DOM regressions (`Tested`):
  - `internal/panel/mcp.go` (1,746 → 231 LOC) split into `mcp.go`, `mcp_groups.go`, `mcp_nodes.go`, `mcp_clients.go`, `mcp_diagnostics.go`.
  - `internal/panel/api_xray.go` (1,719 → 388 LOC) split into `api_xray.go`, `api_xray_outbounds.go`, `api_xray_subs.go`, `api_xray_runtime.go`.
  - `web/src/pages/wattunnel.ts` (3,461 → 20 LOC) split into 18 focused modules under `web/src/wattunnel/`.
  - `web/src/pages/nodes.ts` (2,285 → 20 LOC) split into 11 focused modules under `web/src/nodes/`.
- [x] **6.2 PostgreSQL / TimescaleDB 10k-Client Scale Audit & Bounded Sync Fanout (M8):** Captured reproducible `EXPLAIN (ANALYZE, BUFFERS, WAL)` plans on PostgreSQL 16 (`internal/store/m8_scale_benchmark_test.go`, documented in [docs/m8-scale-audit.md](m8-scale-audit.md)); confirmed keeping migration 22 (candidate DNS index saved 1.033 ms / 6.8% on periodic L7 evidence but added +6.37 MB / +8.9% WAL per 100k inserts). Bounded Panel→Node config sync fanout to an 8-worker pool with per-node deadlines, slow-node isolation, and clean shutdown/coalescing (`internal/panel/nodes.go`, `internal/panel/client_sync.go`, `internal/panel/sync_fanout_test.go`) (`Tested`; TimescaleDB chunk pruning/compression & live 10k-client production ingest `Unverified / Pending Live Field Test`).
- [x] **6.3 DNS-over-QUIC (DoQ, RFC 9250) & HTTP/3 DoH:** Added `quic-go v0.67.0` UDP/QUIC DoQ (`internal/dnssrv/doq.go`, ALPN `"doq"`, 2-byte length-prefixed dynamic framing, RFC 9250 validation, TLS hot-reload, A1 rate limiting, bounded global/per-IP QUIC connection caps + dedicated `doqInflight` sub-cap) and HTTP/3 DoH (`internal/node/node.go`, `Alt-Svc`, `ResponseController` read/write deadlines, shared `s.inflight` guard, UDP preflight checks, rollback-safe reload), plus EN/FA RTL Settings UI (`web/pages/settings.html`, `web/src/pages/settings.ts`) (`Tested`; live Iranian mobile-network QUIC/HTTP3 field test `Unverified / Pending Live Production Field Test`).

**Acceptance Gate:** Full `go vet ./...` (`PASS`), `go test -race -count=1 ./...` (`PASS`), PostgreSQL 16-backed `TestM8ScaleQueryPlans` (`PASS` in [docs/m8-scale-audit.md](m8-scale-audit.md)), `167/167` web tests (`PASS`), Linux `amd64`/`arm64` cross-compile (`PASS`), independent security, concurrency & regression review (`Tested`, both Criticals + Important + Minors resolved); live TimescaleDB & Iranian mobile-network QUIC/HTTP3 field test (`Unverified / Pending Live Production Field Test`).

---

### Phase 7 (`v2.0.0`) — Strategic Next-Gen Architecture
- [ ] **7.1 External Unmanaged WatTunnel Exits:** Support third-party standalone WatTunnel servers without requiring full DNS-UI node enrollment.
- [ ] **7.2 Dual-Stack IPv6 WireGuard-over-WatTunnel:** Full `ip6` policy routing, `accept_ra=2` guard, and `ip6` nftables NAT/isolation verified in a live dual-stack Linux lab.
- [ ] **7.3 Multi-Panel Federation & Billing API:** Control multiple sharded DNS-UI panels (`100k+` clients) from one unified reseller/commercial API.
