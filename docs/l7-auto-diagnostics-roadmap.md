# Next Version Roadmap: L7 Blackhole Detection & Game/App Troubleshooter

Notes from debugging **Battlefield 6 (EA)** where `geosite:ea` routed non-HTTP/HTTPS endpoints (`*.blaze.ea.com`, `qoscoordinator.gameservices.ea.com`) to an L7 SNI proxy (ports `80/443` only), causing silent network timeouts until manually excluded.

## 1. Automatic "L7 Blackhole / Non-80/443" Detection (`internal/panel/monitor_analysis.go`)

Extend the existing monitoring analysis loop (alongside `drift`, `cdnLeaks`, and `errorAnomalies`) with a new check:

- **Signal (SQL correlation between `dns_logs` and `conn_logs`):**
  - Find domains that resolved to **L7 (`layer = 1`)** repeatedly (e.g., `>= 2` queries in the last 30–60 min) with **zero** matching connections in `conn_logs` (and not currently in an active L7 connection table).
  - Exclude already-bypassed domains (`global_bypass_domains` + group `exclude_domains`).
- **Active Confirmation Probe (TCP 443 / 80 check):**
  - Run a lightweight, bounded TCP connect probe (2–3s timeout) against port `443` and `80` of the candidate domain from the panel/node (with per-domain caching so each domain is probed at most once per few hours).
  - If **neither TCP 443 nor TCP 80** accepts a connection (timeout / connection refused), classify the domain with high confidence as **Non-HTTP/HTTPS (L7 Blackhole)**.
  - Optional pattern folding: collapse rotating numeric/IP-like subdomains (e.g., `ext-3-40-128-89.blaze.ea.com`, `ext-18-97-197-28.blaze.ea.com`) into a suggested wildcard rule (`*.blaze.ea.com`).
- **Actionable UI & Optional Auto-Exclude:**
  - Surface findings in the Monitoring / DNS UI with one-click actions:
    - **Exclude from Group (DIRECT)**
    - **Create/Move to L4 Group**
    - **Dismiss / Ignore**
  - Optional per-group toggle: `auto_exclude_non_http` (auto-adds confirmed non-80/443 domains to temporary or persistent group excludes with Telegram/audit notification).

## 2. Live "Game / Client Debug Session" (UI + MCP Tool)

Make onboarding or troubleshooting any new game/app a 60-second workflow instead of manual log correlation:

- **UI (Logs / DNS page modal or tab):**
  - Select a client IP (or auto-fill current admin IP) and click **Start Capture**.
  - Launch the game/app; live table correlates DNS answers with L7/L4 connection outcomes in real time:
    - **L7 OK**: Resolved to L7 + TCP 80/443 connection succeeded (`up/down > 0`).
    - **L7 Active**: Resolved to L7 + long-lived TLS/gRPC/WebSocket connection currently open (avoids false positives on endpoints like `gateway.grpc.ea.com` or `rtm.tnt-ea.com`).
    - **L7 No-Conn / Suspected Non-443**: Resolved to L7 + zero 80/443 connections + optional inline "Probe 443/80" button + one-click **Exclude from L7** or **Add to L4**.
    - **DIRECT**: Resolved directly + one-click **Add to Group** if geo-blocked.
- **MCP Tool (`diagnose_client_domains`):**
  - Accepts `client` IP + `minutes` window (default `10`) and returns the categorized breakdown above (`l7_ok`, `l7_no_conn`, `direct`, plus group attribution and query counts) in a single call.

## 3. Expand Built-in Bypass / Exclude Presets

- Keep `CDN_PRESETS` ([dns.ts](../web/src/pages/dns.ts)) and `BYPASS_PRESETS` ([settings.ts](../web/src/pages/settings.ts)) updated with known non-HTTP/HTTPS game backend domains (e.g., EA `*.blaze.ea.com` and `qoscoordinator.gameservices.ea.com`, Riot chat, Battle.net logon, Demonware STUN/LSG).
- Consider separating **Download CDNs** from **Non-HTTP Game Protocols** in preset labels/hints so admins understand why each domain is excluded from L7.

## 4. Per-Domain Bandwidth Accounting & CDN Download Classification

`dns-ui` already aggregates domain traffic in `roll_domain_traffic` and shows a Top Domains table in Analytics ([api_analytics.go](../internal/panel/api_analytics.go), [analytics.ts](../web/src/pages/analytics.ts)) plus hourly CDN leak alerts in [monitor_analysis.go](../internal/panel/monitor_analysis.go). To make bandwidth auditing actionable across all groups:

- **Per-Domain Traffic View (Searchable & Per-Group):**
  - Show consumed traffic (`down`, `up`, `total`, connection count, and `avg_bytes_per_conn`) for every active domain — filterable by **DNS Group**, **Node**, and **Time Range** (`24h`, `7d`, `30d`, `all`), plus inline visibility inside the DNS Groups view.
- **Automatic Download-CDN Heuristics:**
  - Flag high-volume domains likely to be download CDNs using traffic shape + naming signals:
    - High total download volume + high download-to-upload ratio (e.g., `down / up > 50`).
    - High average bytes per connection (bulk downloads vs. small API calls).
    - Common CDN/download hostname hints (`cdn`, `dl.`, `download`, `assets`, `akamai`, `fastly`, `steamcontent`, `patch`).
  - Provide one-click **Bypass Globally** or **Exclude from Group** directly next to each domain row.

## 5. Periodic Dual-Vantage Reachability Check (Open vs. Sanctioned vs. Filtered)

Currently [monitor.go](../internal/panel/monitor.go) and [service.go](../internal/probe/service.go) only probe one representative URL per group from foreign target nodes to detect target IP bans. Extend probing to run **periodic dual-vantage checks** (e.g., every 6–24 hours on Top-N traffic domains and/or manually triggered per domain) comparing an **Iran node (direct, bypassing Xray)** against a **Foreign edge node**:

| Classification | Iran Direct Probe | Foreign Edge Probe | Recommended Action |
| :--- | :--- | :--- | :--- |
| **Open (باز)** | `2xx/3xx` (matches foreign reachability) | `2xx/3xx` | Safe to **Bypass / Direct** — especially high-volume CDN domains to save proxy bandwidth |
| **Sanctioned (تحریم)** | TLS succeeds, HTTP `403` / `451` / geo-block / CF challenge | `2xx/3xx` | Keep proxied (L7/Xray) |
| **Filtered (فیلتر)** | Poisoned DNS (`10.10.34.x`), TCP timeout/RST, or TLS/SNI reset | `2xx/3xx` | Keep proxied (L7/Xray) |
| **Non-HTTP / L4-only** | TCP `443` & `80` timeout/refused | TCP `443` & `80` timeout/refused | **Exclude from L7** (route DIRECT or via L4) |

- **UI & Automation:**
  - Persist the latest classification, status codes, latency, and timestamp per domain (e.g., `domain_probe_status` table or JSON state).
  - Display a status badge (**Open**, **Sanctioned**, **Filtered**, **Non-HTTP**) right next to each domain's bandwidth stats in Analytics / Domain Intelligence, with a manual **Re-check** button.
  - Highlight high-bandwidth domains marked **Open** (e.g., *"Open from Iran — 4.2 GB in 24h → Bypass to save proxy traffic"*) so admins can cut wasted proxy bandwidth in one click.
  - Expose via MCP (e.g., `check_domain_reachability` / `list_domain_traffic`) for quick automated audits.

