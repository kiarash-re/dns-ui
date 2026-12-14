# dns-ui roadmap and acceptance record

## Current status · 2026-12-15

[Release v1.5.0](https://github.com/kiarash-re/dns-ui/releases/tag/v1.5.0) ([commit 92a11e8](https://github.com/kiarash-re/dns-ui/commit/92a11e888d8d850134f62d077d31c69975f15cf4)) adds per-node Edge preferences, compact L4 pools and Analytics reporting. Panel pages share versioned assets and reuse the authenticated profile (`8f0b7f9`).

| Milestone | Status | Outcome or next decision |
| --- | --- | --- |
| M4 · Diagnostic evidence | Accepted · released in `v1.4.0` | Correlate DNS and connections by scope and time. Report incomplete telemetry explicitly. |
| M5 · Policy changes | Accepted · released in `v1.4.0` | Preview and audit changes, reconcile failed applications and guard rollback. Migration 10 adds the policy journal. |
| M6 · Domain investigation | Accepted · released in `v1.4.0` | Share domain detail across five UI entry points, REST and MCP. Migration 11 adds bounded probe history. |
| M7 · Controlled automation | Passed isolated VM acceptance · released in `v1.4.0` (staged fleet validation pending) | Start with observation and dry runs. Require explicit per-group opt-in before automated changes. |
| Per-DNS-Node Edge Affinity & L4 sizing | Released in `v1.5.0` · `f4eaaba` | Migration 13 adds per-DNS-node `preferred_edge_id` and per-group `edge_overrides` with centralized sync and automatic failover; L4 auto-allocation packs unique-port services on the primary Edge IP and supports compact `/28` CIDR pools with utilization telemetry. |
| Analytics & QoE upgrades | Released in `v1.5.0` · `ba79022` | Migration 14 adds `client_status_stats` history; ships outbound time-series (`Top 8 + Other`), `Top 8 + Other` domains, Top 10 clients by GB & DNS queries, hardware totals, per-node Up/Down split, Cache/Layer/Protocol donuts, `NodeStatsModal` drill-down, interactive Jalali/Gregorian picker, Cost & Bypass ROI with M5 preview flow, Service/Edge/DNS QoE (`p50/p95/p99`, `SERVFAIL`, L7 failure rates), Abuse detection (IP-hopping & spikes), KPI period deltas, CSV export, daily/weekly Telegram digests, MCP `get_analytics_summary`, and full EN/FA RTL-safe i18n. |
| M8 · Performance and maintainability | Planned | Measure representative workloads before choosing indexes or refactoring hot paths. |

See the [architecture decisions](architecture-next.md) and [REST/MCP contracts](mcp.md). The [original L7 proposal](l7-auto-diagnostics-roadmap.md) records the motivating use cases. Two failed TCP probes cannot establish a protocol, and excluding a domain from one group can expose a match in another group.

## Final VM verification

The isolated VM ran Go 1.27.4, PostgreSQL 17.12 and TimescaleDB 2.32.3. Both modes covered the same **305 top-level tests, 527 including subtests**, after the supplemental runs below. Both TimescaleDB cases passed in each main run, including compression, retention and database statistics.

| Go mode | Passed in main run, including subtests | Skipped in main run | Supplemental passes | Failures remaining |
| --- | ---: | ---: | --- | ---: |
| Normal | 524 | 3 | Matcher with the Geo version file and two backup permission checks as a non-root user | 0 |
| Race detector | 525 | 2 | Both backup permission checks as a non-root user | 0 |

- Go module verification, vet, build, npm ci, TypeScript checks, the 11-page web build and all 14 mocked installer cases passed.
- Playwright 1.56.1 with Chromium exercised login and domain detail from Analytics, DNS Groups, Monitoring, Logs and Discovery. English and Persian checks covered pagination, refresh, scope, focus, internationalized names and empty results.
- The browser verified that a global bypass required confirmation, then cancelled the preview. Application and rollback were covered by backend tests. Production load and live node rollout remain unmeasured.

## M7 · Controlled automation

See the [M7 operator guide](m7-controlled-automation.md) for mode limits, recovery and verification status. M4 and M5 satisfy the entry criteria. The new recommendation workflow must coexist with existing monitoring and subscription settings.

1. **Observe and explain.** Default to observation only. Record independent observations, confidence, scope, timestamps and the proposed effective route. A dry run must leave policy revisions and runtime routing unchanged.
2. **Control approval.** Configure evidence thresholds, manual approval, cooldowns and change limits per group. Suppress conflicting recommendations. Missing logs, stale or unreachable nodes and inconclusive probes alone must never trigger changes. Wildcards and global changes always require manual approval.
3. **Apply and recover.** Use the M5 service for preview, revision checks, audit, reconciliation and rollback. Persist ownership and expiry for temporary exclusions. Preserve intervening operator edits. Provide Telegram notifications and an emergency disable switch.

**Acceptance** requires tests for duplicate observations, oscillation, rate limits, conflicting edits, approval, emergency disable, notification failure, partial application, restart recovery, expiry and justified automatic rollback.

## Released in v1.5.0

### 1. Per-DNS-Node Edge Affinity & L4 sizing

1. **Per-DNS-Node Edge preference (`Preferred Edge / Edge Mapping`).** Allow each DNS node to specify a preferred Edge (for example `DNS-1 -> gcore-tr-01`, `DNS-2 -> netcup-de`, `DNS-3 -> Edge 3`) so users can switch locations/Edges immediately by changing DNS IP when an ISP path degrades or an Edge IP faces challenges.
2. **Centralized sync and automatic failover.** Keep all DNS groups, rules, Global CDN Bypass, DoH/DoT and L4 policies synchronized from one Panel (avoiding config drift), and fall back automatically to the next healthy Edge if a DNS node's preferred Edge goes down or is flagged.
3. **Realistic L4 IP sizing.** Scope Smart DNS L4 to domain-addressed login, chat and lobby endpoints (e.g. Battle.net `1119`, Riot Chat `5223`, CoD/Xbox `3074`, Supercell `9339`, EA Blaze), not raw-IP UDP match servers. Unique-port services share the primary Edge IP; only same-port multi-destination endpoints require extra pool IPs, so **8–14 IPs (`/28`)** cover practical Smart DNS needs without a `/24`.

### 2. Analytics & QoE upgrades

1. **Remaining core charts.** Outbound traffic time-series by tag (`Top 8 + Other`), `Top 8 + Other` domains, `Top 10` clients by both GB and DNS query count, historical client status trends (Migration 14 `client_status_stats` with 30-day retention), page-wide server filter with `NodeStatsModal` drill-down, interactive Jalali/Gregorian date picker, hardware totals (CPU cores, RAM/disk capacity), per-node upload/download split, and Cache / Protocol / Layer donut charts.
2. **Cost & Bypass ROI.** Separate expensive Iran/tunnel (`1x`) traffic from direct foreign Edge (`0x`) traffic, quantify bandwidth saved by Global CDN Bypass, and surface high-traffic non-bypassed candidates with one-click M5 policy preview bypass.
3. **Service-level view & QoE.** Aggregate traffic and errors by service/group alongside raw domains, track deduplicated L7 failure rates (reset/timeout/TLS fail/refused/failed) per Edge and service, and expose DNS latency (`p50/p95/p99`) and `SERVFAIL` rate per DNS node.
4. **Abuse detection & reporting.** Flag excessive IP-hopping (account sharing) and sudden >=3x query/traffic spikes; add period-over-period deltas on KPI cards, formula-sanitized CSV export (`GET /api/v1/analytics/export`), scheduled daily/weekly + on-demand Telegram summary digests (`POST /api/v1/analytics/digest/send`), and read-only superadmin MCP `get_analytics_summary`.
5. **Backup and restore** (`92a11e8`). Snapshots include client-status history. Legacy snapshots clear stale samples, and SQLite replacement clears them when importing logs. Staged restores accept legacy node records before migration 13.
6. **Release verification.** Go vet, build and race tests passed with isolated PostgreSQL 17 and TimescaleDB 2.32.3 coverage. TypeScript checks and the 12-page web build passed.

## M8 · Performance and maintainability

1. Recheck unresolved P0/P1 and P2 items against current code. Prioritize oversized panel modules and shared services where measurements or repeated logic justify extraction.
2. Compare scoped monitoring queries on the same fixtures with equivalent results. Capture query plans, execution times and write cost before adding indexes. The original domain-only query loses scope and cannot serve as a correctness baseline.
3. Measure sustained memory use, cache eviction, worker limits, cancellation and job isolation. Exercise slow and offline nodes during synchronization.

**Acceptance** requires reproducible before/after measurements, unchanged diagnostic attribution, bounded resource use under load, and passing migration, backup, restore and race tests.

## Historical baseline and milestone reviews

The following matrix describes the starting point at `fd818e0`. The VM results above supersede the local coverage gaps recorded below.

### Requirements matrix at fd818e0

| Area | Implemented and verified locally | Incomplete | Missing | Architectural debt | Regression risk |
| --- | --- | --- | --- | --- | --- |
| M4 | Active L7 tracking, client diagnostics and domain probe tests | Correlation drops group/client/node, monitoring uses MAX(group_id) | Trustworthy negative evidence and bounded cache | Duplicate classification and inline probes | False alerts on failed nodes, delayed logs and non-address DNS |
| M5 | Matcher precedence, versioned settings, node status tests | Review saves before rebuild and skips unchanged retries | Transactional reviewed moves, preview and guarded rollback | Rebuild logs local errors and schedules remote sync | Lost edits and false success |
| M6 | M3 traffic, discovery, shared presets and web build | Investigation split across pages | Shared detail and decision history | Transport-specific presentation | Scope leakage and stale refresh |
| M7 | Manual reviews | No safe automated policy loop | Owned expiry and recovery | Depends on M4 and M5 | Oscillation and unintended expansion |
| M8 | P0/P1 package regression suites | Timescale coverage unavailable locally | Measured workload comparisons | Large panel modules and background contention | Retention, migration and backup regressions |

### Gates in dependency order

1. M4 requires scoped successful address evidence, active/closed/failed/no observation/incomplete/inconclusive distinctions, offline and stale tests, ignore and exclusion suppression, bounded cancellable probes and conservative challenge handling.
2. M5 requires concurrent and duplicate requests, stale revision, matcher fallthrough, wildcard/global confirmation, atomic L4 move, failed rebuild retry, per-node partial status, actor history, restore and rollback tests.
3. M6 requires the same authorized detail through REST and MCP, navigation from all five entry points, paginated filters, focus-preserving refresh, partial and error states, separate CDN indicators and decision history.
4. M7 requires accepted M4 and M5. Test observation defaults, dry run, independent evidence, per-group approval, rate limits, cooldown, conflicting edits, restart, expiry, emergency disable, notification and rollback. Global and wildcard changes stay manual.
5. M8 requires measured before/after comparisons, query plans before indexes, cancellation and bounded concurrency tests, backup and migration checks. Production infrastructure is outside scope.

Record independent verification and architecture review before accepting each milestone. Report skipped tests separately.

### Baseline verification

On 2026-12-14 the baseline passed Go test and race runs (JSON output, 18 packages with tests), vet, build, npm ci, TypeScript check, web build (11 pages) and 14 mocked installer cases. PostgreSQL 16.16 ran on a private Unix socket with per-test schemas. TestTimescaleHypertablesCompressionAndRetention and TestDBStats/timescaledb skipped because TimescaleDB was unavailable. No production validation was attempted.

The original monitor query took 7.974, 7.106 and 7.094 ms under EXPLAIN ANALYZE on a synthetic PostgreSQL fixture with 100,000 DNS rows, 25,000 closed connections, 500 names, four groups and two nodes. These are local query times only. The original result loses scope, so timing alone cannot justify preserving that query.

## M4 acceptance, 2026-12-14

M4 passed full Go test/race (`go vet ./...`, `go test -count=1 -race ./...` across all 18 test packages against isolated PostgreSQL 16; two TimescaleDB tests skipped due to missing extension), web TypeScript check/build (`11 pages`), and independent Neon verification with zero blocking findings.

- Scoped evidence model (`client`, `domain`, `group_id`, `node_id`, `layer`) shared across client diagnostics, monitoring, and `MonitorReport` (`GET /api/v1/probes/evidence` and MCP `list_monitor_evidence` parity).
- Removed `MAX(group_id)` and domain-only cross-group correlation in monitoring and discovery; usable DNS address filtering (`store.UsableDNSAnswerSQL`) and >24h long-lived stream correlation verified.
- Active L7 snapshots validate freshness (max age 30s, max future skew 5s) and completeness; failed/stale/offline nodes produce `incomplete_data` rather than `l7_no_conn`.
- Conservative probe classification: two failed TCP probes never confirm protocol certainty (including legacy cached `non_http` rows), and challenge responses never confirm geo-blocking.
- Bounded probe cache + bounded cancellable async prober keep monitoring responsive; reseller boundaries and MCP read-only mode enforced.
- Deferred to M8: functional/partial index benchmarking for `monitorL7EvidenceSQL` (~38.9 ms median on 100k synthetic DNS rows).

## M5 integration

Migration 10 adds the policy journal and its domain history index. Review, preview, retry and rollback use one panel service across REST and MCP. The browser requests inverse previews and blocks ineffective moves. Legacy analytics bypass requires confirm_global. Existing exact review requests can still omit mode and revision. The legacy SQLite importer clears obsolete policy history transactionally when replacing data. Restore accepts staged pre-migration snapshots.

Focused PostgreSQL race tests passed for concurrent edits, idempotency, fallback, stale and shadowed moves, failed rebuild and retry, live acknowledgements, explicit scope, actor checks, REST/MCP parity, analytics and restore. The earlier full race run skipped two TimescaleDB cases. Browser checks followed on the VM. Production contention remains unmeasured.

## M5 acceptance, 2026-12-14

Independent Terra High review passed after the reconciliation fix. Writes still compare the entire policy revision. A separate reconciliation snapshot preserves retry when a dismissal on another domain arrives before or during rebuild. A newer decision on the original domain invalidates the old retry. Focused race tests covered both interleavings, legacy writers, replay identity, backups, pre-migration restore, transport parity and the analytics confirmation requirement.

## M6 integration

The investigation dialog shares one read-only contract with REST and MCP. Historical events cover the preceding seven days subject to retention. Probe history starts with actual saved observations after migration 11 and retains the latest 100 per domain. An older backup cannot supply observations it never recorded. Filtering by group or node excludes domain-wide decisions and probes. The current effective route stays independent of those filters.

## M6 acceptance, 2026-12-14

Independent Terra High frontend and backend rechecks passed. The unfiltered view retains unattributed active and completed L7 observations even alongside a known group for the same client and node. Selecting a group excludes unattributed rows while retaining uncertainty. The shared M4 classifier preserves its previous defaults. Timeline and aggregate tests cover scope, time overlap, the retention warning and successful DNS response code zero.

Against isolated PostgreSQL, the final normal and race runs each passed 304 top-level Go tests. Two TimescaleDB cases skipped because the extension was unavailable. Go vet, Go build, npm ci, TypeScript checks, the 11-page web build and 14 mocked installer cases passed. The subsequent VM run covered TimescaleDB and browser interactions. Production-load measurement is planned for M8.

## M7 isolated acceptance, 2026-12-14

Controlled automation passed isolated verification with 562 unique tests including subtests in both normal (including a targeted rerun) and race configurations. The VM also passed both TimescaleDB checks, the 12-page build, 14 installer cases and Chromium runtime checks. See the [operator guide](m7-controlled-automation.md) for rollout limits. Live fleet validation remains pending. M8 is next.
