# Acceptance ledger

## Requirements matrix at fd818e0

| Area | Implemented and verified locally | Incomplete | Missing | Architectural debt | Regression risk |
| --- | --- | --- | --- | --- | --- |
| M4 | Active L7 tracking, client diagnostics and domain probe tests | Correlation drops group/client/node, monitoring uses MAX(group_id) | Trustworthy negative evidence and bounded cache | Duplicate classification and inline probes | False alerts on failed nodes, delayed logs and non-address DNS |
| M5 | Matcher precedence, versioned settings, node status tests | Review saves before rebuild and skips unchanged retries | Transactional reviewed moves, preview and guarded rollback | Rebuild logs local errors and schedules remote sync | Lost edits and false success |
| M6 | M3 traffic, discovery, shared presets and web build | Investigation split across pages | Shared detail and decision history | Transport-specific presentation | Scope leakage and stale refresh |
| M7 | Manual reviews | No safe automated policy loop | Owned expiry and recovery | Depends on M4 and M5 | Oscillation and unintended expansion |
| M8 | P0/P1 package regression suites | Timescale coverage unavailable locally | Measured workload comparisons | Large panel modules and background contention | Retention, migration and backup regressions |

## Gates in dependency order

1. M4 requires scoped successful address evidence, active/closed/failed/no observation/incomplete/inconclusive distinctions, offline and stale tests, ignore and exclusion suppression, bounded cancellable probes and conservative challenge handling.
2. M5 requires concurrent and duplicate requests, stale revision, matcher fallthrough, wildcard/global confirmation, atomic L4 move, failed rebuild retry, per-node partial status, actor history, restore and rollback tests.
3. M6 requires the same authorized detail through REST and MCP, navigation from all five entry points, paginated filters, focus-preserving refresh, partial and error states, separate CDN indicators and decision history.
4. M7 requires accepted M4 and M5. Test observation defaults, dry run, independent evidence, per-group approval, rate limits, cooldown, conflicting edits, restart, expiry, emergency disable, notification and rollback. Global and wildcard changes stay manual.
5. M8 requires measured before/after comparisons, query plans before indexes, cancellation and bounded concurrency tests, backup and migration checks. Production infrastructure is outside scope.

Run independent Neon verification after integration and Astra review before acceptance. A passing suite does not cover skipped tests.

## Baseline verification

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

Proceeding to M5 (Policy Change and Reconciliation).

## M5 integration

Migration 10 adds the policy journal and its domain history index. Review, preview, retry and rollback use one panel service across REST and MCP. The browser requests inverse previews and blocks ineffective moves. Legacy analytics bypass requires confirm_global. Existing exact review requests can still omit mode and revision. The legacy SQLite importer clears obsolete policy history transactionally when replacing data. Restore accepts staged pre-migration snapshots.

Focused PostgreSQL race tests passed for concurrent edits, idempotency, fallback, stale and shadowed moves, failed rebuild and retry, live acknowledgements, explicit scope, actor checks, REST/MCP parity, analytics and restore. The earlier full race run skipped two TimescaleDB cases. Browser interaction and contention under production load are unverified.

## M5 acceptance, 2026-12-14

Independent Terra High review passed after the reconciliation fix. Writes still compare the entire policy revision. A separate reconciliation snapshot preserves retry when a dismissal on another domain arrives before or during rebuild. A newer decision on the original domain invalidates the old retry. Focused race tests covered both interleavings, legacy writers, replay identity, backups, pre-migration restore, transport parity and the analytics confirmation requirement. Interactive browser behavior remains unverified.

## M6 integration

The investigation dialog shares one read-only contract with REST and MCP. Historical events cover the preceding seven days subject to retention. Probe history starts with actual saved observations after migration 11 and retains the latest 100 per domain. An older backup cannot supply observations it never recorded. Filtering by group or node excludes domain-wide decisions and probes. The current effective route stays independent of those filters.

## M6 acceptance, 2026-12-14

Independent Terra High frontend and backend rechecks passed. The unfiltered view retains unattributed active and completed L7 observations even alongside a known group for the same client and node. Selecting a group excludes unattributed rows while retaining uncertainty. The shared M4 classifier preserves its previous defaults. Timeline and aggregate tests cover scope, time overlap, the retention warning and successful DNS response code zero.

Against isolated PostgreSQL, the final normal and race runs each passed 304 top-level Go tests. Two TimescaleDB cases skipped because the extension was unavailable. Go vet, Go build, npm ci, TypeScript checks, the 11-page web build and 14 mocked installer cases passed. Interactive browser testing and production-load measurements remain outstanding. M7 and M8 were outside this delivery.

## M7 isolated acceptance, 2026-12-14

Controlled automation passed isolated verification with 562 unique tests including subtests in both normal (including a targeted rerun) and race configurations. The VM also passed both TimescaleDB checks, the 12-page build, 14 installer cases and Chromium runtime checks. See the [operator guide](m7-controlled-automation.md) for rollout limits. Live fleet validation remains pending. M8 is next.
