# Controlled automation

**Isolated VM acceptance passed.** New installations start in observe mode. Leave automatic execution off while validating a fleet. The Automation page and its REST and MCP operations require a superadmin.

## Operating modes

| Mode | What the panel may do |
| --- | --- |
| off | Retain history and pause scheduled evaluation, recovery and expiry |
| observe | Gather scoped evidence and show recommendations |
| dry_run | Simulate the effective route through M5 without changing routing |
| manual | Queue allowed exact changes for explicit approval |
| auto | Execute only an explicitly allowed temporary exact exclusion in an opted-in group |

The less permissive of the default mode and group mode wins. A group without an override is capped at manual. Emergency disable overrides every group. It leaves existing changes in place, including overdue exclusions. Review the Active list, use explicit guarded rollback when appropriate, then clear emergency and resume manual or auto for overdue work. Existing manual M5 reviews remain available. Health-based target exclusion and subscription refresh retain their own settings. Changes they make can invalidate a pending approval.

## Example rollout

Open Automation and review the overview, then select dry run and save. Use a domain filter and evaluate. Open Domain Detail to inspect activity and compare the matched rules in the preview. Switch to manual, enable the exact action for a group and save. Review the pending record and confirm the preview only if the resulting route and scope are intended. The dashboard never sends wildcard or global confirmations. Use the existing M5 review for broad changes.

To prepare a manual group override from a current REST configuration response, copy the versioned configuration. This example assumes group 42 exists.

```js
const config = structuredClone(response.config)
config.default.mode = "manual"
config.groups["42"] = { ...config.default, mode: "manual", allow_exclude: true }
const body = { config }
```

POST the body to `/api/v1/automation/configure`. A conflict requires another read. For auto, both modes must be auto and the group must explicitly allow exclusion. Operator-triggered evaluation never impersonates the scheduler.

## Evidence and decisions

The panel selects up to 25 recent candidate names using a rotating cursor. The most recent settled five-minute interval ends at a UTC boundary at least 15 seconds behind collection. The M4 classifier runs on M6 domain aggregates, current active connections, log coverage and cached probe information. Opening the dashboard does not launch destination probes. A keyed digest represents the client. A window is tied to the normalized domain, group, node, client, layer and policy revision.

At least three disjoint, complete L7 failure observations are required. Their ends must be at least five minutes apart and span at least 30 minutes. The three most recent consecutive five-minute samples alone cannot satisfy that span. Each must have usable DNS and positive connection failure evidence. The decision checks seven days of context. Successful traffic, including cached-DNS connections and completions in the settling interval, vetoes exclusion. Active streams, group-zero evidence, incomplete telemetry, ignored probes, challenges, stale probe results and previous manual decisions suppress automatic action. Missing data, probes alone and CDN indicators cannot establish eligibility. Revalidation checks the current snapshot, evidence age, contradictions and M5 preview.

A temporary exclusion must lead from the expected group to DIRECT. Fallthrough is suppressed. An enabled move alternative can be proposed when exclusion is disabled and the target L4 group actually wins. Re-adding a historically attributed name requires the current route to be DIRECT and the proposed group to win. These alternatives require explicit approval. The scheduler cannot expand patterns or edit global bypass.

| Default | Value | Purpose |
| --- | --- | --- |
| Scan interval | 5 minutes | Bound work and align observation windows |
| Recommendation validity | 60 minutes | Bound stale approvals. A shorter freshness check also applies |
| Cooldown | 24 hours | Limit oscillation after restoration |
| Temporary lifetime | 6 hours | Limit exposure even when reconciliation is partial |
| Hourly admissions | 3 per group, 10 globally | Count distinct operations, including attempted changes, across restarts |
| Outstanding limit | 10 per group | Limit simultaneous changes |
| Postcheck | 30 minutes | Record observed completions and failures. Direct traffic may be invisible |

## Ownership and recovery

Migration 12 follows the M6 probe history migration. Ordinary PostgreSQL tables retain configuration, observations, records, audit events and run status. A trigger advances group edit generations, detecting even edits that revert to identical text. A transaction lock serializes admission, configuration and linked M5 commits. Event delivery claims use the audit row independently of execution versions. No database lock is held while calling Telegram or rebuilding runtime policy.

- A decision becomes insufficient evidence, recommended, dry run or pending approval. Reject and dismiss suppress refresh. Restore requires a new evaluation.
- Approval writes a versioned intent with an operation ID and a deadline for exclusions. M5 checks the revision, actor, domain, ownership and affected groups before commit. The M5 ledger retains before and after patches. Only confirmed runtime reconciliation produces applied. Persisted but unconfirmed changes remain partial.
- Recovery looks up the operation before attempting reconciliation. A missing application receipt does not authorize another policy write. A missing rollback receipt releases the interrupted intent after a locked ledger check so the owned change remains recoverable.
- Expiry checks the inverse preview and group generations, including for partial exclusions. A conflicting operator edit stops reversal. Emergency and mode checks run again in the M5 transaction. Lack of telemetry never triggers speculative rollback.
- Due work pages by record ID. Retry delays use bounded exponential backoff and stable jitter. Three attempts bound reconciliation and Telegram delivery. The journal tracks notification claims separately. A crash after Telegram accepts a message but before acknowledgement can still cause duplicate delivery.
- Observation cleanup targets 30 days. Journal and inactive eligible record cleanup target 366 days in bounded batches. Active work, unresolved conflicts and operator suppression survive cleanup. Backups preserve automation data. Restore enables emergency disable and invalidates previous ownership generations. Inspect restored records and reconcile manually before resuming.

## API and troubleshooting

REST paths use `/api/v1/automation/`. GET supports config, status, recommendations, detail, active and history. Use id for detail and domain, state, group_id, node_id, limit and offset for lists. Default page size is 25 and the maximum is 100. POST supports configure, disable, evaluate, preview, approve, reject, dismiss, restore, retry and rollback. Use a query object for evaluation. Preview by id, then use id, version, a fresh operation_id and the preview's expected_revision for approval or rollback. Reuse an operation ID only for a retry of the same request. The [MCP guide](mcp.md) lists matching tools.

On HTTP 409, refresh the record, review current policy and preview again. On a partial result inspect node acknowledgements before retrying. On ownership conflict compare current group rules with the M5 history. Never remove an exclusion just because its deadline has passed. On stale diagnostics inspect node status, log ingestion and active samples. A failed delivery is independent of policy success.

## Verification scope

On 2026-12-14, the isolated PostgreSQL 17.12 and TimescaleDB 2.32.3 VM passed 562 unique Go tests including subtests in both configurations. The normal total includes the affected suite rerun after the final group filter change. The full race run used the final source. Chromium verified approval, rollback and expiry against the running DNS matcher. Two consecutive 25-record evaluations took 6.28 and 6.63 seconds without competing test suites.

Live Telegram delivery, acknowledgements from a real fleet and sustained production load remain unverified. Monitor overdue changes, notification failures and evaluation duration during staged rollout.
