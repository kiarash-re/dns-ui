# Domain investigation and policy convergence

Baseline fd818e0 on main. The P0 and P1 commits (8fbfeb4 and ff767e7) predate M3. Their settings revisions, restore journal, node configuration acknowledgements, live stream rate changes, log event times and monitor rotation tests are foundations. The audit describes c5b25a7. Host configuration and fleet convergence cannot be inferred from it.

## Ownership and flow

| Owner | Input and output | Failure boundary |
| --- | --- | --- |
| panel/build and match | Ordered enabled groups with eligible targets, geosite and global bypass compile into DNS and per-edge configurations. Global bypass wins. Group exclusions continue searching by priority. | Rebuild serializes publication with buildMu. Database commit, local publication and node acknowledgement are separate events. |
| dnssrv | Client entitlement and matcher select a target. A replies advertise an address after any required L4 mapping. Other records can retain layer metadata without a usable address. | Count only successful address answers. DNS source and selected forwarding node have different roles. |
| engine and Xray | L4 maps clients to destinations. L7 reads Host/SNI, checks policy, opens an upstream directly or via Xray, tracks active flows and emits finished records. | A stream can cross the query window. An open socket is distinct from completed transfer. Xray readiness is independent of management connectivity. |
| node and panel/nodes | mTLS carries desired configuration, status, active snapshots and telemetry. Per-node gates serialize synchronization. | Distinguish failed, old and absent samples from a successful empty snapshot. Do not hold locks during network I/O. |
| logs and store | Bounded ingestion writes raw events and rollups to PostgreSQL. Analytics uses rollups for bytes and counts, logs for evidence. | Delayed writes and dropped batches weaken negative evidence. Byte deltas can precede completion. |
| monitoring, diagnostics, discovery | Collect scoped facts, classify, then suggest review. Dual-vantage probes compare reachability. | Cap work and cache lifetime. Failure to connect cannot identify a protocol. Challenges cannot establish geography. Ignore and exclusions suppress repeat findings. |
| REST, MCP and web | Existing authorization gates pass identity to shared panel operations. UI renders returned facts, previews and persisted decisions. | Preserve reseller ownership, superadmin restrictions and MCP read-only mode. Treat partial application as visible and retryable. |

## Decisions

Keep the Go monolith. Use a normalized client, destination, layer, group and selected node within a bounded observation interval as the evidence identity. Keep evidence timestamps, active coverage, confidence and recommendation separate. Never infer an application from traffic shape. Folded names are suggestions only.

A reviewed decision binds actor, scope and revision to the preview. Evaluate both ordered matchers with eligible groups and global exclusions. Expose match separately from client entitlement and live availability. Check revision and persist edits, before/after history and pending reconciliation together. Rebuild from committed state even on unchanged retry. Report per-node requested, running and durable status. Rollback is a new guarded edit. Never replay a stale whole settings object.

Investigation reads may join historical facts with live samples only when scope and time are explicit. Use one service for transports and jobs. Keep automation observation-only until the evidence and reconciliation gates pass. Expiring rules must carry ownership so expiry cannot undo an operator edit.

### Active connection compatibility

The forwarding node owns the active sample time. The panel rejects missing availability, failed transport, incomplete arrays, samples older than 30 seconds and clocks more than 5 seconds ahead. A valid empty array is distinct from an unavailable sample. Stream start time does not determine snapshot freshness. Older nodes without timestamp metadata provide incomplete coverage until upgraded.

Remote connection ingestion attributes events to the authenticated forwarding node. DNS ingestion preserves the target chosen by the resolver. The DNS source itself is absent from the historical schema, so a direct answer with node ID zero cannot identify which edge served the query.

## Reviewed policy changes

Migration 10 stores ordered operations in policy_reviews. A preview computes both routes from the same snapshot with runtime group eligibility and the ordered matcher. An exclusion can fall through. A move requires both a matching source and a winning L4 destination. An exact pattern defaults to the normalized host. Expansions and global decisions each require explicit consent, including on rollback.

The application service normalizes the command and binds an operation ID to its actor and fingerprint. The database serializes changes with existing writers to settings, nodes, groups and domain_probes. It compares a revision over the relevant inputs and journal generation before writing patches, audit and the pending reconciliation plan together. This briefly blocks concurrent writes. No node calls occur inside the transaction. An unrelated review can invalidate a pending preview. Reconciliation checks all routing inputs and the latest decision for this domain, so another domain’s dismissal cannot prevent retry. Re-preview the current state on conflict.

Publication and acknowledgement follow commit. A retry checks the requested version against live node state before issuing a new build. A queued version is unconfirmed. Restore clears live results. An inverse is a new operation with its own preview and protections against newer decisions or changes to affected rules. The legacy analytics bypass endpoint requires confirm_global and now uses the same service. This intentionally changes clients that used to post only a domain.

## Domain investigation

A single application service owns domain validation, event paging, current matcher evaluation and evidence classification. The timeline mixes historical observations with operator decisions, sorted by timestamp and stable tie breakers. The event-kind selector affects only this timeline. Its page never limits the evidence used for diagnostics. An exact traffic lookup normalizes case and the final DNS dot before aggregation.

Local and remote active streams come from engine snapshots. The panel reads remote snapshots over the existing authenticated node connection. Opening an investigation never initiates a reachability probe against the destination. Missing group attribution can weaken a negative finding but cannot establish a successful connection for a selected group. Store at most 100 saved probe observations per domain and keep decisions separate so a dismissal cannot manufacture a probe.

## Controlled automation

The panel owns one cancellable scheduler and one service shared with REST and MCP. M4 classifies M6 evidence. M7 persists disjoint observation windows and versioned intents. Only M5 changes policy and reconciles runtime state. Migration 12 records group edit generations so expiry can detect intervening edits. Delivery leases belong to audit events and cannot update an in-flight policy intent. The [M7 operator guide](m7-controlled-automation.md) covers decision gates and failure recovery.
