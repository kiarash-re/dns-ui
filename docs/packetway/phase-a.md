# PacketWay Phase A

Implemented on 2026-12-15 from `d306afd100435bfc938425777559fc480c232a74`. Release acceptance is pending. The release operator owns rollback. No deployment, version change, public endpoint or change to edge affinity or L4 mappings is part of this branch.

## Operator guide

Use the DNS page for admission and approved path settings. Use Analytics for temporary actions, review, release and emergency disable. Both pages support English and Persian RTL. Superadmin routes under `/api/v1` are GET and PUT `/packetway` and POST `/packetway/release` with a JSON body containing the action `id`. GET returns settings, counters, recent actions, observations and coverage. Keep the entire settings object on PUT, including its current revision. On 409 reload and reconcile. An initial observation-only configuration can use the following values.

```json
{
  "revision": 0,
  "admission": {"mode":"observe","qps":40,"burst":100,"ceiling":0,"exceptions":[]},
  "abuse": {"mode":"report","exclusions":[]},
  "path": {"enabled":false}
}
```

These example rates require measurement under real shared NAT load. Admission defaults to off. Observe counts excess without discarding it. Enforce drops UDP, refuses TCP and DoT and returns 429 on DoH. Zero disables the independent node ceiling. Trusted IPs and CIDRs bypass the per-IP bucket only. Peers come from the transport. Forwarded headers are ignored. Each resolver shares 4,096 buckets across transports, with two-minute idle expiry and one overflow budget. Existing UDP response limits and concurrency guards remain in place. Counters reset on restart.

Abuse defaults to report. Use observe or enforce to obtain saturation evidence. Six complete five-minute DNS windows form the baseline. Two further windows each require at least 3,000 queries, four times the baseline mean and excess events separated by at least a minute. Windows close on subsequent traffic. Missing windows, startup, exclusions, ambiguous identities and changed settings suppress decisions. This is DNS evidence alongside existing spike/IP-hopping analytics. Download volume alone cannot cause a block. History is memory-only and bounded to 8,192 addresses per resolver. Nodes retain up to 128 recent decisions for Hello delivery. The panel checks every 15 seconds and deduplicates by subject and window.

Throttle limits DNS to 5/s with burst 10 for two minutes. Block mode escalates a matching authenticated client after a separate unreleased throttle within 24 hours, for five minutes. Matching account token and IP are required for identified actions. Ordinary IP-only whitelist queries cannot establish that identity. Anonymous traffic can only be throttled. Monthly bandwidth limits are independent. Release or switch abuse to off to remove enforcement. Disconnected nodes enforce local expiry until a new snapshot arrives. Review data includes addresses and client identifiers. Restrict panel and backup access. Only the newest 500 decisions appear in the queue. Plan database retention before public rollout.

For path verification, start from GET defaults. Set two or more enabled `vantages` with distinct enrolled remote Iranian node IDs, independent operator-verified network names, stable IDs and known source IPs. Set `resolvers` with enabled enrolled DNS IDs, advertised addresses and both udp and tcp. Add enabled `targets` with unique IDs, hostname, path, expected_status and optional expected_body or exit_marker_header and exit_marker_value. Include kind `l7` with group_id and kind `direct_control`. Use dedicated sources authorized by normal DNS and edge policy. Enable only after operator approval. Check clock synchronization. The scheduler uses bounded concurrency, jitter, retries and timeouts. Signed EDNS identifies resolver tests. The L7 client offers a short-lived signed ALPN marker for accounting alongside HTTP/1.1. Verify compatibility and marker delivery at the real edges. No accounting exemption follows from the source address alone.

Inspect DNS, correlation, answer, connect, TLS and application evidence. Management health alone cannot pass the beta gate. Require fresh end-to-end success via every advertised resolver over both protocols, every intended edge, the direct control and at least two independent networks. Missing or stale evidence is unavailable or unknown. Do not expand beta until field verification confirms these results.

## Integration map

- `internal/dnssrv/server.go` calls admission and the shared answer path. New admission, containment and path modules own counters, decision evidence, signed observations and expiry. `internal/abuse` owns detection and SQL.
- `internal/engine/engine.go` carries Config.PathMonitor, ProbeAccounting and DNSConfig admission revision, limits, actions and synthetic configuration. `internal/engine/l7.go` and packetway.go separate authenticated probes from customer usage. `internal/node/node.go` registers path RPCs, publishes Hello evidence and applies settings. `internal/node/probe.go` adds PathProbe and PathObservations clients. The node path and packetway modules implement handlers and live apply.
- `internal/panel/panel.go` starts RunPathMonitor and runIncidents. `build.go` distributes settings and active actions. `routes.go` registers admin handlers in packetway.go. `api_analytics.go` adds packetway_active to fleet analytics. `usage.go` documents the accounting boundary. `monitor_evidence.go` and `monitor_report.go` expose stage findings. Panel path.go and path_scheduler.go produce health from `internal/probe/path*.go`.
- `internal/store/migrations.go` registers packetWayA in packetway_a.go at version 17. Settings key `packetway_a` is revisioned JSONB. The abuse_actions table stores incident, subject, address, reason, window, issuer, action, expiry and release. `internal/panel/backup.go` restores settings and clears transient incidents to avoid replay against restored accounts. Export review evidence separately before restore if required.
- `web/pages/{dns,analytics}.html` and `web/src/pages/{dns,analytics}.ts` mount the PacketWay controls. `web/src/i18n/index.ts` registers packetway.ts translations. Shared client, rendering and validation live in `web/src/packetway*.ts`.

Integrate A, B, then C. Upgrade an isolated schema from 16 through 17 and the subsequent B/C versions twice, checking backup/restore and settings revision conflicts. Bind B and C to Panel.PathHealthObservations(now), PathBetaReady and PathShouldSuppressAutomation. Round-trip probe.HealthObservation via MarshalHealthObservationsJSON and UnmarshalHealthObservationsJSON. Correlate by group, edge, hostname and effective revision. B owns cost v1. Test its UTC period and nullable savings against fresh and expired health, then run C through the shared DNS answer path and verify one admission charge. Missing inputs must preserve routing and prevent automated changes. No sibling branches were merged or tested.

## Verification and rollback

On macOS arm64 with Go 1.27.5, PostgreSQL 16.16 in a separate pw_a_test database, Node 26.15.0 and npm 11.21.3, the following passed.

- `go test ./...` including TestPacketWayUpgradeFrom16, TestPacketWayRestoreDoesNotReplayContainment, settings conflict and release, protocol rejection, expiry, shared NAT, path parity and fault simulations.
- `go test -race ./internal/{abuse,dnssrv,engine,node,panel,probe,store}`, `go vet ./...`, and `git diff --check`.
- In web, `npm ci`, `npm run check`, `npm run build` and `node --test tests/packetway.test.mjs` (10 passed). The DOM tests use a local harness.
- Missing Geo assets were supplied as untracked local fixtures. An intermediate GRE test reported a concurrent-operation conflict. The subsequent full and race runs passed. Real Iranian networks, production DNS, browser rendering, TimescaleDB and combined B/C acceptance remain unverified.

Rollback owner is the release operator. Save the settings and an encrypted backup first. Disable abuse, admission and path monitoring, release outstanding actions and verify node application or wait for expiry on disconnected nodes. Revert to the prior binary if needed. Leave additive schema 17 in place. Do not delete migration history. Confirm expected answers, L4 mappings, operator limits and monthly accounting before resuming the rollout.
