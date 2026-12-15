# PacketWay phase C

**2026-12-15 · Implemented on feat/packetway-c · Pending combined acceptance and release verification**

Base `d306afd100435bfc938425777559fc480c232a74`. No release, live resolver deployment or production change. The integration operator owns rollback until a release owner is assigned. Record the deployed version, environment, results and named operator at release.

## Operator workflow

### C1 — Download evidence

In Analytics, review the exact host, downstream share, repeated large transfers, affected groups, confidence, suppression reason and optional B3 currency forecast. The score weights volume, share, repetition, expensive traffic and forecast. Two 5 MiB closed downloads or two 10 MiB rollup buckets can qualify with at least 80% downstream traffic. Buckets are a proxy for repetition. A homepage response cannot qualify a host. Suppress mixed authentication, redirects, stale or incomplete evidence, blocked downloads, changed edges and existing bypasses. A forecast is distinct from the measured byte change over equal windows of up to seven days.

Provision trusted settings key `packetway.c.artifacts` before panel startup as an object keyed by exact lowercase hostname. Each value is a `probe.DownloadProbeSpec` with matching `host`, controlled `path`, and `expected_sha256` for the expected bytes. For a 1024-byte prefix set `range_end` to 1023, `max_bytes` to 1024 and `require_range_support` to true. Use public non-personal artifacts only. Never include a signed URL, credentials or customer data. No default targets. Range cap is 256 KiB and timeout cap is eight seconds. Reload the panel after editing the registry. Select an Iranian direct vantage using Discovery settings or verified country data. The comparison edge comes from the highest download volume for that host in the preceding 24 hours, with recent evidence as fallback. Verify this choice for multi-edge traffic.

The admin API under `/api/v1` adds POST `/analytics/bypass/evidence` with `domain` and `target_path`, and POST `/analytics/bypass/recheck` with `domain` and optional `operation_id`. The latter can use the configured path. The panel calls the node's authenticated POST `/v1/probe/download`. A missing registry or unavailable vantage prevents successful evidence. Evidence and rechecks use settings prefixes `c1_download_evidence:` and `c1_bypass_recheck:`. Keep these records within the operator trust boundary.

The recommendation UI uses the existing M5 effective-route preview, explicit global confirmation, expected revision and idempotent operation ID. It requests a recheck after approval. If access degrades, preview the inverse and confirm against the current revision. On a conflict, inspect intervening edits. Manual policy tools remain available independently. No automatic global changes.

### C2 — Encrypted DNS

Keep UDP and TCP enabled. Configure a hostname and trusted certificate chain first. Test on a separate canary deployment with one resolver before propagating shared listener settings. The panel validates ownership and conflicts, including remote DoH port zero mapping to 443. A shared panel listener uses the panel port. Remote nodes acknowledge the public chain and binding preflight via authenticated POST `/v1/dns/preflight`. A preflight does not reserve a remote port until apply. Node apply rechecks the bind and retains the old listeners on failure. Fix a degraded node and retry configuration sync.

Admin GET `/api/v1/encrypted-dns` separates requested and bound sockets and includes remote-only deployments. A bound socket alone cannot publish setup. Settings shows the verified DoH URL and DoT hostname only after A3 attests to TLS and the expected DNS answers. Use the URL in a DoH client and the hostname in a DoT client with the configured port. Keep personal path and SNI tokens private. Check GET, POST, DoT, public and authenticated answers, wrong SNI, expiry and renewal before rollout. Roll back by restoring the prior certificate and listener settings and verifying plaintext plus the prior encrypted endpoints.

### C3 — Standby L4

In DNS Groups, retain the current primary and optionally select a distinct standby with its own address and TCP/UDP bindings. The API and MCP use `standby_node_id`, `standby_pool_ip`, and `standby_ports`. Use matching service coverage on both edges. Each address must belong to the selected pool and be free of binding collisions. Upgrade every participating DNS and edge node first. A missing fresh capability acknowledgement blocks activation. No standby is configured on legacy groups.

Both engines receive their own group configuration. The panel checks the actual staged bindings and acknowledgements, then distributes one effective target to local and remote DNS. The existing per-client generation-aware mapper must acknowledge the mapping before a new A answer. Mapping failure produces SERVFAIL. Negative health needs agreement from two distinct vantages on the exact host and transport. Missing evidence preserves the current selection. The persisted state key is `packetway.c.standby.<group ID>`. After continuous primary health for two minutes and at least 30 minutes plus 30 seconds since cutover, failback is eligible. Keep both edges running through another mapping drain and DNS TTL before removing standby fields. Existing connections may reconnect. Avoid deleting the group or disabling a serving node during drain.

## Integration map

Merge A, B and C in order. Keep C migration 19 after baseline 16 and A/B versions 17/18. The runner tracks applied versions individually. The migration test compares MAX(version) to the last registered version, while the independent count test still checks migration count. Upgrade a populated v16 database and verify a second startup, old snapshots, a new encrypted backup and restoration into a fresh environment. Preserve standby columns on downgrade until drain and restore testing are complete.

| Shared files | Integration points |
| --- | --- |
| internal/store/migrations.go, analytics_migrations_test.go, models.go, policy_review.go | Register packetWayC in packetway_c.go, persist group bindings, protect deletion and include bindings in M5 revisions. |
| internal/panel/backup.go, api_groups.go, api_nodes.go, mcp.go | Snapshot import/export, check and validateGroup, pool inventory, relay target, group output and activation. |
| internal/panel/build.go, panel.go, packetway_cutover.go, packetway_groups.go | rebuildWithReport stages both engines and distributes the selected L4 group. Preserve B1 selection and the existing L7 path. Run lifecycle, health events and certificate reload. |
| internal/panel/api_analytics.go, telegram.go, download_evidence.go, packetway_artifact.go | buildCostROI uses the same filter as analytics and digest. Bind artifact, health and cost adapters. Storage and HTTPS checks live in internal/store and internal/probe download_evidence.go. |
| internal/panel/routes.go, api_settings.go, encrypted_dns.go, web.go, packetway_web.go | Admin routes, pre-save preflight, verified endpoint gating, staged socket and handler replacement. |
| internal/node/node.go, download.go, encrypted_preflight.go | Hello capabilities, actual binding telemetry, mTLS calls and applyDNS/applyDoH. |
| internal/dnssrv/server.go, certificate.go, standby.go | StartWithCommit, verified TLS chain and standby decision. Preserve A1 admission and map generation fencing. |
| web/src/pages/analytics.ts, dns.ts, settings.ts | Integrate packetway-c.ts and encrypted-dns modules with EN/FA and RTL. |

### Producer bindings and combined test

Register cached A3 observations through `RegisterHealthObservationProvider` and B3 estimates through `RegisterCostEstimateProvider`. Both consume internal schema version 1. Keep timestamps in UTC RFC3339 and savings as a decimal string or null. No public exchange endpoint. A3 should call `Panel.NotifyStandbyHealth()` after publishing a batch outside its locks. L4 uses stage `l4`, protocol `tcp` or `udp`, exact group hostname, primary edge ID and the decimal `standbyRevision(g)`. Encrypted readiness needs two vantages per enabled protocol, `doh_get`, `doh_post` or `dot`, stage `tls_answer`, synthetic true, resolver ID and decimal applied configuration version. Each pass must attest to chain, hostname and answer on the same connection. Never promote stale, failed or mismatched observations.

Replay unknown, stale, conflicting and passing A3 samples, then introduce a failed primary with both edge acknowledgements. Inspect actual TCP/UDP mappings, missing acknowledgements, concurrent DNS queries and cached answers across restart. Verify drain and removal. Repeat the A1 limits over UDP, TCP, DoT and both DoH methods. Compare B3 null and valid costs, blocked artifacts and conflicting edits. Verify a canary certificate rotation, actual answers from two Iranian networks and rollback. These producer connections and external checks remain release gates.

## Local evidence

macOS arm64, Go 1.27.5, Node 26.15.0, PostgreSQL 16.16 on a private Unix socket, database `pw_c_test_1797351381` with random schemas, synthetic geo files and loopback TLS/DNS fixtures. No production data. The initial Neon runs stopped at quota. Two Codex 3 Terra replacements completed their scopes. Independent Terra review identified health-event scheduling, listener retention and remote preflight issues. Follow-up review confirmed the fixes, including socket duplication on restart.

- `go test ./...` passed on rerun. Earlier intermittent GRE 409 conflicts reproduced with an unmodified base Go overlay in 9 of 30 TestPanelGREDisconnectAndDelete runs. No GRE changes.
- `go test -race ./internal/panel ./internal/store ./internal/dnssrv ./internal/engine ./internal/node ./internal/probe` and `go vet ./...` passed.
- PostgreSQL tests covered 16→19, repeat migration, group round trip, backup/restore, collision and exhaustion, mixed capability, acknowledgement gating, restart, recovery and policy conflicts. Local protocol fixtures covered public and authenticated queries, missing/expired certificates, wrong SNI, renewal, occupied sockets, shared admission and L7 selection.
- In web, `npm ci`, `npm run check`, `node --test tests/packetway-c.test.mjs` and `npm run build` passed. The build produced 12 pages. npm warned about esbuild install-script approval. UI readiness tests do not exercise browser interactions.
- No TimescaleDB, Linux nftables data plane, external A3/B3 feeds, production certificates, public resolver or live game/CDN acceptance. Rehearse a full HTTP restart and cross-node race between preflight and apply on the release platform.
