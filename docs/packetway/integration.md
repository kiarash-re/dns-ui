# PacketWay v1.8.0 candidate integration and operations

The v1.8.0 candidate integrates A, B and C in order. The release operator owns rollback. Field acceptance remains open.

## Combined runtime behavior

The panel registers the observation and cost adapters before workers start. Configure A3 at a 30-second interval for three consecutive one-minute routing windows. Use at least two independent networks, a direct control and an L7 target. Routing uses only fresh samples under the same underlying policy. Delivery-only refreshes preserve the observation revision. The public page evaluates completed paths, excluding intermediate handshake successes.

For C2, enabled DoT and DoH listeners add verified exchanges to the scheduled resolver checks. The vantage connects to the configured resolver IP, validates the configured certificate name and correlates the signed DNS answer. Verify both DoH methods and DoT on each enabled endpoint. Retain plaintext listeners during rollout.

For C3, add one enabled A3 target of kind `l4` per standby group. Use an exact group hostname, group_id, a TLS HTTP canary port covered by both TCP bindings, path, expected_status and a nonempty expected_body. Each vantage needs a dedicated enrolled public IPv4 source that is authorized for the mapping. Never use a shared client address. The panel requests both mappings and compares both paths. A failed primary requires a passing standby and agreement from two networks. A UDP-only service needs a separate TCP canary in its group. The canary does not prove UDP delivery. Keep automatic cutover off until a real TCP and UDP rehearsal succeeds.

B3 uses the provider timezone for partial days. Set `free_bypass` on a tariff only after verifying that direct delivery has no billable transfer charge. C1 then allocates the projected variable bill proportionally to reconciled bytes, excluding fixed fees. This estimates cost exposure. Actual invoice savings depend on thresholds and subsequent usage. Otherwise savings remain null.


## Upgrade preparation

1. Inventory panel and node versions, configuration, DNS answers, L4 mappings, certificates and billing baselines. Take and securely store a protected backup outside the installation directory, and retain the prior binary or image and a compatible restore environment. Test restoration on an isolated system. Backups and report/abuse data contain sensitive information.
2. Rehearse a populated version 16 database through migrations 17, 18 and 19, restart a second time, and test backup and restore, including live and expired reports and standby bindings. Verify the actual release build and embedded assets on the target platform. Phase-local tests do not establish this combined gate.
3. Once a suitable release exists, the normal installer selects the latest GitHub release, verifies its checksum and only updates to a newer version; the panel updater likewise selects the latest release, creates a local backup, verifies the downloaded binary and restarts. Neither selects this candidate by name. Docker installations require pulling the intended image and recreating the container. Nodes normally follow the panel version one at a time; Docker nodes require an image update. Verify each node's version, configuration and capability acknowledgement before enabling new behavior. Do not rely on an automatic local backup as the only recovery copy.
4. Begin with admission off or observe, abuse report/observe, routing shadow, public intake and publication closed, and no new standby activation. Configure only controlled, authorized probe targets. Confirm ordinary answers, preferences, bypasses, L4 mappings and accounting before moving a canary to enforcement or active routing.

## Rollout and field gates

- Verify the A health and B cost adapters are included and functioning in the exact build. Exercise fresh, stale, missing and revision-mismatched observations, recovery, cost data and null savings. Missing evidence must suppress automated changes. Confirm node policy acknowledgements and admission is charged once across UDP, TCP, DoT and both DoH methods.
- From at least two independently verified Iranian networks, check every advertised resolver over UDP and TCP, intended edges and a direct control. Validate DNS answers and the connection, TLS and application stages, signed probe marker compatibility and accounting at real edges. Management health alone is insufficient.
- Before service routing, test three observation windows, isolated and regional failures, all-drained behavior, recovery, and strict and permissive country affinity. Verify actual exit countries using a controlled HTTPS endpoint, including Xray failover, restart and poll loss. Shared NAT and resolvers share affinity identity.
- Reconcile tariffs, path attribution and forecasts with provider records; preserve a full billing cycle of history. Savings remain unknown without a verified counterfactual. Review public labels and notices, privacy and proxy rate limiting before opening publication or intake.
- Canary encrypted DNS with a trusted certificate. Verify DoH GET and POST, DoT, public and authenticated answers, wrong SNI, expiry, renewal, remote preflight/apply races and listener recovery. Publish client setup only when fresh end-to-end evidence attests to the chain, hostname and answer.
- Before L4 standby, upgrade all participating nodes and verify staged TCP/UDP bindings and acknowledgements. Rehearse two-vantage failure, cutover, mappings, restart, failback, drain and DNS TTL with real traffic. Verify Linux nftables data plane and TimescaleDB where used.
- Validate controlled download artifacts and direct vantage, previews, revision conflicts and inverse operation. Rehearse a full restart and test real browser interactions in English and Persian. Real network, carrier, production certificate and live service acceptance remain outstanding until recorded by the operator.

Stop rollout for wrong-country answers, missing acknowledgements, unexpected DNS or L4 behavior, exposed private data, or unexplained billing differences. Record evidence and owner for each gate; do not expand solely on phase-local tests.

## Rollback

Close public intake and publication; disable forecasts and service routing, admission and abuse enforcement, and path monitoring as appropriate. Release outstanding temporary actions and confirm application on connected nodes; disconnected nodes retain actions until local expiry or a new snapshot. For standby, keep both edges running through mapping drain and DNS TTL, restore the intended primary and verify actual mappings before removing standby configuration. Restore prior encrypted listener and certificate settings and verify both plaintext and prior encrypted endpoints.

Save current settings and a protected backup before reverting binaries or images. Keep additive migrations 17–19 and migration history in place; do not assume an older binary can safely read or restore the upgraded database. Rehearse the precise binary/database restore combination in isolation. If restore is necessary, use a compatible restore binary and the tested backup procedure; restoring an older archive can clear the report queue and transient containment incidents. Verify node versions and policy revisions, DNS answers, L4 mappings, limits and accounting before resuming service.

See [Phase A](phase-a.md), [Phase B](phase-b.md), and [Phase C](phase-c.md) for detailed settings, API behavior and the scope of their local evidence.
