# Smart DNS reliability controls

All three controls start off. Existing rules and node preferences survive upgrade. The panel stores settings in existing JSON records. No schema migration or live routing change is required to start observing.

## Check the Iran path before recommending DIRECT

In **DNS → Discovery**, enable direct quality checks. The discovery settings API accepts `direct_quality_enabled`, `direct_max_latency_ms` (default 400) and `direct_max_ratio` (default 2).

The panel first checks vantage geography, reachability and blocking evidence. For an otherwise open result, either of these conditions triggers `degraded_direct`.

- Iran latency exceeds the absolute limit.
- Iran latency exceeds the configured multiple of a positive foreign latency.

For example, 736 ms from Iran and 348 ms abroad exceeds both defaults even when both return HTTP 200. The duration includes DNS, TCP, TLS and the bounded response read. A single measurement can flag a domain. Repeat the probe from a representative network before changing policy. Run MCP `probe_domain` to see the result and reason. Earlier open observations are reassessed when used for recommendations. Reprobe to refresh the recorded status.

## Guard global bypass additions

Enable `bypass_guard_enabled` in **Settings → DNS**. Check existing rules separately, including broad parent patterns that cover storefronts. Enabling the guard does not remove a rule already in service.

A guarded download recommendation needs at least two closed transfers, 20 MiB downloaded, an average of 5 MiB downloaded per closed connection and 80% downstream traffic. PacketWay’s existing checks for an approved artifact and matching direct and edge evidence still apply. A fast homepage or a CDN-looking name alone cannot qualify. Storefront, community, login, API and account hosts are protected even when their traffic is large.

Use the review control in Settings for an addition. Manual review evaluates the last 24 hours. Review any missing evidence, protected host, degraded probe or broad pattern warning. Prefer a single download host to a wildcard. MCP clients use the following workflow.

1. Call `preview_domain_policy` with `action=global_bypass`, an exact `domain` and the desired `pattern`. Inspect the before and after routes and warnings.
2. Submit `review_discovered_domain` with the same scope, the preview revision as `expected_revision` and `confirm_global=true`. Supply `confirm_wildcard` or `confirm_bypass_risk` only after explicitly approving the corresponding warning.
3. Save the operation ID. Check persistence, application and individual node results. If a preference or policy changed concurrently, preview again.
4. To reverse the change, preview with `rollback_of` set to the operation ID. Apply the inverse with `mode=rollback`, its preview revision and the requested confirmations.

## Observe DNS-to-edge links

1. Upgrade the panel and DNS source nodes. In **DNS → Groups → Proactive DNS monitoring**, enable probes and add the Iran-to-edge paths for each resolver and each candidate, including the primary. Keep legacy DNS failover and service routing settings independent. Their existing behavior continues in observe mode.
2. Set a preferred edge on the DNS node. In **DNS → PacketWay Monitoring → DNS edge quality**, choose **Observe only**. Check both primary and standby during quiet and peak hours. MCP `get_edge_quality` returns the same snapshot. The API supports GET and PUT at `/api/v1/packetway/edge-quality`. PUT takes the full `config` and the `revision` returned by GET.
3. Verify Telegram delivery and check that proposed edges are appropriate for all affected groups. Choose **Automatic failover** only after reviewing the observations. This setting covers all configured resolver paths. For a canary, configure paths only for the intended resolver before enabling automatic switching.

Each minute the DNS node makes three enrolled TLS probes per configured link, independently of the current DNS answer. Latency spans TCP connect, TLS handshake and the first reply. The panel computes p95 and jitter (p95 minus the lower median) from successful samples and the error percentage from all attempts. This measures the network path to the edge probe port. Application throughput, service-specific blocking and residential ISP experience require separate checks. Missing RPC results, unsupported peers and old nodes reporting only averages cannot prove a link healthy or degraded.

| Setting | Default | Effect |
| --- | ---: | --- |
| `p95_ms` | 400 | Latency limit in milliseconds |
| `jitter_ms` | 150 | Jitter limit in milliseconds |
| `error_percent` | 20 | Failed exchange percentage |
| `min_samples` | 2 | Minimum observations in a batch |
| `bad_windows` | 3 | Consecutive bad batches to degrade, or healthy batches to establish a candidate |
| `good_windows` | 5 | Consecutive recovery batches |
| `cooldown_seconds` | 600 | Minimum time between switches |
| `failback_seconds` | 900 | Continuous recovery time before returning to the original preference |

The table and ranking use a rolling aggregate of the last `bad_windows` batches. Each one-minute batch counts only once toward the streak. A batch at or above any limit is bad. Recovery requires all three metrics at or below 75% of their limits. Missing batches break streaks. Offline edges remain subject to existing availability handling. A candidate must be online and eligible for every affected L7 group. Explicit group overrides remain in place. The panel ranks healthy candidates by loss, p95 and jitter, saves the new preference with an audit entry and sends metrics to configured Telegram. A queued delivery appears as pending. Check node synchronization if the resolver has yet to acknowledge the change.

To stop switching, select **Off**. The most recent saved preference remains in effect. To return immediately, restore the intended preference manually and check node synchronization. A restart preserves switch ownership and cooldown, then collects fresh windows before deciding again.
