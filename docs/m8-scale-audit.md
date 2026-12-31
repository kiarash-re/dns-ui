# M8 scale audit · 10,000 clients

**Keep migration 22.** The trial DNS index saved 1.033 ms on the median scoped monitor query (6.8%) with the same 906 shared buffer hits. It added 6,373,908 WAL bytes (8.9%) per 100,000 DNS rows. That recurring ingestion cost outweighs the small gain on this periodic query. No index or production schema change ships with this audit.

## Reproduce

Run from the repository root with a dedicated PostgreSQL 16+ test URL. The example uses a private Unix socket, an empty temporary cluster and no TCP listener. To exercise TimescaleDB, use a test server with the extension available and check the logged engine flag.

```sh
(
  set -eu
  root=$(mktemp -d /tmp/dns-m8.XXXXXXXX)
  initdb -D "$root/data" --no-locale -E UTF8 -A trust >/dev/null
  pg_ctl -D "$root/data" -o "-c listen_addresses='' -k $root -p 55438" -l "$root/server.log" -w start
  trap 'pg_ctl -D "$root/data" -m fast -w stop && rm -rf "$root"' EXIT
  export DNS_UI_TEST_DATABASE_URL="postgresql:///postgres?host=$root&port=55438&sslmode=disable"
  go test -count=1 -v ./internal/store -run '^TestM8ScaleQueryPlans$'
  go test -count=1 -race -v ./internal/panel -run 'TestSyncFanout|TestClientSync'
)
```

The audit skips when `DNS_UI_TEST_DATABASE_URL` is unset. `OpenTestDB` creates an isolated schema and runs the normal migrations. One rolled-back transaction fixes `now()` for both runs. The test reloads only the synthetic DNS table between runs and creates the following candidate inside the transaction.

```sql
CREATE INDEX m8_dns_l7_ts ON dns_logs(ts DESC)
WHERE layer=1 AND group_id>0 AND client<>'' AND domain<>''
  AND rcode=0 AND qtype IN (1,28) AND answer<>'';
```

## PostgreSQL measurements

Measured on Apple M5, Darwin arm64, Go 1.27.5, PostgreSQL 16.16 (Homebrew), at transaction time 2026-12-31 16:43:48.130757 UTC. TimescaleDB was unavailable. Chunk pruning, compression and sustained production ingest remain unmeasured.

The fixture has 10,000 distinct client addresses, 10 nodes, 20 groups, 1,999 domains, 100,000 DNS records in pairs across four hours and 25,000 matching connection records. It includes L4 and L7 traffic, failed connections, unusable answers and on-hold clients. The test analyzes the tables, warms each query by reading its results, then records the median of five `EXPLAIN (ANALYZE, BUFFERS, WAL)` executions. Both runs returned identical ordered results for all five queries. Buffer counts below come from the root executor node, excluding planning. Times are milliseconds.

| Workload | Rows | Baseline ms | Trial ms | Baseline hits / reads | Trial hits / reads |
|---|---:|---:|---:|---:|---:|
| DNS client, four hours | 10 | 0.006 | 0.007 | 8 / 0 | 8 / 0 |
| DNS domain, four hours | 50 | 0.015 | 0.015 | 28 / 0 | 28 / 0 |
| Top clients by traffic, one hour | 10 | 3.767 | 3.632 | 511 / 0 | 511 / 0 |
| Client status, five minutes | 1 | 1.999 | 1.964 | 197 / 0 | 197 / 0 |
| Scoped L7 evidence, one hour | 100 | 15.191 | 14.158 | 906 / 0 | 906 / 0 |
| DNS insert, one batch per run | 100,000 | 536.792 | 658.621 | 1,578,803 / 6 | 1,737,322 / 7 |

- Exact client and domain filters used the existing composite indexes. Traffic ranking scanned 25,000 connections and grouped 6,250 qualifying rows. Status used the connection primary key for the recent window and a hash join over all clients. The DNS index cannot explain small timing changes on those connection queries.
- The test reads `monitorL7EvidenceSQL` from the panel source and inserts the shared usable-answer predicate. The baseline used a primary-key bitmap scan for 25,000 DNS rows. The trial used the partial index. Both grouped 19,780 qualifying answers into 9,890 scopes and probed `idx_conn_logs_client_ts` for the top 100. All client, normalized domain, group, node and overlap conditions are preserved.
- Single-batch insert timing includes row generation and can vary with cache state. The more direct write-cost indicators were 71,343,330 vs 77,717,238 WAL bytes and 5,176 vs 5,566 dirtied shared blocks. These measurements cover the synthetic insert statement, excluding commit and network costs.

## Panel sync

The old scheduler launched one goroutine per eligible node. The panel now starts up to eight workers on demand, with one queued reference per pending remote. Workers read the latest merged config when dispatched. Manual writes and scheduled full or delta pushes share eight slots. Health checks and polling run independently. The configured per-node deadline (30 s default) starts at dispatch and includes the per-node lock, slot acquisition, hello and any delta fallback. If all slots are occupied, queued work waits for a slot. With three stalls, five workers remain available. A node timeout retains pending work and triggers backoff. Parent cancellation drains queued jobs, joins scheduled workers and avoids false connectivity failures. Portal updates received during a blocked build share one follow-up batch.

The race test uses 12 local mTLS servers, six full writes and six deltas. The first three handlers hang until request cancellation. Healthy handlers wait at a deliberate 50 ms barrier after the first eight requests arrive. The test overrides the manager deadline to one second and leaves the transport at 30 seconds.

| Run | Peak requests | All nine healthy | All workers idle |
|---|---:|---:|---:|
| Original failing test | 12 | 76.406625 ms | Aborted at cap assertion |
| Bounded dispatcher | 8 | 78.603583 ms | 1.0016075 s |

All three slow requests were still active when the nine healthy nodes had acknowledged the new client revision. A separate cancellation run with a four-worker limit and 12 stalled targets drained in 309.916 µs. Only four requests started. The test joined all workers and checked for empty slots, queued work, busy flags and unwanted retry state. These are local observations with the race detector enabled.

## Captured plans

Each read plan below is the complete median sample. PostgreSQL omits zero buffer counters.

<details>
<summary>baseline insert (one batch)</summary>

```text
Insert on dns_logs  (cost=0.00..10500.00 rows=0 width=0) (actual time=536.583..536.583 rows=0 loops=1)
  Buffers: shared hit=1578803 read=6 dirtied=5176 written=5172, temp read=171 written=171
  WAL: records=703729 bytes=71343330
  ->  Function Scan on generate_series i  (cost=0.00..10500.00 rows=100000 width=205) (actual time=2.941..29.145 rows=100000 loops=1)
        Buffers: temp read=171 written=171
Planning Time: 0.042 ms
Execution Time: 536.792 ms
```

</details>

<details>
<summary>baseline client (median of 5)</summary>

```text
Limit  (cost=42.38..42.40 rows=10 width=80) (actual time=0.003..0.003 rows=10 loops=1)
  Buffers: shared hit=8
  ->  Sort  (cost=42.38..42.40 rows=10 width=80) (actual time=0.003..0.003 rows=10 loops=1)
        Sort Key: id DESC
        Sort Method: quicksort  Memory: 26kB
        Buffers: shared hit=8
        ->  Bitmap Heap Scan on dns_logs  (cost=4.55..42.21 rows=10 width=80) (actual time=0.001..0.002 rows=10 loops=1)
              Recheck Cond: ((client = '10.0.0.42'::text) AND (ts >= '2026-12-31 16:13:48.130757+03:30'::timestamp with time zone) AND (ts < '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone))
              Heap Blocks: exact=5
              Buffers: shared hit=8
              ->  Bitmap Index Scan on idx_dns_logs_client_ts  (cost=0.00..4.54 rows=10 width=0) (actual time=0.001..0.001 rows=10 loops=1)
                    Index Cond: ((client = '10.0.0.42'::text) AND (ts >= '2026-12-31 16:13:48.130757+03:30'::timestamp with time zone) AND (ts < '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone))
                    Buffers: shared hit=3
Planning:
  Buffers: shared hit=6
Planning Time: 0.022 ms
Execution Time: 0.006 ms
```

</details>

<details>
<summary>baseline domain (median of 5)</summary>

```text
Limit  (cost=179.28..179.41 rows=50 width=80) (actual time=0.009..0.011 rows=50 loops=1)
  Buffers: shared hit=28
  ->  Sort  (cost=179.28..179.41 rows=50 width=80) (actual time=0.009..0.010 rows=50 loops=1)
        Sort Key: id DESC
        Sort Method: quicksort  Memory: 31kB
        Buffers: shared hit=28
        ->  Bitmap Heap Scan on dns_logs  (cost=5.06..177.87 rows=50 width=80) (actual time=0.003..0.007 rows=50 loops=1)
              Recheck Cond: ((domain = 'host42.test'::text) AND (ts >= '2026-12-31 16:13:48.130757+03:30'::timestamp with time zone) AND (ts < '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone))
              Heap Blocks: exact=25
              Buffers: shared hit=28
              ->  Bitmap Index Scan on idx_dns_logs_domain_ts  (cost=0.00..5.04 rows=50 width=0) (actual time=0.003..0.003 rows=50 loops=1)
                    Index Cond: ((domain = 'host42.test'::text) AND (ts >= '2026-12-31 16:13:48.130757+03:30'::timestamp with time zone) AND (ts < '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone))
                    Buffers: shared hit=3
Planning:
  Buffers: shared hit=6
Planning Time: 0.023 ms
Execution Time: 0.015 ms
```

</details>

<details>
<summary>baseline traffic (median of 5)</summary>

```text
Sort  (cost=1134.97..1135.00 rows=10 width=96) (actual time=3.762..3.762 rows=10 loops=1)
  Sort Key: ((((sum(conn_logs.up))::bigint) + ((sum(conn_logs.down))::bigint))) DESC, conn_logs.client_id, (CASE WHEN (conn_logs.client_id = 0) THEN conn_logs.client ELSE ''::text END)
  Sort Method: quicksort  Memory: 25kB
  Buffers: shared hit=511
  ->  Nested Loop Left Join  (cost=1055.84..1134.81 rows=10 width=96) (actual time=3.757..3.761 rows=10 loops=1)
        Buffers: shared hit=511
        ->  Limit  (cost=1055.55..1055.58 rows=10 width=88) (actual time=3.756..3.756 rows=10 loops=1)
              Buffers: shared hit=481
              ->  Sort  (cost=1055.55..1055.87 rows=125 width=88) (actual time=3.756..3.756 rows=10 loops=1)
                    Sort Key: ((sum(conn_logs.up) + sum(conn_logs.down))) DESC, conn_logs.client_id, (CASE WHEN (conn_logs.client_id = 0) THEN conn_logs.client ELSE ''::text END)
                    Sort Method: top-N heapsort  Memory: 26kB
                    Buffers: shared hit=481
                    ->  GroupAggregate  (cost=1048.17..1052.85 rows=125 width=88) (actual time=1.702..3.016 rows=6250 loops=1)
                          Group Key: conn_logs.client_id, (CASE WHEN (conn_logs.client_id = 0) THEN conn_logs.client ELSE ''::text END)
                          Buffers: shared hit=481
                          ->  Sort  (cost=1048.17..1048.48 rows=125 width=56) (actual time=1.701..1.805 rows=6250 loops=1)
                                Sort Key: conn_logs.client_id, (CASE WHEN (conn_logs.client_id = 0) THEN conn_logs.client ELSE ''::text END)
                                Sort Method: quicksort  Memory: 534kB
                                Buffers: shared hit=481
                                ->  Seq Scan on conn_logs  (cost=0.00..1043.81 rows=125 width=56) (actual time=0.897..1.392 rows=6250 loops=1)
                                      Filter: ((ts < '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone) AND (COALESCE(end_ts, ts) >= '2026-12-31 19:13:48.130757+03:30'::timestamp with time zone) AND (COALESCE(end_ts, ts) < '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone) AND ((up > 0) OR (down > 0)))
                                      Rows Removed by Filter: 18750
                                      Buffers: shared hit=481
        ->  Index Scan using clients_pkey on clients c  (cost=0.29..7.90 rows=1 width=19) (actual time=0.000..0.000 rows=1 loops=10)
              Index Cond: (id = conn_logs.client_id)
              Buffers: shared hit=30
Planning:
  Buffers: shared hit=5
Planning Time: 0.047 ms
Execution Time: 3.767 ms
```

</details>

<details>
<summary>baseline status (median of 5)</summary>

```text
Aggregate  (cost=1949.99..1950.00 rows=1 width=32) (actual time=1.992..1.993 rows=1 loops=1)
  Buffers: shared hit=197
  ->  Hash Left Join  (cost=541.72..849.99 rows=10000 width=33) (actual time=0.103..1.174 rows=10000 loops=1)
        Hash Cond: (clients.id = conn_logs.client_id)
        Buffers: shared hit=197
        ->  Seq Scan on clients  (cost=0.00..282.00 rows=10000 width=33) (actual time=0.001..0.619 rows=10000 loops=1)
              Buffers: shared hit=182
        ->  Hash  (cost=535.89..535.89 rows=467 width=8) (actual time=0.101..0.101 rows=474 loops=1)
              Buckets: 1024  Batches: 1  Memory Usage: 27kB
              Buffers: shared hit=15
              ->  HashAggregate  (cost=531.22..535.89 rows=467 width=8) (actual time=0.072..0.088 rows=474 loops=1)
                    Group Key: conn_logs.client_id
                    Batches: 1  Memory Usage: 73kB
                    Buffers: shared hit=15
                    ->  Bitmap Heap Scan on conn_logs  (cost=16.32..530.03 rows=474 width=8) (actual time=0.007..0.048 rows=474 loops=1)
                          Recheck Cond: (ts >= (now() - '00:05:00'::interval))
                          Filter: ((client_id <> 0) AND (result = ANY ('{closed,traffic}'::text[])))
                          Rows Removed by Filter: 47
                          Heap Blocks: exact=11
                          Buffers: shared hit=15
                          ->  Bitmap Index Scan on conn_logs_pkey  (cost=0.00..16.20 rows=521 width=0) (actual time=0.006..0.006 rows=521 loops=1)
                                Index Cond: (ts >= (now() - '00:05:00'::interval))
                                Buffers: shared hit=4
Planning:
  Buffers: shared hit=2
Planning Time: 0.047 ms
Execution Time: 1.999 ms
```

</details>

<details>
<summary>baseline monitor (median of 5)</summary>

```text
GroupAggregate  (cost=4469.75..4636.11 rows=15 width=195) (actual time=15.003..15.171 rows=100 loops=1)
  Group Key: (count(*)), (lower(rtrim(TRIM(BOTH FROM dns_logs.domain), '.'::text))), dns_logs.group_id, dns_logs.node_id, dns_logs.client, (min(dns_logs.ts)), (max(dns_logs.ts))
  Buffers: shared hit=906
  ->  Incremental Sort  (cost=4469.75..4634.65 rows=15 width=130) (actual time=15.000..15.129 rows=100 loops=1)
        Sort Key: (count(*)) DESC, (lower(rtrim(TRIM(BOTH FROM dns_logs.domain), '.'::text))), dns_logs.group_id, dns_logs.node_id, dns_logs.client, (min(dns_logs.ts)), (max(dns_logs.ts))
        Presorted Key: (count(*)), (lower(rtrim(TRIM(BOTH FROM dns_logs.domain), '.'::text))), dns_logs.group_id, dns_logs.node_id, dns_logs.client
        Full-sort Groups: 4  Sort Method: quicksort  Average Memory: 28kB  Peak Memory: 28kB
        Buffers: shared hit=906
        ->  Nested Loop Left Join  (cost=4458.01..4633.97 rows=15 width=130) (actual time=14.931..15.105 rows=100 loops=1)
              Buffers: shared hit=906
              ->  Limit  (cost=4453.70..4453.73 rows=15 width=83) (actual time=14.925..14.930 rows=100 loops=1)
                    Buffers: shared hit=456
                    ->  Sort  (cost=4453.70..4453.73 rows=15 width=83) (actual time=14.925..14.927 rows=100 loops=1)
                          Sort Key: (count(*)) DESC, (lower(rtrim(TRIM(BOTH FROM dns_logs.domain), '.'::text))), dns_logs.group_id, dns_logs.node_id, dns_logs.client
                          Sort Method: top-N heapsort  Memory: 41kB
                          Buffers: shared hit=456
                          ->  GroupAggregate  (cost=4451.80..4453.40 rows=15 width=83) (actual time=11.950..14.157 rows=9890 loops=1)
                                Group Key: dns_logs.client, (lower(rtrim(TRIM(BOTH FROM dns_logs.domain), '.'::text))), dns_logs.group_id, dns_logs.node_id
                                Filter: (count(*) >= 2)
                                Buffers: shared hit=456
                                ->  Sort  (cost=4451.80..4451.91 rows=46 width=67) (actual time=11.948..12.279 rows=19780 loops=1)
                                      Sort Key: dns_logs.client, (lower(rtrim(TRIM(BOTH FROM dns_logs.domain), '.'::text))), dns_logs.group_id, dns_logs.node_id
                                      Sort Method: quicksort  Memory: 2262kB
                                      Buffers: shared hit=456
                                      ->  Bitmap Heap Scan on dns_logs  (cost=639.06..4450.53 rows=46 width=67) (actual time=0.381..8.316 rows=19780 loops=1)
                                            Recheck Cond: ((ts >= ('2026-12-31 20:13:48.130757+03:30'::timestamp with time zone - '01:00:00'::interval)) AND (ts <= '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone))
                                            Filter: ((group_id > 0) AND (client <> ''::text) AND (domain <> ''::text) AND (qtype = ANY ('{1,28}'::integer[])) AND (answer <> ''::text) AND (layer = 1) AND (rcode = 0) AND (POSITION(('/'::text) IN (answer)) = 0) AND CASE WHEN pg_input_is_valid(TRIM(BOTH FROM answer), 'inet'::text) THEN CASE qtype WHEN 1 THEN ((family((TRIM(BOTH FROM answer))::inet) = 4) AND ((TRIM(BOTH FROM answer))::inet <> '0.0.0.0'::inet)) WHEN 28 THEN ((family((TRIM(BOTH FROM answer))::inet) = 6) AND ((TRIM(BOTH FROM answer))::inet <> '::'::inet)) ELSE false END ELSE false END)
                                            Rows Removed by Filter: 5220
                                            Heap Blocks: exact=358
                                            Buffers: shared hit=456
                                            ->  Bitmap Index Scan on dns_logs_pkey  (cost=0.00..639.05 rows=25075 width=0) (actual time=0.366..0.366 rows=25000 loops=1)
                                                  Index Cond: ((ts >= ('2026-12-31 20:13:48.130757+03:30'::timestamp with time zone - '01:00:00'::interval)) AND (ts <= '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone))
                                                  Buffers: shared hit=98
              ->  Bitmap Heap Scan on conn_logs c  (cost=4.31..12.01 rows=1 width=79) (actual time=0.001..0.001 rows=1 loops=100)
                    Recheck Cond: ((client = dns_logs.client) AND (ts <= '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone))
                    Filter: ((layer = 1) AND (COALESCE(end_ts, ts) >= (min(dns_logs.ts))) AND (node_id = dns_logs.node_id) AND (COALESCE(end_ts, ts) >= ('2026-12-31 20:13:48.130757+03:30'::timestamp with time zone - '01:00:00'::interval)) AND ((group_id = dns_logs.group_id) OR (group_id = 0)) AND (lower(rtrim(TRIM(BOTH FROM dest), '.'::text)) = (lower(rtrim(TRIM(BOTH FROM dns_logs.domain), '.'::text)))))
                    Rows Removed by Filter: 2
                    Heap Blocks: exact=250
                    Buffers: shared hit=450
                    ->  Bitmap Index Scan on idx_conn_logs_client_ts  (cost=0.00..4.31 rows=2 width=0) (actual time=0.001..0.001 rows=2 loops=100)
                          Index Cond: ((client = dns_logs.client) AND (ts <= '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone))
                          Buffers: shared hit=200
Planning:
  Buffers: shared hit=9
Planning Time: 0.144 ms
Execution Time: 15.191 ms
```

</details>

<details>
<summary>candidate insert (one batch)</summary>

```text
Insert on dns_logs  (cost=0.00..10500.00 rows=0 width=0) (actual time=658.433..658.433 rows=0 loops=1)
  Buffers: shared hit=1737322 read=7 dirtied=5566 written=5561, temp read=171 written=171
  WAL: records=783237 bytes=77717238
  ->  Function Scan on generate_series i  (cost=0.00..10500.00 rows=100000 width=205) (actual time=2.846..29.746 rows=100000 loops=1)
        Buffers: temp read=171 written=171
Planning Time: 0.031 ms
Execution Time: 658.621 ms
```

</details>

<details>
<summary>candidate client (median of 5)</summary>

```text
Limit  (cost=42.38..42.40 rows=10 width=80) (actual time=0.004..0.004 rows=10 loops=1)
  Buffers: shared hit=8
  ->  Sort  (cost=42.38..42.40 rows=10 width=80) (actual time=0.004..0.004 rows=10 loops=1)
        Sort Key: id DESC
        Sort Method: quicksort  Memory: 26kB
        Buffers: shared hit=8
        ->  Bitmap Heap Scan on dns_logs  (cost=4.55..42.21 rows=10 width=80) (actual time=0.002..0.003 rows=10 loops=1)
              Recheck Cond: ((client = '10.0.0.42'::text) AND (ts >= '2026-12-31 16:13:48.130757+03:30'::timestamp with time zone) AND (ts < '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone))
              Heap Blocks: exact=5
              Buffers: shared hit=8
              ->  Bitmap Index Scan on idx_dns_logs_client_ts  (cost=0.00..4.54 rows=10 width=0) (actual time=0.002..0.002 rows=10 loops=1)
                    Index Cond: ((client = '10.0.0.42'::text) AND (ts >= '2026-12-31 16:13:48.130757+03:30'::timestamp with time zone) AND (ts < '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone))
                    Buffers: shared hit=3
Planning:
  Buffers: shared hit=6
Planning Time: 0.026 ms
Execution Time: 0.007 ms
```

</details>

<details>
<summary>candidate domain (median of 5)</summary>

```text
Limit  (cost=179.28..179.41 rows=50 width=80) (actual time=0.008..0.011 rows=50 loops=1)
  Buffers: shared hit=28
  ->  Sort  (cost=179.28..179.41 rows=50 width=80) (actual time=0.008..0.009 rows=50 loops=1)
        Sort Key: id DESC
        Sort Method: quicksort  Memory: 31kB
        Buffers: shared hit=28
        ->  Bitmap Heap Scan on dns_logs  (cost=5.06..177.87 rows=50 width=80) (actual time=0.004..0.007 rows=50 loops=1)
              Recheck Cond: ((domain = 'host42.test'::text) AND (ts >= '2026-12-31 16:13:48.130757+03:30'::timestamp with time zone) AND (ts < '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone))
              Heap Blocks: exact=25
              Buffers: shared hit=28
              ->  Bitmap Index Scan on idx_dns_logs_domain_ts  (cost=0.00..5.04 rows=50 width=0) (actual time=0.003..0.003 rows=50 loops=1)
                    Index Cond: ((domain = 'host42.test'::text) AND (ts >= '2026-12-31 16:13:48.130757+03:30'::timestamp with time zone) AND (ts < '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone))
                    Buffers: shared hit=3
Planning:
  Buffers: shared hit=6
Planning Time: 0.025 ms
Execution Time: 0.015 ms
```

</details>

<details>
<summary>candidate traffic (median of 5)</summary>

```text
Sort  (cost=1134.97..1135.00 rows=10 width=96) (actual time=3.626..3.626 rows=10 loops=1)
  Sort Key: ((((sum(conn_logs.up))::bigint) + ((sum(conn_logs.down))::bigint))) DESC, conn_logs.client_id, (CASE WHEN (conn_logs.client_id = 0) THEN conn_logs.client ELSE ''::text END)
  Sort Method: quicksort  Memory: 25kB
  Buffers: shared hit=511
  ->  Nested Loop Left Join  (cost=1055.84..1134.81 rows=10 width=96) (actual time=3.621..3.625 rows=10 loops=1)
        Buffers: shared hit=511
        ->  Limit  (cost=1055.55..1055.58 rows=10 width=88) (actual time=3.620..3.621 rows=10 loops=1)
              Buffers: shared hit=481
              ->  Sort  (cost=1055.55..1055.87 rows=125 width=88) (actual time=3.620..3.621 rows=10 loops=1)
                    Sort Key: ((sum(conn_logs.up) + sum(conn_logs.down))) DESC, conn_logs.client_id, (CASE WHEN (conn_logs.client_id = 0) THEN conn_logs.client ELSE ''::text END)
                    Sort Method: top-N heapsort  Memory: 26kB
                    Buffers: shared hit=481
                    ->  GroupAggregate  (cost=1048.17..1052.85 rows=125 width=88) (actual time=1.599..2.903 rows=6250 loops=1)
                          Group Key: conn_logs.client_id, (CASE WHEN (conn_logs.client_id = 0) THEN conn_logs.client ELSE ''::text END)
                          Buffers: shared hit=481
                          ->  Sort  (cost=1048.17..1048.48 rows=125 width=56) (actual time=1.598..1.706 rows=6250 loops=1)
                                Sort Key: conn_logs.client_id, (CASE WHEN (conn_logs.client_id = 0) THEN conn_logs.client ELSE ''::text END)
                                Sort Method: quicksort  Memory: 534kB
                                Buffers: shared hit=481
                                ->  Seq Scan on conn_logs  (cost=0.00..1043.81 rows=125 width=56) (actual time=0.823..1.292 rows=6250 loops=1)
                                      Filter: ((ts < '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone) AND (COALESCE(end_ts, ts) >= '2026-12-31 19:13:48.130757+03:30'::timestamp with time zone) AND (COALESCE(end_ts, ts) < '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone) AND ((up > 0) OR (down > 0)))
                                      Rows Removed by Filter: 18750
                                      Buffers: shared hit=481
        ->  Index Scan using clients_pkey on clients c  (cost=0.29..7.90 rows=1 width=19) (actual time=0.000..0.000 rows=1 loops=10)
              Index Cond: (id = conn_logs.client_id)
              Buffers: shared hit=30
Planning:
  Buffers: shared hit=5
Planning Time: 0.054 ms
Execution Time: 3.632 ms
```

</details>

<details>
<summary>candidate status (median of 5)</summary>

```text
Aggregate  (cost=1949.99..1950.00 rows=1 width=32) (actual time=1.955..1.955 rows=1 loops=1)
  Buffers: shared hit=197
  ->  Hash Left Join  (cost=541.72..849.99 rows=10000 width=33) (actual time=0.101..1.157 rows=10000 loops=1)
        Hash Cond: (clients.id = conn_logs.client_id)
        Buffers: shared hit=197
        ->  Seq Scan on clients  (cost=0.00..282.00 rows=10000 width=33) (actual time=0.001..0.603 rows=10000 loops=1)
              Buffers: shared hit=182
        ->  Hash  (cost=535.89..535.89 rows=467 width=8) (actual time=0.099..0.100 rows=474 loops=1)
              Buckets: 1024  Batches: 1  Memory Usage: 27kB
              Buffers: shared hit=15
              ->  HashAggregate  (cost=531.22..535.89 rows=467 width=8) (actual time=0.070..0.085 rows=474 loops=1)
                    Group Key: conn_logs.client_id
                    Batches: 1  Memory Usage: 73kB
                    Buffers: shared hit=15
                    ->  Bitmap Heap Scan on conn_logs  (cost=16.32..530.03 rows=474 width=8) (actual time=0.008..0.046 rows=474 loops=1)
                          Recheck Cond: (ts >= (now() - '00:05:00'::interval))
                          Filter: ((client_id <> 0) AND (result = ANY ('{closed,traffic}'::text[])))
                          Rows Removed by Filter: 47
                          Heap Blocks: exact=11
                          Buffers: shared hit=15
                          ->  Bitmap Index Scan on conn_logs_pkey  (cost=0.00..16.20 rows=521 width=0) (actual time=0.007..0.007 rows=521 loops=1)
                                Index Cond: (ts >= (now() - '00:05:00'::interval))
                                Buffers: shared hit=4
Planning:
  Buffers: shared hit=2
Planning Time: 0.053 ms
Execution Time: 1.964 ms
```

</details>

<details>
<summary>candidate monitor (median of 5)</summary>

```text
GroupAggregate  (cost=2112.94..2279.30 rows=15 width=195) (actual time=13.983..14.140 rows=100 loops=1)
  Group Key: (count(*)), (lower(rtrim(TRIM(BOTH FROM dns_logs.domain), '.'::text))), dns_logs.group_id, dns_logs.node_id, dns_logs.client, (min(dns_logs.ts)), (max(dns_logs.ts))
  Buffers: shared hit=906
  ->  Incremental Sort  (cost=2112.94..2277.84 rows=15 width=130) (actual time=13.980..14.101 rows=100 loops=1)
        Sort Key: (count(*)) DESC, (lower(rtrim(TRIM(BOTH FROM dns_logs.domain), '.'::text))), dns_logs.group_id, dns_logs.node_id, dns_logs.client, (min(dns_logs.ts)), (max(dns_logs.ts))
        Presorted Key: (count(*)), (lower(rtrim(TRIM(BOTH FROM dns_logs.domain), '.'::text))), dns_logs.group_id, dns_logs.node_id, dns_logs.client
        Full-sort Groups: 4  Sort Method: quicksort  Average Memory: 28kB  Peak Memory: 28kB
        Buffers: shared hit=906
        ->  Nested Loop Left Join  (cost=2101.20..2277.17 rows=15 width=130) (actual time=13.916..14.085 rows=100 loops=1)
              Buffers: shared hit=906
              ->  Limit  (cost=2096.89..2096.93 rows=15 width=83) (actual time=13.912..13.916 rows=100 loops=1)
                    Buffers: shared hit=456
                    ->  Sort  (cost=2096.89..2096.93 rows=15 width=83) (actual time=13.911..13.914 rows=100 loops=1)
                          Sort Key: (count(*)) DESC, (lower(rtrim(TRIM(BOTH FROM dns_logs.domain), '.'::text))), dns_logs.group_id, dns_logs.node_id, dns_logs.client
                          Sort Method: top-N heapsort  Memory: 41kB
                          Buffers: shared hit=456
                          ->  GroupAggregate  (cost=2094.99..2096.60 rows=15 width=83) (actual time=11.080..13.152 rows=9890 loops=1)
                                Group Key: dns_logs.client, (lower(rtrim(TRIM(BOTH FROM dns_logs.domain), '.'::text))), dns_logs.group_id, dns_logs.node_id
                                Filter: (count(*) >= 2)
                                Buffers: shared hit=456
                                ->  Sort  (cost=2094.99..2095.11 rows=46 width=67) (actual time=11.079..11.410 rows=19780 loops=1)
                                      Sort Key: dns_logs.client, (lower(rtrim(TRIM(BOTH FROM dns_logs.domain), '.'::text))), dns_logs.group_id, dns_logs.node_id
                                      Sort Method: quicksort  Memory: 2262kB
                                      Buffers: shared hit=456
                                      ->  Index Scan using m8_dns_l7_ts on dns_logs  (cost=0.29..2093.72 rows=46 width=67) (actual time=0.007..7.381 rows=19780 loops=1)
                                            Index Cond: ((ts >= ('2026-12-31 20:13:48.130757+03:30'::timestamp with time zone - '01:00:00'::interval)) AND (ts <= '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone))
                                            Filter: ((POSITION(('/'::text) IN (answer)) = 0) AND CASE WHEN pg_input_is_valid(TRIM(BOTH FROM answer), 'inet'::text) THEN CASE qtype WHEN 1 THEN ((family((TRIM(BOTH FROM answer))::inet) = 4) AND ((TRIM(BOTH FROM answer))::inet <> '0.0.0.0'::inet)) WHEN 28 THEN ((family((TRIM(BOTH FROM answer))::inet) = 6) AND ((TRIM(BOTH FROM answer))::inet <> '::'::inet)) ELSE false END ELSE false END)
                                            Buffers: shared hit=456
              ->  Bitmap Heap Scan on conn_logs c  (cost=4.31..12.01 rows=1 width=79) (actual time=0.001..0.001 rows=1 loops=100)
                    Recheck Cond: ((client = dns_logs.client) AND (ts <= '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone))
                    Filter: ((layer = 1) AND (COALESCE(end_ts, ts) >= (min(dns_logs.ts))) AND (node_id = dns_logs.node_id) AND (COALESCE(end_ts, ts) >= ('2026-12-31 20:13:48.130757+03:30'::timestamp with time zone - '01:00:00'::interval)) AND ((group_id = dns_logs.group_id) OR (group_id = 0)) AND (lower(rtrim(TRIM(BOTH FROM dest), '.'::text)) = (lower(rtrim(TRIM(BOTH FROM dns_logs.domain), '.'::text)))))
                    Rows Removed by Filter: 2
                    Heap Blocks: exact=250
                    Buffers: shared hit=450
                    ->  Bitmap Index Scan on idx_conn_logs_client_ts  (cost=0.00..4.31 rows=2 width=0) (actual time=0.001..0.001 rows=2 loops=100)
                          Index Cond: ((client = dns_logs.client) AND (ts <= '2026-12-31 20:13:48.130757+03:30'::timestamp with time zone))
                          Buffers: shared hit=200
Planning:
  Buffers: shared hit=9
Planning Time: 0.162 ms
Execution Time: 14.158 ms
```

</details>
