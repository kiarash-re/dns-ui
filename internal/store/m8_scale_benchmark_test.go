package store

import (
	"cmp"
	"context"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Read the actual scoped statement without importing panel (which imports store).
// Fail loudly if its composition changes instead of benchmarking a stale copy.
func m8MonitorSQL(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile("../panel/monitor_evidence.go")
	if err != nil {
		t.Fatal(err)
	}
	_, tail, found := strings.Cut(string(src), "const monitorL7EvidenceSQL = `")
	left, tail, joined := strings.Cut(tail, "` + usableDNSAnswerSQL + `")
	right, _, end := strings.Cut(tail, "`")
	if !found || !joined || !end || strings.Contains(left, "`") {
		t.Fatal("review monitorL7EvidenceSQL composition")
	}
	return left + UsableDNSAnswerSQL + right
}

const m8InsertDNS = `INSERT INTO dns_logs
	(id,ts,client,domain,qtype,group_id,node_id,layer,rcode,answer)
	SELECT i+1, now() - (100000-i)*interval '144 ms',
	       host(inet '10.0.0.0' + (pair%10000+1)), 'host'||(pair%1999)||'.test',
	       1, pair%20+1, pair%10+1, CASE WHEN pair%7=0 THEN 2 ELSE 1 END,
	       CASE WHEN pair%13=0 THEN 2 ELSE 0 END,
	       CASE WHEN pair%13=0 THEN '' ELSE '192.0.2.1' END
	FROM (SELECT i, i/2 AS pair FROM generate_series(0,99999) i) s`

// Top traffic query from Analytics in analytics.go.
const m8TopClients = `WITH ranked AS (
	SELECT client_id,CASE WHEN client_id=0 THEN client ELSE '' END AS ip,
		SUM(up)::bigint up,SUM(down)::bigint down
	FROM conn_logs WHERE ts < $2 AND COALESCE(end_ts,ts) >= $1 AND COALESCE(end_ts,ts) < $2
		AND ($3::bigint=0 OR node_id=$3) AND (up>0 OR down>0)
	GROUP BY 1,2 ORDER BY SUM(up)+SUM(down) DESC,client_id,ip LIMIT 10
) SELECT r.client_id,COALESCE(c.name,NULLIF(r.ip,''),r.client_id::text),r.up,r.down
FROM ranked r LEFT JOIN clients c ON c.id=r.client_id ORDER BY r.up+r.down DESC,r.client_id,r.ip`

func TestM8ScaleQueryPlans(t *testing.T) {
	if strings.TrimSpace(os.Getenv("DNS_UI_TEST_DATABASE_URL")) == "" {
		t.Skip("DNS_UI_TEST_DATABASE_URL unset; point it at an isolated PostgreSQL 16+ test database for M8")
	}
	db := OpenTestDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	exec := func(sql string) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	var now time.Time
	var version string
	if err := tx.QueryRow(ctx, "SELECT now(),current_setting('server_version')").Scan(&now, &version); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s, TimescaleDB %t, anchor %s", version, db.HasTimescaleDB(), now.UTC())
	exec(`INSERT INTO nodes(id,name,created) SELECT n,'node-'||n,now() FROM generate_series(1,10) n`)
	exec(`INSERT INTO groups(id,name,node_id,created,updated)
		SELECT n,'group-'||n,(n-1)%10+1,now(),now() FROM generate_series(1,20) n`)
	exec(`INSERT INTO clients(id,name,ips,created,status)
		SELECT n,'client-'||n,jsonb_build_array(host(inet '10.0.0.0'+n)),now(),
		CASE WHEN n%17=0 THEN 'on_hold' ELSE 'active' END FROM generate_series(1,10000) n`)
	exec("ANALYZE clients")
	const dns = `SELECT id,ts,client,cc,domain,qtype,group_id,node_id,layer,rcode,cache,answer,ms,proto
		FROM dns_logs WHERE ts >= $1 AND ts < $2 AND `
	from := now.Add(-4 * time.Hour)
	queries := []struct {
		name, sql string
		args      []any
		wantRows  int
	}{
		{"client", dns + "client=$3 ORDER BY id DESC LIMIT 51", []any{from, now, "10.0.0.42"}, 10},
		{"domain", dns + "domain=$3 ORDER BY id DESC LIMIT 51", []any{from, now, "host42.test"}, 50},
		{"traffic", m8TopClients, []any{now.Add(-time.Hour), now, 0}, 10},
		{"status", analyticsClientStatusSQL, []any{0}, 1},
		{"monitor", m8MonitorSQL(t), []any{now}, 100},
	}

	baseline := map[string]string{}
	for _, arm := range []string{"baseline", "candidate"} {
		if arm == "candidate" {
			exec("TRUNCATE dns_logs")
			exec(`CREATE INDEX m8_dns_l7_ts ON dns_logs(ts DESC)
				WHERE layer=1 AND group_id>0 AND client<>'' AND domain<>''
				AND rcode=0 AND qtype IN (1,28) AND answer<>''`)
		}
		m8Explain(t, ctx, tx, arm+" insert", 1, m8InsertDNS)
		exec("ANALYZE dns_logs")
		if arm == "baseline" {
			// Alternate even/odd clients on each pass through the client list.
			exec(`INSERT INTO conn_logs(id,ts,end_ts,layer,client,client_id,dest,node_id,group_id,up,down,result)
				SELECT id,ts+interval '150 ms',ts+interval '200 ms',layer,client,
				inet(client)-inet '10.0.0.0',domain,node_id,group_id,id%1024,id*2,
				CASE WHEN id%11=0 THEN 'failed' ELSE 'closed' END
				FROM dns_logs WHERE id%4=1+2*(((id-1)/20000)%2) ORDER BY id`)
			exec("ANALYZE conn_logs")
		}
		var clients, dnsRows, connRows int
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM clients),
			(SELECT count(*) FROM dns_logs),(SELECT count(*) FROM conn_logs)`).Scan(&clients, &dnsRows, &connRows); err != nil {
			t.Fatal(err)
		}
		if clients != 10000 || dnsRows != 100000 || connRows != 25000 {
			t.Fatalf("unexpected fixture: %d clients, %d DNS, %d connections", clients, dnsRows, connRows)
		}
		for _, q := range queries {
			// Warm the query and compare ordered rows, including all attribution fields.
			var count int
			var result string
			if err := tx.QueryRow(ctx, "SELECT count(*), json_agg(q)::text FROM ("+q.sql+") q", q.args...).Scan(&count, &result); err != nil {
				t.Fatalf("%s: %v", q.name, err)
			}
			if count != q.wantRows {
				t.Fatalf("%s: got %d rows, want %d", q.name, count, q.wantRows)
			}
			if arm == "baseline" {
				baseline[q.name] = result
			} else if result != baseline[q.name] {
				t.Fatalf("index changed %s results", q.name)
			}
			m8Explain(t, ctx, tx, arm+" "+q.name, 5, q.sql, q.args...)
		}
	}
}

// Report the entire plan from the median execution, with its own buffer counts.
func m8Explain(t *testing.T, ctx context.Context, tx pgx.Tx, label string, n int, query string, args ...any) {
	t.Helper()
	type sample struct {
		ms   float64
		plan string
	}
	var samples []sample
	for range n {
		rows, err := tx.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS, WAL) "+query, args...)
		if err != nil {
			t.Fatal(err)
		}
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		last := lines[len(lines)-1]
		ms, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimPrefix(last, "Execution Time: "), " ms"), 64)
		if err != nil {
			t.Fatalf("%s: %v", last, err)
		}
		samples = append(samples, sample{ms, strings.Join(lines, "\n")})
	}
	slices.SortFunc(samples, func(a, b sample) int { return cmp.Compare(a.ms, b.ms) })
	t.Logf("%s (median of %d)\n%s", label, n, samples[n/2].plan)
}
