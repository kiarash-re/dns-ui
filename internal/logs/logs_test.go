package logs

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/miekg/dns"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestNextIDMonotonic(t *testing.T) {
	l := &Logs{}
	const goroutines = 8
	const perG = 2000
	ms := time.Now().UnixMilli()

	results := make([][]int64, goroutines)
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func(idx int) {
			defer wg.Done()
			ids := make([]int64, perG)
			for i := 0; i < perG; i++ {
				ids[i] = l.NextID(ms)
			}
			results[idx] = ids
		}(g)
	}
	wg.Wait()

	seen := make(map[int64]struct{}, goroutines*perG)
	for _, ids := range results {
		for i, id := range ids {
			if i > 0 && id <= ids[i-1] {
				t.Fatalf("non-monotonic id within goroutine: %d <= %d", id, ids[i-1])
			}
			if _, dup := seen[id]; dup {
				t.Fatalf("duplicate id: %d", id)
			}
			seen[id] = struct{}{}
		}
	}
	if len(seen) != goroutines*perG {
		t.Fatalf("got %d unique ids, want %d", len(seen), goroutines*perG)
	}
}

func TestBatchWriteCopyAndRollups(t *testing.T) {
	db := store.OpenTestDB(t)
	l := New(db, 1024, testLogger())

	baseTS := time.Now().UTC().Truncate(time.Minute).Add(15 * time.Second).UnixMilli()
	bucketSec := baseTS / 60000 * 60

	batch1 := []any{
		Query{
			ID:      l.NextID(baseTS),
			TS:      baseTS,
			Client:  "10.0.0.1",
			CC:      "US",
			Name:    "API.Example.COM",
			Type:    dns.TypeA,
			GroupID: 1,
			NodeID:  2,
			Layer:   L7,
			Rcode:   dns.RcodeSuccess,
			Cache:   true,
			Answer:  "1.2.3.4",
			MS:      15,
			Proto:   "udp",
		},
		Query{
			ID:      l.NextID(baseTS + 100),
			TS:      baseTS + 100,
			Client:  "10.0.0.2",
			CC:      "US",
			Name:    "slow.example.com",
			Type:    dns.TypeA,
			GroupID: 1,
			NodeID:  2,
			Layer:   L7,
			Rcode:   dns.RcodeSuccess,
			Cache:   false,
			Answer:  "1.2.3.5",
			MS:      150,
			Proto:   "doh",
		},
		Conn{
			ID:      l.NextID(baseTS + 200),
			TS:      baseTS + 200,
			End:     0, // open
			Layer:   L7,
			Client:  "10.0.0.1",
			CC:      "US",
			Dest:    "api.example.com",
			Port:    443,
			Proto:   "tcp",
			NodeID:  2,
			GroupID: 1,
			Pool:    "default",
			Up:      1000,
			Down:    2000,
			Result:  "open",
		},
		Conn{
			ID:      l.NextID(baseTS + 300),
			TS:      baseTS + 300,
			End:     baseTS + 1300,
			Layer:   L4,
			Client:  "10.0.0.2",
			CC:      "DE",
			Dest:    "93.184.216.34",
			Port:    80,
			Proto:   "tcp",
			NodeID:  2,
			GroupID: 1,
			Pool:    "p1",
			Up:      500,
			Down:    1500,
			Result:  "closed",
		},
		Traffic{
			Minute: bucketSec,
			NodeID: 2,
			Layer:  L7,
			Up:     1000,
			Down:   2000,
			Conns:  1,
		},
		Traffic{
			Minute: bucketSec,
			NodeID: 2,
			Layer:  L7,
			Up:     500,
			Down:   700,
			Conns:  2,
		},
	}

	ctx := context.Background()
	if err := l.write(ctx, batch1); err != nil {
		t.Fatalf("write batch1: %v", err)
	}

	// Second batch in the same bucket to verify ON CONFLICT DO UPDATE accumulation.
	batch2 := []any{
		Query{
			ID:      l.NextID(baseTS + 400),
			TS:      baseTS + 400,
			Client:  "10.0.0.1",
			CC:      "US",
			Name:    "third.example.com",
			Type:    dns.TypeAAAA,
			GroupID: 1,
			NodeID:  2,
			Layer:   L7,
			Rcode:   dns.RcodeSuccess,
			Cache:   true,
			Answer:  "::1",
			MS:      120,
			Proto:   "udp",
		},
		Traffic{
			Minute: bucketSec,
			NodeID: 2,
			Layer:  L7,
			Up:     250,
			Down:   300,
			Conns:  3,
		},
	}
	if err := l.write(ctx, batch2); err != nil {
		t.Fatalf("write batch2: %v", err)
	}

	var dnsCount, connCount int
	if err := db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM dns_logs`).Scan(&dnsCount); err != nil {
		t.Fatalf("count dns_logs: %v", err)
	}
	if dnsCount != 3 {
		t.Fatalf("dns_logs count = %d, want 3", dnsCount)
	}
	if err := db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM conn_logs`).Scan(&connCount); err != nil {
		t.Fatalf("count conn_logs: %v", err)
	}
	if connCount != 2 {
		t.Fatalf("conn_logs count = %d, want 2", connCount)
	}

	var n, ms, hits, slow int64
	if err := db.Pool.QueryRow(ctx,
		`SELECT n, ms, hits, slow FROM roll_dns WHERE bucket=$1 AND node_id=2 AND group_id=1 AND layer=$2 AND cc='US' AND rcode=0`,
		time.Unix(bucketSec, 0).UTC(), int16(L7),
	).Scan(&n, &ms, &hits, &slow); err != nil {
		t.Fatalf("query roll_dns: %v", err)
	}
	if n != 3 || ms != 285 || hits != 2 || slow != 2 {
		t.Fatalf("roll_dns = (n=%d, ms=%d, hits=%d, slow=%d), want (3, 285, 2, 2)", n, ms, hits, slow)
	}

	var up, down, conns int64
	if err := db.Pool.QueryRow(ctx,
		`SELECT up, down, conns FROM roll_traffic WHERE bucket=$1 AND node_id=2 AND layer=$2`,
		time.Unix(bucketSec, 0).UTC(), int16(L7),
	).Scan(&up, &down, &conns); err != nil {
		t.Fatalf("query roll_traffic: %v", err)
	}
	if up != 1750 || down != 3000 || conns != 6 {
		t.Fatalf("roll_traffic = (up=%d, down=%d, conns=%d), want (1750, 3000, 6)", up, down, conns)
	}
}

func TestQueriesFiltersAndAggregations(t *testing.T) {
	db := store.OpenTestDB(t)
	l := New(db, 1024, testLogger())

	t0 := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second).UnixMilli()
	dnsBatch := []any{
		Query{ID: l.NextID(t0), TS: t0, Client: "10.0.0.1", CC: "US", Name: "Alpha.Example.COM", Type: dns.TypeA, GroupID: 1, NodeID: 1, Layer: Direct, Rcode: dns.RcodeSuccess, Cache: true, Answer: "1.1.1.1", MS: 10, Proto: "udp"},
		Query{ID: l.NextID(t0 + 1000), TS: t0 + 1000, Client: "10.0.0.2", CC: "DE", Name: "beta.example.com", Type: dns.TypeAAAA, GroupID: 2, NodeID: 1, Layer: L7, Rcode: dns.RcodeNameError, Cache: false, Answer: "", MS: 250, Proto: "doh"},
		Query{ID: l.NextID(t0 + 2000), TS: t0 + 2000, Client: "10.0.0.1", CC: "US", Name: "gamma.test.org", Type: dns.TypeA, GroupID: 1, NodeID: 2, Layer: L4, Rcode: dns.RcodeSuccess, Cache: false, Answer: "2.2.2.2", MS: 120, Proto: "tcp"},
		Query{ID: l.NextID(t0 + 3000), TS: t0 + 3000, Client: "10.0.0.3", CC: "FR", Name: "delta.example.com", Type: dns.TypeA, GroupID: 2, NodeID: 2, Layer: L7, Rcode: dns.RcodeSuccess, Cache: true, Answer: "3.3.3.3", MS: 30, Proto: "udp"},
		Query{ID: l.NextID(t0 + 4000), TS: t0 + 4000, Client: "10.0.0.2", CC: "US", Name: "epsilon.other.net", Type: dns.TypeMX, GroupID: 1, NodeID: 1, Layer: Direct, Rcode: dns.RcodeServerFailure, Cache: false, Answer: "", MS: 500, Proto: "dot"},
	}
	connBatch := []any{
		Conn{ID: l.NextID(t0), TS: t0, End: 0, Layer: L7, Client: "10.0.0.1", CC: "US", Dest: "alpha.example.com", Port: 443, Proto: "tcp", NodeID: 1, GroupID: 1, Pool: "p1", Up: 100, Down: 200, Result: "open"},
		Conn{ID: l.NextID(t0 + 1000), TS: t0 + 1000, End: t0 + 1500, Layer: L4, Client: "10.0.0.2", CC: "DE", Dest: "93.184.216.34", Port: 80, Proto: "tcp", NodeID: 2, GroupID: 2, Pool: "p2", Up: 300, Down: 400, Result: "closed"},
		Conn{ID: l.NextID(t0 + 2000), TS: t0 + 2000, End: t0 + 2100, Layer: L7, Client: "10.0.0.3", CC: "US", Dest: "beta.example.com", Port: 443, Proto: "udp", NodeID: 1, GroupID: 1, Pool: "p1", Up: 50, Down: 50, Result: "refused"},
	}
	if err := l.write(context.Background(), append(dnsBatch, connBatch...)); err != nil {
		t.Fatalf("seed write: %v", err)
	}

	// Cursor pagination over ListDNS
	p1, next1, err := l.ListDNS(Filter{}, 0, 0, 2)
	if err != nil {
		t.Fatalf("ListDNS p1: %v", err)
	}
	if len(p1) != 2 || next1 == 0 {
		t.Fatalf("p1 len=%d next=%d, want len=2 next!=0", len(p1), next1)
	}
	if p1[0].Name != "epsilon.other.net" || p1[1].Name != "delta.example.com" {
		t.Fatalf("unexpected p1 order: %q, %q", p1[0].Name, p1[1].Name)
	}

	p2, next2, err := l.ListDNS(Filter{}, next1, 0, 2)
	if err != nil {
		t.Fatalf("ListDNS p2: %v", err)
	}
	if len(p2) != 2 || next2 == 0 {
		t.Fatalf("p2 len=%d next=%d, want len=2 next!=0", len(p2), next2)
	}

	p3, next3, err := l.ListDNS(Filter{}, next2, 0, 2)
	if err != nil {
		t.Fatalf("ListDNS p3: %v", err)
	}
	if len(p3) != 1 || next3 != 0 || p3[0].Name != "alpha.example.com" {
		t.Fatalf("p3 = %+v next=%d, want 1 row alpha.example.com next=0", p3, next3)
	}

	// Offset pagination
	po, _, err := l.ListDNS(Filter{}, 0, 2, 2)
	if err != nil {
		t.Fatalf("ListDNS offset: %v", err)
	}
	if len(po) != 2 || po[0].Name != "gamma.test.org" {
		t.Fatalf("offset result = %+v, want gamma.test.org first", po)
	}

	// Time range From/To
	inRange, _, err := l.ListDNS(Filter{From: t0 + 1000, To: t0 + 3000}, 0, 0, 10)
	if err != nil {
		t.Fatalf("ListDNS range: %v", err)
	}
	if len(inRange) != 2 {
		t.Fatalf("range len = %d, want 2", len(inRange))
	}

	// Case-insensitive Text search
	textRes, _, err := l.ListDNS(Filter{Text: "ExAmPlE"}, 0, 0, 10)
	if err != nil {
		t.Fatalf("ListDNS text: %v", err)
	}
	if len(textRes) != 3 {
		t.Fatalf("text search len = %d, want 3", len(textRes))
	}

	// Filter chips: cache hit, Not, Text chip, ms > / <
	hits, _, err := l.ListDNS(Filter{F: []Cond{{K: "cache", Vals: []string{"hit"}}}}, 0, 0, 10)
	if err != nil || len(hits) != 2 {
		t.Fatalf("cache hit len=%d err=%v, want 2", len(hits), err)
	}
	notHits, _, err := l.ListDNS(Filter{F: []Cond{{K: "cache", Not: true, Vals: []string{"hit"}}}}, 0, 0, 10)
	if err != nil || len(notHits) != 3 {
		t.Fatalf("not cache hit len=%d err=%v, want 3", len(notHits), err)
	}
	qnameChip, _, err := l.ListDNS(Filter{F: []Cond{{K: "qname", Text: "GAMMA"}}}, 0, 0, 10)
	if err != nil || len(qnameChip) != 1 || qnameChip[0].Name != "gamma.test.org" {
		t.Fatalf("qname chip = %+v err=%v", qnameChip, err)
	}
	slowRows, _, err := l.ListDNS(Filter{F: []Cond{{K: "ms", Op: ">", N: 100}}}, 0, 0, 10)
	if err != nil || len(slowRows) != 3 {
		t.Fatalf("ms > 100 len=%d err=%v, want 3", len(slowRows), err)
	}
	fastRows, _, err := l.ListDNS(Filter{F: []Cond{{K: "ms", Op: "<", N: 50}}}, 0, 0, 10)
	if err != nil || len(fastRows) != 2 {
		t.Fatalf("ms < 50 len=%d err=%v, want 2", len(fastRows), err)
	}
	emptyVals, _, err := l.ListDNS(Filter{F: []Cond{{K: "cc", Vals: []string{}}}}, 0, 0, 10)
	if err != nil || len(emptyVals) != 0 {
		t.Fatalf("empty vals len=%d err=%v, want 0", len(emptyVals), err)
	}

	// ListConns: open (End == 0) vs closed (End > 0)
	conns, nextC, err := l.ListConns(Filter{}, 0, 0, 10)
	if err != nil || len(conns) != 3 || nextC != 0 {
		t.Fatalf("ListConns len=%d next=%d err=%v", len(conns), nextC, err)
	}
	if conns[2].End != 0 || conns[1].End != t0+1500 {
		t.Fatalf("conn end_ts mismatch: open.End=%d closed.End=%d", conns[2].End, conns[1].End)
	}

	// Count (uncapped and capped)
	cnt, capped, err := l.Count("dns", Filter{}, 10)
	if err != nil || cnt != 5 || capped {
		t.Fatalf("Count uncapped = (%d, %v, %v), want (5, false, nil)", cnt, capped, err)
	}
	cnt, capped, err = l.Count("dns", Filter{}, 3)
	if err != nil || cnt != 3 || !capped {
		t.Fatalf("Count capped = (%d, %v, %v), want (3, true, nil)", cnt, capped, err)
	}

	// Values (ignores condition on fk itself)
	cacheVals, err := l.Values("dns", "cache", Filter{F: []Cond{{K: "cache", Vals: []string{"hit"}}}}, 100)
	if err != nil || len(cacheVals) != 2 {
		t.Fatalf("Values(cache) = %+v err=%v", cacheVals, err)
	}
	if cacheVals[0].V != "miss" || cacheVals[0].N != 3 || cacheVals[1].V != "hit" || cacheVals[1].N != 2 {
		t.Fatalf("Values(cache) unexpected: %+v", cacheVals)
	}
	modeVals, err := l.Values("dns", "mode", Filter{}, 100)
	if err != nil || len(modeVals) != 3 {
		t.Fatalf("Values(mode) = %+v err=%v", modeVals, err)
	}
	typeVals, err := l.Values("dns", "type", Filter{}, 100)
	if err != nil || len(typeVals) != 3 || typeVals[0].V != "A" || typeVals[0].N != 3 {
		t.Fatalf("Values(type) = %+v err=%v", typeVals, err)
	}
	rcodeVals, err := l.Values("dns", "rcode", Filter{}, 100)
	if err != nil || len(rcodeVals) != 3 || rcodeVals[0].V != "NOERROR" || rcodeVals[0].N != 3 {
		t.Fatalf("Values(rcode) = %+v err=%v", rcodeVals, err)
	}

	// SummaryOf
	dnsSum, err := l.SummaryOf("dns", Filter{}, 100)
	if err != nil {
		t.Fatalf("SummaryOf dns: %v", err)
	}
	if dnsSum.N != 5 || dnsSum.Capped || dnsSum.Proxied != 3 || dnsSum.Countries != 3 || dnsSum.P95 != 500 {
		t.Fatalf("SummaryOf dns = %+v, want N=5 Capped=false Proxied=3 Countries=3 P95=500", dnsSum)
	}
	connSum, err := l.SummaryOf("conn", Filter{}, 100)
	if err != nil {
		t.Fatalf("SummaryOf conn: %v", err)
	}
	if connSum.N != 3 || connSum.Capped || connSum.Open != 1 || connSum.Bytes != 1100 || connSum.Countries != 2 {
		t.Fatalf("SummaryOf conn = %+v, want N=3 Capped=false Open=1 Bytes=1100 Countries=2", connSum)
	}
}

func TestDBOutageNonBlocking(t *testing.T) {
	db := store.OpenTestDB(t)
	l := New(db, 1024, testLogger())
	l.flushInterval = 50 * time.Millisecond
	l.flushTimeout = 500 * time.Millisecond

	// Simulate complete DB outage by closing pool before writing.
	db.Pool.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.Run(ctx)
	}()

	const goroutines = 10
	const perG = 10000
	start := time.Now()
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perG; i++ {
				l.AddQuery(Query{
					Client: "10.0.0.1",
					CC:     "US",
					Name:   "outage.example.com",
					Type:   dns.TypeA,
					Proto:  "udp",
				})
			}
		}(g)
	}
	wg.Wait()
	elapsed := time.Since(start)
	// Under -race with 10 contending goroutines, 100k locked ring insertions take ~150-300ms;
	// any DB-outage blocking on the DNS hot path would stall for seconds.
	if elapsed >= 2*time.Second {
		t.Fatalf("100k AddQuery calls took %v, want < 2s (must never block DNS hot path)", elapsed)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not exit after cancel during DB outage")
	}

	if l.Stats().LastDropUnix == 0 {
		t.Fatal("missing last drop timestamp during outage")
	}
	if l.Dropped() <= 0 {
		t.Fatalf("Dropped() = %d, want > 0 during DB outage", l.Dropped())
	}
}

func TestGracefulShutdownFlushesAll(t *testing.T) {
	db := store.OpenTestDB(t)
	l := New(db, 1024, testLogger())
	// Long flush interval so only shutdown drain flushes the buffered events.
	l.flushInterval = 10 * time.Minute
	l.batchSize = 5000

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.Run(ctx)
	}()

	nowMS := time.Now().UTC().UnixMilli()
	bucketSec := nowMS / 60000 * 60

	for i := 0; i < 2500; i++ {
		l.AddQuery(Query{
			TS:      nowMS,
			Client:  "10.1.0.1",
			CC:      "US",
			Name:    fmt.Sprintf("q%d.example.com", i),
			Type:    dns.TypeA,
			GroupID: 1,
			NodeID:  1,
			Layer:   L7,
			Rcode:   dns.RcodeSuccess,
			Cache:   i%2 == 0,
			MS:      10,
			Proto:   "udp",
		})
	}
	for i := 0; i < 500; i++ {
		l.AddConn(Conn{
			TS:      nowMS,
			End:     nowMS + 100,
			Layer:   L7,
			Client:  "10.1.0.1",
			CC:      "US",
			Dest:    fmt.Sprintf("c%d.example.com", i),
			Port:    443,
			Proto:   "tcp",
			NodeID:  1,
			GroupID: 1,
			Up:      10,
			Down:    20,
			Result:  "closed",
		})
	}
	for i := 0; i < 10; i++ {
		l.AddTraffic(Traffic{
			Minute: bucketSec,
			NodeID: 1,
			Layer:  L7,
			Up:     100,
			Down:   200,
			Conns:  1,
		})
	}

	// Cancel immediately and wait for graceful drain.
	cancel()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("Run did not finish draining within 15s")
	}

	if d := l.Dropped(); d != 0 {
		t.Fatalf("Dropped() = %d, want 0", d)
	}

	bg := context.Background()
	var dnsCount, connCount int
	var rollDNSCount, rollTrafficConns int64
	if err := db.Pool.QueryRow(bg, `SELECT COUNT(*) FROM dns_logs`).Scan(&dnsCount); err != nil {
		t.Fatalf("count dns_logs: %v", err)
	}
	if err := db.Pool.QueryRow(bg, `SELECT COUNT(*) FROM conn_logs`).Scan(&connCount); err != nil {
		t.Fatalf("count conn_logs: %v", err)
	}
	if err := db.Pool.QueryRow(bg, `SELECT COALESCE(SUM(n), 0) FROM roll_dns`).Scan(&rollDNSCount); err != nil {
		t.Fatalf("sum roll_dns: %v", err)
	}
	if err := db.Pool.QueryRow(bg, `SELECT COALESCE(SUM(conns), 0) FROM roll_traffic`).Scan(&rollTrafficConns); err != nil {
		t.Fatalf("sum roll_traffic: %v", err)
	}

	if dnsCount != 2500 {
		t.Fatalf("dns_logs count = %d, want 2500", dnsCount)
	}
	if connCount != 500 {
		t.Fatalf("conn_logs count = %d, want 500", connCount)
	}
	if rollDNSCount != 2500 {
		t.Fatalf("roll_dns sum(n) = %d, want 2500", rollDNSCount)
	}
	if rollTrafficConns != 10 {
		t.Fatalf("roll_traffic sum(conns) = %d, want 10", rollTrafficConns)
	}
}

func TestPrunePlainPGFallback(t *testing.T) {
	db := store.OpenTestDB(t, func(cfg *store.Config) {
		cfg.DisableTimescale = true
	})
	if db.TimescaleDB {
		t.Fatal("expected db.TimescaleDB == false with DisableTimescale=true")
	}
	l := New(db, 1024, testLogger())

	ctx := context.Background()
	oldTime := time.Now().UTC().AddDate(0, 0, -45).Truncate(time.Minute)
	newTime := time.Now().UTC().AddDate(0, 0, -2).Truncate(time.Minute)

	// Seed dns_logs, conn_logs, roll_dns, roll_traffic via Logs.write
	seed := []any{
		Query{ID: l.NextID(oldTime.UnixMilli()), TS: oldTime.UnixMilli(), Client: "10.0.0.1", CC: "US", Name: "old.example.com", Type: dns.TypeA, GroupID: 1, NodeID: 1, Layer: L7, Rcode: 0, Proto: "udp"},
		Query{ID: l.NextID(newTime.UnixMilli()), TS: newTime.UnixMilli(), Client: "10.0.0.1", CC: "US", Name: "new.example.com", Type: dns.TypeA, GroupID: 1, NodeID: 1, Layer: L7, Rcode: 0, Proto: "udp"},
		Conn{ID: l.NextID(oldTime.UnixMilli()), TS: oldTime.UnixMilli(), Layer: L7, Client: "10.0.0.1", CC: "US", Dest: "old.example.com", Port: 443, Proto: "tcp", NodeID: 1, GroupID: 1, Result: "closed"},
		Conn{ID: l.NextID(newTime.UnixMilli()), TS: newTime.UnixMilli(), Layer: L7, Client: "10.0.0.1", CC: "US", Dest: "new.example.com", Port: 443, Proto: "tcp", NodeID: 1, GroupID: 1, Result: "closed"},
		Traffic{Minute: oldTime.Unix(), NodeID: 1, Layer: L7, Up: 100, Down: 200, Conns: 1},
		Traffic{Minute: newTime.Unix(), NodeID: 1, Layer: L7, Up: 300, Down: 400, Conns: 2},
	}
	if err := l.write(ctx, seed); err != nil {
		t.Fatalf("seed write: %v", err)
	}

	// Seed syslog and audit directly
	if _, err := db.Pool.Exec(ctx, `INSERT INTO syslog (id, ts, level, comp, msg) VALUES (1, $1, 'info', 'test', 'old'), (2, $2, 'info', 'test', 'new')`, oldTime, newTime); err != nil {
		t.Fatalf("seed syslog: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO audit (id, ts, kind, event, details, ip, cc, result) VALUES (1, $1, 'auth', 'login', '', '1.1.1.1', 'US', 'ok'), (2, $2, 'auth', 'login', '', '1.1.1.1', 'US', 'ok')`, oldTime, newTime); err != nil {
		t.Fatalf("seed audit: %v", err)
	}

	pruned, err := l.Prune(31)
	if err != nil {
		t.Fatalf("Prune(31): %v", err)
	}
	if pruned != 8 {
		t.Fatalf("Prune(31) deleted %d rows, want 8", pruned)
	}

	for _, tbl := range []string{"dns_logs", "conn_logs", "roll_dns", "roll_traffic", "roll_outbound_traffic", "roll_domain_traffic", "syslog", "audit"} {
		var count int
		if err := db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM `+tbl).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", tbl, err)
		}
		if count != 1 {
			t.Fatalf("table %s count after prune = %d, want 1", tbl, count)
		}
	}
}

func TestRingAfterReturnsNewestInOldestFirstOrder(t *testing.T) {
	r := newRing[Query](16)
	for i := int64(1); i <= 25; i++ {
		r.push(Query{ID: i, Name: "q"})
	}
	got := r.after(20, 3, func(q Query) int64 { return q.ID })
	if len(got) != 3 || got[0].ID != 23 || got[1].ID != 24 || got[2].ID != 25 {
		t.Fatalf("after(20, 3) = %+v, want IDs [23,24,25]", got)
	}
	got2 := r.after(23, 10, func(q Query) int64 { return q.ID })
	if len(got2) != 2 || got2[0].ID != 24 || got2[1].ID != 25 {
		t.Fatalf("after(23, 10) = %+v, want IDs [24,25]", got2)
	}
}

func TestWhereTimeWindowFiltersOnTimestampOnly(t *testing.T) {
	t0 := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	t1 := time.Date(2026, 5, 2, 0, 0, 0, 0, time.UTC).UnixMilli()
	t2 := time.Date(2026, 5, 3, 0, 0, 0, 0, time.UTC).UnixMilli()

	// Default mode: filters strictly on t.ts, never t.id, so a connection starting before midnight
	// and ingested after midnight is never dropped between [t0, t1) and [t1, t2).
	w1, a1, err := connKind.where(Filter{From: t0, To: t1}, "")
	if err != nil {
		t.Fatalf("connKind.where [t0,t1): %v", err)
	}
	if strings.Contains(w1, "t.id") {
		t.Fatalf("where clause must not filter on t.id, got: %s", w1)
	}
	if !strings.Contains(w1, "t.ts>=$1") || !strings.Contains(w1, "t.ts<$2") {
		t.Fatalf("unexpected where clause for [t0,t1): %s", w1)
	}
	if len(a1.args) != 2 {
		t.Fatalf("got %d args, want 2", len(a1.args))
	}

	// Verify a late-ingested connection spanning midnight matches [t0, t1) and not [t1, t2).
	l := New(nil, 32, testLogger())
	startMS := t1 - 5*60*1000
	endMS := t1 + 5*60*1000
	spanning := Conn{
		ID:  l.NextID(endMS),
		TS:  startMS,
		End: endMS,
	}
	inWindow := func(c Conn, from, to int64) bool {
		return c.TS >= from && c.TS < to
	}
	if !inWindow(spanning, t0, t1) {
		t.Fatal("spanning connection must belong to [t0, t1)")
	}
	if inWindow(spanning, t1, t2) {
		t.Fatal("spanning connection must not belong to [t1, t2) in default start-time mode")
	}

	// Overlap mode for connKind: includes connections whose [ts, end_ts] overlaps [t1, t2).
	wOverlap, aOverlap, err := connKind.where(Filter{From: t1, To: t2, Overlap: true}, "")
	if err != nil {
		t.Fatalf("connKind.where overlap: %v", err)
	}
	if strings.Contains(wOverlap, "t.id") {
		t.Fatalf("overlap where clause must not filter on t.id, got: %s", wOverlap)
	}
	if !strings.Contains(wOverlap, "COALESCE(t.end_ts,t.ts)>=$1") || !strings.Contains(wOverlap, "t.ts<$2") {
		t.Fatalf("unexpected overlap where clause: %s", wOverlap)
	}
	if len(aOverlap.args) != 2 {
		t.Fatalf("overlap args = %d, want 2", len(aOverlap.args))
	}

	// DNS queries also filter strictly on t.ts (never t.id).
	wDNS, _, err := dnsKind.where(Filter{From: t0, To: t1}, "")
	if err != nil {
		t.Fatalf("dnsKind.where: %v", err)
	}
	if strings.Contains(wDNS, "t.id") {
		t.Fatalf("dns where clause must not filter on t.id, got: %s", wDNS)
	}
}

func TestWindowBoundarySpanningConnectionDB(t *testing.T) {
	db := store.OpenTestDB(t)
	l := New(db, 1024, testLogger())

	t1 := time.Now().UTC().Truncate(time.Hour)
	t0 := t1.Add(-12 * time.Hour)
	t2 := t1.Add(12 * time.Hour)

	startMS := t1.Add(-5 * time.Minute).UnixMilli()
	endMS := t1.Add(5 * time.Minute).UnixMilli()
	// ID is assigned at ingestion time (after t1), while TS is the start time (before t1).
	spanning := Conn{
		ID:     l.NextID(endMS),
		TS:     startMS,
		End:    endMS,
		Layer:  L7,
		Client: "10.0.0.9",
		CC:     "US",
		Dest:   "spanning.example.com",
		Port:   443,
		Proto:  "tcp",
		NodeID: 1,
		Result: "closed",
	}
	if err := l.write(context.Background(), []any{spanning}); err != nil {
		t.Fatalf("write spanning conn: %v", err)
	}

	earlier, _, err := l.ListConns(Filter{From: t0.UnixMilli(), To: t1.UnixMilli()}, 0, 0, 10)
	if err != nil {
		t.Fatalf("ListConns earlier window: %v", err)
	}
	if len(earlier) != 1 || earlier[0].ID != spanning.ID {
		t.Fatalf("earlier window = %+v, want spanning conn %d", earlier, spanning.ID)
	}

	later, _, err := l.ListConns(Filter{From: t1.UnixMilli(), To: t2.UnixMilli()}, 0, 0, 10)
	if err != nil {
		t.Fatalf("ListConns later window: %v", err)
	}
	if len(later) != 0 {
		t.Fatalf("later window (default mode) = %+v, want 0", later)
	}

	laterOverlap, _, err := l.ListConns(Filter{From: t1.UnixMilli(), To: t2.UnixMilli(), Overlap: true}, 0, 0, 10)
	if err != nil {
		t.Fatalf("ListConns later overlap window: %v", err)
	}
	if len(laterOverlap) != 1 || laterOverlap[0].ID != spanning.ID {
		t.Fatalf("later overlap window = %+v, want spanning conn %d", laterOverlap, spanning.ID)
	}
}

func TestLiveCursorConcurrentPublishersNeverSkipEvents(t *testing.T) {
	const (
		publishers = 8
		perPub     = 400
		total      = publishers * perPub
	)
	l := New(nil, total+64, testLogger())

	seenDNS := make(map[int64]struct{}, total)
	seenConn := make(map[int64]struct{}, total)
	stopReaders := make(chan struct{})
	var readerWG sync.WaitGroup

	readerWG.Add(2)
	go func() {
		defer readerWG.Done()
		var cursor int64
		for {
			res := l.RecentQueriesMeta(cursor, 5000)
			if res.Gap {
				t.Errorf("unexpected DNS ring gap with capacity > total")
				return
			}
			for _, q := range res.Items {
				if q.ID <= cursor {
					t.Errorf("non-monotonic DNS cursor progression: %d <= %d", q.ID, cursor)
					return
				}
				if _, dup := seenDNS[q.ID]; dup {
					t.Errorf("duplicate DNS id observed: %d", q.ID)
					return
				}
				seenDNS[q.ID] = struct{}{}
				cursor = q.ID
			}
			select {
			case <-stopReaders:
				// Final drain after all publishers finished.
				for _, q := range l.RecentQueriesMeta(cursor, 5000).Items {
					if q.ID <= cursor {
						t.Errorf("non-monotonic DNS id on final drain: %d <= %d", q.ID, cursor)
						return
					}
					seenDNS[q.ID] = struct{}{}
					cursor = q.ID
				}
				return
			default:
			}
		}
	}()

	go func() {
		defer readerWG.Done()
		var cursor int64
		for {
			res := l.RecentConnsMeta(cursor, 5000)
			if res.Gap {
				t.Errorf("unexpected conn ring gap with capacity > total")
				return
			}
			for _, c := range res.Items {
				if c.ID <= cursor {
					t.Errorf("non-monotonic conn cursor progression: %d <= %d", c.ID, cursor)
					return
				}
				if _, dup := seenConn[c.ID]; dup {
					t.Errorf("duplicate conn id observed: %d", c.ID)
					return
				}
				seenConn[c.ID] = struct{}{}
				cursor = c.ID
			}
			select {
			case <-stopReaders:
				for _, c := range l.RecentConnsMeta(cursor, 5000).Items {
					if c.ID <= cursor {
						t.Errorf("non-monotonic conn id on final drain: %d <= %d", c.ID, cursor)
						return
					}
					seenConn[c.ID] = struct{}{}
					cursor = c.ID
				}
				return
			default:
			}
		}
	}()

	var pubWG sync.WaitGroup
	pubWG.Add(publishers)
	for p := 0; p < publishers; p++ {
		go func(pid int) {
			defer pubWG.Done()
			for i := 0; i < perPub; i++ {
				l.AddQuery(Query{
					Client: "10.0.0.1",
					Name:   fmt.Sprintf("p%d-%d.example.com", pid, i),
					Type:   dns.TypeA,
					Proto:  "udp",
				})
				l.AddConn(Conn{
					Client: "10.0.0.1",
					Dest:   fmt.Sprintf("c%d-%d.example.com", pid, i),
					Port:   443,
					Proto:  "tcp",
					Result: "closed",
				})
			}
		}(p)
	}
	pubWG.Wait()
	close(stopReaders)
	readerWG.Wait()

	if len(seenDNS) != total {
		t.Fatalf("DNS reader saw %d events, want %d (skipped %d)", len(seenDNS), total, total-len(seenDNS))
	}
	if len(seenConn) != total {
		t.Fatalf("conn reader saw %d events, want %d (skipped %d)", len(seenConn), total, total-len(seenConn))
	}
}

func TestLiveCursorReportsOverwrittenHistoryAndTruncation(t *testing.T) {
	l := New(nil, 16, testLogger())
	ids := make([]int64, 40)
	for i := 0; i < 40; i++ {
		l.AddQuery(Query{Name: fmt.Sprintf("q%d.example.com", i), Type: dns.TypeA})
		last := l.LastQueries(1)
		ids[i] = last[0].ID
	}

	// Ring holds the last 16 entries: ids[24]..ids[39]. ids[0]..ids[23] were overwritten.
	// Cursor older than evicted max (ids[10]) must report Gap=true and Truncated=true.
	gapRes := l.RecentQueriesMeta(ids[10], 100)
	if !gapRes.Gap || !gapRes.Truncated {
		t.Fatalf("after evicted cursor: Gap=%v Truncated=%v, want true/true", gapRes.Gap, gapRes.Truncated)
	}
	if gapRes.OldestID != ids[24] {
		t.Fatalf("OldestID = %d, want %d", gapRes.OldestID, ids[24])
	}
	if len(gapRes.Items) != 16 || gapRes.Items[0].ID != ids[24] || gapRes.Items[15].ID != ids[39] {
		t.Fatalf("gapRes items len=%d range=[%d..%d], want 16 [%d..%d]", len(gapRes.Items), gapRes.Items[0].ID, gapRes.Items[len(gapRes.Items)-1].ID, ids[24], ids[39])
	}

	// Cursor equal to the last evicted entry (ids[23]): all subsequent entries (ids[24]..ids[39])
	// are still in the ring, so Gap=false and Truncated=false.
	exactRes := l.RecentQueriesMeta(ids[23], 100)
	if exactRes.Gap || exactRes.Truncated {
		t.Fatalf("after exact eviction boundary: Gap=%v Truncated=%v, want false/false", exactRes.Gap, exactRes.Truncated)
	}
	if len(exactRes.Items) != 16 {
		t.Fatalf("exactRes len = %d, want 16", len(exactRes.Items))
	}

	// Limit smaller than available new entries: Gap=false, Truncated=true, returns newest n.
	cappedRes := l.RecentQueriesMeta(ids[23], 5)
	if cappedRes.Gap || !cappedRes.Truncated {
		t.Fatalf("capped read: Gap=%v Truncated=%v, want false/true", cappedRes.Gap, cappedRes.Truncated)
	}
	if len(cappedRes.Items) != 5 || cappedRes.Items[0].ID != ids[35] || cappedRes.Items[4].ID != ids[39] {
		t.Fatalf("cappedRes = %+v, want ids[35..39]", cappedRes.Items)
	}
}

func TestLogStatsDropCausesAndQueueDepth(t *testing.T) {
	l := New(nil, 16, testLogger())
	l.in = make(chan any, 2)

	for i := 0; i < 5; i++ {
		l.AddQuery(Query{Name: fmt.Sprintf("q%d.example.com", i)})
	}
	st := l.Stats()
	if st.QueueCap != 2 || st.QueueLen != 2 {
		t.Fatalf("queue cap/len = %d/%d, want 2/2", st.QueueCap, st.QueueLen)
	}
	if st.LastDropUnix == 0 {
		t.Fatal("missing last drop timestamp on queue overflow")
	}
	if st.DroppedQueue != 3 || st.DroppedWrite != 0 || st.Dropped != 3 {
		t.Fatalf("drop stats = %+v, want queue=3 write=0 total=3", st)
	}
	if l.Dropped() != 3 {
		t.Fatalf("Dropped() = %d, want 3", l.Dropped())
	}
}

func TestTrafficCountersSurvivePruneAndRestartDB(t *testing.T) {
	db := store.OpenTestDB(t, func(cfg *store.Config) {
		cfg.DisableTimescale = true
	})
	l := New(db, 1024, testLogger())
	ctx := context.Background()

	oldTS := time.Now().UTC().AddDate(0, 0, -45).Truncate(time.Minute).UnixMilli()
	newTS := time.Now().UTC().AddDate(0, 0, -1).Truncate(time.Minute).UnixMilli()

	// Ingest old traffic (will be pruned) + recent traffic.
	batch1 := []any{
		Conn{ID: l.NextID(oldTS), TS: oldTS, End: oldTS + 1000, Layer: L7, Client: "10.0.0.1", Dest: "old.example.com", Port: 443, Proto: "tcp", NodeID: 1, ViaXray: false, Up: 1000, Down: 2000, Result: "closed"},
		Conn{ID: l.NextID(newTS), TS: newTS, End: newTS + 1000, Layer: L7, Client: "10.0.0.1", Dest: "new.example.com", Port: 443, Proto: "tcp", NodeID: 1, ViaXray: false, Up: 300, Down: 400, Result: "closed"},
	}
	if err := l.write(ctx, batch1); err != nil {
		t.Fatalf("write batch1: %v", err)
	}

	totals1, err := db.NodeTrafficTotals(ctx)
	if err != nil || len(totals1) != 1 || totals1[0].Up != 1300 || totals1[0].Down != 2400 {
		t.Fatalf("totals1 = %+v err=%v, want up=1300 down=2400", totals1, err)
	}

	// Prune old rows (>31 days). roll_outbound_traffic loses the old row, but node_traffic_totals must not.
	if _, err := l.Prune(31); err != nil {
		t.Fatalf("Prune(31): %v", err)
	}

	totalsAfterPrune, err := db.NodeTrafficTotals(ctx)
	if err != nil || len(totalsAfterPrune) != 1 || totalsAfterPrune[0].Up != 1300 || totalsAfterPrune[0].Down != 2400 {
		t.Fatalf("totals after prune = %+v err=%v, want unchanged up=1300 down=2400", totalsAfterPrune, err)
	}

	// Simulate restart with a brand new Logs instance and ingest new traffic.
	l2 := New(db, 1024, testLogger())
	nowTS := time.Now().UTC().UnixMilli()
	batch2 := []any{
		Conn{ID: l2.NextID(nowTS), TS: nowTS, End: nowTS + 500, Layer: L7, Client: "10.0.0.2", Dest: "after.example.com", Port: 443, Proto: "tcp", NodeID: 1, ViaXray: false, Up: 500, Down: 900, Result: "closed"},
	}
	if err := l2.write(ctx, batch2); err != nil {
		t.Fatalf("write batch2: %v", err)
	}

	totals2, err := db.NodeTrafficTotals(ctx)
	if err != nil || len(totals2) != 1 || totals2[0].Up != 1800 || totals2[0].Down != 3300 {
		t.Fatalf("totals2 = %+v err=%v, want up=1800 down=3300 (strictly increased after prune + restart)", totals2, err)
	}
	if l2.Stats().LastCommitUnix == 0 {
		t.Fatal("expected LastCommitUnix > 0 after successful write")
	}
}
