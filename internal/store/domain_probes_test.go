package store

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

func TestDomainProbeHelpers(t *testing.T) {
	if got := normalizeProbeDomain("  Example.COM. "); got != "example.com" {
		t.Fatalf("normalizeProbeDomain = %q, want %q", got, "example.com")
	}
	if got := normalizeProbeDomain("..."); got != "" {
		t.Fatalf("normalizeProbeDomain dots = %q, want empty", got)
	}

	for _, s := range []string{"pending", "approved", "ignored"} {
		if !validDomainProbeState(s) {
			t.Fatalf("expected state %q to be valid", s)
		}
	}
	for _, s := range []string{"", "unknown", "PENDING", "rejected"} {
		if validDomainProbeState(s) {
			t.Fatalf("expected state %q to be invalid", s)
		}
	}

	if got := string(defaultProbeJSON(nil)); got != "{}" {
		t.Fatalf("defaultProbeJSON(nil) = %q, want {}", got)
	}
	if got := string(defaultProbeJSON(json.RawMessage("   "))); got != "{}" {
		t.Fatalf("defaultProbeJSON(spaces) = %q, want {}", got)
	}
	if got := string(defaultProbeJSON(json.RawMessage("null"))); got != "{}" {
		t.Fatalf("defaultProbeJSON(null) = %q, want {}", got)
	}
	if got := string(defaultProbeJSON(json.RawMessage(`{"ok":true}`))); got != `{"ok":true}` {
		t.Fatalf("defaultProbeJSON(obj) = %q, want {\"ok\":true}", got)
	}

	if got := escapeLikePattern(`a%b_c\d`); got != `a\%b\_c\\d` {
		t.Fatalf("escapeLikePattern = %q", got)
	}

	if lim, off := normalizeDomainProbePagination(0, -5); lim != 50 || off != 0 {
		t.Fatalf("normalizeDomainProbePagination(0,-5) = (%d,%d), want (50,0)", lim, off)
	}
	if lim, off := normalizeDomainProbePagination(999, 10); lim != 500 || off != 10 {
		t.Fatalf("normalizeDomainProbePagination(999,10) = (%d,%d), want (500,10)", lim, off)
	}

	if lim, off, layer := normalizeDomainTrafficFilter(DomainTrafficFilter{Limit: -1, Offset: -2, Layer: " L7 "}); lim != 50 || off != 0 || layer != "l7" {
		t.Fatalf("normalizeDomainTrafficFilter = (%d,%d,%q), want (50,0,l7)", lim, off, layer)
	}
	if lim, off, layer := normalizeDomainTrafficFilter(DomainTrafficFilter{Limit: 1000, Offset: 25, Layer: "XRAY"}); lim != 500 || off != 25 || layer != "xray" {
		t.Fatalf("normalizeDomainTrafficFilter = (%d,%d,%q), want (500,25,xray)", lim, off, layer)
	}

	if avg := computeAvgBytesPerConn(1000, 0); avg != nil {
		t.Fatalf("computeAvgBytesPerConn(1000, 0) = %v, want nil", *avg)
	}
	if avg := computeAvgBytesPerConn(1000, -1); avg != nil {
		t.Fatalf("computeAvgBytesPerConn(1000, -1) = %v, want nil", *avg)
	}
	avg := computeAvgBytesPerConn(1500, 4)
	if avg == nil || math.Abs(*avg-375.0) > 1e-9 {
		t.Fatalf("computeAvgBytesPerConn(1500, 4) = %v, want 375", avg)
	}
}

func TestSchemaMigration9Present(t *testing.T) {
	foundMig9 := false
	for _, m := range schemaMigrations {
		if m.version == 9 {
			foundMig9 = true
			if len(m.stmts) == 0 || !strings.Contains(m.stmts[0], "CREATE TABLE IF NOT EXISTS domain_probes") {
				t.Fatalf("migration 9 missing domain_probes DDL: %v", m.stmts)
			}
		}
	}
	if !foundMig9 {
		t.Fatalf("migration version 9 not found in schemaMigrations")
	}

	wantIndexes := []string{
		"idx_domain_probes_state_status",
		"idx_domain_probes_next_check",
	}
	for _, want := range wantIndexes {
		found := false
		for _, stmt := range concurrentRelationalIndexes {
			if strings.Contains(stmt, want) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected index %s in concurrentRelationalIndexes", want)
		}
	}
}

func TestDomainProbeCRUDAndFiltering(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()

	// Missing domain returns (nil, nil).
	got, err := db.GetDomainProbe(ctx, "missing.example.com")
	if err != nil {
		t.Fatalf("GetDomainProbe missing: %v", err)
	}
	if got != nil {
		t.Fatalf("expected nil for missing domain, got %+v", got)
	}

	now := time.Now().UTC().Truncate(time.Millisecond)
	p1 := DomainProbe{
		Domain:      "API.Example.COM.",
		RootDomain:  "Example.COM",
		Status:      "filtered",
		Hits24h:     120,
		Bytes24h:    4096,
		Source:      "direct_dns",
		CheckedAt:   now.UnixMilli(),
		NextCheckAt: now.Add(6 * time.Hour).UnixMilli(),
	}
	if err := db.UpsertDomainProbe(ctx, p1); err != nil {
		t.Fatalf("UpsertDomainProbe p1: %v", err)
	}

	got, err = db.GetDomainProbe(ctx, "api.example.com")
	if err != nil {
		t.Fatalf("GetDomainProbe p1: %v", err)
	}
	if got == nil {
		t.Fatalf("expected probe for api.example.com")
	}
	if got.Domain != "api.example.com" || got.RootDomain != "example.com" {
		t.Fatalf("unexpected normalized domains: %+v", got)
	}
	if got.Status != "filtered" || got.State != "pending" || got.Hits24h != 120 || got.Bytes24h != 4096 {
		t.Fatalf("unexpected probe fields: %+v", got)
	}
	if string(got.IRResult) != "{}" || string(got.ForeignResult) != "{}" {
		t.Fatalf("expected default empty JSON objects, got ir=%s foreign=%s", got.IRResult, got.ForeignResult)
	}

	// Set state to ignored, then upsert with pending/empty state -> ignored must be preserved.
	if err := db.SetDomainProbeState(ctx, "api.example.com", "ignored"); err != nil {
		t.Fatalf("SetDomainProbeState ignored: %v", err)
	}
	p1.Hits24h = 250
	p1.State = "pending"
	p1.IRResult = json.RawMessage(`{"ok":false,"err":"timeout"}`)
	p1.ForeignResult = json.RawMessage(`{"ok":true,"status":200}`)
	if err := db.UpsertDomainProbe(ctx, p1); err != nil {
		t.Fatalf("UpsertDomainProbe preserve ignored: %v", err)
	}
	got, err = db.GetDomainProbe(ctx, "api.example.com")
	if err != nil {
		t.Fatalf("GetDomainProbe after re-upsert: %v", err)
	}
	if got.State != "ignored" || got.Hits24h != 250 {
		t.Fatalf("expected state=ignored and hits=250, got state=%q hits=%d", got.State, got.Hits24h)
	}

	// Explicitly overriding to approved works.
	p1.State = "approved"
	if err := db.UpsertDomainProbe(ctx, p1); err != nil {
		t.Fatalf("UpsertDomainProbe override approved: %v", err)
	}
	got, _ = db.GetDomainProbe(ctx, "api.example.com")
	if got.State != "approved" {
		t.Fatalf("expected state=approved, got %q", got.State)
	}

	// Invalid state and missing domain errors.
	if err := db.SetDomainProbeState(ctx, "api.example.com", "invalid"); err == nil {
		t.Fatalf("expected error for invalid state")
	}
	if err := db.SetDomainProbeState(ctx, "nope.example.com", "ignored"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing domain, got %v", err)
	}

	// Insert additional probes for map + list filtering/pagination.
	p2 := DomainProbe{
		Domain:      "cdn.alpha.org",
		RootDomain:  "alpha.org",
		Status:      "sanctioned",
		Hits24h:     500,
		Bytes24h:    10000,
		Source:      "analytics",
		CheckedAt:   now.UnixMilli(),
		NextCheckAt: now.Add(time.Hour).UnixMilli(),
		State:       "pending",
	}
	p3 := DomainProbe{
		Domain:      "media.beta.net",
		RootDomain:  "beta.net",
		Status:      "open",
		Hits24h:     50,
		Bytes24h:    999999,
		Source:      "l7_no_conn",
		CheckedAt:   now.UnixMilli(),
		NextCheckAt: now.Add(time.Hour).UnixMilli(),
		State:       "pending",
	}
	for _, p := range []DomainProbe{p2, p3} {
		if err := db.UpsertDomainProbe(ctx, p); err != nil {
			t.Fatalf("UpsertDomainProbe %s: %v", p.Domain, err)
		}
	}

	m, err := db.GetDomainProbesMap(ctx, []string{"CDN.ALPHA.ORG.", "api.example.com", "absent.test"})
	if err != nil {
		t.Fatalf("GetDomainProbesMap: %v", err)
	}
	if len(m) != 2 || m["cdn.alpha.org"].Status != "sanctioned" || m["api.example.com"].Status != "filtered" {
		t.Fatalf("unexpected GetDomainProbesMap result: %+v", m)
	}

	// List all ordered by hits_24h DESC: p2 (500), p1 (250), p3 (50).
	items, total, err := db.ListDomainProbes(ctx, DomainProbeFilter{Limit: 2, Offset: 0})
	if err != nil {
		t.Fatalf("ListDomainProbes page 1: %v", err)
	}
	if total != 3 || len(items) != 2 || items[0].Domain != "cdn.alpha.org" || items[1].Domain != "api.example.com" {
		t.Fatalf("unexpected page 1: total=%d items=%+v", total, items)
	}

	items, total, err = db.ListDomainProbes(ctx, DomainProbeFilter{Limit: 2, Offset: 2})
	if err != nil {
		t.Fatalf("ListDomainProbes page 2: %v", err)
	}
	if total != 3 || len(items) != 1 || items[0].Domain != "media.beta.net" {
		t.Fatalf("unexpected page 2: total=%d items=%+v", total, items)
	}

	// Filter by state + source + search.
	items, total, err = db.ListDomainProbes(ctx, DomainProbeFilter{State: "pending", Search: "ALPHA"})
	if err != nil {
		t.Fatalf("ListDomainProbes filtered: %v", err)
	}
	if total != 1 || len(items) != 1 || items[0].Domain != "cdn.alpha.org" {
		t.Fatalf("unexpected filtered result: total=%d items=%+v", total, items)
	}
}

func TestListDiscoveryCandidates(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// Seed direct_dns (layer=0, rcode=0):
	// - direct-hot.example: 6 hits -> included
	// - direct-cold.example: 2 hits -> excluded (minHits=5)
	// - direct-ignored.example: 8 hits -> excluded (state='ignored')
	// - direct-fresh.example: 8 hits -> excluded (next_check_at > NOW())
	// - direct-due.example: 7 hits -> included (state='pending', next_check_at <= NOW())
	var id int64 = 1
	insertDNS := func(ts time.Time, domain string, layer int, groupID int64, count int) {
		t.Helper()
		for i := 0; i < count; i++ {
			id++
			if _, err := db.Pool.Exec(ctx,
				`INSERT INTO dns_logs (id, ts, client, domain, qtype, group_id, node_id, layer, rcode)
				 VALUES ($1, $2, '192.0.2.10', $3, 1, $4, 1, $5, 0)`,
				id, ts, domain, groupID, layer,
			); err != nil {
				t.Fatalf("insert dns_logs %s: %v", domain, err)
			}
		}
	}

	insertDNS(now.Add(-1*time.Hour), "Direct-Hot.Example.", 0, 0, 6)
	insertDNS(now.Add(-1*time.Hour), "direct-cold.example", 0, 0, 2)
	insertDNS(now.Add(-1*time.Hour), "direct-ignored.example", 0, 0, 8)
	insertDNS(now.Add(-1*time.Hour), "direct-fresh.example", 0, 0, 8)
	insertDNS(now.Add(-1*time.Hour), "direct-due.example", 0, 0, 7)
	insertDNS(now.Add(-30*time.Hour), "direct-old.example", 0, 0, 20)

	// Seed l7_no_conn (layer=1, rcode=0, >=2 hits, 0 conn_logs):
	// - l7-dead.example: 3 hits, 0 conns -> included with highest priority
	// - l7-alive.example: 4 hits, 1 conn -> excluded
	insertDNS(now.Add(-2*time.Hour), "l7-dead.example", 1, 42, 3)
	insertDNS(now.Add(-2*time.Hour), "l7-alive.example", 1, 42, 4)

	if _, err := db.Pool.Exec(ctx,
		`INSERT INTO conn_logs (id, ts, end_ts, layer, client, dest, node_id, group_id, up, down, result)
		 VALUES (1001, $1, $1, 1, '192.0.2.10', 'l7-alive.example', 1, 42, 100, 200, 'closed')`,
		now.Add(-1*time.Hour),
	); err != nil {
		t.Fatalf("insert conn_logs: %v", err)
	}

	// Seed analytics (roll_domain_traffic >= 50 MiB):
	// - big-stream.example: 60 MiB -> included (source='analytics')
	// - small-stream.example: 10 MiB -> excluded
	// Also add direct_dns hits for big-stream.example to verify dedup prefers analytics over direct_dns.
	insertDNS(now.Add(-1*time.Hour), "big-stream.example", 0, 0, 9)
	bucket := now.Add(-1 * time.Hour).Truncate(time.Minute)
	if _, err := db.Pool.Exec(ctx,
		`INSERT INTO roll_domain_traffic (bucket, node_id, group_id, dest, via_xray, up, down, conns)
		 VALUES ($1, 1, 7, 'big-stream.example', TRUE, $2, $3, 10),
		        ($1, 1, 7, 'small-stream.example', FALSE, $4, $4, 2)`,
		bucket, int64(20*1024*1024), int64(40*1024*1024), int64(5*1024*1024),
	); err != nil {
		t.Fatalf("insert roll_domain_traffic: %v", err)
	}

	// Seed existing domain_probes states.
	for _, p := range []DomainProbe{
		{Domain: "direct-ignored.example", State: "ignored", NextCheckAt: now.Add(-time.Hour).UnixMilli()},
		{Domain: "direct-fresh.example", State: "pending", NextCheckAt: now.Add(2 * time.Hour).UnixMilli()},
		{Domain: "direct-due.example", State: "pending", NextCheckAt: now.Add(-time.Minute).UnixMilli()},
	} {
		if err := db.UpsertDomainProbe(ctx, p); err != nil {
			t.Fatalf("UpsertDomainProbe %s: %v", p.Domain, err)
		}
	}

	cands, err := db.ListDiscoveryCandidates(ctx, 5, 10)
	if err != nil {
		t.Fatalf("ListDiscoveryCandidates: %v", err)
	}

	// Expected order:
	// 1. l7-dead.example (source=l7_no_conn, group_id=42, hits=3)
	// 2. big-stream.example (source=analytics, bytes=60MiB, hits=9, group_id=7)
	// 3. direct-due.example (source=direct_dns, hits=7)
	// 4. direct-hot.example (source=direct_dns, hits=6)
	wantDomains := []string{"l7-dead.example", "big-stream.example", "direct-due.example", "direct-hot.example"}
	if len(cands) != len(wantDomains) {
		t.Fatalf("got %d candidates (%+v), want %d (%v)", len(cands), cands, len(wantDomains), wantDomains)
	}
	for i, want := range wantDomains {
		if cands[i].Domain != want {
			t.Fatalf("candidate[%d] = %+v, want domain %q", i, cands[i], want)
		}
	}
	if cands[0].Source != "l7_no_conn" || cands[0].GroupID != 42 || cands[0].Hits24h != 3 {
		t.Fatalf("unexpected l7_no_conn candidate: %+v", cands[0])
	}
	if cands[1].Source != "analytics" || cands[1].Bytes24h != 60*1024*1024 || cands[1].Hits24h != 9 {
		t.Fatalf("unexpected analytics candidate: %+v", cands[1])
	}
	if cands[2].Source != "direct_dns" || cands[3].Source != "direct_dns" {
		t.Fatalf("unexpected direct_dns candidates: %+v %+v", cands[2], cands[3])
	}

	// Respect limit.
	limited, err := db.ListDiscoveryCandidates(ctx, 5, 2)
	if err != nil {
		t.Fatalf("ListDiscoveryCandidates limited: %v", err)
	}
	if len(limited) != 2 || limited[0].Domain != "l7-dead.example" || limited[1].Domain != "big-stream.example" {
		t.Fatalf("unexpected limited candidates: %+v", limited)
	}
}

func TestDomainTrafficAnalytics(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()

	node1 := &Node{Name: "edge-1", Local: true, Enabled: true, Addr: "127.0.0.1", L7: true, L4: true}
	node2 := &Node{Name: "edge-2", Local: false, Enabled: true, Addr: "192.0.2.2", L7: true}
	if err := db.SaveNode(node1); err != nil {
		t.Fatalf("SaveNode 1: %v", err)
	}
	if err := db.SaveNode(node2); err != nil {
		t.Fatalf("SaveNode 2: %v", err)
	}

	gL7 := &Group{Name: "Streaming L7", Enabled: true, Layer: "L7", NodeID: node1.ID, Domains: []string{"video.example"}}
	gL4 := &Group{Name: "Gaming L4", Enabled: true, Layer: "L4", NodeID: node1.ID, Domains: []string{"game.example"}}
	if err := db.SaveGroup(gL7); err != nil {
		t.Fatalf("SaveGroup L7: %v", err)
	}
	if err := db.SaveGroup(gL4); err != nil {
		t.Fatalf("SaveGroup L4: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Minute)
	from := now.Add(-2 * time.Hour)
	to := now.Add(time.Minute)
	b1 := now.Add(-30 * time.Minute)

	// 3 domain rows:
	// 1. video.example (node1, gL7, via_xray=true, total=3000, 2 closed L7 conns -> avg=1500)
	// 2. game.example  (node1, gL4, via_xray=false, total=2000, 0 closed L7 conns, 5 L4 samples -> avg=nil)
	// 3. docs.example  (node2, gL7, via_xray=false, total=1000, 0 conns, 0 L4 samples -> avg=nil)
	if _, err := db.Pool.Exec(ctx,
		`INSERT INTO roll_domain_traffic (bucket, node_id, group_id, dest, via_xray, up, down, conns) VALUES
			($1, $2, $3, 'video.example', TRUE, 1000, 2000, 2),
			($1, $2, $4, 'game.example', FALSE, 500, 1500, 5),
			($1, $5, $3, 'docs.example', FALSE, 400, 600, 0)`,
		b1, node1.ID, gL7.ID, gL4.ID, node2.ID,
	); err != nil {
		t.Fatalf("insert roll_domain_traffic: %v", err)
	}

	// Insert conn_logs:
	// - 2 closed L7 conns + 1 error L7 conn for video.example (only closed counted in conns)
	// - 5 L4 traffic samples for game.example (counted only in l4_samples, never in conns)
	if _, err := db.Pool.Exec(ctx,
		`INSERT INTO conn_logs (id, ts, end_ts, layer, client, dest, node_id, group_id, up, down, result, via_xray) VALUES
			(1, $1, $1, 1, '192.0.2.1', 'video.example', $2, $3, 500, 1000, 'closed', TRUE),
			(2, $1, $1, 1, '192.0.2.1', 'video.example', $2, $3, 500, 1000, 'closed', TRUE),
			(3, $1, $1, 1, '192.0.2.1', 'video.example', $2, $3, 0, 0, 'error', TRUE),
			(4, $1, $1, 2, '192.0.2.1', 'game.example', $2, $4, 100, 300, 'traffic', FALSE),
			(5, $1, $1, 2, '192.0.2.1', 'game.example', $2, $4, 100, 300, 'traffic', FALSE),
			(6, $1, $1, 2, '192.0.2.1', 'game.example', $2, $4, 100, 300, 'traffic', FALSE),
			(7, $1, $1, 2, '192.0.2.1', 'game.example', $2, $4, 100, 300, 'traffic', FALSE),
			(8, $1, $1, 2, '192.0.2.1', 'game.example', $2, $4, 100, 300, 'traffic', FALSE)`,
		b1, node1.ID, gL7.ID, gL4.ID,
	); err != nil {
		t.Fatalf("insert conn_logs: %v", err)
	}

	checkedAt := now.Add(-10 * time.Minute)
	if err := db.UpsertDomainProbe(ctx, DomainProbe{
		Domain:      "video.example",
		Status:      "filtered",
		CheckedAt:   checkedAt.UnixMilli(),
		NextCheckAt: now.Add(time.Hour).UnixMilli(),
	}); err != nil {
		t.Fatalf("UpsertDomainProbe video.example: %v", err)
	}

	// Full query.
	page, err := db.DomainTraffic(ctx, DomainTrafficFilter{From: from, To: to, Limit: 10})
	if err != nil {
		t.Fatalf("DomainTraffic all: %v", err)
	}
	if page.Total != 3 || len(page.Items) != 3 {
		t.Fatalf("expected total=3 items=3, got total=%d items=%d", page.Total, len(page.Items))
	}

	// Row 0: video.example
	r0 := page.Items[0]
	if r0.Dest != "video.example" || r0.GroupName != "Streaming L7" || r0.Total != 3000 || r0.Conns != 2 || r0.L4Samples != 0 {
		t.Fatalf("unexpected row 0: %+v", r0)
	}
	if r0.AvgBytesPerConn == nil || math.Abs(*r0.AvgBytesPerConn-1500.0) > 1e-9 {
		t.Fatalf("row 0 avg = %v, want 1500", r0.AvgBytesPerConn)
	}
	if r0.ProbeStatus != "filtered" || r0.ProbeCheckedAt != checkedAt.UnixMilli() {
		t.Fatalf("row 0 probe = (%q, %d), want (filtered, %d)", r0.ProbeStatus, r0.ProbeCheckedAt, checkedAt.UnixMilli())
	}

	// Row 1: game.example (L4 samples separated from L7 conns; AvgBytesPerConn must be nil)
	r1 := page.Items[1]
	if r1.Dest != "game.example" || r1.GroupName != "Gaming L4" || r1.Conns != 0 || r1.L4Samples != 5 {
		t.Fatalf("unexpected row 1: %+v", r1)
	}
	if r1.AvgBytesPerConn != nil {
		t.Fatalf("expected nil AvgBytesPerConn for L4-only domain, got %v", *r1.AvgBytesPerConn)
	}

	// Pagination including offset beyond total.
	p2, err := db.DomainTraffic(ctx, DomainTrafficFilter{From: from, To: to, Limit: 2, Offset: 1})
	if err != nil {
		t.Fatalf("DomainTraffic page 2: %v", err)
	}
	if p2.Total != 3 || len(p2.Items) != 2 || p2.Items[0].Dest != "game.example" || p2.Items[1].Dest != "docs.example" {
		t.Fatalf("unexpected page 2: %+v", p2)
	}
	pEmpty, err := db.DomainTraffic(ctx, DomainTrafficFilter{From: from, To: to, Limit: 2, Offset: 10})
	if err != nil {
		t.Fatalf("DomainTraffic offset beyond total: %v", err)
	}
	if pEmpty.Total != 3 || len(pEmpty.Items) != 0 {
		t.Fatalf("expected total=3 items=0, got total=%d items=%d", pEmpty.Total, len(pEmpty.Items))
	}

	// Search filter.
	pSearch, err := db.DomainTraffic(ctx, DomainTrafficFilter{From: from, To: to, Search: "VIDEO"})
	if err != nil {
		t.Fatalf("DomainTraffic search: %v", err)
	}
	if pSearch.Total != 1 || pSearch.Items[0].Dest != "video.example" {
		t.Fatalf("unexpected search result: %+v", pSearch)
	}

	// Node filter.
	pNode, err := db.DomainTraffic(ctx, DomainTrafficFilter{From: from, To: to, NodeID: node2.ID})
	if err != nil {
		t.Fatalf("DomainTraffic node: %v", err)
	}
	if pNode.Total != 1 || pNode.Items[0].Dest != "docs.example" {
		t.Fatalf("unexpected node filter result: %+v", pNode)
	}

	// Group filter.
	pGroup, err := db.DomainTraffic(ctx, DomainTrafficFilter{From: from, To: to, GroupID: gL4.ID})
	if err != nil {
		t.Fatalf("DomainTraffic group: %v", err)
	}
	if pGroup.Total != 1 || pGroup.Items[0].Dest != "game.example" {
		t.Fatalf("unexpected group filter result: %+v", pGroup)
	}

	// Layer filters: l4, l7, xray, direct.
	pL4, err := db.DomainTraffic(ctx, DomainTrafficFilter{From: from, To: to, Layer: "l4"})
	if err != nil {
		t.Fatalf("DomainTraffic layer=l4: %v", err)
	}
	if pL4.Total != 1 || pL4.Items[0].Dest != "game.example" {
		t.Fatalf("unexpected layer=l4 result: %+v", pL4)
	}

	pL7, err := db.DomainTraffic(ctx, DomainTrafficFilter{From: from, To: to, Layer: "l7"})
	if err != nil {
		t.Fatalf("DomainTraffic layer=l7: %v", err)
	}
	if pL7.Total != 2 || pL7.Items[0].Dest != "video.example" || pL7.Items[1].Dest != "docs.example" {
		t.Fatalf("unexpected layer=l7 result: %+v", pL7)
	}

	pXray, err := db.DomainTraffic(ctx, DomainTrafficFilter{From: from, To: to, Layer: "xray"})
	if err != nil {
		t.Fatalf("DomainTraffic layer=xray: %v", err)
	}
	if pXray.Total != 1 || pXray.Items[0].Dest != "video.example" {
		t.Fatalf("unexpected layer=xray result: %+v", pXray)
	}

	pDirect, err := db.DomainTraffic(ctx, DomainTrafficFilter{From: from, To: to, Layer: "direct"})
	if err != nil {
		t.Fatalf("DomainTraffic layer=direct: %v", err)
	}
	if pDirect.Total != 2 {
		t.Fatalf("unexpected layer=direct total=%d, want 2", pDirect.Total)
	}
}
