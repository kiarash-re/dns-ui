package store

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"
)

func TestDownloadTransferStatsAndMeasuredTrafficDelta(t *testing.T) {
	db := OpenTestDB(t, func(c *Config) {
		c.DisableTimescale = true
	})
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Hour)
	from := now.Add(-4 * time.Hour)

	// Seed two buckets and three large connections across groups 1 and 2 for cdn.example.org.
	b1 := from.Add(30 * time.Minute)
	b2 := from.Add(90 * time.Minute)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO roll_domain_traffic(bucket,node_id,group_id,dest,via_xray,up,down,conns) VALUES($1,2,1,'CDN.Example.Org.',true,$2,$3,2)`, []any{b1, int64(512 * 1024), int64(40 * 1024 * 1024)}},
		{`INSERT INTO roll_domain_traffic(bucket,node_id,group_id,dest,via_xray,up,down,conns) VALUES($1,2,2,'cdn.example.org',true,$2,$3,1)`, []any{b2, int64(256 * 1024), int64(30 * 1024 * 1024)}},
		{`INSERT INTO conn_logs(id,ts,end_ts,node_id,client_id,client,group_id,layer,dest,via_xray,result,up,down) VALUES(1,$1,$2,2,10,'198.51.100.10',1,1,'cdn.example.org',true,'closed',$3,$4)`, []any{b1, b1.Add(time.Minute), int64(100 * 1024), int64(20 * 1024 * 1024)}},
		{`INSERT INTO conn_logs(id,ts,end_ts,node_id,client_id,client,group_id,layer,dest,via_xray,result,up,down) VALUES(2,$1,$2,2,11,'198.51.100.11',2,1,'cdn.example.org',true,'closed',$3,$4)`, []any{b2, b2.Add(time.Minute), int64(100 * 1024), int64(15 * 1024 * 1024)}},
		{`INSERT INTO conn_logs(id,ts,end_ts,node_id,client_id,client,group_id,layer,dest,via_xray,result,up,down) VALUES(3,$1,$2,2,11,'198.51.100.11',2,1,'cdn.example.org',true,'tls_fail',0,0)`, []any{b2.Add(2 * time.Minute), b2.Add(2 * time.Minute)}},
	} {
		if _, err := db.Pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("seed %s: %v", q.sql, err)
		}
	}

	stats, err := db.DownloadTransferStats(ctx, AnalyticsFilter{
		From:        from,
		To:          now,
		IranNodeIDs: []int64{2},
	}, []string{"cdn.example.org"})
	if err != nil {
		t.Fatalf("DownloadTransferStats: %v", err)
	}
	st, ok := stats["cdn.example.org"]
	if !ok {
		t.Fatalf("missing stats for cdn.example.org: %+v", stats)
	}
	if st.ActiveBuckets != 2 || st.LargeBuckets != 2 || st.ClosedConns != 2 || st.LargeConns != 2 || st.FailedConns != 1 || st.DistinctClients != 2 {
		t.Fatalf("unexpected transfer stats: %+v", st)
	}
	if !slices.Equal(st.ImpactedGroups, []int64{1, 2}) {
		t.Fatalf("impacted_groups = %v, want [1 2]", st.ImpactedGroups)
	}

	// Verify measured traffic delta before/after a bypass change at changedAt.
	changedAt := from.Add(2 * time.Hour)
	// Post-bypass bucket has 5 MiB direct (via_xray=false, node 1 foreign/direct) and 0 expensive bytes.
	if _, err := db.Pool.Exec(ctx,
		`INSERT INTO roll_domain_traffic(bucket,node_id,group_id,dest,via_xray,up,down,conns) VALUES($1,1,1,'cdn.example.org',false,$2,$3,1)`,
		changedAt.Add(15*time.Minute), int64(64*1024), int64(5*1024*1024),
	); err != nil {
		t.Fatal(err)
	}
	delta, err := db.MeasureDomainTrafficDelta(ctx, "cdn.example.org", changedAt, now, []int64{2})
	if err != nil {
		t.Fatalf("MeasureDomainTrafficDelta: %v", err)
	}
	if !delta.SufficientSample || delta.PreExpensiveBytes <= 0 || delta.PostExpensiveBytes != 0 || delta.MeasuredExpensiveDeltaBytes >= 0 {
		t.Fatalf("unexpected measured traffic delta: %+v", delta)
	}
}

func TestDownloadEvidenceAndRecheckPersistence(t *testing.T) {
	db := OpenTestDB(t, func(c *Config) {
		c.DisableTimescale = true
	})
	ctx := context.Background()
	now := time.Now().UTC()

	ev := DownloadEvidenceRecord{
		Domain:       "CDN.Downloads.Example.ORG.",
		TargetPath:   "/releases/pkg-1.bin",
		Status:       "verified_direct",
		Confidence:   "high",
		Summary:      "direct IR and edge matched 1024B artifact",
		DirectOK:     true,
		EdgeOK:       true,
		ContentMatch: true,
		TLSMatch:     true,
		DirectResult: json.RawMessage(`{"outcome":"pass"}`),
		EdgeResult:   json.RawMessage(`{"outcome":"pass"}`),
		ObservedAt:   now.UnixMilli(),
		ExpiresAt:    now.Add(6 * time.Hour).UnixMilli(),
		PolicyRev:    "rev-1",
	}
	if err := db.SaveDownloadEvidence(ctx, ev); err != nil {
		t.Fatalf("SaveDownloadEvidence: %v", err)
	}
	got, err := db.GetDownloadEvidence(ctx, "cdn.downloads.example.org")
	if err != nil || got == nil || got.Status != "verified_direct" || !got.ContentMatch {
		t.Fatalf("GetDownloadEvidence = %+v, err=%v", got, err)
	}
	evMap, err := db.GetDownloadEvidenceMap(ctx, []string{"cdn.downloads.example.org", "missing.example.org"})
	if err != nil || len(evMap) != 1 || evMap["cdn.downloads.example.org"].TargetPath != "/releases/pkg-1.bin" {
		t.Fatalf("GetDownloadEvidenceMap = %+v, err=%v", evMap, err)
	}

	rc := BypassRecheckRecord{
		Domain:              "cdn.downloads.example.org",
		OperationID:         "rev_abc123",
		TargetPath:          "/releases/pkg-1.bin",
		Status:              "degraded",
		Degraded:            true,
		RollbackRecommended: true,
		Reason:              "direct download blocked after apply",
		PolicyRevision:      "rev-2",
		CheckedAt:           now.UnixMilli(),
	}
	if err := db.SaveBypassRecheck(ctx, rc); err != nil {
		t.Fatalf("SaveBypassRecheck: %v", err)
	}
	gotRC, err := db.GetBypassRecheck(ctx, "cdn.downloads.example.org")
	if err != nil || gotRC == nil || !gotRC.Degraded || !gotRC.RollbackRecommended {
		t.Fatalf("GetBypassRecheck = %+v, err=%v", gotRC, err)
	}
	rcMap, err := db.GetBypassRecheckMap(ctx, []string{"cdn.downloads.example.org"})
	if err != nil || len(rcMap) != 1 || rcMap["cdn.downloads.example.org"].OperationID != "rev_abc123" {
		t.Fatalf("GetBypassRecheckMap = %+v, err=%v", rcMap, err)
	}
}
