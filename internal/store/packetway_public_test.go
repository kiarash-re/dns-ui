package store

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPacketwayPublicDefaults(t *testing.T) {
	cfg := DefaultPacketwayPublicSettings()
	if cfg.PublishEnabled || cfg.IntakeEnabled {
		t.Fatalf("expected public status and intake opt-in off by default: %+v", cfg)
	}
	if cfg.SnapshotTTLSeconds <= 0 || cfg.RetentionDays <= 0 || cfg.DedupWindowMinutes <= 0 {
		t.Fatalf("expected positive default durations: %+v", cfg)
	}
	if cfg.TitleEN == "" || cfg.TitleFA == "" {
		t.Fatalf("expected bilingual default titles: %+v", cfg)
	}
}

func TestPacketwayPublicSQLAndLifecycle(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()

	// Migration SQL must be idempotent when executed inside a transaction (as migrations.go does).
	for attempt := 1; attempt <= 2; attempt++ {
		if err := RetryTx(ctx, db.Pool, 3, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, packetwayPublicSQL)
			return err
		}); err != nil {
			t.Fatalf("packetwayPublicSQL in tx (attempt %d): %v", attempt, err)
		}
	}
	if err := db.EnsurePacketwayPublicSchema(ctx); err != nil {
		t.Fatalf("EnsurePacketwayPublicSchema: %v", err)
	}

	// Settings default off, then save & reload.
	defCfg, err := db.GetPacketwayPublicSettings(ctx)
	if err != nil {
		t.Fatalf("GetPacketwayPublicSettings default: %v", err)
	}
	if defCfg.PublishEnabled || defCfg.IntakeEnabled {
		t.Fatalf("expected opt-in defaults off, got %+v", defCfg)
	}

	t0 := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	defCfg.PublishEnabled = true
	defCfg.IntakeEnabled = true
	defCfg.RetentionDays = 7
	defCfg.Services = []PacketwayPublicService{
		{ID: "streaming", LabelEN: "Streaming", LabelFA: "استریم", GroupIDs: []int64{1}, Hostnames: []string{"stream.example.com"}},
	}
	defCfg.Maintenance = []PacketwayMaintenanceNotice{
		{
			ID: "maint-1", TitleEN: "Upgrade", TitleFA: "ارتقا",
			SummaryEN: "Brief interruption", SummaryFA: "وقفه کوتاه",
			ServiceIDs: []string{"streaming"},
			StartsAt:   t0.Add(time.Hour), EndsAt: t0.Add(2 * time.Hour), Approved: true,
		},
	}
	if err := db.SavePacketwayPublicSettings(ctx, defCfg); err != nil {
		t.Fatalf("SavePacketwayPublicSettings: %v", err)
	}
	gotCfg, err := db.GetPacketwayPublicSettings(ctx)
	if err != nil {
		t.Fatalf("GetPacketwayPublicSettings reload: %v", err)
	}
	if !gotCfg.PublishEnabled || !gotCfg.IntakeEnabled || gotCfg.RetentionDays != 7 || len(gotCfg.Services) != 1 || len(gotCfg.Maintenance) != 1 {
		t.Fatalf("reloaded settings mismatch: %+v", gotCfg)
	}

	// Submit report + duplicate in same window -> deduplicated into one row with report_count=2.
	r1, dup1, err := db.SubmitPacketwayReport(ctx, PacketwayReportSubmission{
		Receipt:     "pw-aaa111",
		DedupKey:    "svc:streaming|host:stream.example.com|unreachable|1765800000",
		ServiceID:   "streaming",
		Hostname:    "stream.example.com",
		Symptom:     "unreachable",
		OccurredAt:  t0,
		BucketStart: t0,
		ISP:         "همراه اول",
		DeviceClass: "mobile",
		Notes:       "Cannot play",
		ExpiresAt:   t0.Add(7 * 24 * time.Hour),
	}, t0)
	if err != nil {
		t.Fatalf("SubmitPacketwayReport 1: %v", err)
	}
	if dup1 || r1.ReportCount != 1 || r1.Status != "new" {
		t.Fatalf("unexpected first report: dup=%v %+v", dup1, r1)
	}

	r1Dup, dup2, err := db.SubmitPacketwayReport(ctx, PacketwayReportSubmission{
		Receipt:     "pw-bbb222",
		DedupKey:    "svc:streaming|host:stream.example.com|unreachable|1765800000",
		ServiceID:   "streaming",
		Hostname:    "stream.example.com",
		Symptom:     "unreachable",
		OccurredAt:  t0.Add(5 * time.Minute),
		BucketStart: t0,
		ISP:         "ایرانسل",
		DeviceClass: "desktop",
		Notes:       "Still failing",
		ExpiresAt:   t0.Add(7*24*time.Hour + 5*time.Minute),
	}, t0.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("SubmitPacketwayReport dup: %v", err)
	}
	if !dup2 || r1Dup.ID != r1.ID || r1Dup.ReportCount != 2 {
		t.Fatalf("expected deduplication onto id=%d count=2, got dup=%v id=%d count=%d", r1.ID, dup2, r1Dup.ID, r1Dup.ReportCount)
	}

	// Second distinct report (different symptom) for linking multiple reports to one incident.
	r2, dup3, err := db.SubmitPacketwayReport(ctx, PacketwayReportSubmission{
		Receipt:     "pw-ccc333",
		DedupKey:    "svc:streaming|host:cdn.example.com|slow|1765800000",
		ServiceID:   "streaming",
		Hostname:    "cdn.example.com",
		Symptom:     "slow",
		OccurredAt:  t0.Add(10 * time.Minute),
		BucketStart: t0,
		ISP:         "مخابرات",
		DeviceClass: "tv",
		Notes:       "Buffering",
		ExpiresAt:   t0.Add(24 * time.Hour), // shorter retention to test selective expiry
	}, t0.Add(10*time.Minute))
	if err != nil || dup3 {
		t.Fatalf("SubmitPacketwayReport 2: dup=%v err=%v", dup3, err)
	}

	// Create one incident referencing both reports.
	inc, err := db.CreatePacketwayIncident(ctx, PacketwayIncidentCreate{
		Title:     "Streaming degradation",
		Status:    "investigating",
		ServiceID: "streaming",
		Summary:   "Correlated reports",
		ReportIDs: []int64{r1.ID, r2.ID},
	}, t0.Add(15*time.Minute))
	if err != nil {
		t.Fatalf("CreatePacketwayIncident: %v", err)
	}
	if len(inc.ReportIDs) != 2 || inc.ReportCount != 2 || inc.TotalSubmissions != 3 {
		t.Fatalf("expected 2 linked reports (3 total submissions), got %+v", inc)
	}

	// Transition r1 to investigating, then resolved.
	stInv := "investigating"
	note := "Checked M6 evidence"
	updated, err := db.UpdatePacketwayReport(ctx, PacketwayReportUpdate{
		ReportID:   r1.ID,
		Status:     &stInv,
		ReviewNote: &note,
		ReviewedBy: "admin",
	}, t0.Add(20*time.Minute))
	if err != nil {
		t.Fatalf("UpdatePacketwayReport: %v", err)
	}
	if updated.Status != "investigating" || updated.ReviewNote != note || updated.ReviewedBy != "admin" {
		t.Fatalf("unexpected updated report: %+v", updated)
	}

	// Verify list & counts before expiry.
	list, total, counts, err := db.ListPacketwayReports(ctx, PacketwayReportFilter{IncidentID: inc.ID}, t0.Add(30*time.Minute))
	if err != nil {
		t.Fatalf("ListPacketwayReports: %v", err)
	}
	if total != 2 || len(list) != 2 || counts.New != 1 || counts.Investigating != 1 || counts.Total != 2 {
		t.Fatalf("unexpected list/counts: total=%d len=%d counts=%+v", total, len(list), counts)
	}

	// Advance past r2 expiry (24h), before r1 expiry (7d): r2 must be purged automatically.
	after25h := t0.Add(25 * time.Hour)
	list, total, counts, err = db.ListPacketwayReports(ctx, PacketwayReportFilter{}, after25h)
	if err != nil {
		t.Fatalf("ListPacketwayReports after 25h: %v", err)
	}
	if total != 1 || len(list) != 1 || list[0].ID != r1.ID || counts.Total != 1 {
		t.Fatalf("expected r2 expired and r1 retained, got total=%d list=%+v", total, list)
	}

	// Advance past r1 expiry (8d): all reports purged.
	purged, err := db.PurgeExpiredPacketwayReports(ctx, t0.Add(8*24*time.Hour))
	if err != nil {
		t.Fatalf("PurgeExpiredPacketwayReports: %v", err)
	}
	if purged != 1 {
		t.Fatalf("expected 1 purged report, got %d", purged)
	}
}
