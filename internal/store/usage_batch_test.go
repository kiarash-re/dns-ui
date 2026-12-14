package store

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestApplyUsageBatchClientIdempotentAndConcurrent(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()

	c1 := &Client{Name: "alice", Enabled: true, IPs: []string{"198.51.100.1"}}
	c2 := &Client{Name: "bob", Enabled: true, IPs: []string{"198.51.100.2"}}
	if err := db.SaveClient(c1); err != nil {
		t.Fatalf("SaveClient c1: %v", err)
	}
	if err := db.SaveClient(c2); err != nil {
		t.Fatalf("SaveClient c2: %v", err)
	}

	gen, err := db.RestoreGeneration(ctx)
	if err != nil {
		t.Fatalf("RestoreGeneration: %v", err)
	}
	if gen != "" {
		t.Fatalf("initial restore_generation = %q, want empty", gen)
	}

	batch := UsageBatch{
		ID:                "batch-client-1",
		Mode:              UsageModeClient,
		RestoreGeneration: gen,
		CapturedAt:        time.Now().UTC(),
		Clients: map[int64]int64{
			c1.ID: 4096,
			c2.ID: 8192,
		},
	}

	// Concurrent replay of the exact same batch ID must apply exactly once.
	const workers = 10
	var appliedCount, dupCount atomic.Int32
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := db.ApplyUsageBatch(ctx, batch)
			if err != nil {
				errs <- err
				return
			}
			if res.Applied {
				appliedCount.Add(1)
			}
			if res.AlreadyApplied {
				dupCount.Add(1)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent ApplyUsageBatch error: %v", err)
	}
	if appliedCount.Load() != 1 || dupCount.Load() != workers-1 {
		t.Fatalf("applied=%d already=%d, want 1 and %d", appliedCount.Load(), dupCount.Load(), workers-1)
	}

	// Sequential replay must also be an idempotent no-op.
	res, err := db.ApplyUsageBatch(ctx, batch)
	if err != nil {
		t.Fatalf("replay ApplyUsageBatch: %v", err)
	}
	if res.Applied || !res.AlreadyApplied {
		t.Fatalf("replay result = %+v, want AlreadyApplied=true", res)
	}

	got1, err := db.Client(c1.ID)
	if err != nil {
		t.Fatalf("Client c1: %v", err)
	}
	got2, err := db.Client(c2.ID)
	if err != nil {
		t.Fatalf("Client c2: %v", err)
	}
	if got1.UsedBytes != 4096 || got2.UsedBytes != 8192 {
		t.Fatalf("used bytes = (%d, %d), want (4096, 8192)", got1.UsedBytes, got2.UsedBytes)
	}

	hasReceipt, err := db.HasUsageReceipt(ctx, batch.ID)
	if err != nil || !hasReceipt {
		t.Fatalf("HasUsageReceipt = (%v, %v), want (true, nil)", hasReceipt, err)
	}
}

func TestApplyUsageBatchPublicIdempotentAndFrozenPeriod(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()

	batch := UsageBatch{
		ID:                "batch-public-1",
		Mode:              UsageModePublic,
		RestoreGeneration: "",
		CapturedAt:        time.Now().UTC(),
		Period:            "2026-11",
		Public: map[string]int64{
			"203.0.113.10": 1500,
			"203.0.113.11": 500,
		},
	}

	res1, err := db.ApplyUsageBatch(ctx, batch)
	if err != nil {
		t.Fatalf("ApplyUsageBatch 1: %v", err)
	}
	if !res1.Applied || res1.AlreadyApplied || res1.RowsAffected != 2 {
		t.Fatalf("res1 = %+v, want Applied=true RowsAffected=2", res1)
	}

	// Replay with same batch ID must not double-count.
	res2, err := db.ApplyUsageBatch(ctx, batch)
	if err != nil {
		t.Fatalf("ApplyUsageBatch replay: %v", err)
	}
	if res2.Applied || !res2.AlreadyApplied {
		t.Fatalf("res2 = %+v, want AlreadyApplied=true", res2)
	}

	// Verify exact bytes in frozen period "2026-11", and zero in "2026-12".
	overNov, err := db.PublicUsageOverLimit(ctx, "2026-11", 1500)
	if err != nil {
		t.Fatalf("PublicUsageOverLimit 2026-11: %v", err)
	}
	if len(overNov) != 1 || overNov[0] != "203.0.113.10" {
		t.Fatalf("overNov = %v, want [203.0.113.10]", overNov)
	}
	overNov2, err := db.PublicUsageOverLimit(ctx, "2026-11", 1501)
	if err != nil {
		t.Fatalf("PublicUsageOverLimit 2026-11 >1500: %v", err)
	}
	if len(overNov2) != 0 {
		t.Fatalf("expected no IP over 1501 bytes (no double-count), got %v", overNov2)
	}
	overDec, err := db.PublicUsageOverLimit(ctx, "2026-12", 1)
	if err != nil {
		t.Fatalf("PublicUsageOverLimit 2026-12: %v", err)
	}
	if len(overDec) != 0 {
		t.Fatalf("expected no usage in 2026-12, got %v", overDec)
	}
}

func TestApplyUsageBatchCancelledContextIsAtomic(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()

	c := &Client{Name: "charlie", Enabled: true, IPs: []string{"198.51.100.3"}}
	if err := db.SaveClient(c); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}

	batch := UsageBatch{
		ID:         "batch-cancelled-1",
		Mode:       UsageModeClient,
		CapturedAt: time.Now().UTC(),
		Clients:    map[int64]int64{c.ID: 9999},
	}

	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()

	if _, err := db.ApplyUsageBatch(cancelledCtx, batch); err == nil {
		t.Fatal("expected error with cancelled context")
	}

	hasReceipt, err := db.HasUsageReceipt(ctx, batch.ID)
	if err != nil {
		t.Fatalf("HasUsageReceipt: %v", err)
	}
	if hasReceipt {
		t.Fatal("receipt must not exist after failed/cancelled batch")
	}
	got, err := db.Client(c.ID)
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	if got.UsedBytes != 0 {
		t.Fatalf("used_bytes = %d after failed batch, want 0", got.UsedBytes)
	}

	// Retry with healthy context succeeds cleanly.
	res, err := db.ApplyUsageBatch(ctx, batch)
	if err != nil {
		t.Fatalf("retry ApplyUsageBatch: %v", err)
	}
	if !res.Applied {
		t.Fatalf("retry result = %+v, want Applied=true", res)
	}
	got, err = db.Client(c.ID)
	if err != nil {
		t.Fatalf("Client after retry: %v", err)
	}
	if got.UsedBytes != 9999 {
		t.Fatalf("used_bytes = %d after retry, want 9999", got.UsedBytes)
	}
}

func TestApplyUsageBatchResetFence(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()

	cReset := &Client{Name: "reset-me", Enabled: true, IPs: []string{"198.51.100.10"}}
	cKeep := &Client{Name: "keep-me", Enabled: true, IPs: []string{"198.51.100.11"}}
	cBulk := &Client{Name: "bulk-reset", Enabled: true, IPs: []string{"198.51.100.12"}}
	cRenew := &Client{
		Name: "renew-me", Enabled: true, IPs: []string{"198.51.100.13"},
		LimitGB: 1, UsedBytes: 1_000_000_000,
		NextPlan: &NextPlan{LimitGB: 5, SpeedMbps: 10, Reset: "month", AllGroups: true},
	}
	for _, c := range []*Client{cReset, cKeep, cBulk, cRenew} {
		if err := db.SaveClient(c); err != nil {
			t.Fatalf("SaveClient %s: %v", c.Name, err)
		}
	}

	preResetAt := time.Now().UTC().Truncate(time.Microsecond)
	time.Sleep(5 * time.Millisecond)

	if err := db.ResetClientUsage(cReset.ID); err != nil {
		t.Fatalf("ResetClientUsage: %v", err)
	}
	if err := db.BulkResetClientUsage(ctx, []int64{cBulk.ID}); err != nil {
		t.Fatalf("BulkResetClientUsage: %v", err)
	}
	if _, ok, err := db.ApplyNextPlan(ctx, cRenew.ID, time.Now().UTC()); err != nil || !ok {
		t.Fatalf("ApplyNextPlan: ok=%v err=%v", ok, err)
	}

	staleBatch := UsageBatch{
		ID:         "batch-pre-reset",
		Mode:       UsageModeClient,
		CapturedAt: preResetAt,
		Clients: map[int64]int64{
			cReset.ID: 5000,
			cKeep.ID:  7000,
			cBulk.ID:  6000,
			cRenew.ID: 8000,
		},
	}

	res, err := db.ApplyUsageBatch(ctx, staleBatch)
	if err != nil {
		t.Fatalf("ApplyUsageBatch staleBatch: %v", err)
	}
	if !res.Applied || res.RowsAffected != 1 {
		t.Fatalf("res = %+v, want Applied=true RowsAffected=1", res)
	}

	for _, tc := range []struct {
		name string
		id   int64
		want int64
	}{
		{"reset", cReset.ID, 0},
		{"keep", cKeep.ID, 7000},
		{"bulk", cBulk.ID, 0},
		{"renew", cRenew.ID, 0},
	} {
		got, err := db.Client(tc.id)
		if err != nil {
			t.Fatalf("Client %s: %v", tc.name, err)
		}
		if got.UsedBytes != tc.want {
			t.Fatalf("%s used_bytes = %d, want %d", tc.name, got.UsedBytes, tc.want)
		}
	}

	// Post-reset batch captured after the resets must apply normally.
	time.Sleep(5 * time.Millisecond)
	postBatch := UsageBatch{
		ID:         "batch-post-reset",
		Mode:       UsageModeClient,
		CapturedAt: time.Now().UTC(),
		Clients: map[int64]int64{
			cReset.ID: 1234,
			cBulk.ID:  2345,
			cRenew.ID: 3456,
		},
	}
	res2, err := db.ApplyUsageBatch(ctx, postBatch)
	if err != nil {
		t.Fatalf("ApplyUsageBatch postBatch: %v", err)
	}
	if !res2.Applied || res2.RowsAffected != 3 {
		t.Fatalf("postBatch res = %+v, want Applied=true RowsAffected=3", res2)
	}
	for _, tc := range []struct {
		name string
		id   int64
		want int64
	}{
		{"reset", cReset.ID, 1234},
		{"bulk", cBulk.ID, 2345},
		{"renew", cRenew.ID, 3456},
	} {
		got, err := db.Client(tc.id)
		if err != nil {
			t.Fatalf("Client %s post: %v", tc.name, err)
		}
		if got.UsedBytes != tc.want {
			t.Fatalf("%s post used_bytes = %d, want %d", tc.name, got.UsedBytes, tc.want)
		}
	}
}

func TestApplyUsageBatchRestoreGenerationFence(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()

	c := &Client{Name: "restored", Enabled: true, IPs: []string{"198.51.100.20"}}
	if err := db.SaveClient(c); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}

	// Advance restore_generation as backup_restore.go does (JSON string).
	if _, err := db.Pool.Exec(ctx, `INSERT INTO settings (key, value) VALUES ('restore_generation', to_jsonb($1::text)) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, "gen-after-restore-1"); err != nil {
		t.Fatalf("set restore_generation: %v", err)
	}
	gen, err := db.RestoreGeneration(ctx)
	if err != nil || gen != "gen-after-restore-1" {
		t.Fatalf("RestoreGeneration = (%q, %v), want gen-after-restore-1", gen, err)
	}

	// Pre-restore client batch (generation "") must be rejected with no receipt and no bytes.
	staleClient := UsageBatch{
		ID:                "batch-pre-restore-client",
		Mode:              UsageModeClient,
		RestoreGeneration: "",
		CapturedAt:        time.Now().UTC(),
		Clients:           map[int64]int64{c.ID: 5555},
	}
	if _, err := db.ApplyUsageBatch(ctx, staleClient); !errors.Is(err, ErrUsageRestoreGenerationMismatch) {
		t.Fatalf("stale client batch err = %v, want ErrUsageRestoreGenerationMismatch", err)
	}
	if has, err := db.HasUsageReceipt(ctx, staleClient.ID); err != nil || has {
		t.Fatalf("stale client receipt = (%v, %v), want false", has, err)
	}
	if got, err := db.Client(c.ID); err != nil || got.UsedBytes != 0 {
		t.Fatalf("client used_bytes = %d (err=%v), want 0", got.UsedBytes, err)
	}

	// Pre-restore public batch must also be rejected.
	stalePublic := UsageBatch{
		ID:                "batch-pre-restore-public",
		Mode:              UsageModePublic,
		RestoreGeneration: "gen-old",
		CapturedAt:        time.Now().UTC(),
		Period:            "2026-12",
		Public:            map[string]int64{"203.0.113.55": 7777},
	}
	if _, err := db.ApplyUsageBatch(ctx, stalePublic); !errors.Is(err, ErrUsageRestoreGenerationMismatch) {
		t.Fatalf("stale public batch err = %v, want ErrUsageRestoreGenerationMismatch", err)
	}
	if has, err := db.HasUsageReceipt(ctx, stalePublic.ID); err != nil || has {
		t.Fatalf("stale public receipt = (%v, %v), want false", has, err)
	}
	if over, err := db.PublicUsageOverLimit(ctx, "2026-12", 1); err != nil || len(over) != 0 {
		t.Fatalf("public usage after fenced batch = (%v, %v), want empty", over, err)
	}

	// Matching generation batch must succeed.
	freshBatch := UsageBatch{
		ID:                "batch-post-restore",
		Mode:              UsageModeClient,
		RestoreGeneration: "gen-after-restore-1",
		CapturedAt:        time.Now().UTC(),
		Clients:           map[int64]int64{c.ID: 4444},
	}
	res, err := db.ApplyUsageBatch(ctx, freshBatch)
	if err != nil || !res.Applied {
		t.Fatalf("fresh batch = (%+v, %v), want Applied=true", res, err)
	}
	if got, err := db.Client(c.ID); err != nil || got.UsedBytes != 4444 {
		t.Fatalf("client used_bytes = %d (err=%v), want 4444", got.UsedBytes, err)
	}
}

func TestApplyUsageBatchValidationAndPrune(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()

	if _, err := db.ApplyUsageBatch(ctx, UsageBatch{Mode: UsageModeClient, Clients: map[int64]int64{1: 10}}); err == nil {
		t.Fatal("expected error for empty batch id")
	}
	if _, err := db.ApplyUsageBatch(ctx, UsageBatch{ID: "b1", Mode: "invalid"}); err == nil {
		t.Fatal("expected error for invalid mode")
	}
	if _, err := db.ApplyUsageBatch(ctx, UsageBatch{ID: "b2", Mode: UsageModePublic, Public: map[string]int64{"1.2.3.4": 10}}); err == nil {
		t.Fatal("expected error for missing period")
	}
	if _, err := db.ApplyUsageBatch(ctx, UsageBatch{ID: "b3", Mode: UsageModeClient, Clients: map[int64]int64{1: -5}}); err == nil {
		t.Fatal("expected error for negative client delta")
	}
	if _, err := db.ApplyUsageBatch(ctx, UsageBatch{ID: "b4", Mode: UsageModePublic, Period: "2026-12", Public: map[string]int64{"1.2.3.4": -1}}); err == nil {
		t.Fatal("expected error for negative public delta")
	}

	// PruneUsageReceipts deletes only receipts older than cutoff.
	if _, err := db.Pool.Exec(ctx, `INSERT INTO usage_receipts (batch_id, applied_at) VALUES ('old-r', NOW() - INTERVAL '90 days'), ('new-r', NOW())`); err != nil {
		t.Fatalf("seed receipts: %v", err)
	}
	deleted, err := db.PruneUsageBatchReceipts(ctx, time.Now().UTC().AddDate(0, -1, 0))
	if err != nil || deleted != 1 {
		t.Fatalf("PruneUsageBatchReceipts: deleted=%d err=%v, want 1, nil", deleted, err)
	}
	oldHas, err := db.HasUsageReceipt(ctx, "old-r")
	if err != nil || oldHas {
		t.Fatalf("old-r exists = (%v, %v), want false", oldHas, err)
	}
	newHas, err := db.HasUsageReceipt(ctx, "new-r")
	if err != nil || !newHas {
		t.Fatalf("new-r exists = (%v, %v), want true", newHas, err)
	}
}
