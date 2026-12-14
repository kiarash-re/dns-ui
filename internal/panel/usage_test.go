package panel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func newUsageTestPanel(t *testing.T) *Panel {
	t.Helper()
	cfg, cleanup := store.TestDBConfig(t)
	t.Cleanup(cleanup)
	p, err := OpenWithConfig(t.TempDir(), cfg)
	if err != nil {
		t.Fatalf("OpenWithConfig: %v", err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func setUsageDNSPolicy(p *Panel, whitelist bool, clients ...*store.Client) {
	if p.DNS == nil {
		p.DNS = dnssrv.New(p.Log, p.Logs, p.Country, mapper{p}, p.Cert)
	}
	pol := dnssrv.NewPolicy()
	pol.Whitelist = whitelist
	for _, c := range clients {
		u := dnsClient(c)
		pol.AddClient(u.Rule, u.IPs)
	}
	p.DNS.SetPolicy(pol)
}

func queryPublicUsageBytes(t *testing.T, db *store.DB, ip, per string) int64 {
	t.Helper()
	var total int64
	err := db.Pool.QueryRow(context.Background(), `SELECT COALESCE((SELECT bytes FROM public_usage WHERE ip = $1 AND period = $2), 0)`, ip, per).Scan(&total)
	if err != nil {
		t.Fatalf("query public_usage(%s, %s): %v", ip, per, err)
	}
	return total
}

func TestUsageRetryAfterTimeoutAndAmbiguousCommit(t *testing.T) {
	p := newUsageTestPanel(t)
	ctx := context.Background()

	gen := config.DefaultGeneral()
	gen.Whitelist = false
	gen.PublicLimitGB = 1
	gen.PublicSpeedMbps = 2
	if err := p.DB.PutJSON(config.KeyGeneral, gen); err != nil {
		t.Fatalf("PutJSON(general): %v", err)
	}

	u := newUsageTracker(p)
	u.init(ctx)

	// Part A: Pre-commit timeout -> batch is persisted durably and retried with identical ID.
	var seenIDs []string
	failOnce := true
	u.applyBatchFn = func(ctx context.Context, b store.UsageBatch) (store.UsageBatchResult, error) {
		seenIDs = append(seenIDs, b.ID)
		if failOnce {
			failOnce = false
			return store.UsageBatchResult{}, context.DeadlineExceeded
		}
		return p.DB.ApplyUsageBatch(ctx, b)
	}

	u.add(map[string]int64{"203.0.113.20": 400_000_000})
	if err := u.flushBatches(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("first flush err = %v, want DeadlineExceeded", err)
	}
	if st := u.stats(); st.QueuedBatches != 1 || st.ConsecutiveFailures != 1 {
		t.Fatalf("stats after failed flush = %+v, want QueuedBatches=1 ConsecutiveFailures=1", st)
	}
	spoolPath := filepath.Join(p.Dir, usageSpoolFile)
	if _, err := os.Stat(spoolPath); err != nil {
		t.Fatalf("expected durable spool file on disk: %v", err)
	}
	if got := queryPublicUsageBytes(t, p.DB, "203.0.113.20", period(time.Now())); got != 0 {
		t.Fatalf("public_usage before retry = %d, want 0", got)
	}

	if err := u.flushBatches(ctx); err != nil {
		t.Fatalf("retry flush err = %v", err)
	}
	if len(seenIDs) != 2 || seenIDs[0] == "" || seenIDs[0] != seenIDs[1] {
		t.Fatalf("retry batch IDs = %v, want identical non-empty ID", seenIDs)
	}
	if st := u.stats(); st.QueuedBatches != 0 || st.CommittedBatches != 1 {
		t.Fatalf("stats after retry = %+v, want QueuedBatches=0 CommittedBatches=1", st)
	}
	if _, err := os.Stat(spoolPath); !os.IsNotExist(err) {
		t.Fatalf("expected spool removed after drain, stat err = %v", err)
	}

	// Part B: Ambiguous commit (PostgreSQL commits, then caller sees timeout) -> retry must NOT double-count.
	seenIDs = nil
	ambiguousOnce := true
	u.applyBatchFn = func(ctx context.Context, b store.UsageBatch) (store.UsageBatchResult, error) {
		seenIDs = append(seenIDs, b.ID)
		res, err := p.DB.ApplyUsageBatch(ctx, b)
		if err != nil {
			return res, err
		}
		if ambiguousOnce {
			ambiguousOnce = false
			return store.UsageBatchResult{}, context.DeadlineExceeded
		}
		return res, nil
	}

	u.add(map[string]int64{"203.0.113.20": 500_000_000})
	if err := u.flushBatches(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ambiguous commit flush err = %v, want DeadlineExceeded", err)
	}
	if st := u.stats(); st.QueuedBatches != 1 {
		t.Fatalf("expected batch retained after ambiguous commit, stats=%+v", st)
	}
	// Replay via a fresh tracker simulating process restart after ambiguous commit.
	uRestart := newUsageTracker(p)
	var replayedID string
	uRestart.applyBatchFn = func(ctx context.Context, b store.UsageBatch) (store.UsageBatchResult, error) {
		replayedID = b.ID
		return p.DB.ApplyUsageBatch(ctx, b)
	}
	uRestart.init(ctx)
	if replayedID != seenIDs[0] || replayedID == "" {
		t.Fatalf("restart replay ID = %q, want %q", replayedID, seenIDs[0])
	}
	if st := uRestart.stats(); st.QueuedBatches != 0 || st.DuplicateBatches != 1 {
		t.Fatalf("stats after restart replay = %+v, want QueuedBatches=0 DuplicateBatches=1", st)
	}
	if got := queryPublicUsageBytes(t, p.DB, "203.0.113.20", period(time.Now())); got != 900_000_000 {
		t.Fatalf("public_usage total = %d, want exact 900000000", got)
	}
	if _, err := os.Stat(spoolPath); !os.IsNotExist(err) {
		t.Fatalf("expected spool removed after restart dedup, err = %v", err)
	}

	// Part C: Whitelist mode durable recovery across restart after pre-commit failure.
	gen.Whitelist = true
	if err := p.DB.PutJSON(config.KeyGeneral, gen); err != nil {
		t.Fatalf("PutJSON(whitelist): %v", err)
	}
	c := &store.Client{Name: "RestartClient", Enabled: true, IPs: []string{"198.51.100.33"}, AllGroups: true, Reset: "month"}
	if err := p.DB.SaveClient(c); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}
	setUsageDNSPolicy(p, true, c)

	u1 := newUsageTracker(p)
	u1.init(ctx)
	var failedClientBatchID string
	u1.applyBatchFn = func(ctx context.Context, b store.UsageBatch) (store.UsageBatchResult, error) {
		failedClientBatchID = b.ID
		return store.UsageBatchResult{}, errors.New("db unavailable before crash")
	}
	u1.add(map[string]int64{"198.51.100.33": 12345})
	if err := u1.flushBatches(ctx); err == nil {
		t.Fatal("expected u1.flushBatches error")
	}
	if _, err := os.Stat(spoolPath); err != nil {
		t.Fatalf("expected durable spool file on disk: %v", err)
	}

	u2 := newUsageTracker(p)
	var recoveredID string
	u2.applyBatchFn = func(ctx context.Context, b store.UsageBatch) (store.UsageBatchResult, error) {
		recoveredID = b.ID
		return p.DB.ApplyUsageBatch(ctx, b)
	}
	u2.init(ctx)
	if recoveredID != failedClientBatchID || failedClientBatchID == "" {
		t.Fatalf("recovered batch ID = %q, want %q", recoveredID, failedClientBatchID)
	}
	gotC, err := p.DB.Client(c.ID)
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	if gotC.UsedBytes != 12345 {
		t.Fatalf("RestartClient used_bytes = %d, want 12345", gotC.UsedBytes)
	}
}

func TestUsageFrozenIdentityModeAndPeriodAcrossRetry(t *testing.T) {
	p := newUsageTestPanel(t)
	ctx := context.Background()

	// 1. Whitelist mode: freeze client identity & mode before IP reassignment and mode switch.
	gen := config.DefaultGeneral()
	gen.Whitelist = true
	if err := p.DB.PutJSON(config.KeyGeneral, gen); err != nil {
		t.Fatalf("PutJSON: %v", err)
	}
	clientA := &store.Client{Name: "ClientA", Enabled: true, IPs: []string{"198.51.100.10"}, AllGroups: true}
	clientB := &store.Client{Name: "ClientB", Enabled: true, IPs: []string{"198.51.100.11"}, AllGroups: true}
	if err := p.DB.SaveClient(clientA); err != nil {
		t.Fatalf("SaveClient A: %v", err)
	}
	if err := p.DB.SaveClient(clientB); err != nil {
		t.Fatalf("SaveClient B: %v", err)
	}
	setUsageDNSPolicy(p, true, clientA, clientB)

	u := newUsageTracker(p)
	u.init(ctx)
	fail := true
	u.applyBatchFn = func(ctx context.Context, b store.UsageBatch) (store.UsageBatchResult, error) {
		if fail {
			fail = false
			return store.UsageBatchResult{}, errors.New("temporary write failure")
		}
		return p.DB.ApplyUsageBatch(ctx, b)
	}

	u.add(map[string]int64{"198.51.100.10": 5000})
	if err := u.flushBatches(ctx); err == nil {
		t.Fatal("expected initial client batch write failure")
	}

	// Reassign 198.51.100.10 from ClientA to ClientB AND switch panel to public mode!
	clientA.IPs = []string{"198.51.100.99"}
	clientB.IPs = []string{"198.51.100.10"}
	setUsageDNSPolicy(p, false, clientA, clientB)
	gen.Whitelist = false
	if err := p.DB.PutJSON(config.KeyGeneral, gen); err != nil {
		t.Fatalf("PutJSON(public): %v", err)
	}

	// Retry must still credit frozen ClientA in client mode, NOT ClientB or public_usage.
	if err := u.flushBatches(ctx); err != nil {
		t.Fatalf("retry flushBatches: %v", err)
	}
	gotA, _ := p.DB.Client(clientA.ID)
	gotB, _ := p.DB.Client(clientB.ID)
	if gotA.UsedBytes != 5000 || gotB.UsedBytes != 0 {
		t.Fatalf("after frozen client retry: A=%d B=%d, want A=5000 B=0", gotA.UsedBytes, gotB.UsedBytes)
	}
	if pub := queryPublicUsageBytes(t, p.DB, "198.51.100.10", period(time.Now())); pub != 0 {
		t.Fatalf("frozen client batch leaked into public_usage: %d", pub)
	}

	// 2. Public mode: freeze period & mode across month rollover and switch to whitelist.
	clock := time.Date(2026, 11, 30, 23, 59, 50, 0, time.UTC)
	u.nowFn = func() time.Time { return clock }
	fail = true
	u.add(map[string]int64{"203.0.113.7": 7000})
	if err := u.flushBatches(ctx); err == nil {
		t.Fatal("expected initial public batch write failure")
	}

	// Roll clock into 2026-12 AND switch DB to whitelist mode before retry.
	clock = time.Date(2026, 12, 1, 0, 5, 0, 0, time.UTC)
	gen.Whitelist = true
	if err := p.DB.PutJSON(config.KeyGeneral, gen); err != nil {
		t.Fatalf("PutJSON(whitelist): %v", err)
	}

	if err := u.flushBatches(ctx); err != nil {
		t.Fatalf("retry public flushBatches: %v", err)
	}
	if nov := queryPublicUsageBytes(t, p.DB, "203.0.113.7", "2026-11"); nov != 7000 {
		t.Fatalf("2026-11 public_usage = %d, want 7000", nov)
	}
	if dec := queryPublicUsageBytes(t, p.DB, "203.0.113.7", "2026-12"); dec != 0 {
		t.Fatalf("2026-12 public_usage = %d, want 0 (frozen period breached)", dec)
	}
}

func TestUsageResetFencingAcrossRetryAndSync(t *testing.T) {
	p := newUsageTestPanel(t)
	ctx := context.Background()

	gen := config.DefaultGeneral()
	gen.Whitelist = true
	if err := p.DB.PutJSON(config.KeyGeneral, gen); err != nil {
		t.Fatalf("PutJSON: %v", err)
	}
	cReset := &store.Client{Name: "ResetClient", Enabled: true, IPs: []string{"198.51.100.40"}, AllGroups: true}
	cKeep := &store.Client{Name: "KeepClient", Enabled: true, IPs: []string{"198.51.100.41"}, AllGroups: true}
	if err := p.DB.SaveClient(cReset); err != nil {
		t.Fatalf("SaveClient cReset: %v", err)
	}
	if err := p.DB.SaveClient(cKeep); err != nil {
		t.Fatalf("SaveClient cKeep: %v", err)
	}
	setUsageDNSPolicy(p, true, cReset, cKeep)

	// Subtest A: Failed batch frozen before ResetClientUsage is fenced on retry for cReset, applied for cKeep.
	u := newUsageTracker(p)
	p.usage = u
	u.init(ctx)
	fail := true
	u.applyBatchFn = func(ctx context.Context, b store.UsageBatch) (store.UsageBatchResult, error) {
		if fail {
			fail = false
			return store.UsageBatchResult{}, errors.New("write timeout")
		}
		return p.DB.ApplyUsageBatch(ctx, b)
	}

	u.add(map[string]int64{
		"198.51.100.40": 5000,
		"198.51.100.41": 3000,
	})
	if err := u.flushBatches(ctx); err == nil {
		t.Fatal("expected first flush failure")
	}

	time.Sleep(5 * time.Millisecond)
	if err := p.DB.ResetClientUsage(cReset.ID); err != nil {
		t.Fatalf("ResetClientUsage: %v", err)
	}

	if err := u.flushBatches(ctx); err != nil {
		t.Fatalf("retry flushBatches: %v", err)
	}
	gotReset, _ := p.DB.Client(cReset.ID)
	gotKeep, _ := p.DB.Client(cKeep.ID)
	if gotReset.UsedBytes != 0 || gotKeep.UsedBytes != 3000 {
		t.Fatalf("after reset-fenced retry: reset=%d keep=%d, want 0 and 3000", gotReset.UsedBytes, gotKeep.UsedBytes)
	}

	// Subtest B: Pending pre-reset bytes sealed via syncClients when admin resets usage,
	// while post-reset bytes in the same flush cycle still apply.
	u.add(map[string]int64{"198.51.100.40": 8000})
	time.Sleep(5 * time.Millisecond)
	if err := p.DB.ResetClientUsage(cReset.ID); err != nil {
		t.Fatalf("ResetClientUsage 2: %v", err)
	}
	p.syncClients(cReset.ID)
	time.Sleep(5 * time.Millisecond)
	u.add(map[string]int64{"198.51.100.40": 1200})

	if err := u.flushBatches(ctx); err != nil {
		t.Fatalf("flushBatches after syncClients seal: %v", err)
	}
	gotReset, _ = p.DB.Client(cReset.ID)
	if gotReset.UsedBytes != 1200 {
		t.Fatalf("post-reset used_bytes = %d, want 1200 (pre-reset 8000 fenced)", gotReset.UsedBytes)
	}
}

func TestUsageRestoreGenerationFencingAcrossRestart(t *testing.T) {
	p := newUsageTestPanel(t)
	ctx := context.Background()

	gen := config.DefaultGeneral()
	gen.Whitelist = true
	if err := p.DB.PutJSON(config.KeyGeneral, gen); err != nil {
		t.Fatalf("PutJSON: %v", err)
	}
	c := &store.Client{Name: "RestoreClient", Enabled: true, IPs: []string{"198.51.100.60"}, AllGroups: true}
	if err := p.DB.SaveClient(c); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}
	setUsageDNSPolicy(p, true, c)

	// Panel process 1 spools a failed batch under pre-restore generation "".
	u1 := newUsageTracker(p)
	u1.init(ctx)
	u1.applyBatchFn = func(ctx context.Context, b store.UsageBatch) (store.UsageBatchResult, error) {
		return store.UsageBatchResult{}, errors.New("pre-restore outage")
	}
	u1.add(map[string]int64{"198.51.100.60": 9000})
	if err := u1.flushBatches(ctx); err == nil {
		t.Fatal("expected u1 flush failure")
	}
	spoolPath := filepath.Join(p.Dir, usageSpoolFile)
	if _, err := os.Stat(spoolPath); err != nil {
		t.Fatalf("expected spool file before restore: %v", err)
	}

	// Simulate restore advancing restore_generation (as backup_restore.go does).
	if _, err := p.DB.Pool.Exec(ctx, `INSERT INTO settings (key, value) VALUES ('restore_generation', to_jsonb($1::text)) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, "restored-gen-2"); err != nil {
		t.Fatalf("advance restore_generation: %v", err)
	}

	// Panel process 2 starts after restore: stale batch must be fenced & discarded, DB untouched.
	u2 := newUsageTracker(p)
	u2.init(ctx)
	if st := u2.stats(); st.QueuedBatches != 0 || st.FencedRestoreCount != 1 {
		t.Fatalf("u2 stats after restore = %+v, want QueuedBatches=0 FencedRestoreCount=1", st)
	}
	if _, err := os.Stat(spoolPath); !os.IsNotExist(err) {
		t.Fatalf("expected stale spool file removed after restore fence, err = %v", err)
	}
	gotC, err := p.DB.Client(c.ID)
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	if gotC.UsedBytes != 0 {
		t.Fatalf("restored client used_bytes = %d, want 0", gotC.UsedBytes)
	}

	// Post-restore traffic under generation "restored-gen-2" commits cleanly.
	u2.add(map[string]int64{"198.51.100.60": 2500})
	if err := u2.flushBatches(ctx); err != nil {
		t.Fatalf("post-restore flushBatches: %v", err)
	}
	gotC, _ = p.DB.Client(c.ID)
	if gotC.UsedBytes != 2500 {
		t.Fatalf("post-restore used_bytes = %d, want 2500", gotC.UsedBytes)
	}

	// Live restore without restart also fences stale batches and refreshes generation.
	u2.applyBatchFn = func(ctx context.Context, b store.UsageBatch) (store.UsageBatchResult, error) {
		return store.UsageBatchResult{}, errors.New("temporary failure before live restore")
	}
	u2.add(map[string]int64{"198.51.100.60": 4000})
	if err := u2.flushBatches(ctx); err == nil {
		t.Fatal("expected failure before live restore")
	}
	if _, err := p.DB.Pool.Exec(ctx, `UPDATE settings SET value = to_jsonb($1::text) WHERE key = 'restore_generation'`, "restored-gen-3"); err != nil {
		t.Fatalf("advance restore_generation 3: %v", err)
	}
	u2.applyBatchFn = nil
	if err := u2.flushBatches(ctx); err != nil {
		t.Fatalf("flushBatches on live restore fence: %v", err)
	}
	gotC, _ = p.DB.Client(c.ID)
	if gotC.UsedBytes != 2500 {
		t.Fatalf("client used_bytes after live restore fence = %d, want 2500", gotC.UsedBytes)
	}
	u2.add(map[string]int64{"198.51.100.60": 700})
	if err := u2.flushBatches(ctx); err != nil {
		t.Fatalf("flushBatches after live restore refresh: %v", err)
	}
	gotC, _ = p.DB.Client(c.ID)
	if gotC.UsedBytes != 3200 {
		t.Fatalf("client used_bytes after refreshed gen = %d, want 3200", gotC.UsedBytes)
	}
}

func TestUsageBoundedNoSilentCapDrops(t *testing.T) {
	p := newUsageTestPanel(t)
	ctx := context.Background()

	var logBuf bytes.Buffer
	p.Log = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	gen := config.DefaultGeneral()
	gen.Whitelist = false
	if err := p.DB.PutJSON(config.KeyGeneral, gen); err != nil {
		t.Fatalf("PutJSON: %v", err)
	}

	u := newUsageTracker(p)
	u.maxBatchEntries = 3
	u.maxQueuedBatches = 3 // total capacity = 9 unique IPs across 3 bounded batches
	u.init(ctx)

	// Subtest A: Burst of 8 IPs (> maxBatchEntries=3, <= total cap 9) spills into bounded batches with 0 drops.
	var batchSizes []int
	u.applyBatchFn = func(ctx context.Context, b store.UsageBatch) (store.UsageBatchResult, error) {
		batchSizes = append(batchSizes, len(b.Public))
		return p.DB.ApplyUsageBatch(ctx, b)
	}
	burst := map[string]int64{}
	for i := 1; i <= 8; i++ {
		burst[fmt.Sprintf("203.0.113.%d", i)] = int64(i * 100)
	}
	u.add(burst)
	if st := u.stats(); st.OverflowEntries != 0 || st.OverflowBytes != 0 {
		t.Fatalf("expected zero overflow within queue cap, got %+v", st)
	}
	if err := u.flushBatches(ctx); err != nil {
		t.Fatalf("flushBatches burst: %v", err)
	}
	if len(batchSizes) != 3 {
		t.Fatalf("expected 3 bounded batches for 8 IPs (cap 3), got sizes %v", batchSizes)
	}
	for _, sz := range batchSizes {
		if sz > 3 {
			t.Fatalf("batch size %d exceeded maxBatchEntries=3", sz)
		}
	}
	per := period(time.Now())
	for i := 1; i <= 8; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i)
		if got := queryPublicUsageBytes(t, p.DB, ip, per); got != int64(i*100) {
			t.Fatalf("ip %s bytes = %d, want %d", ip, got, i*100)
		}
	}

	// Subtest B: Burst exceeding hard cap (9 unique IPs) records exact overflow and logs a warning.
	u.applyBatchFn = func(ctx context.Context, b store.UsageBatch) (store.UsageBatchResult, error) {
		return store.UsageBatchResult{}, errors.New("db down")
	}
	// Add 12 distinct IPs one by one so order is deterministic: first 9 fit, last 3 overflow.
	for i := 1; i <= 12; i++ {
		u.add(map[string]int64{fmt.Sprintf("198.51.100.%d", i): int64(i * 1000)})
	}
	// Existing IP in active pending map (198.51.100.9) must still accumulate bytes even at hard cap.
	u.add(map[string]int64{"198.51.100.9": 555})

	st := u.stats()
	wantOverflowBytes := uint64(10_000 + 11_000 + 12_000)
	if st.OverflowEntries != 3 || st.OverflowBytes != wantOverflowBytes {
		t.Fatalf("overflow stats = (entries=%d bytes=%d), want (3, %d)", st.OverflowEntries, st.OverflowBytes, wantOverflowBytes)
	}
	if !strings.Contains(logBuf.String(), "usage buffer cap reached; overflow recorded") {
		t.Fatalf("expected overflow warning log, got %q", logBuf.String())
	}

	// Recover DB: all 9 buffered IPs commit with exact totals including the +555 accumulation.
	u.applyBatchFn = nil
	if err := u.flushBatches(ctx); err != nil {
		t.Fatalf("flushBatches after recovery: %v", err)
	}
	for i := 1; i <= 9; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		want := int64(i * 1000)
		if i == 9 {
			want += 555
		}
		if got := queryPublicUsageBytes(t, p.DB, ip, per); got != want {
			t.Fatalf("recovered ip %s bytes = %d, want %d", ip, got, want)
		}
	}
	for i := 10; i <= 12; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		if got := queryPublicUsageBytes(t, p.DB, ip, per); got != 0 {
			t.Fatalf("overflowed ip %s should have 0 committed bytes, got %d", ip, got)
		}
	}
}

func TestUsageRatePreservationOnReadFailures(t *testing.T) {
	p := newUsageTestPanel(t)
	ctx := context.Background()

	gen := config.DefaultGeneral()
	gen.Whitelist = false
	gen.PublicLimitGB = 1
	gen.PublicSpeedMbps = 2
	if err := p.DB.PutJSON(config.KeyGeneral, gen); err != nil {
		t.Fatalf("PutJSON(general): %v", err)
	}
	per := period(time.Now())
	if _, err := p.DB.ApplyUsageBatch(ctx, store.UsageBatch{
		ID:         "seed-throttle-1",
		Mode:       store.UsageModePublic,
		CapturedAt: time.Now().UTC(),
		Period:     per,
		Public:     map[string]int64{"203.0.113.50": 2_000_000_000},
	}); err != nil {
		t.Fatalf("ApplyUsageBatch seed: %v", err)
	}

	p.Engine = engine.New(engine.Options{StateDir: p.Dir, Log: p.Log})
	t.Cleanup(func() { p.Engine.Close() })
	p.Logs = logs.New(p.DB, 100, p.Log)

	throttles, err := p.usage.compute(&snapshot{gen: gen})
	if err != nil {
		t.Fatalf("initial compute: %v", err)
	}
	if len(throttles) != 1 || throttles[0].CIDR != "203.0.113.50" || throttles[0].Bps != 250000 {
		t.Fatalf("unexpected initial throttles: %+v", throttles)
	}
	if err := p.Engine.Apply(engine.Config{
		Version:   1,
		Whitelist: false,
		Throttle:  throttles,
	}); err != nil {
		t.Fatalf("Engine.Apply: %v", err)
	}

	// Subtest A: config.ReadGeneral failure (corrupted general JSON) preserves existing throttle rates.
	if _, err := p.DB.Pool.Exec(ctx, `UPDATE settings SET value = 'null'::jsonb WHERE key = 'general'`); err != nil {
		t.Fatalf("corrupt general setting: %v", err)
	}
	p.applyClientChanges(nil, nil, true)
	after := p.Engine.Config().Throttle
	if len(after) != 1 || after[0].CIDR != "203.0.113.50" || after[0].Bps != 250000 {
		t.Fatalf("throttle rates wiped when ReadGeneral failed: got %+v", after)
	}
	// When Engine already knows the active mode (Version > 0) and ReadGeneral fails,
	// pending bytes are durably frozen into a queued batch using the live engine mode.
	uWithEngine := newUsageTracker(p)
	uWithEngine.add(map[string]int64{"203.0.113.99": 4321})
	if err := uWithEngine.flushBatches(ctx); err == nil {
		t.Fatal("expected flushBatches error when ReadGeneral fails")
	}
	if st := uWithEngine.stats(); st.QueuedBatches != 1 {
		t.Fatalf("expected durable queued batch on ReadGeneral failure with live engine: stats=%+v", st)
	}

	// When mode is completely unknown (no Engine and no prior ReadGeneral), bytes remain in pending.
	pNoEngine := &Panel{DB: p.DB, Log: p.Log}
	uUnknown := newUsageTracker(pNoEngine)
	uUnknown.add(map[string]int64{"203.0.113.98": 1111})
	if err := uUnknown.flushBatches(ctx); err == nil {
		t.Fatal("expected flushBatches error when ReadGeneral fails and mode is unknown")
	}
	if st := uUnknown.stats(); st.PendingIPs != 1 || st.QueuedBatches != 0 {
		t.Fatalf("pending bytes lost on ReadGeneral failure with unknown mode: stats=%+v", st)
	}

	// Restore valid general setting; verify both trackers commit their preserved bytes.
	if err := p.DB.PutJSON(config.KeyGeneral, gen); err != nil {
		t.Fatalf("restore general setting: %v", err)
	}
	if err := uWithEngine.flushBatches(ctx); err != nil {
		t.Fatalf("uWithEngine.flushBatches after ReadGeneral recovery: %v", err)
	}
	if got := queryPublicUsageBytes(t, p.DB, "203.0.113.99", per); got != 4321 {
		t.Fatalf("preserved queued bytes = %d, want 4321", got)
	}
	if err := uUnknown.flushBatches(ctx); err != nil {
		t.Fatalf("uUnknown.flushBatches after ReadGeneral recovery: %v", err)
	}
	if got := queryPublicUsageBytes(t, p.DB, "203.0.113.98", per); got != 1111 {
		t.Fatalf("preserved pending bytes = %d, want 1111", got)
	}

	// Subtest B: PublicUsageOverLimit failure (broken public_usage lookup) returns error from compute,
	// preserves existing engine throttle rates, and overviewRollups handles compute error safely.
	if _, err := p.DB.Pool.Exec(ctx, `ALTER TABLE public_usage RENAME TO public_usage_broken`); err != nil {
		t.Fatalf("rename public_usage: %v", err)
	}
	if got, err := p.usage.compute(&snapshot{gen: gen}); err == nil || got != nil {
		t.Fatalf("compute with broken public_usage = (%v, %v), want error", got, err)
	}
	p.applyClientChanges(nil, nil, true)
	after = p.Engine.Config().Throttle
	if len(after) != 1 || after[0].CIDR != "203.0.113.50" || after[0].Bps != 250000 {
		t.Fatalf("throttle rates wiped when PublicUsageOverLimit failed: got %+v", after)
	}
	w := &webServer{p: p}
	roll := w.overviewRollups()
	if roll.throttled != 0 {
		t.Fatalf("overviewRollups throttled on compute error = %d, want 0", roll.throttled)
	}

	// Subtest C: Restore public_usage and verify normal rate updates resume.
	if _, err := p.DB.Pool.Exec(ctx, `ALTER TABLE public_usage_broken RENAME TO public_usage`); err != nil {
		t.Fatalf("restore public_usage: %v", err)
	}
	if _, err := p.DB.ApplyUsageBatch(ctx, store.UsageBatch{
		ID:         "seed-throttle-2",
		Mode:       store.UsageModePublic,
		CapturedAt: time.Now().UTC(),
		Period:     per,
		Public:     map[string]int64{"203.0.113.51": 1_500_000_000},
	}); err != nil {
		t.Fatalf("ApplyUsageBatch seed 2: %v", err)
	}
	p.applyClientChanges(nil, nil, true)
	after = p.Engine.Config().Throttle
	if len(after) != 2 || after[0].CIDR != "203.0.113.50" || after[1].CIDR != "203.0.113.51" {
		t.Fatalf("throttle rates after recovery = %+v, want both .50 and .51", after)
	}

	// Subtest D: Closed DB pool also preserves throttle rates in applyClientChanges.
	p.DB.Close()
	if got, err := p.usage.compute(&snapshot{gen: gen}); err == nil || got != nil {
		t.Fatalf("compute on closed DB = (%v, %v), want error", got, err)
	}
	p.applyClientChanges(nil, nil, true)
	after = p.Engine.Config().Throttle
	if len(after) != 2 {
		t.Fatalf("throttle rates wiped on closed DB: got %+v", after)
	}
}
