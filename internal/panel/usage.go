package panel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

const (
	maxPendingPublicIPs     = 100_000
	defaultMaxBatchEntries  = 10_000
	defaultMaxQueuedBatches = 64
	defaultMaxSpoolBytes    = 32 << 20
	usageSpoolFile          = "usage-batches.json"
	usageSpoolVersion       = 1
	overflowLogInterval     = 30 * time.Second
)

type rawUsageChunk struct {
	byIP       map[string]int64
	capturedAt time.Time
}

type usageSpool struct {
	Version int                `json:"version"`
	Batches []store.UsageBatch `json:"batches"`
}

// usageStats exposes bounded queue and overflow accounting for observability and tests.
type usageStats struct {
	PendingIPs          int
	SpilledChunks       int
	QueuedBatches       int
	OverflowEntries     uint64
	OverflowBytes       uint64
	FencedRestoreCount  uint64
	CommittedBatches    uint64
	DuplicateBatches    uint64
	ConsecutiveFailures int
}

// usageTracker adds up traffic per client (whitelist) or per IP (public mode),
// spools bounded idempotent batches for durable retry, and computes throttle rates.
type usageTracker struct {
	p       *Panel
	flushMu sync.Mutex
	mu      sync.Mutex

	pending         map[string]int64
	pendingAt       time.Time
	spilled         []rawUsageChunk
	batches         []store.UsageBatch
	lastPeriodStart map[int64]int64

	maxBatchEntries  int
	maxQueuedBatches int
	maxSpoolBytes    int64

	initialized     bool
	restoreGenKnown bool
	restoreGen      string
	modeKnown       bool
	lastWhitelist   bool

	overflowEntries     uint64
	overflowBytes       uint64
	lastOverflowLog     time.Time
	fencedRestoreCount  uint64
	committedBatches    uint64
	duplicateBatches    uint64
	consecutiveFailures int

	// Injectable hooks for deterministic tests.
	nowFn         func() time.Time
	applyBatchFn  func(context.Context, store.UsageBatch) (store.UsageBatchResult, error)
	readGeneralFn func() (config.General, error)
	readGenFn     func(context.Context) (string, error)
}

func newUsageTracker(p *Panel) *usageTracker {
	return &usageTracker{
		p:                p,
		pending:          map[string]int64{},
		lastPeriodStart:  map[int64]int64{},
		maxBatchEntries:  defaultMaxBatchEntries,
		maxQueuedBatches: defaultMaxQueuedBatches,
		maxSpoolBytes:    defaultMaxSpoolBytes,
	}
}

func (u *usageTracker) now() time.Time {
	if u.nowFn != nil {
		return u.nowFn()
	}
	return time.Now()
}

func (u *usageTracker) batchEntryCap() int {
	if u.maxBatchEntries > 0 {
		return u.maxBatchEntries
	}
	return defaultMaxBatchEntries
}

func (u *usageTracker) queuedBatchCap() int {
	if u.maxQueuedBatches > 0 {
		return u.maxQueuedBatches
	}
	return defaultMaxQueuedBatches
}

func (u *usageTracker) spoolByteCap() int64 {
	if u.maxSpoolBytes > 0 {
		return u.maxSpoolBytes
	}
	return defaultMaxSpoolBytes
}

func (u *usageTracker) logWarn(msg string, args ...any) {
	if u.p != nil && u.p.Log != nil {
		u.p.Log.Warn(msg, args...)
	}
}

func (u *usageTracker) logInfo(msg string, args ...any) {
	if u.p != nil && u.p.Log != nil {
		u.p.Log.Info(msg, args...)
	}
}

func (u *usageTracker) readGeneral() (config.General, error) {
	if u.readGeneralFn != nil {
		return u.readGeneralFn()
	}
	if u.p == nil || u.p.DB == nil {
		return config.General{}, errors.New("database unavailable")
	}
	return config.ReadGeneral(u.p.DB)
}

func (u *usageTracker) readRestoreGen(ctx context.Context) (string, error) {
	if u.readGenFn != nil {
		return u.readGenFn(ctx)
	}
	if u.p == nil || u.p.DB == nil {
		return "", errors.New("database unavailable")
	}
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return u.p.DB.RestoreGeneration(qCtx)
}

func (u *usageTracker) applyBatch(ctx context.Context, batch store.UsageBatch) (store.UsageBatchResult, error) {
	if u.applyBatchFn != nil {
		return u.applyBatchFn(ctx, batch)
	}
	if u.p == nil || u.p.DB == nil {
		return store.UsageBatchResult{}, errors.New("database unavailable")
	}
	return u.p.DB.ApplyUsageBatch(ctx, batch)
}

func (u *usageTracker) stats() usageStats {
	u.mu.Lock()
	defer u.mu.Unlock()
	return usageStats{
		PendingIPs:          len(u.pending),
		SpilledChunks:       len(u.spilled),
		QueuedBatches:       len(u.batches),
		OverflowEntries:     u.overflowEntries,
		OverflowBytes:       u.overflowBytes,
		FencedRestoreCount:  u.fencedRestoreCount,
		CommittedBatches:    u.committedBatches,
		DuplicateBatches:    u.duplicateBatches,
		ConsecutiveFailures: u.consecutiveFailures,
	}
}

// init loads any durable unacknowledged usage batches from disk, latches the current
// restore_generation and mode, and replays recovered batches before initial policy build.
func (u *usageTracker) init(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	u.flushMu.Lock()
	defer u.flushMu.Unlock()

	if !u.initialized {
		if err := u.loadSpoolLocked(); err != nil {
			u.logWarn("load usage batch spool", "comp", "clients", "err", err)
		}
		u.initialized = true
	}
	if gen, err := u.readRestoreGen(ctx); err != nil {
		u.logWarn("read restore generation for usage tracker", "comp", "clients", "err", err)
	} else {
		u.mu.Lock()
		u.restoreGen = gen
		u.restoreGenKnown = true
		u.mu.Unlock()
	}
	if g, err := u.readGeneral(); err == nil {
		u.mu.Lock()
		u.lastWhitelist = g.Whitelist
		u.modeKnown = true
		u.mu.Unlock()
	}
	_ = u.drainBatchesLocked(ctx)
}

func (u *usageTracker) add(m map[string]int64) {
	if len(m) == 0 {
		return
	}
	now := u.now().UTC().Truncate(time.Microsecond)
	var (
		droppedEntries       uint64
		droppedBytes         uint64
		totalOverflowEntries uint64
		totalOverflowBytes   uint64
		queued, spilled      int
		pendingLen           int
		shouldLog            bool
	)

	u.mu.Lock()
	if u.pending == nil {
		u.pending = map[string]int64{}
	}
	maxEntries := u.batchEntryCap()
	maxBatches := u.queuedBatchCap()

	for ip, b := range m {
		if b <= 0 {
			continue
		}
		if _, ok := u.pending[ip]; ok {
			u.pending[ip] += b
			u.pendingAt = now
			continue
		}
		if len(u.pending) >= maxEntries {
			if len(u.batches)+len(u.spilled)+1 < maxBatches {
				u.spilled = append(u.spilled, rawUsageChunk{byIP: u.pending, capturedAt: u.pendingAt})
				u.pending = map[string]int64{ip: b}
				u.pendingAt = now
				continue
			}
			u.overflowEntries++
			u.overflowBytes += uint64(b)
			droppedEntries++
			droppedBytes += uint64(b)
			continue
		}
		u.pending[ip] = b
		u.pendingAt = now
	}

	if droppedEntries > 0 && (u.lastOverflowLog.IsZero() || now.Sub(u.lastOverflowLog) >= overflowLogInterval) {
		u.lastOverflowLog = now
		shouldLog = true
		totalOverflowEntries = u.overflowEntries
		totalOverflowBytes = u.overflowBytes
		queued = len(u.batches)
		spilled = len(u.spilled)
		pendingLen = len(u.pending)
	}
	u.mu.Unlock()

	if shouldLog {
		u.logWarn("usage buffer cap reached; overflow recorded",
			"comp", "clients",
			"dropped_entries", droppedEntries,
			"dropped_bytes", droppedBytes,
			"total_overflow_entries", totalOverflowEntries,
			"total_overflow_bytes", totalOverflowBytes,
			"queued_batches", queued,
			"spilled_chunks", spilled,
			"pending_ips", pendingLen,
		)
	}
}

// observeClientResets seals pending raw usage when a synced client shows a fresh
// zeroed usage period so pre-reset bytes keep their earlier capture timestamp and
// are fenced separately from post-reset traffic.
func (u *usageTracker) observeClientResets(rows []*store.Client) {
	if len(rows) == 0 {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.lastPeriodStart == nil {
		u.lastPeriodStart = map[int64]int64{}
	}
	shouldSeal := false
	for _, c := range rows {
		if c == nil || c.PeriodStart <= 0 {
			continue
		}
		prev, seen := u.lastPeriodStart[c.ID]
		if c.UsedBytes == 0 && (!seen || c.PeriodStart != prev) {
			shouldSeal = true
		}
		u.lastPeriodStart[c.ID] = c.PeriodStart
	}
	if shouldSeal {
		u.sealPendingLocked()
	}
}

func (u *usageTracker) sealPending() {
	u.mu.Lock()
	u.sealPendingLocked()
	u.mu.Unlock()
}

func (u *usageTracker) sealPendingLocked() {
	if len(u.pending) == 0 {
		return
	}
	if len(u.batches)+len(u.spilled)+1 >= u.queuedBatchCap() {
		return
	}
	u.spilled = append(u.spilled, rawUsageChunk{byIP: u.pending, capturedAt: u.pendingAt})
	u.pending = map[string]int64{}
	u.pendingAt = time.Time{}
}

func period(t time.Time) string { return t.Format("2006-01") }

func newUsageBatchID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("ub-%d", time.Now().UnixNano())
}

// flush writes pending usage durably and swaps client access when a quota or period changes.
func (u *usageTracker) flush() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = u.flushBatches(ctx)
	if u.p != nil {
		u.p.syncUsage()
	}
}

// flushBatches drains previously spooled batches, freezes new bounded batches with stable IDs
// and frozen identity/mode/period, persists them before commit, and applies them atomically.
func (u *usageTracker) flushBatches(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	u.flushMu.Lock()
	defer u.flushMu.Unlock()

	if !u.initialized {
		if err := u.loadSpoolLocked(); err != nil {
			u.logWarn("load usage batch spool", "comp", "clients", "err", err)
		}
		u.initialized = true
	}

	u.mu.Lock()
	needGen := !u.restoreGenKnown
	u.mu.Unlock()
	var genErr error
	if needGen {
		if gen, err := u.readRestoreGen(ctx); err != nil {
			genErr = err
			u.logWarn("read restore generation for usage flush", "comp", "clients", "err", err)
		} else {
			u.mu.Lock()
			u.restoreGen = gen
			u.restoreGenKnown = true
			u.mu.Unlock()
		}
	}

	// Drain existing queued batches first (in FIFO order), then freeze and drain raw chunks
	// until all pending usage is committed or an error occurs.
	maxPasses := u.queuedBatchCap() + 2
	for range maxPasses {
		drainErr := u.drainBatchesLocked(ctx)
		freezeErr, dbReadFailed := u.freezePendingLocked(drainErr != nil)
		if drainErr != nil {
			return drainErr
		}
		if freezeErr != nil {
			return freezeErr
		}
		if dbReadFailed {
			return nil
		}
		if genErr != nil {
			return genErr
		}
		if err := u.drainBatchesLocked(ctx); err != nil {
			return err
		}
		u.mu.Lock()
		more := len(u.spilled) > 0 || len(u.pending) > 0 || len(u.batches) > 0
		u.mu.Unlock()
		if !more {
			return nil
		}
	}
	return nil
}

func (u *usageTracker) freezePendingLocked(dbAlreadyFailed bool) (err error, usedFallback bool) {
	u.mu.Lock()
	rawCount := len(u.spilled)
	if len(u.pending) > 0 {
		rawCount++
	}
	avail := u.queuedBatchCap() - len(u.batches)
	restoreGenKnown := u.restoreGenKnown
	restoreGen := u.restoreGen
	modeKnown := u.modeKnown
	lastWhitelist := u.lastWhitelist
	u.mu.Unlock()

	if rawCount == 0 || avail <= 0 {
		return nil, false
	}
	if !restoreGenKnown {
		return errors.New("restore generation unknown; retaining pending usage"), false
	}

	var (
		whitelist    bool
		haveMode     bool
		readGenError error
	)
	if !dbAlreadyFailed {
		if gen, gerr := u.readGeneral(); gerr == nil {
			whitelist = gen.Whitelist
			haveMode = true
			u.mu.Lock()
			u.lastWhitelist = whitelist
			u.modeKnown = true
			u.mu.Unlock()
		} else {
			readGenError = gerr
			u.logWarn("read general settings for usage flush", "comp", "clients", "err", gerr)
		}
	}
	if !haveMode {
		if u.p != nil && u.p.Engine != nil {
			if cur := u.p.Engine.Config(); cur.Version > 0 {
				whitelist = cur.Whitelist
				haveMode = true
			}
		}
		if !haveMode && modeKnown {
			whitelist = lastWhitelist
			haveMode = true
		}
		if !haveMode {
			if readGenError != nil {
				return readGenError, false
			}
			return errors.New("usage mode unknown; retaining pending usage"), false
		}
		usedFallback = readGenError != nil
	}

	if whitelist && (u.p == nil || u.p.DNS == nil) {
		u.logWarn("dns policy unavailable for whitelist usage resolution; retaining pending usage", "comp", "clients")
		return errors.New("dns policy unavailable"), false
	}

	// Detach up to avail chunks FIFO so frozen batches stay bounded within queuedBatchCap.
	u.mu.Lock()
	avail = u.queuedBatchCap() - len(u.batches)
	if avail <= 0 {
		u.mu.Unlock()
		return readGenError, usedFallback
	}
	chunks := make([]rawUsageChunk, 0, min(avail, len(u.spilled)+1))
	for len(chunks) < avail && len(u.spilled) > 0 {
		chunks = append(chunks, u.spilled[0])
		u.spilled = u.spilled[1:]
	}
	if len(chunks) < avail && len(u.pending) > 0 {
		chunks = append(chunks, rawUsageChunk{byIP: u.pending, capturedAt: u.pendingAt})
		u.pending = map[string]int64{}
		u.pendingAt = time.Time{}
	}
	u.mu.Unlock()

	var frozen []store.UsageBatch
	for _, ch := range chunks {
		// The edge removes authenticated probe bytes before aggregation. An IP
		// may also carry ordinary customer traffic, so never discard it here.
		capturedAt := ch.capturedAt
		if capturedAt.IsZero() {
			capturedAt = u.now().UTC().Truncate(time.Microsecond)
		}
		if whitelist {
			byClient := map[int64]int64{}
			for ip, b := range ch.byIP {
				if b <= 0 {
					continue
				}
				a, perr := netip.ParseAddr(ip)
				if perr != nil {
					continue
				}
				if c, _ := u.p.DNS.ClientForIP(a); c != nil {
					byClient[c.ID] += b
				}
			}
			if len(byClient) == 0 {
				continue
			}
			frozen = append(frozen, store.UsageBatch{
				ID:                newUsageBatchID(),
				Mode:              store.UsageModeClient,
				RestoreGeneration: restoreGen,
				CapturedAt:        capturedAt,
				Clients:           byClient,
			})
		} else {
			pub := make(map[string]int64, len(ch.byIP))
			for ip, b := range ch.byIP {
				if b <= 0 {
					continue
				}
				pub[ip] += b
			}
			if len(pub) == 0 {
				continue
			}
			frozen = append(frozen, store.UsageBatch{
				ID:                newUsageBatchID(),
				Mode:              store.UsageModePublic,
				RestoreGeneration: restoreGen,
				CapturedAt:        capturedAt,
				Period:            period(capturedAt),
				Public:            pub,
			})
		}
	}

	if len(frozen) == 0 {
		return readGenError, usedFallback
	}

	u.mu.Lock()
	u.batches = append(u.batches, frozen...)
	snap := append([]store.UsageBatch(nil), u.batches...)
	u.mu.Unlock()

	// Persist durable spool BEFORE attempting database commit so ambiguous commits and crashes
	// replay the exact same batch IDs.
	if serr := u.saveSpool(snap); serr != nil {
		u.logWarn("persist usage batch spool before commit", "comp", "clients", "err", serr)
	}
	return readGenError, usedFallback
}

func (u *usageTracker) drainBatchesLocked(ctx context.Context) error {
	for {
		u.mu.Lock()
		if len(u.batches) == 0 {
			u.mu.Unlock()
			return nil
		}
		batch := u.batches[0]
		u.mu.Unlock()

		callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		res, err := u.applyBatch(callCtx, batch)
		cancel()

		if err != nil {
			if errors.Is(err, store.ErrUsageRestoreGenerationMismatch) {
				u.logWarn("discarding stale usage batch after restore",
					"comp", "clients", "batch_id", batch.ID, "batch_generation", batch.RestoreGeneration)
				staleGen := batch.RestoreGeneration

				u.mu.Lock()
				kept := make([]store.UsageBatch, 0, len(u.batches))
				var dropped uint64
				for _, b := range u.batches {
					if b.RestoreGeneration == staleGen {
						dropped++
						continue
					}
					kept = append(kept, b)
				}
				u.batches = kept
				u.fencedRestoreCount += dropped
				snap := append([]store.UsageBatch(nil), u.batches...)
				needRefresh := u.restoreGenKnown && u.restoreGen == staleGen
				u.mu.Unlock()

				if serr := u.saveSpool(snap); serr != nil {
					u.logWarn("persist usage batch spool after restore fence", "comp", "clients", "err", serr)
				}
				if needRefresh {
					if newGen, gerr := u.readRestoreGen(ctx); gerr == nil && newGen != staleGen {
						u.mu.Lock()
						if u.restoreGen == staleGen {
							u.restoreGen = newGen
							u.spilled = nil
							u.pending = map[string]int64{}
							u.pendingAt = time.Time{}
						}
						u.mu.Unlock()
					}
				}
				continue
			}

			u.mu.Lock()
			u.consecutiveFailures++
			fails := u.consecutiveFailures
			queued := len(u.batches)
			u.mu.Unlock()
			u.logWarn("flush usage batch failed; retaining for retry",
				"comp", "clients",
				"batch_id", batch.ID,
				"mode", batch.Mode,
				"queued_batches", queued,
				"consecutive_failures", fails,
				"err", err,
			)
			return err
		}

		u.mu.Lock()
		if len(u.batches) > 0 && u.batches[0].ID == batch.ID {
			u.batches = append([]store.UsageBatch(nil), u.batches[1:]...)
		}
		u.consecutiveFailures = 0
		if res.AlreadyApplied {
			u.duplicateBatches++
		} else if res.Applied {
			u.committedBatches++
		}
		snap := append([]store.UsageBatch(nil), u.batches...)
		u.mu.Unlock()

		if serr := u.saveSpool(snap); serr != nil {
			u.logWarn("persist usage batch spool after commit", "comp", "clients", "batch_id", batch.ID, "err", serr)
		}
	}
}

func (u *usageTracker) spoolPath() string {
	if u.p == nil || u.p.Dir == "" {
		return ""
	}
	return filepath.Join(u.p.Dir, usageSpoolFile)
}

func (u *usageTracker) loadSpoolLocked() error {
	path := u.spoolPath()
	if path == "" {
		return nil
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Size() > u.spoolByteCap() {
		return fmt.Errorf("usage spool file exceeds %d byte cap (%d bytes)", u.spoolByteCap(), info.Size())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var sp usageSpool
	if err := json.Unmarshal(data, &sp); err != nil {
		return fmt.Errorf("decode usage spool: %w", err)
	}
	if sp.Version != 0 && sp.Version != usageSpoolVersion {
		return fmt.Errorf("unsupported usage spool version %d", sp.Version)
	}

	maxBatches := u.queuedBatchCap()
	u.mu.Lock()
	seen := make(map[string]bool, len(u.batches))
	for _, existing := range u.batches {
		seen[existing.ID] = true
	}
	var droppedEntries, droppedBytes uint64
	for _, b := range sp.Batches {
		if b.ID == "" || seen[b.ID] {
			continue
		}
		if b.Mode != store.UsageModeClient && b.Mode != store.UsageModePublic {
			continue
		}
		if b.Mode == store.UsageModePublic && (b.Period == "" || len(b.Public) == 0) {
			continue
		}
		if b.Mode == store.UsageModeClient && len(b.Clients) == 0 {
			continue
		}
		if len(u.batches) >= maxBatches {
			if b.Mode == store.UsageModeClient {
				for _, v := range b.Clients {
					if v > 0 {
						droppedEntries++
						droppedBytes += uint64(v)
					}
				}
			} else {
				for _, v := range b.Public {
					if v > 0 {
						droppedEntries++
						droppedBytes += uint64(v)
					}
				}
			}
			continue
		}
		seen[b.ID] = true
		u.batches = append(u.batches, b)
	}
	if droppedEntries > 0 {
		u.overflowEntries += droppedEntries
		u.overflowBytes += droppedBytes
	}
	u.mu.Unlock()

	if droppedEntries > 0 {
		u.logWarn("usage spool exceeded batch cap on load; overflow recorded",
			"comp", "clients", "dropped_entries", droppedEntries, "dropped_bytes", droppedBytes)
	}
	return nil
}

func (u *usageTracker) saveSpool(batches []store.UsageBatch) error {
	path := u.spoolPath()
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if len(batches) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		syncUsageDir(dir)
		return nil
	}
	data, err := json.Marshal(usageSpool{
		Version: usageSpoolVersion,
		Batches: batches,
	})
	if err != nil {
		return err
	}
	if int64(len(data)) > u.spoolByteCap() {
		return fmt.Errorf("serialized usage spool exceeds %d byte cap (%d bytes)", u.spoolByteCap(), len(data))
	}
	f, err := os.CreateTemp(dir, ".usage-batches-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	syncUsageDir(dir)
	return nil
}

func syncUsageDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// resets starts new usage periods for clients whose reset time passed.
func (u *usageTracker) resets(clients []*store.Client) {
	now := u.now()
	for _, c := range clients {
		start := time.Unix(c.PeriodStart, 0)
		var next time.Time
		switch c.Reset {
		case "day":
			next = start.AddDate(0, 0, 1)
		case "week":
			next = start.AddDate(0, 0, 7)
		case "month":
			next = start.AddDate(0, 1, 0)
		default:
			continue
		}
		if now.After(next) {
			if err := u.p.DB.ResetClientUsage(c.ID); err != nil {
				u.logWarn("reset usage period", "comp", "clients", "client", c.Name, "err", err)
				continue
			}
			u.sealPending()
			c.UsedBytes, c.PeriodStart = 0, now.Unix()
			if c.Status == "limited" && c.Enabled {
				c.Status = "active"
			}
			u.logInfo("usage period reset", "comp", "clients", "client", c.Name)
		}
	}
	pruneCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	_ = u.p.DB.PrunePublicUsage(pruneCtx, period(now.AddDate(0, -2, 0)))
	_, _ = u.p.DB.PruneUsageBatchReceipts(pruneCtx, now.AddDate(0, -2, 0))
	cancel()
}

func clientThrottleRate(c *store.Client) int64 {
	if clientBlocked(c) || c.LimitGB <= 0 || c.SpeedMbps <= 0 || float64(c.UsedBytes) < c.LimitGB*1e9 {
		return 0
	}
	return int64(c.SpeedMbps * 125000)
}

// compute works the list out without remembering it.
func (u *usageTracker) compute(s *snapshot) ([]engine.Throttle, error) {
	var out []engine.Throttle
	if s.gen.Whitelist {
		for _, c := range u.p.buildClientConfs(s.clients) {
			if c.ThrottleBps <= 0 {
				continue
			}
			for _, ip := range c.IPs {
				out = append(out, engine.Throttle{CIDR: ip, Bps: c.ThrottleBps})
			}
		}
	} else if s.gen.PublicLimitGB > 0 && s.gen.PublicSpeedMbps > 0 {
		if u.p == nil || u.p.DB == nil {
			return nil, errors.New("database unavailable")
		}
		qCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		ips, err := u.p.DB.PublicUsageOverLimit(qCtx, period(u.now()), int64(s.gen.PublicLimitGB*1e9))
		cancel()
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			out = append(out, engine.Throttle{CIDR: ip, Bps: int64(s.gen.PublicSpeedMbps * 125000)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CIDR < out[j].CIDR })
	return out, nil
}
