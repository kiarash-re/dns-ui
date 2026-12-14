package panel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func testPromLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestLogLiveCursorAndOverwrittenGapHeaders(t *testing.T) {
	l := logs.New(nil, 16, testPromLogger())
	w := &webServer{p: &Panel{Logs: l}}

	// Publish 5 initial queries.
	ids := make([]int64, 0, 40)
	for i := 0; i < 5; i++ {
		l.AddQuery(logs.Query{Client: "10.0.0.1", Name: fmt.Sprintf("init-%d.example.com", i), Type: dns.TypeA, Proto: "udp"})
		ids = append(ids, l.LastQueries(1)[0].ID)
	}

	// Normal cursor poll returns backward-compatible JSON array and no gap/truncated headers.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/logs/live?after=%d&n=100", ids[1]), nil)
	w.logLive(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("X-Logs-Gap") != "" || rec.Header().Get("X-Logs-Truncated") != "" {
		t.Fatalf("unexpected gap/truncated headers: gap=%q trunc=%q", rec.Header().Get("X-Logs-Gap"), rec.Header().Get("X-Logs-Truncated"))
	}
	var rows []queryOut
	if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
		t.Fatalf("unmarshal live rows: %v", err)
	}
	if len(rows) != 3 || rows[0].ID != ids[2] || rows[2].ID != ids[4] {
		t.Fatalf("rows = %+v, want ids[2..4]", rows)
	}

	// Push 35 more queries to overwrite the 16-entry ring past ids[1].
	for i := 5; i < 40; i++ {
		l.AddQuery(logs.Query{Client: "10.0.0.1", Name: fmt.Sprintf("more-%d.example.com", i), Type: dns.TypeA, Proto: "udp"})
		ids = append(ids, l.LastQueries(1)[0].ID)
	}

	// Default response with stale cursor still returns a JSON array, plus explicit gap headers.
	recGap := httptest.NewRecorder()
	reqGap := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/logs/live?after=%d&n=100", ids[1]), nil)
	w.logLive(recGap, reqGap)
	if recGap.Code != http.StatusOK {
		t.Fatalf("gap status = %d, want 200", recGap.Code)
	}
	if recGap.Header().Get("X-Logs-Gap") != "true" {
		t.Fatalf("X-Logs-Gap = %q, want true", recGap.Header().Get("X-Logs-Gap"))
	}
	if recGap.Header().Get("X-Logs-Truncated") != "true" {
		t.Fatalf("X-Logs-Truncated = %q, want true", recGap.Header().Get("X-Logs-Truncated"))
	}
	if gotOldest := recGap.Header().Get("X-Logs-Oldest-ID"); gotOldest != strconv.FormatInt(ids[24], 10) {
		t.Fatalf("X-Logs-Oldest-ID = %q, want %d", gotOldest, ids[24])
	}
	var gapRows []queryOut
	if err := json.Unmarshal(recGap.Body.Bytes(), &gapRows); err != nil {
		t.Fatalf("unmarshal gap rows array: %v", err)
	}
	if len(gapRows) != 16 || gapRows[0].ID != ids[24] || gapRows[15].ID != ids[39] {
		t.Fatalf("gapRows len=%d, want 16 entries [ids[24]..ids[39]]", len(gapRows))
	}

	// Optional ?meta=1 envelope returns structured gap/truncated metadata in JSON.
	recMeta := httptest.NewRecorder()
	reqMeta := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/logs/live?after=%d&n=100&meta=1", ids[1]), nil)
	w.logLive(recMeta, reqMeta)
	if recMeta.Code != http.StatusOK {
		t.Fatalf("meta status = %d, want 200", recMeta.Code)
	}
	var env struct {
		Rows      []queryOut `json:"rows"`
		Truncated bool       `json:"truncated"`
		Gap       bool       `json:"gap"`
		OldestID  int64      `json:"oldest_id"`
	}
	if err := json.Unmarshal(recMeta.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal meta envelope: %v", err)
	}
	if !env.Gap || !env.Truncated || env.OldestID != ids[24] || len(env.Rows) != 16 {
		t.Fatalf("meta envelope = %+v, want gap=true truncated=true oldest=%d len=16", env, ids[24])
	}
}

// fakeTrafficStore simulates both retained roll_outbound_traffic rows (subject to pruning)
// and persistent node_traffic_totals (incremented at commit independently of pruning).
type fakeTrafficStore struct {
	retained []struct {
		ageDays int
		nodeID  int64
		viaXray bool
		up      int64
		down    int64
	}
	totals map[[2]int64]store.NodeTrafficTotal
}

func newFakeTrafficStore() *fakeTrafficStore {
	return &fakeTrafficStore{totals: map[[2]int64]store.NodeTrafficTotal{}}
}

func (f *fakeTrafficStore) commit(ageDays int, nodeID int64, viaXray bool, up, down int64) {
	f.retained = append(f.retained, struct {
		ageDays int
		nodeID  int64
		viaXray bool
		up      int64
		down    int64
	}{ageDays: ageDays, nodeID: nodeID, viaXray: viaXray, up: up, down: down})

	var x int64
	if viaXray {
		x = 1
	}
	k := [2]int64{nodeID, x}
	cur := f.totals[k]
	cur.NodeID = nodeID
	cur.ViaXray = viaXray
	if up > 0 {
		cur.Up += up
	}
	if down > 0 {
		cur.Down += down
	}
	f.totals[k] = cur
}

func (f *fakeTrafficStore) pruneOlderThan(keepDays int) {
	kept := f.retained[:0]
	for _, r := range f.retained {
		if r.ageDays <= keepDays {
			kept = append(kept, r)
		}
	}
	f.retained = kept
}

func (f *fakeTrafficStore) snapshotTotals() []store.NodeTrafficTotal {
	out := make([]store.NodeTrafficTotal, 0, len(f.totals))
	for _, v := range f.totals {
		out = append(out, v)
	}
	return out
}

func parsePromMetric(body, prefix string) (int64, bool) {
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, prefix) {
			fields := strings.Fields(line)
			if len(fields) == 2 {
				v, err := strconv.ParseInt(fields[1], 10, 64)
				if err == nil {
					return v, true
				}
			}
		}
	}
	return 0, false
}

func TestPromMetricsTrafficCounterDoesNotFlatlineAfterPrune(t *testing.T) {
	fs := newFakeTrafficStore()
	nodeNames := map[int64]string{1: "edge-eu"}

	// 1. Ingest old (45d) and recent (1d) traffic.
	fs.commit(45, 1, false, 10_000, 20_000)
	fs.commit(1, 1, false, 1_000, 2_000)

	scrape := func() (up, down int64) {
		var buf bytes.Buffer
		writeNodeTrafficMetrics(&buf, fs.snapshotTotals(), nodeNames)
		body := buf.String()
		var ok1, ok2 bool
		up, ok1 = parsePromMetric(body, `dnsui_node_traffic_bytes_total{node="edge-eu",direction="up",route_type="direct"} `)
		down, ok2 = parsePromMetric(body, `dnsui_node_traffic_bytes_total{node="edge-eu",direction="down",route_type="direct"} `)
		if !ok1 || !ok2 {
			t.Fatalf("missing traffic metrics in:\n%s", body)
		}
		return up, down
	}

	up1, down1 := scrape()
	if up1 != 11_000 || down1 != 22_000 {
		t.Fatalf("scrape1 = (%d, %d), want (11000, 22000)", up1, down1)
	}

	// 2. Prune retained rows older than 31 days. Retained sum drops to (1000, 2000),
	// but the cumulative counter must remain at (11000, 22000).
	fs.pruneOlderThan(31)
	up2, down2 := scrape()
	if up2 != 11_000 || down2 != 22_000 {
		t.Fatalf("scrape2 after prune = (%d, %d), want (11000, 22000)", up2, down2)
	}

	// 3. Ingest new traffic (500 up, 800 down) after pruning.
	// With the old clamped-sum bug, retained sum (1500, 2800) < high-water (11000, 22000),
	// so the counter flatlined at (11000, 22000) with rate == 0.
	// With persistent cumulative counters, it strictly increases by (+500, +800).
	fs.commit(0, 1, false, 500, 800)
	up3, down3 := scrape()
	if up3 != 11_500 || down3 != 22_800 {
		t.Fatalf("scrape3 after new traffic = (%d, %d), want (11500, 22800)", up3, down3)
	}
	if up3 <= up2 || down3 <= down2 {
		t.Fatalf("counter flatlined after prune: before=(%d,%d) after=(%d,%d)", up2, down2, up3, down3)
	}

	// 4. Simulate process restart/reload reading persisted totals and ingesting more traffic.
	fs.commit(0, 1, false, 250, 400)
	up4, down4 := scrape()
	if up4 != 11_750 || down4 != 23_200 {
		t.Fatalf("scrape4 after reload = (%d, %d), want (11750, 23200)", up4, down4)
	}
}

func TestPromMetricsLogHealthAndDropCauses(t *testing.T) {
	var buf bytes.Buffer
	writeLogHealthMetrics(&buf, logs.LogStats{
		Dropped:        15,
		DroppedQueue:   10,
		DroppedWrite:   5,
		QueueLen:       42,
		QueueCap:       65536,
		LastCommitUnix: 1734177124,
	})
	body := buf.String()

	checks := map[string]int64{
		`dnsui_logs_dropped_total `:                                15,
		`dnsui_logs_dropped_by_cause_total{cause="queue_full"} `:   10,
		`dnsui_logs_dropped_by_cause_total{cause="write_error"} `:  5,
		`dnsui_logs_queue_length `:                                 42,
		`dnsui_logs_last_commit_timestamp_seconds `:                1734177124,
	}
	for prefix, want := range checks {
		got, ok := parsePromMetric(body, prefix)
		if !ok || got != want {
			t.Fatalf("metric %q = (%d, ok=%v), want %d\nfull body:\n%s", prefix, got, ok, want, body)
		}
	}
}
