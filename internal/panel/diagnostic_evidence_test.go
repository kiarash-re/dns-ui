package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestIsUsableDNSAnswer(t *testing.T) {
	cases := []struct {
		name   string
		qtype  uint16
		rcode  int
		answer string
		want   bool
	}{
		{"valid A", 1, 0, "198.51.100.1", true},
		{"valid AAAA", 28, 0, "2001:db8::1", true},
		{"empty proxied AAAA", 28, 0, "", false},
		{"HTTPS empty", 65, 0, "", false},
		{"SVCB empty", 64, 0, "", false},
		{"A with SERVFAIL", 1, 2, "198.51.100.1", false},
		{"A with mapping failed", 1, 0, "mapping failed", false},
		{"A with unspecified 0.0.0.0", 1, 0, "0.0.0.0", false},
		{"AAAA with unspecified ::", 28, 0, "::", false},
		{"A with IPv6 answer", 1, 0, "2001:db8::1", false},
		{"AAAA with IPv4 answer", 28, 0, "198.51.100.1", false},
		{"CNAME target", 1, 0, "edge.example.net", false},
		{"NXDOMAIN", 1, 3, "NXDOMAIN", false},
	}
	for _, tc := range cases {
		if got := isUsableDNSAnswer(tc.qtype, tc.rcode, tc.answer); got != tc.want {
			t.Errorf("%s: isUsableDNSAnswer(%d, %d, %q) = %v, want %v", tc.name, tc.qtype, tc.rcode, tc.answer, got, tc.want)
		}
	}
}

func TestScopedEvidenceTelemetryGapsAndAmbiguities(t *testing.T) {
	now := time.Date(2026, 12, 14, 14, 0, 0, 0, time.UTC)
	settledTS := now.Add(-3 * time.Minute).UnixMilli()
	clientIP := "198.51.100.20"

	t.Run("same domain split across distinct group and node scopes does not collide", func(t *testing.T) {
		classified, summary, _, inc := classifyScopedEvidence(scopedEvidenceInput{
			Now:         now,
			WindowStart: now.Add(-10 * time.Minute),
			DNSRows: []scopedDNSRow{
				{Key: EvidenceKey{Client: clientIP, Domain: "shared.example.com", GroupID: 1, NodeID: 1, Layer: logs.L7}, Queries: 3, FirstDNSTS: settledTS, LastDNSTS: settledTS},
				{Key: EvidenceKey{Client: clientIP, Domain: "shared.example.com", GroupID: 2, NodeID: 2, Layer: logs.L7}, Queries: 3, FirstDNSTS: settledTS, LastDNSTS: settledTS},
			},
			ConnRows: []scopedConnRow{
				{Key: EvidenceKey{Client: clientIP, Domain: "shared.example.com", GroupID: 1, NodeID: 1, Layer: logs.L7}, L7Conns: 2, FirstConnTS: settledTS + 1000, LastConnTS: settledTS + 2000},
			},
			ActiveL7: ActiveL7Collection{
				NodeStatus: map[int64]NodeCoverageStatus{
					1: {NodeID: 1, NodeName: "edge-1", Local: true, ActiveL7Status: "complete", ActiveSampledAt: now.UnixMilli()},
					2: {NodeID: 2, NodeName: "edge-2", ActiveL7Status: "complete", ActiveSampledAt: now.UnixMilli()},
				},
				NodesQueried:   2,
				NodesSucceeded: 2,
			},
			LogCoverage: LogCoverageStatus{State: "complete", LastCommitAt: now.UnixMilli()},
			NodeMeta: map[int64]nodeEvidenceMeta{
				1: {ID: 1, Name: "edge-1", Local: true, Enabled: true, L7: true, Joined: true, PollStatus: "local"},
				2: {ID: 2, Name: "edge-2", Local: false, Enabled: true, L7: true, Joined: true, PollStatus: "ok", LastPollAt: now.Add(-5 * time.Second).UnixMilli()},
			},
			GroupNames: map[int64]string{1: "Web", 2: "Gaming"},
		})
		if summary.Total != 2 || summary.L7OK != 1 || summary.L7NoConn != 1 || len(inc) != 0 {
			t.Fatalf("expected 1 l7_ok + 1 l7_no_conn without cross-scope collision, got summary=%+v inc=%v", summary, inc)
		}
		if classified[0].Key.GroupID != 2 || classified[0].Category != DiagCatL7NoConn {
			t.Fatalf("expected group 2 l7_no_conn first, got %+v", classified[0])
		}
		if classified[1].Key.GroupID != 1 || classified[1].Category != DiagCatL7OK {
			t.Fatalf("expected group 1 l7_ok second, got %+v", classified[1])
		}
	})

	t.Run("unknown log telemetry and dropped log batches weaken negative evidence to incomplete_data", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			logCov  LogCoverageStatus
			wantGap string
		}{
			{"unknown log telemetry", LogCoverageStatus{State: "unknown"}, "log_telemetry_unknown"},
			{"dropped events", LogCoverageStatus{State: "degraded", Dropped: 5, DroppedWrite: 5}, "log_events_dropped"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				classified, summary, reportCov, _ := classifyScopedEvidence(scopedEvidenceInput{
					Now:         now,
					WindowStart: now.Add(-10 * time.Minute),
					DNSRows: []scopedDNSRow{
						{Key: EvidenceKey{Client: clientIP, Domain: "neg.example.com", GroupID: 1, NodeID: 1, Layer: logs.L7}, Queries: 4, FirstDNSTS: settledTS, LastDNSTS: settledTS},
					},
					ActiveL7: ActiveL7Collection{
						NodeStatus: map[int64]NodeCoverageStatus{
							1: {NodeID: 1, NodeName: "edge-1", Local: true, ActiveL7Status: "complete", ActiveSampledAt: now.UnixMilli()},
						},
						NodesQueried:   1,
						NodesSucceeded: 1,
					},
					LogCoverage: tc.logCov,
					NodeMeta: map[int64]nodeEvidenceMeta{
						1: {ID: 1, Name: "edge-1", Local: true, Enabled: true, L7: true, Joined: true, PollStatus: "local"},
					},
				})
				if summary.IncompleteData != 1 || summary.L7NoConn != 0 {
					t.Fatalf("expected incomplete_data, got summary=%+v item=%+v", summary, classified[0])
				}
				if reportCov.Complete || !slices.Contains(classified[0].Coverage.Gaps, tc.wantGap) {
					t.Fatalf("expected gap %q and report Complete=false, got cov=%+v itemGaps=%v", tc.wantGap, reportCov, classified[0].Coverage.Gaps)
				}
				if classified[0].Recommendation.Action != "inspect_logs" {
					t.Fatalf("expected inspect_logs recommendation, got %+v", classified[0].Recommendation)
				}
			})
		}
	})

	t.Run("remote poll stale or lagging behind first DNS prevents false l7_no_conn", func(t *testing.T) {
		// Case 1: remote poll is stale -> incomplete_data.
		staleOut, _, _, staleInc := classifyScopedEvidence(scopedEvidenceInput{
			Now:         now,
			WindowStart: now.Add(-10 * time.Minute),
			DNSRows: []scopedDNSRow{
				{Key: EvidenceKey{Client: clientIP, Domain: "remote.example.com", GroupID: 1, NodeID: 2, Layer: logs.L7}, Queries: 3, FirstDNSTS: settledTS, LastDNSTS: settledTS},
			},
			ActiveL7: ActiveL7Collection{
				NodeStatus: map[int64]NodeCoverageStatus{
					2: {NodeID: 2, NodeName: "edge-2", ActiveL7Status: "complete", ActiveSampledAt: now.UnixMilli()},
				},
				NodesQueried:   1,
				NodesSucceeded: 1,
			},
			LogCoverage: LogCoverageStatus{State: "complete", LastCommitAt: now.UnixMilli()},
			NodeMeta: map[int64]nodeEvidenceMeta{
				2: {ID: 2, Name: "edge-2", Local: false, Enabled: true, L7: true, Joined: true, PollStatus: "stale", LastPollAt: now.Add(-5 * time.Minute).UnixMilli()},
			},
		})
		if staleOut[0].Category != DiagCatIncompleteData || !slices.Contains(staleOut[0].Coverage.Gaps, "remote_poll_stale") || !slices.Equal(staleInc, []string{"edge-2"}) {
			t.Fatalf("expected incomplete_data with remote_poll_stale, got %+v inc=%v", staleOut[0], staleInc)
		}

		// Case 2: remote poll is healthy, but FirstDNSTS is newer than LastPollAt -> inconclusive (awaiting_remote_poll).
		lagTS := now.Add(-20 * time.Second).UnixMilli()
		lagOut, _, _, _ := classifyScopedEvidence(scopedEvidenceInput{
			Now:         now,
			WindowStart: now.Add(-10 * time.Minute),
			DNSRows: []scopedDNSRow{
				{Key: EvidenceKey{Client: clientIP, Domain: "lag.example.com", GroupID: 1, NodeID: 2, Layer: logs.L7}, Queries: 3, FirstDNSTS: lagTS, LastDNSTS: lagTS},
			},
			ActiveL7: ActiveL7Collection{
				NodeStatus: map[int64]NodeCoverageStatus{
					2: {NodeID: 2, NodeName: "edge-2", ActiveL7Status: "complete", ActiveSampledAt: now.UnixMilli()},
				},
				NodesQueried:   1,
				NodesSucceeded: 1,
			},
			LogCoverage: LogCoverageStatus{State: "complete", LastCommitAt: now.UnixMilli()},
			NodeMeta: map[int64]nodeEvidenceMeta{
				2: {ID: 2, Name: "edge-2", Local: false, Enabled: true, L7: true, Joined: true, PollStatus: "ok", LastPollAt: now.Add(-25 * time.Second).UnixMilli()},
			},
		})
		if lagOut[0].Category != DiagCatInconclusive || lagOut[0].Coverage.Settled || !slices.Contains(lagOut[0].Coverage.Gaps, "awaiting_remote_poll") {
			t.Fatalf("expected inconclusive awaiting_remote_poll, got %+v", lagOut[0])
		}
	})

	t.Run("unscoped group_id=0 connection and unknown node_id=0 are handled safely", func(t *testing.T) {
		out, _, _, _ := classifyScopedEvidence(scopedEvidenceInput{
			Now:         now,
			WindowStart: now.Add(-10 * time.Minute),
			DNSRows: []scopedDNSRow{
				{Key: EvidenceKey{Client: clientIP, Domain: "legacy.example.com", GroupID: 1, NodeID: 1, Layer: logs.L7}, Queries: 3, FirstDNSTS: settledTS, LastDNSTS: settledTS},
				{Key: EvidenceKey{Client: clientIP, Domain: "nonode.example.com", GroupID: 1, NodeID: 0, Layer: logs.L7}, Queries: 3, FirstDNSTS: settledTS, LastDNSTS: settledTS},
			},
			ConnRows: []scopedConnRow{
				{Key: EvidenceKey{Client: clientIP, Domain: "legacy.example.com", GroupID: 0, NodeID: 1, Layer: logs.L7}, L7Conns: 2},
			},
			ActiveL7: ActiveL7Collection{
				NodeStatus: map[int64]NodeCoverageStatus{
					1: {NodeID: 1, NodeName: "edge-1", Local: true, ActiveL7Status: "complete", ActiveSampledAt: now.UnixMilli()},
				},
				NodesQueried:   1,
				NodesSucceeded: 1,
			},
			LogCoverage: LogCoverageStatus{State: "complete", LastCommitAt: now.UnixMilli()},
			NodeMeta: map[int64]nodeEvidenceMeta{
				1: {ID: 1, Name: "edge-1", Local: true, Enabled: true, L7: true, Joined: true, PollStatus: "local"},
			},
		})
		byDom := map[string]ClassifiedEvidence{}
		for _, item := range out {
			byDom[item.Key.Domain] = item
		}
		if byDom["legacy.example.com"].Category != DiagCatInconclusive {
			t.Fatalf("expected inconclusive for unscoped conn ambiguity, got %+v", byDom["legacy.example.com"])
		}
		if byDom["nonode.example.com"].Category != DiagCatIncompleteData || !slices.Contains(byDom["nonode.example.com"].Coverage.Gaps, "unknown_node_id") {
			t.Fatalf("expected incomplete_data for unknown node_id=0, got %+v", byDom["nonode.example.com"])
		}
	})

	t.Run("long-lived active and closed connections without DNS in window are preserved", func(t *testing.T) {
		out, summary, _, _ := classifyScopedEvidence(scopedEvidenceInput{
			Now:                   now,
			WindowStart:           now.Add(-10 * time.Minute),
			IncludeConnOnlyScopes: true,
			ConnRows: []scopedConnRow{
				{Key: EvidenceKey{Client: clientIP, Domain: "long-closed.example.com", GroupID: 1, NodeID: 1, Layer: logs.L7}, L7Conns: 1, FirstConnTS: now.Add(-3 * time.Hour).UnixMilli(), LastConnTS: now.Add(-1 * time.Minute).UnixMilli()},
			},
			ActiveL7: ActiveL7Collection{
				ByKey: map[EvidenceKey]activeL7Summary{
					{Client: clientIP, Domain: "long-open.example.com", GroupID: 1, NodeID: 1, Layer: logs.L7}: {Count: 1, OldestStarted: now.Add(-2 * time.Hour).UnixMilli()},
				},
				NodeStatus: map[int64]NodeCoverageStatus{
					1: {NodeID: 1, NodeName: "edge-1", Local: true, ActiveL7Status: "complete", ActiveSampledAt: now.UnixMilli()},
				},
			},
			LogCoverage: LogCoverageStatus{State: "complete"},
			NodeMeta: map[int64]nodeEvidenceMeta{
				1: {ID: 1, Name: "edge-1", Local: true, Enabled: true, L7: true, Joined: true, PollStatus: "local"},
			},
		})
		if summary.Total != 2 || summary.L7Active != 1 || summary.L7OK != 1 {
			t.Fatalf("expected conn-only and active-only long-lived streams preserved, got summary=%+v out=%+v", summary, out)
		}
	})
}

func TestCollectScopedActiveL7BoundedFanoutAndStaleErrors(t *testing.T) {
	now := time.Date(2026, 12, 14, 14, 30, 0, 0, time.UTC)
	p := &Panel{}

	nodes := []*store.Node{
		{ID: 1, Name: "local", Local: true, Enabled: true, L7: true, Joined: true},
	}
	for id := int64(2); id <= 11; id++ {
		nodes = append(nodes, &store.Node{
			ID:      id,
			Name:    fmt.Sprintf("remote-%d", id),
			Local:   false,
			Enabled: true,
			L7:      true,
			Joined:  true,
		})
	}

	var inFlight, maxInFlight atomic.Int32
	var queriedMu sync.Mutex
	var queried []int64

	col := p.collectScopedActiveL7(context.Background(), nodes, "198.51.100.10", activeL7FanoutOptions{
		Concurrency:    2,
		MaxRemoteNodes: 5,
		PerNodeTimeout: time.Second,
		PriorityNodes:  map[int64]bool{10: true, 11: true},
		Now:            func() time.Time { return now },
		FetchLocal: func(_ string) ([]engine.ActiveL7Conn, bool) {
			return nil, false // Simulate missing local engine -> unavailable, NOT empty!
		},
		FetchRemote: func(ctx context.Context, n *store.Node, filter string) ([]engine.ActiveL7Conn, error) {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			inFlight.Add(-1)

			queriedMu.Lock()
			queried = append(queried, n.ID)
			queriedMu.Unlock()

			switch n.ID {
			case 10:
				// Peer worker returns error on stale/missing remote sample.
				return nil, errors.New("stale active L7 snapshot")
			case 11:
				// Return both matching client and an unrelated client (must be filtered out!).
				return []engine.ActiveL7Conn{
					{Client: "198.51.100.10", Host: "WS.Example.COM.", Port: 443, GroupID: 7, Started: now.Add(-time.Minute).UnixMilli(), Count: 3},
					{Client: "203.0.113.99", Host: "other-client.example.com", Port: 443, GroupID: 7, Started: now.UnixMilli(), Count: 1},
				}, nil
			default:
				// Successful empty snapshot.
				return []engine.ActiveL7Conn{}, nil
			}
		},
	})

	if maxInFlight.Load() > 2 {
		t.Fatalf("bounded concurrency violated: maxInFlight=%d want <= 2", maxInFlight.Load())
	}
	if len(queried) != 5 {
		t.Fatalf("expected exactly 5 remote nodes queried due to fanout cap, got %d (%v)", len(queried), queried)
	}
	if !slices.Contains(queried, 10) || !slices.Contains(queried, 11) {
		t.Fatalf("expected priority nodes 10 and 11 queried first, got %v", queried)
	}
	if col.NodeStatus[1].ActiveL7Status != "unavailable" {
		t.Fatalf("expected local node with nil engine to be unavailable, got %+v", col.NodeStatus[1])
	}
	if col.NodeStatus[10].ActiveL7Status != "failed" || col.NodeStatus[10].ActiveError == "" {
		t.Fatalf("expected stale sample error on node 10 to be failed, got %+v", col.NodeStatus[10])
	}
	if col.NodeStatus[2].ActiveL7Status != "complete" || col.NodeStatus[2].ActiveSampledAt != now.UnixMilli() {
		t.Fatalf("expected empty snapshot on node 2 to be complete, got %+v", col.NodeStatus[2])
	}
	if col.NodesSkipped != 5 || col.NodeStatus[9].ActiveL7Status != "skipped" {
		t.Fatalf("expected 5 skipped remote nodes (including node 9), got skipped=%d node9=%+v", col.NodesSkipped, col.NodeStatus[9])
	}

	wantKey := EvidenceKey{Client: "198.51.100.10", Domain: "ws.example.com", GroupID: 7, NodeID: 11, Layer: logs.L7}
	if got := col.ByKey[wantKey]; got.Count != 3 || got.OldestStarted != now.Add(-time.Minute).UnixMilli() {
		t.Fatalf("expected scoped active entry for %+v, got %+v (all=%+v)", wantKey, got, col.ByKey)
	}
	otherKey := EvidenceKey{Client: "198.51.100.10", Domain: "other-client.example.com", GroupID: 7, NodeID: 11, Layer: logs.L7}
	if _, leaked := col.ByKey[otherKey]; leaked {
		t.Fatalf("other client's active L7 connection leaked into client filter")
	}
}

func TestDiagnoseClientDomainsSQLIntegration(t *testing.T) {
	cfg, cleanup := store.TestDBConfig(t, func(c *store.Config) { c.PgBouncer = true })
	defer cleanup()

	p, err := OpenWithConfig(t.TempDir(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer p.DB.Close()

	ctx := context.Background()
	localNode := &store.Node{Name: "edge-local", Local: true, Enabled: true, L7: true, L4: true, Joined: true}
	if err := p.DB.SaveNode(localNode); err != nil {
		t.Fatal(err)
	}
	remoteNode := &store.Node{Name: "edge-remote", Local: false, Enabled: true, L7: true, Joined: true}
	if err := p.DB.SaveNode(remoteNode); err != nil {
		t.Fatal(err)
	}

	gWeb := &store.Group{Name: "Web", Enabled: true, Layer: "L7", NodeID: localNode.ID, Domains: []string{"api.example.com"}}
	gGame := &store.Group{Name: "Game", Enabled: true, Layer: "L7", NodeID: localNode.ID, Domains: []string{"ext-1-2-3-4.blaze.ea.com"}}
	if err := p.DB.SaveGroup(gWeb); err != nil {
		t.Fatal(err)
	}
	if err := p.DB.SaveGroup(gGame); err != nil {
		t.Fatal(err)
	}

	clientIP := "198.51.100.42"
	now := time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC)

	// Seed dns_logs with usable and unusable answers, multi-scope, and settling-lag rows.
	_, err = p.DB.Pool.Exec(ctx, `
		INSERT INTO dns_logs(id, ts, client, domain, qtype, group_id, node_id, layer, rcode, answer) VALUES
		-- Usable A on (gWeb, localNode): will match long-lived closed L7 conn -> l7_ok
		(1, $1::timestamptz - interval '5 minutes', $2, 'LongLived.Example.COM.', 1, $3, $5, 1, 0, '198.51.100.1'),
		-- Unusable proxied AAAA (empty answer), HTTPS (empty answer), and SERVFAIL: must be ignored by SQL!
		(2, $1::timestamptz - interval '5 minutes', $2, 'aaaa-only.example.com', 28, $3, $5, 1, 0, ''),
		(3, $1::timestamptz - interval '5 minutes', $2, 'https-only.example.com', 65, $3, $5, 1, 0, ''),
		(4, $1::timestamptz - interval '5 minutes', $2, 'servfail.example.com', 1, $3, $5, 1, 2, 'mapping failed'),
		(5, $1::timestamptz - interval '5 minutes', $2, 'nxdomain.example.com', 1, $3, $5, 1, 3, 'NXDOMAIN'),
		-- Usable A with failed L7 conn -> l7_failed
		(6, $1::timestamptz - interval '4 minutes', $2, 'fail-l7.example.com', 1, $3, $5, 1, 0, '198.51.100.1'),
		-- Usable A with no conn, settled -> l7_no_conn (with healthy logs)
		(7, $1::timestamptz - interval '4 minutes', $2, 'ext-1-2-3-4.blaze.ea.com', 1, $4, $5, 1, 0, '198.51.100.1'),
		(8, $1::timestamptz - interval '3 minutes', $2, 'ext-1-2-3-4.blaze.ea.com', 1, $4, $5, 1, 0, '198.51.100.1'),
		(9, $1::timestamptz - interval '2 minutes', $2, 'ext-1-2-3-4.blaze.ea.com', 1, $4, $5, 1, 0, '198.51.100.1'),
		-- Usable A on remoteNode whose ActiveL7 will return stale error -> incomplete_data
		(10, $1::timestamptz - interval '4 minutes', $2, 'remote-stale.example.com', 1, $4, $6, 1, 0, '203.0.113.10'),
		-- Usable A queried only 4 seconds ago (unsettled) -> inconclusive
		(11, $1::timestamptz - interval '4 seconds', $2, 'just-queried.example.com', 1, $3, $5, 1, 0, '198.51.100.1'),
		-- Direct usable AAAA answer -> direct
		(12, $1::timestamptz - interval '3 minutes', $2, 'direct-v6.example.org', 28, 0, 0, 0, 0, '2001:db8::42')
	`, now, clientIP, gWeb.ID, gGame.ID, localNode.ID, remoteNode.ID)
	if err != nil {
		t.Fatal(err)
	}

	// Seed conn_logs:
	// - Long-lived stream started 72 hours before window, closed 2 minutes ago (must match!)
	// - Failed L7 connection on fail-l7.example.com
	// - Conn-only long-lived stream without DNS in window
	_, err = p.DB.Pool.Exec(ctx, `
		INSERT INTO conn_logs(id, ts, end_ts, layer, client, dest, node_id, group_id, up, down, result) VALUES
		(101, $1::timestamptz - interval '72 hours', $1::timestamptz - interval '2 minutes', 1, $2, 'longlived.example.com', $4, $3, 1000, 50000, 'closed'),
		(102, $1::timestamptz - interval '3 minutes', $1::timestamptz - interval '3 minutes', 1, $2, 'fail-l7.example.com', $4, $3, 0, 0, 'failed'),
		(103, $1::timestamptz - interval '4 hours', $1::timestamptz - interval '1 minute', 1, $2, 'cached-dns-stream.example.com', $4, $3, 2048, 8192, 'closed'),
        (104, $1::timestamptz - interval '4 minutes', $1::timestamptz - interval '1 minute', 1, $2, 'zero-bytes.example.com', $4, $3, 0, 0, 'closed'),
        (105, $1::timestamptz - interval '4 minutes', $1::timestamptz - interval '1 minute', 1, $2, 'unknown.example.com', $4, $3, 9, 0, '')
	`, now, clientIP, gWeb.ID, localNode.ID)
	if err != nil {
		t.Fatal(err)
	}

	// Seed cached domain_probes with a WAF challenge -> must be displayed conservatively as inconclusive.
	irChal, _ := json.Marshal(probe.DomainProbeResult{Domain: "ext-1-2-3-4.blaze.ea.com", TLSOK: true, HTTPStatus: 403, Challenge: true, ProbedAt: now.Add(-10 * time.Minute).UnixMilli()})
	if err := p.DB.UpsertDomainProbe(ctx, store.DomainProbe{
		Domain:    "ext-1-2-3-4.blaze.ea.com",
		Status:    "sanctioned",
		IRResult:  irChal,
		CheckedAt: now.Add(-10 * time.Minute).UnixMilli(),
		State:     "pending",
	}); err != nil {
		t.Fatal(err)
	}

	fanout := activeL7FanoutOptions{
		Now: func() time.Time { return now },
		FetchLocal: func(_ string) ([]engine.ActiveL7Conn, bool) {
			return []engine.ActiveL7Conn{}, true
		},
		FetchRemote: func(_ context.Context, n *store.Node, _ string) ([]engine.ActiveL7Conn, error) {
			return nil, errors.New("stale remote sample")
		},
	}

	// 1. With unknown log telemetry (p.Logs == nil), ext-1-2-3-4.blaze.ea.com must be incomplete_data (not l7_no_conn).
	reportUnknownLogs, err := p.diagnoseClientDomainsAt(ctx, nil, clientIP, 10, 0, now, fanout)
	if err != nil {
		t.Fatal(err)
	}
	if !reportUnknownLogs.ObservationOnly || reportUnknownLogs.Coverage.LogIngestion.State != "unknown" {
		t.Fatalf("expected ObservationOnly=true and unknown log ingestion, got %+v", reportUnknownLogs)
	}
	if reportUnknownLogs.Summary.L7NoConn != 0 {
		t.Fatalf("unknown log telemetry must not produce l7_no_conn, got summary=%+v", reportUnknownLogs.Summary)
	}

	// 2. With healthy p.Logs initialized, run again and verify every single category & SQL filter.
	p.Logs = logs.New(p.DB, 1024, p.Log)
	report, err := p.diagnoseClientDomainsAt(ctx, nil, clientIP, 10, 0, now, fanout)
	if err != nil {
		t.Fatal(err)
	}

	byDom := make(map[string]ClientDomainDiagnostic, len(report.Domains))
	for _, d := range report.Domains {
		byDom[d.Domain] = d
	}

	// Unusable DNS records must never appear.
	for _, bad := range []string{"aaaa-only.example.com", "https-only.example.com", "servfail.example.com", "nxdomain.example.com"} {
		if _, found := byDom[bad]; found {
			t.Errorf("unusable DNS domain %q must not appear in diagnostics report", bad)
		}
	}

	for _, name := range []string{"zero-bytes.example.com", "unknown.example.com"} {
		if d := byDom[name]; d.Category != DiagCatInconclusive || d.L7Conns != 0 {
			t.Errorf("missing transfer evidence for %s incorrectly treated as success: %+v", name, d)
		}
	}
	if d := byDom["longlived.example.com"]; d.Category != DiagCatL7OK || d.L7Conns != 1 {
		t.Errorf("longlived.example.com = %+v, want l7_ok with 1 conn", d)
	}
	if d := byDom["cached-dns-stream.example.com"]; d.Category != DiagCatL7OK || d.DNSQueries != 0 || d.L7Conns != 1 {
		t.Errorf("cached-dns-stream.example.com = %+v, want conn-only l7_ok", d)
	}
	if d := byDom["fail-l7.example.com"]; d.Category != DiagCatL7Failed || d.L7Failed != 1 {
		t.Errorf("fail-l7.example.com = %+v, want l7_failed", d)
	}
	if d := byDom["ext-1-2-3-4.blaze.ea.com"]; d.Category != DiagCatL7NoConn || d.FoldedPattern != "*.blaze.ea.com" || d.ProbeStatus != "inconclusive" {
		t.Errorf("ext-1-2-3-4.blaze.ea.com = %+v, want l7_no_conn with conservative challenge ProbeStatus=inconclusive", d)
	}
	if d := byDom["remote-stale.example.com"]; d.Category != DiagCatIncompleteData || !slices.Equal(report.IncompleteNodes, []string{"edge-remote"}) {
		t.Errorf("remote-stale.example.com = %+v, incompleteNodes=%v", d, report.IncompleteNodes)
	}
	if d := byDom["just-queried.example.com"]; d.Category != DiagCatInconclusive || d.Coverage.Settled {
		t.Errorf("just-queried.example.com = %+v, want inconclusive unsettled", d)
	}
	if d := byDom["direct-v6.example.org"]; d.Category != DiagCatDirect {
		t.Errorf("direct-v6.example.org = %+v, want direct", d)
	}
}
