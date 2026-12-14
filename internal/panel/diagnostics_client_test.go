package panel

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestFoldWildcardDomain(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		// Rotating IP-like subdomains (e.g. EA Blaze)
		{"ext-3-40-128-89.blaze.ea.com", "*.blaze.ea.com"},
		{"EXT-3-40-128-89.BLAZE.EA.COM.", "*.blaze.ea.com"},
		{"ip-10-0-1-2.eu-west.game.example.com", "*.eu-west.game.example.com"},
		// Numeric prefix/suffix subdomains
		{"s123.cdn.example.com", "*.cdn.example.com"},
		{"edge04.game.example.com", "*.game.example.com"},
		{"01-edge.example.com", "*.example.com"},
		{"12345.example.com", "*.example.com"},
		{"s1.cdn.example.com", "*.cdn.example.com"},
		// Normal static subdomains should not be folded
		{"api.example.com", ""},
		{"www.google.com", ""},
		{"blaze.ea.com", ""},
		{"login.microsoftonline.com", ""},
		// Bare eTLD+1 and invalid inputs must never be folded
		{"ea.com", ""},
		{"example.com", ""},
		{"foo.co.uk", ""},
		{"localhost", ""},
		{"", ""},
	}
	for _, tc := range tests {
		if got := FoldWildcardDomain(tc.in); got != tc.want {
			t.Errorf("FoldWildcardDomain(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestClassifyDownloadCDN(t *testing.T) {
	const MiB = 1024 * 1024

	tests := []struct {
		name        string
		domain      string
		up, down    int64
		conns       int64
		wantSuspect bool
		wantReason  string
	}{
		{
			name:        "high down/up ratio",
			domain:      "files.example.org",
			up:          500 * 1024,
			down:        60 * MiB,
			conns:       30,
			wantSuspect: true,
			wantReason:  "down/up > 50",
		},
		{
			name:        "zero upload large download",
			domain:      "blob.example.org",
			up:          0,
			down:        55 * MiB,
			conns:       20,
			wantSuspect: true,
			wantReason:  "down/up > 50",
		},
		{
			name:        "high avg bytes per conn",
			domain:      "media.example.org",
			up:          5 * MiB,
			down:        20 * MiB,
			conns:       2,
			wantSuspect: true,
			wantReason:  "high avg bytes/conn",
		},
		{
			name:        "hostname hint above 10 MiB",
			domain:      "valve123.steamcontent.com",
			up:          2 * MiB,
			down:        12 * MiB,
			conns:       20,
			wantSuspect: true,
			wantReason:  "hostname hint: steamcontent",
		},
		{
			name:        "hostname hint below 10 MiB",
			domain:      "cdn.example.org",
			up:          1 * MiB,
			down:        5 * MiB,
			conns:       20,
			wantSuspect: false,
		},
		{
			name:        "normal API traffic",
			domain:      "api.example.org",
			up:          4 * MiB,
			down:        8 * MiB,
			conns:       100,
			wantSuspect: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, reasons := ClassifyDownloadCDN(tc.domain, tc.up, tc.down, tc.conns)
			if got != tc.wantSuspect {
				t.Fatalf("ClassifyDownloadCDN(%q) = (%v, %v), want suspect=%v", tc.domain, got, reasons, tc.wantSuspect)
			}
			if tc.wantReason != "" && !slices.Contains(reasons, tc.wantReason) {
				t.Errorf("reasons = %v, expected to contain %q", reasons, tc.wantReason)
			}
		})
	}
}

func TestClassifyClientDiagnostics(t *testing.T) {
	const MiB = 1024 * 1024
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	settledTS := now.Add(-2 * time.Minute).UnixMilli()
	recentTS := now.Add(-3 * time.Second).UnixMilli()
	clientIP := "198.51.100.10"

	dnsRows := []scopedDNSRow{
		// l7_ok: closed L7 conns with bytes
		{Key: EvidenceKey{Client: clientIP, Domain: "api.example.com", Layer: logs.L7, GroupID: 1, NodeID: 1}, Queries: 5, FirstDNSTS: settledTS, LastDNSTS: settledTS},
		// l7_active: long-lived open L7 connection (0 closed conns, 2 active)
		{Key: EvidenceKey{Client: clientIP, Domain: "ws.chat.example.com", Layer: logs.L7, GroupID: 1, NodeID: 1}, Queries: 3, FirstDNSTS: settledTS, LastDNSTS: settledTS},
		// l7_failed: failed/refused L7 connection observed
		{Key: EvidenceKey{Client: clientIP, Domain: "broken.example.com", Layer: logs.L7, GroupID: 1, NodeID: 1}, Queries: 3, FirstDNSTS: settledTS, LastDNSTS: settledTS},
		// l7_no_conn: rotating EA Blaze subdomain with 0 closed and 0 active on healthy node
		{Key: EvidenceKey{Client: clientIP, Domain: "ext-3-40-128-89.blaze.ea.com", Layer: logs.L7, GroupID: 2, NodeID: 1}, Queries: 4, FirstDNSTS: settledTS, LastDNSTS: settledTS},
		// incomplete_data: 0 closed and 0 active on offline remote L7 node 2
		{Key: EvidenceKey{Client: clientIP, Domain: "auth.game.example.com", Layer: logs.L7, GroupID: 2, NodeID: 2}, Queries: 6, FirstDNSTS: settledTS, LastDNSTS: settledTS},
		// inconclusive: DNS just occurred 3 seconds ago (within settling lag)
		{Key: EvidenceKey{Client: clientIP, Domain: "fresh.example.com", Layer: logs.L7, GroupID: 1, NodeID: 1}, Queries: 2, FirstDNSTS: recentTS, LastDNSTS: recentTS},
		// l4: resolved to L4
		{Key: EvidenceKey{Client: clientIP, Domain: "matchmaking.game.example.com", Layer: logs.L4, GroupID: 3, NodeID: 1}, Queries: 2, FirstDNSTS: settledTS, LastDNSTS: settledTS},
		// direct: layer 0
		{Key: EvidenceKey{Client: clientIP, Domain: "direct.example.ir", Layer: logs.Direct, GroupID: 0, NodeID: 0}, Queries: 10, FirstDNSTS: settledTS, LastDNSTS: settledTS},
	}

	connRows := []scopedConnRow{
		{Key: EvidenceKey{Client: clientIP, Domain: "api.example.com", Layer: logs.L7, GroupID: 1, NodeID: 1}, L7Conns: 4, BytesUp: 100 * 1024, BytesDown: 60 * MiB, FirstConnTS: settledTS + 1000, LastConnTS: settledTS + 5000},
		{Key: EvidenceKey{Client: clientIP, Domain: "broken.example.com", Layer: logs.L7, GroupID: 1, NodeID: 1}, L7Failed: 2, FirstConnTS: settledTS + 1000, LastConnTS: settledTS + 2000},
		{Key: EvidenceKey{Client: clientIP, Domain: "matchmaking.game.example.com", Layer: logs.L4, GroupID: 3, NodeID: 1}, L4Conns: 2, BytesUp: 5000, BytesDown: 15000},
	}

	activeL7 := ActiveL7Collection{
		ByKey: map[EvidenceKey]activeL7Summary{
			{Client: clientIP, Domain: "ws.chat.example.com", Layer: logs.L7, GroupID: 1, NodeID: 1}: {Count: 2, OldestStarted: settledTS + 500},
		},
		NodeStatus: map[int64]NodeCoverageStatus{
			1:  {NodeID: 1, NodeName: "edge-nl-1", Local: true, ActiveL7Status: "complete", ActiveSampledAt: now.UnixMilli()},
			2:  {NodeID: 2, NodeName: "edge-de-2", ActiveL7Status: "failed", ActiveError: "connection failed"},
			99: {NodeID: 99, NodeName: "unrelated-offline-node", ActiveL7Status: "failed", ActiveError: "connection failed"},
		},
		NodesQueried:   3,
		NodesSucceeded: 1,
		NodesFailed:    2,
	}

	nodeMeta := map[int64]nodeEvidenceMeta{
		1: {ID: 1, Name: "edge-nl-1", Local: true, Enabled: true, L7: true, Joined: true, PollStatus: "local"},
		2: {ID: 2, Name: "edge-de-2", Local: false, Enabled: true, L7: true, Joined: true, PollStatus: "failed", PollError: "connection failed"},
	}
	groupNames := map[int64]string{
		1: "Web",
		2: "Gaming L7",
		3: "Gaming L4",
	}
	probes := map[string]ProbeEvidence{
		"direct.example.ir":            {Domain: "direct.example.ir", Status: "open", Fresh: true, CheckedAt: now.Add(-10 * time.Minute).UnixMilli()},
		"ext-3-40-128-89.blaze.ea.com": {Domain: "ext-3-40-128-89.blaze.ea.com", Status: "inconclusive", TCPUnreachable: true, Fresh: true, CheckedAt: now.Add(-10 * time.Minute).UnixMilli()},
	}

	classified, summary, _, incompleteNodes := classifyScopedEvidence(scopedEvidenceInput{
		Now:                   now,
		WindowStart:           now.Add(-10 * time.Minute),
		SettlingGrace:         defaultEvidenceSettlingGrace,
		IncludeConnOnlyScopes: true,
		DNSRows:               dnsRows,
		ConnRows:              connRows,
		ActiveL7:              activeL7,
		LogCoverage:           LogCoverageStatus{State: "complete", LastCommitAt: now.UnixMilli()},
		NodeMeta:              nodeMeta,
		GroupNames:            groupNames,
		Probes:                probes,
	})
	domains := toClientDomainDiagnostics(classified)

	if summary.Total != 8 || summary.L7NoConn != 1 || summary.L7Failed != 1 || summary.IncompleteData != 1 ||
		summary.Inconclusive != 1 || summary.L7Active != 1 || summary.L7OK != 1 || summary.L4 != 1 || summary.Direct != 1 {
		t.Fatalf("unexpected summary: %+v", summary)
	}

	if !slices.Equal(incompleteNodes, []string{"edge-de-2"}) {
		t.Fatalf("incompleteNodes = %v, want [edge-de-2]", incompleteNodes)
	}

	wantOrder := []struct {
		domain   string
		category string
	}{
		{"ext-3-40-128-89.blaze.ea.com", DiagCatL7NoConn},
		{"broken.example.com", DiagCatL7Failed},
		{"auth.game.example.com", DiagCatIncompleteData},
		{"fresh.example.com", DiagCatInconclusive},
		{"ws.chat.example.com", DiagCatL7Active},
		{"api.example.com", DiagCatL7OK},
		{"matchmaking.game.example.com", DiagCatL4},
		{"direct.example.ir", DiagCatDirect},
	}
	if len(domains) != len(wantOrder) {
		t.Fatalf("len(domains) = %d, want %d", len(domains), len(wantOrder))
	}
	for i, w := range wantOrder {
		if domains[i].Domain != w.domain || domains[i].Category != w.category {
			t.Errorf("domains[%d] = (%q, %q), want (%q, %q)", i, domains[i].Domain, domains[i].Category, w.domain, w.category)
		}
	}

	// Verify folded pattern, probe status, confidence, and recommendation on l7_no_conn.
	if domains[0].FoldedPattern != "*.blaze.ea.com" {
		t.Errorf("l7_no_conn FoldedPattern = %q, want *.blaze.ea.com", domains[0].FoldedPattern)
	}
	if domains[0].ProbeStatus != "inconclusive" {
		t.Errorf("l7_no_conn ProbeStatus = %q, want inconclusive", domains[0].ProbeStatus)
	}
	if domains[0].Confidence != ConfidenceMedium || domains[0].Recommendation.Action != "investigate_protocol" || !domains[0].Recommendation.ObservationOnly {
		t.Errorf("unexpected l7_no_conn confidence/rec: conf=%q rec=%+v", domains[0].Confidence, domains[0].Recommendation)
	}

	// Verify l7_failed recommendation.
	if domains[1].L7Failed != 2 || domains[1].Recommendation.Action != "inspect_l7_failure" {
		t.Errorf("unexpected l7_failed item: %+v", domains[1])
	}

	// Verify active count and active oldest timestamp on l7_active.
	if domains[4].L7ActiveConns != 2 || domains[4].Timestamps.ActiveOldestTS != settledTS+500 {
		t.Errorf("l7_active unexpected: count=%d oldest=%d", domains[4].L7ActiveConns, domains[4].Timestamps.ActiveOldestTS)
	}

	// Verify CDN suspect and recommendation on high-download l7_ok domain.
	if !domains[5].CDNSuspect || domains[5].Recommendation.Action != "review_cdn_bypass" {
		t.Errorf("api.example.com expected CDNSuspect=true and review_cdn_bypass, got %+v", domains[5])
	}
	if domains[5].NodeName != "edge-nl-1" || domains[5].GroupName != "Web" {
		t.Errorf("api.example.com names = (%q, %q), want (edge-nl-1, Web)", domains[5].NodeName, domains[5].GroupName)
	}

	// Verify probe status on direct domain.
	if domains[7].ProbeStatus != "open" {
		t.Errorf("direct.example.ir ProbeStatus = %q, want open", domains[7].ProbeStatus)
	}
}

func TestClientMatchesAddr(t *testing.T) {
	c := &store.Client{
		IPs:    []string{"198.51.100.10", "203.0.113.0/24"},
		AuthIP: "192.0.2.5",
	}
	for _, raw := range []string{"198.51.100.10", "203.0.113.42", "192.0.2.5"} {
		if !clientMatchesAddr(c, netip.MustParseAddr(raw)) {
			t.Errorf("expected client to match %s", raw)
		}
	}
	for _, raw := range []string{"198.51.100.11", "192.0.2.6", "2001:db8::1"} {
		if clientMatchesAddr(c, netip.MustParseAddr(raw)) {
			t.Errorf("expected client NOT to match %s", raw)
		}
	}
}
