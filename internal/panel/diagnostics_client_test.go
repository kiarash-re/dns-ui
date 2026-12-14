package panel

import (
	"net/netip"
	"slices"
	"testing"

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

	dnsRows := []clientDNSRow{
		// l7_ok: closed L7 conns with bytes
		{Domain: "api.example.com", Layer: 1, GroupID: 1, NodeID: 1, Queries: 5, LastDNSTS: 1000},
		// l7_active: long-lived open L7 connection (0 closed conns, 2 active)
		{Domain: "ws.chat.example.com", Layer: 1, GroupID: 1, NodeID: 1, Queries: 3, LastDNSTS: 1100},
		// l7_no_conn: rotating EA Blaze subdomain with 0 closed and 0 active on healthy node
		{Domain: "ext-3-40-128-89.blaze.ea.com", Layer: 1, GroupID: 2, NodeID: 1, Queries: 4, LastDNSTS: 1200},
		// incomplete_data: 0 closed and 0 active on offline remote L7 node 2
		{Domain: "auth.game.example.com", Layer: 1, GroupID: 2, NodeID: 2, Queries: 6, LastDNSTS: 1300},
		// l4: resolved to L4
		{Domain: "matchmaking.game.example.com", Layer: 2, GroupID: 3, NodeID: 1, Queries: 2, LastDNSTS: 1400},
		// direct: layer 0
		{Domain: "direct.example.ir", Layer: 0, GroupID: 0, NodeID: 0, Queries: 10, LastDNSTS: 1500},
	}

	connRows := []clientConnRow{
		{Dest: "api.example.com", Layer: 1, NodeID: 1, L7Conns: 4, Up: 100 * 1024, Down: 60 * MiB},
		{Dest: "matchmaking.game.example.com", Layer: 2, NodeID: 1, L4Conns: 2, Up: 5000, Down: 15000},
	}

	activeL7 := map[string]int{
		"ws.chat.example.com": 2,
	}

	// Node 2 is referenced by auth.game.example.com; node 99 is unrelated and must not appear in IncompleteNodes.
	failedNodes := map[int64]string{
		2:  "edge-de-2",
		99: "unrelated-offline-node",
	}

	nodeNames := map[int64]string{
		1: "edge-nl-1",
		2: "edge-de-2",
	}
	groupNames := map[int64]string{
		1: "Web",
		2: "Gaming L7",
		3: "Gaming L4",
	}
	probeStatus := map[string]string{
		"direct.example.ir":            "open",
		"ext-3-40-128-89.blaze.ea.com": "non_http",
	}

	domains, summary, incompleteNodes := classifyClientDiagnostics(
		dnsRows, connRows, activeL7, failedNodes, nodeNames, groupNames, probeStatus,
	)

	if summary.Total != 6 || summary.L7NoConn != 1 || summary.IncompleteData != 1 ||
		summary.L7Active != 1 || summary.L7OK != 1 || summary.L4 != 1 || summary.Direct != 1 {
		t.Fatalf("unexpected summary: %+v", summary)
	}

	if !slices.Equal(incompleteNodes, []string{"edge-de-2"}) {
		t.Fatalf("incompleteNodes = %v, want [edge-de-2]", incompleteNodes)
	}

	// Verify priority ordering: l7_no_conn, incomplete_data, l7_active, l7_ok, l4, direct
	wantOrder := []struct {
		domain   string
		category string
	}{
		{"ext-3-40-128-89.blaze.ea.com", "l7_no_conn"},
		{"auth.game.example.com", "incomplete_data"},
		{"ws.chat.example.com", "l7_active"},
		{"api.example.com", "l7_ok"},
		{"matchmaking.game.example.com", "l4"},
		{"direct.example.ir", "direct"},
	}
	if len(domains) != len(wantOrder) {
		t.Fatalf("len(domains) = %d, want %d", len(domains), len(wantOrder))
	}
	for i, w := range wantOrder {
		if domains[i].Domain != w.domain || domains[i].Category != w.category {
			t.Errorf("domains[%d] = (%q, %q), want (%q, %q)", i, domains[i].Domain, domains[i].Category, w.domain, w.category)
		}
	}

	// Verify folded pattern & probe status on l7_no_conn
	if domains[0].FoldedPattern != "*.blaze.ea.com" {
		t.Errorf("l7_no_conn FoldedPattern = %q, want *.blaze.ea.com", domains[0].FoldedPattern)
	}
	if domains[0].ProbeStatus != "non_http" {
		t.Errorf("l7_no_conn ProbeStatus = %q, want non_http", domains[0].ProbeStatus)
	}

	// Verify active count on l7_active
	if domains[2].L7ActiveConns != 2 {
		t.Errorf("l7_active L7ActiveConns = %d, want 2", domains[2].L7ActiveConns)
	}

	// Verify CDN suspect on high-download l7_ok domain
	if !domains[3].CDNSuspect {
		t.Errorf("api.example.com expected CDNSuspect=true")
	}
	if domains[3].NodeName != "edge-nl-1" || domains[3].GroupName != "Web" {
		t.Errorf("api.example.com names = (%q, %q), want (edge-nl-1, Web)", domains[3].NodeName, domains[3].GroupName)
	}

	// Verify probe status on direct domain
	if domains[5].ProbeStatus != "open" {
		t.Errorf("direct.example.ir ProbeStatus = %q, want open", domains[5].ProbeStatus)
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
