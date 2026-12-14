package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestExpandCompactPoolInputs(t *testing.T) {
	for _, tc := range []struct {
		input       []string
		count       int
		first, last string
	}{
		{[]string{"192.0.2.0/28"}, 14, "192.0.2.1", "192.0.2.14"},
		{[]string{"192.0.2.7/32"}, 1, "192.0.2.7", "192.0.2.7"},
		{[]string{"192.0.2.2/31"}, 2, "192.0.2.2", "192.0.2.3"},
		{[]string{"192.0.2.1", "192.0.2.0/28", "192.0.2.1/32"}, 14, "192.0.2.1", "192.0.2.14"},
	} {
		got, err := expandPoolInputs(tc.input)
		if err != nil || len(got) != tc.count {
			t.Fatalf("%v: %v, %v", tc.input, got, err)
		}
		if got[0] != tc.first || got[len(got)-1] != tc.last {
			t.Errorf("%v: endpoints %v", tc.input, got)
		}
	}
	if _, err := expandPoolInputs([]string{"192.0.2.0/24"}); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("expected size error, got %v", err)
	}
}

func TestResolvePerDNSAffinity(t *testing.T) {
	nodes := map[int64]*store.Node{1: {ID: 1, Enabled: true, L7: true}, 2: {ID: 2, Enabled: true, L7: true}}
	a := &store.Node{PreferredEdgeID: 1, EdgeOverrides: map[int64]int64{20: 2}}
	b := &store.Node{PreferredEdgeID: 2}
	for _, tc := range []struct {
		n     *store.Node
		group int64
		ids   []int64
		want  int64
	}{{a, 10, []int64{1, 2}, 1}, {a, 20, []int64{1, 2}, 2}, {b, 10, []int64{1, 2}, 2}, {a, 10, []int64{2}, 0}} {
		if got := resolvePreferredEdge(tc.n, tc.group, tc.ids, nodes); got != tc.want {
			t.Errorf("group %d: got %d want %d", tc.group, got, tc.want)
		}
	}
}

func TestL4AllocationAndPoolSummary(t *testing.T) {
	p, _ := openTestPanel(t)
	pool, err := expandPoolInputs([]string{"192.0.2.16/28"})
	if err != nil {
		t.Fatal(err)
	}
	n := &store.Node{Name: "edge", Enabled: true, Local: true, L7: true, L4: true, Addr: "192.0.2.1", Pool: pool}
	if err := p.DB.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		port    int
		primary bool
	}{{"riot", 5223, true}, {"supercell", 9339, true}, {"cod", 3074, true}, {"battle-eu", 1119, true}, {"battle-us", 1119, false}, {"https", 443, false}} {
		g := &store.Group{Name: tc.name, Enabled: true, Layer: "L4", NodeID: n.ID, PoolAuto: true, Ports: []store.Port{{Proto: "tcp", From: tc.port}}}
		check, err := p.check(g)
		if err != nil || !check.OK {
			t.Fatalf("%s: check=%+v err=%v", tc.name, check, err)
		}
		if (check.Pool == n.Addr) != tc.primary {
			t.Errorf("%s allocated %s, primary expected %v", tc.name, check.Pool, tc.primary)
		}
		g.PoolIP = check.Pool
		if err := p.DB.SaveGroup(g); err != nil {
			t.Fatal(err)
		}
	}
	groups, err := p.DB.Groups()
	if err != nil {
		t.Fatal(err)
	}
	sum := newWebServer(p).nodeView(n, groups, nil, []*store.Node{n}).PoolSummary
	if sum == nil || sum.TotalIPs != 15 || !sum.PrimaryIncluded || sum.PrimaryGroups != 4 || sum.ExtraIPs != 14 || sum.UsedIPs != 3 || sum.FreeIPs != 12 || sum.TotalGroups != 6 || sum.SharedPortGroups != 2 || sum.SizingHint != "compact_28" {
		t.Fatalf("summary: %+v", sum)
	}
}

func TestAffinityBackupAndDelete(t *testing.T) {
	p, _ := openTestPanel(t)
	edge := &store.Node{Name: "edge", Enabled: true, L7: true, Addr: "192.0.2.1"}
	if err := p.DB.SaveNode(edge); err != nil {
		t.Fatal(err)
	}
	g := &store.Group{Name: "group", Enabled: true, Layer: "L7", NodeID: edge.ID}
	if err := p.DB.SaveGroup(g); err != nil {
		t.Fatal(err)
	}
	dnsNode := &store.Node{Name: "dns", Enabled: true, DNS: true, Addr: "192.0.2.2", PreferredEdgeID: edge.ID, EdgeOverrides: map[int64]int64{g.ID: edge.ID}}
	if err := p.DB.SaveNode(dnsNode); err != nil {
		t.Fatal(err)
	}
	snap, err := p.exportSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dst, _ := openTestPanel(t)
	if err := dst.importSnapshot(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	got, err := dst.DB.Node(dnsNode.ID)
	if err != nil || got.PreferredEdgeID != edge.ID || !reflect.DeepEqual(got.EdgeOverrides, dnsNode.EdgeOverrides) {
		t.Fatalf("restored %+v err=%v", got, err)
	}
	if err := p.DB.DeleteGroup(g.ID); err != nil {
		t.Fatal(err)
	}
	if err := p.DB.DeleteNode(edge.ID); err != nil {
		t.Fatal(err)
	}
	got, err = p.DB.Node(dnsNode.ID)
	if err != nil || got.PreferredEdgeID != 0 || len(got.EdgeOverrides) != 0 {
		t.Fatalf("after delete %+v err=%v", got, err)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var legacy map[string]any
	if err = json.Unmarshal(raw, &legacy); err != nil {
		t.Fatal(err)
	}
	nodes, ok := legacy["nodes"].([]any)
	if !ok {
		t.Fatalf("nodes missing: %s", raw)
	}
	for _, v := range nodes {
		node := v.(map[string]any)
		delete(node, "preferred_edge_id")
		delete(node, "edge_overrides")
	}
	raw, err = json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	var old backupSnapshot
	if err = json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	dst2, _ := openTestPanel(t)
	if err = dst2.importSnapshot(context.Background(), &old); err != nil {
		t.Fatal(err)
	}
	got, err = dst2.DB.Node(dnsNode.ID)
	if err != nil || got.PreferredEdgeID != 0 || len(got.EdgeOverrides) != 0 {
		t.Fatalf("legacy %+v err=%v", got, err)
	}
}

func TestAffinityViewFailoverAndRecovery(t *testing.T) {
	p, _ := openTestPanel(t)
	w := newWebServer(p)
	preferred := &store.Node{ID: 1, Name: "preferred", Enabled: true, L7: true, Addr: "192.0.2.1"}
	fallback := &store.Node{ID: 2, Name: "fallback", Enabled: true, Local: true, L7: true, Addr: "192.0.2.2"}
	dnsNode := &store.Node{ID: 3, DNS: true, PreferredEdgeID: 1}
	groups := []*store.Group{{ID: 1, Enabled: true, Layer: "L7", NodeIDs: []int64{1, 2}}}
	for _, state := range []string{"draining", "disabled", "offline"} {
		preferred.Enabled = true
		preferred.Drain = false
		switch state {
		case "draining":
			preferred.Drain = true
		case "disabled":
			preferred.Enabled = false
		}
		got := w.nodeView(dnsNode, groups, nil, []*store.Node{preferred, fallback}).EdgeAffinity
		if got.Active || !got.FailoverActive || got.FallbackEdgeID != 2 || got.PreferredEdgeStatus != state {
			t.Errorf("%s: %+v", state, got)
		}
	}
	preferred.Enabled = true
	preferred.Local = true
	preferred.Drain = false
	got := w.nodeView(dnsNode, groups, nil, []*store.Node{preferred, fallback}).EdgeAffinity
	if !got.Active || got.FailoverActive {
		t.Fatalf("recovery: %+v", got)
	}
}

func TestAffinityValidation(t *testing.T) {
	p, _ := openTestPanel(t)
	w := newWebServer(p)
	edge := &store.Node{Name: "edge", Enabled: true, L4: true, Addr: "192.0.2.1"}
	if err := p.DB.SaveNode(edge); err != nil {
		t.Fatal(err)
	}
	nonEdge := &store.Node{Name: "dns", Enabled: true, DNS: true, Addr: "192.0.2.2"}
	if err := p.DB.SaveNode(nonEdge); err != nil {
		t.Fatal(err)
	}
	group := &store.Group{Name: "test", Enabled: true, Layer: "L4", NodeID: edge.ID}
	if err := p.DB.SaveGroup(group); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		n     store.Node
		valid bool
	}{
		{"valid", store.Node{PreferredEdgeID: edge.ID, EdgeOverrides: map[int64]int64{group.ID: edge.ID}}, true},
		{"missing edge", store.Node{PreferredEdgeID: 99999999}, false},
		{"non-edge", store.Node{PreferredEdgeID: nonEdge.ID}, false},
		{"missing group", store.Node{EdgeOverrides: map[int64]int64{99999999: edge.ID}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := w.validateNodeAffinity(&tc.n)
			if (err == nil) != tc.valid {
				t.Fatalf("validation error: %v", err)
			}
		})
	}
}

func TestAffinityRESTMCPParity(t *testing.T) {
	w, tok := newMCPTestWeb(t)
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w.p.CA = ca
	h := w.api()
	edge := &store.Node{Name: "edge", Enabled: true, L7: true, Addr: "192.0.2.1"}
	if err := w.p.DB.SaveNode(edge); err != nil {
		t.Fatal(err)
	}
	group := &store.Group{Name: "test", Enabled: true, Layer: "L7", NodeID: edge.ID}
	if err := w.p.DB.SaveGroup(group); err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"name": "dns-mcp", "addr": "192.0.2.2", "dns": true, "l4": true, "preferred_edge_id": edge.ID, "edge_overrides": map[string]int64{strconv.FormatInt(group.ID, 10): edge.ID}, "pool": []string{"198.51.100.0/28"}}
	cfg := config.LoadAPI(w.p.DB)
	cfg.MCPEnabled = true
	cfg.MCPReadOnly = true
	if err := w.p.DB.PutJSON(config.KeyAPI, cfg); err != nil {
		t.Fatal(err)
	}
	_, bad, msg := mcpCallTool(t, h, tok, "save_node", args)
	if !bad || !strings.Contains(msg, "read-only") {
		t.Fatalf("read-only: %v %s", bad, msg)
	}
	cfg.MCPReadOnly = false
	if err := w.p.DB.PutJSON(config.KeyAPI, cfg); err != nil {
		t.Fatal(err)
	}
	txt, bad, msg := mcpCallTool(t, h, tok, "save_node", args)
	if bad || msg != "" {
		t.Fatalf("MCP: %s %s", txt, msg)
	}
	var mcp store.Node
	if err := json.Unmarshal([]byte(txt), &mcp); err != nil {
		t.Fatal(err)
	}
	args["name"] = "dns-rest"
	args["addr"] = "192.0.2.3"
	args["enabled"] = true
	body, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "198.51.100.10:12345"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("REST: %d %s", rec.Code, rec.Body.String())
	}
	var rest store.Node
	if err := json.Unmarshal(rec.Body.Bytes(), &rest); err != nil {
		t.Fatal(err)
	}
	for _, n := range []store.Node{mcp, rest} {
		if n.PreferredEdgeID != edge.ID || n.EdgeOverrides[group.ID] != edge.ID || len(n.Pool) != 14 {
			t.Errorf("node: %+v", n)
		}
	}
}

func TestPoolSummarySizingHints(t *testing.T) {
	w := newWebServer(&Panel{})
	for _, tc := range []struct {
		name  string
		extra int
		hint  string
	}{{"direct", 0, "direct_only"}, {"compact", 14, "compact_28"}, {"oversized", 15, "oversized"}} {
		t.Run(tc.name, func(t *testing.T) {
			n := &store.Node{ID: 1, L4: true, Addr: "192.0.2.1"}
			for i := 0; i < tc.extra; i++ {
				n.Pool = append(n.Pool, fmt.Sprintf("198.51.100.%d", i+1))
			}
			got := w.nodeView(n, nil, nil, nil).PoolSummary
			if got == nil || got.TotalIPs != tc.extra+1 || got.ExtraIPs != tc.extra || got.UsedIPs != 0 || got.FreeIPs != tc.extra+1 || !got.PrimaryIncluded || got.SizingHint != tc.hint {
				t.Fatalf("summary: %+v", got)
			}
		})
	}
}
