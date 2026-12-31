package panel

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
	"github.com/Sir-MmD/dns-ui/internal/xray"
)

func wtDiagAPI(t *testing.T, p *Panel) (http.Handler, string) {
	t.Helper()
	if err := p.DB.SetAdmin("admin", "secretpass123"); err != nil {
		t.Fatal(err)
	}
	_, tok, err := p.DB.NewToken("diagnostics", 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultAPI()
	cfg.Enabled, cfg.MCPEnabled, cfg.MCPReadOnly = true, true, false
	if err := p.DB.PutJSON(config.KeyAPI, cfg); err != nil {
		t.Fatal(err)
	}
	return newWebServer(p).api(), tok
}

func wtDiagNode(t *testing.T, p *Panel, mux *http.ServeMux) *store.Node {
	t.Helper()
	n := &store.Node{Name: "edge", Addr: "127.0.0.1", Enabled: true, Joined: true, Xray: true, WTEntry: true, L7: true}
	if err := p.DB.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	wtTestServer(t, p, n, mux)
	if err := p.DB.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	nodes, err := p.DB.Nodes()
	if err != nil {
		t.Fatal(err)
	}
	p.nodes.sync(nodes)
	return n
}

func TestWatTunnelHistory(t *testing.T) {
	p := wtIntegrationPanel(t)
	h, tok := wtDiagAPI(t, p)
	remote := http.NewServeMux()
	n := wtDiagNode(t, p, remote)
	tun := store.WatTunnel{Name: "management", Purpose: wattunnel.PurposeMgmt, Enabled: true, ExitNodeID: n.ID, PSK: wtPSK()}
	if _, err := p.DB.SaveWatTunnel(t.Context(), &tun); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("mgmt-%d", n.ID)
	path := fmt.Sprintf("/api/v1/wattunnel/tunnels/%d/history", tun.ID)
	var fail atomic.Bool
	remote.HandleFunc("GET /v1/wattunnel/tunnels/"+name+"/history", func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "token=other-secret", 502)
			return
		}
		fmt.Fprint(w, `{"samples":[{"ts":123,"alive":true,"srtt_ms":4.5}]}`)
	})
	if rec := doAPI(t, h, "GET", path, tok, nil); rec.Code != 400 || strings.Contains(rec.Body.String(), "samples") {
		t.Errorf("unavailable runtime: %d %s", rec.Code, rec.Body)
	}
	metrics := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.RequestURI() == "/carrier/toggle?carrier=tls" {
			fmt.Fprint(w, `{"carrier":"tls","muted":true}`)
			return
		}
		if r.URL.Path != "/stats/history" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "[]")
	}))
	defer metrics.Close()
	data := []byte("#!/bin/sh\nexec sleep 60\n")
	if err := os.WriteFile(p.WatTunnel.BinPath(), data, 0700); err != nil {
		t.Fatal(err)
	}
	meta := fmt.Sprintf(`{"version":"test","sha256":"%x"}`, sha256.Sum256(data))
	if err := os.WriteFile(filepath.Join(p.WatTunnel.Dir(), "bin", "meta.json"), []byte(meta), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := wattunnel.TunnelConfig{Name: name, Mode: wattunnel.ModeClient, Key: tun.PSK, Carrier: "tls", Peer: "example.org:443", MetricsAddr: metrics.Listener.Addr().String(), Ports: []string{"8000:80"}}
	if err := p.WatTunnel.EnsureTunnel(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	for suffix, count := range map[string]int{"": 0, "?side=exit": 1} {
		rec := doAPI(t, h, "GET", path+suffix, tok, nil)
		var got struct {
			ID      int64 `json:"tunnel_id"`
			Name    string
			Samples []wattunnel.HistorySample
		}
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.ID != tun.ID || got.Name != name || got.Samples == nil || len(got.Samples) != count || count == 1 && got.Samples[0].SRTTMs != 4.5 {
			t.Errorf("history %q: %d %s", suffix, rec.Code, rec.Body)
		}
	}
	if rec := doAPI(t, h, "GET", path+"?side=bad", tok, nil); rec.Code != 400 {
		t.Errorf("bad side: %d", rec.Code)
	}
	if rec := doAPI(t, h, "GET", "/api/v1/wattunnel/tunnels/999/history", tok, nil); rec.Code != 404 {
		t.Errorf("missing tunnel: %d", rec.Code)
	}
	body, bad, rpc := mcpCallTool(t, h, tok, "get_wattunnel_history", map[string]any{"tunnel_id": tun.ID, "side": "exit"})
	if bad || !strings.Contains(body, "4.5") {
		t.Errorf("MCP exit history: %s %s", body, rpc)
	}
	fail.Store(true)
	if rec := doAPI(t, h, "GET", path+"?side=exit", tok, nil); rec.Code == 200 || strings.Contains(rec.Body.String(), "other-secret") {
		t.Error("remote history failure exposed a credential or returned success")
	}
	toggle := fmt.Sprintf("/api/v1/wattunnel/tunnels/%d/carrier-toggle", tun.ID)
	if rec := doAPI(t, h, "POST", toggle, tok, map[string]string{"carrier": "tls"}); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"muted":true`) {
		t.Errorf("panel carrier toggle: %d %s", rec.Code, rec.Body)
	}
}

func TestWatTunnelCarrierToggle(t *testing.T) {
	p := wtIntegrationPanel(t)
	h, tok := wtDiagAPI(t, p)
	mux := http.NewServeMux()
	n := wtDiagNode(t, p, mux)
	tun := wtFixture(t, 1)
	tun.ID, tun.EntryNodeID, tun.PSK = 0, n.ID, "private-pairing-secret"
	if _, err := p.DB.SaveWatTunnel(t.Context(), &tun); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	mux.HandleFunc("POST /v1/wattunnel/tunnels/dnswt1/carrier-toggle", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req node.WatTunnelCarrierToggleRequest
		if readJSON(r, &req) != nil || req.Carrier != "udp:up" {
			http.Error(w, tun.PSK+" token=other-secret", 500)
			return
		}
		writeJSON(w, map[string]any{"carrier": "other-secret", "muted": true, "status": "other-secret", "raw": map[string]string{"psk": tun.PSK, "token": "other-secret"}})
	})
	path := fmt.Sprintf("/api/v1/wattunnel/tunnels/%d/carrier-toggle", tun.ID)
	for _, body := range []map[string]string{{}, {"carrier": "a/b"}, {"carrier": "udp:up", "side": "bad"}} {
		if rec := doAPI(t, h, "POST", path, tok, body); rec.Code != 400 {
			t.Errorf("invalid input: %d", rec.Code)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid input reached the node")
	}
	rec := doAPI(t, h, "POST", path, tok, map[string]string{"carrier": "udp:up"})
	var result wattunnel.CarrierToggleResult
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &result) != nil || !result.Muted || result.Status != "muted" || result.Carrier != "udp:up" || calls.Load() != 1 || strings.Contains(rec.Body.String(), tun.PSK) || strings.Contains(rec.Body.String(), "other-secret") {
		t.Fatalf("invalid or unredacted toggle, HTTP %d", rec.Code)
	}
	audit, _, _, err := p.DB.ListAudit(t.Context(), 0, "wattunnel", "carrier-toggle", 10)
	if err != nil || len(audit) != 4 || audit[0].Result != "ok" {
		t.Fatalf("audit: %+v %v", audit, err)
	}
	rec = doAPI(t, h, "POST", path, tok, map[string]string{"carrier": "tcp"})
	if rec.Code == 200 || strings.Contains(rec.Body.String(), tun.PSK) || strings.Contains(rec.Body.String(), "other-secret") {
		t.Error("unredacted or missing node error")
	}
	events, err := p.DB.ListWatTunnelEvents(t.Context(), tun.ID, 10)
	if err != nil || len(events) < 2 || events[0].Action != "carrier_toggle" || events[0].Level != "error" || strings.Contains(events[0].Message, tun.PSK) || strings.Contains(events[0].Message, "other-secret") || events[1].Level != "info" {
		t.Fatal("missing or unredacted toggle events", err)
	}
	body, bad, rpc := mcpCallTool(t, h, tok, "toggle_wattunnel_carrier", map[string]any{"tunnel_id": tun.ID, "carrier": "udp:up"})
	if bad || !strings.Contains(body, "udp:up") || calls.Load() != 3 {
		t.Errorf("MCP toggle: %s", rpc)
	}
}

func TestWatTunnelBenchmark(t *testing.T) {
	p := wtIntegrationPanel(t)
	h, tok := wtDiagAPI(t, p)
	mux := http.NewServeMux()
	edge := wtDiagNode(t, p, mux)
	tun := wtFixture(t, 1)
	tun.ID, tun.EntryNodeID = 0, edge.ID
	if _, err := p.DB.SaveWatTunnel(t.Context(), &tun); err != nil {
		t.Fatal(err)
	}
	var fail atomic.Bool
	mux.HandleFunc("POST /v1/probe", func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, tun.PSK, 503)
			return
		}
		fmt.Fprint(w, `{"status":"ok","code":204,"ms":42}`)
	})
	mux.HandleFunc("POST /v1/xray/test", func(w http.ResponseWriter, r *http.Request) {
		var q node.XrayTestRequest
		if readJSON(r, &q) != nil || q.Tag != "paris" {
			http.Error(w, "bad tag", 400)
			return
		}
		fmt.Fprint(w, `{"results":[{"tag":"paris","ok":true,"delay_ms":52}]}`)
	})
	mux.HandleFunc("POST /v1/wattunnel/diag/exit-ip", func(w http.ResponseWriter, r *http.Request) {
		var q node.WatTunnelExitIPRequest
		if readJSON(r, &q) != nil || q.Interface != "dnswt1" || q.Slot != 1 {
			http.Error(w, "bad interface", 400)
			return
		}
		fmt.Fprint(w, `{"exit_ip":"203.0.113.9","latency_ms":58}`)
	})
	mux.HandleFunc("POST /v1/wattunnel/diag/speedtest", func(w http.ResponseWriter, r *http.Request) {
		var q node.WatTunnelSpeedtestRequest
		if readJSON(r, &q) != nil || q.Name != "dnswt1" || q.Dir != "down" || q.MB != 3 {
			http.Error(w, "bad speedtest", 400)
			return
		}
		if fail.Load() {
			writeJSON(w, map[string]any{"error": tun.PSK})
			return
		}
		fmt.Fprint(w, `{"mbit_per_s":95.2}`)
	})
	const path = "/api/v1/wattunnel/benchmark"
	for _, tc := range []struct {
		req  map[string]any
		code int
	}{
		{map[string]any{}, 400}, {map[string]any{"edge_node_id": -1}, 400}, {map[string]any{"tunnel_id": -1}, 400},
		{map[string]any{"edge_node_id": 999}, 404}, {map[string]any{"tunnel_id": 999}, 404},
		{map[string]any{"edge_node_id": tun.ExitNodeID, "tunnel_id": tun.ID}, 400},
		{map[string]any{"edge_node_id": edge.ID, "bytes": 257 << 20}, 400},
		{map[string]any{"edge_node_id": edge.ID, "target_url": "https://127.0.0.1/"}, 400},
	} {
		if rec := doAPI(t, h, "POST", path, tok, tc.req); rec.Code != tc.code {
			t.Errorf("%v: HTTP %d, want %d", tc.req, rec.Code, tc.code)
		}
	}
	run := func(req map[string]any) []map[string]any {
		t.Helper()
		req["bytes"] = 3 << 20
		rec := doAPI(t, h, "POST", path, tok, req)
		var out struct {
			Edge     int64 `json:"edge_node_id"`
			Tunnel   int64 `json:"tunnel_id"`
			Measured int64 `json:"measured_at"`
			Paths    []map[string]any
		}
		if rec.Code != 200 || strings.Contains(rec.Body.String(), tun.PSK) || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.Edge != edge.ID || out.Tunnel != tun.ID || out.Measured <= 0 || len(out.Paths) != 3 {
			t.Fatalf("bad or unredacted benchmark, HTTP %d", rec.Code)
		}
		for i, k := range []string{"direct", "xray", "wattunnel"} {
			if out.Paths[i]["transport"] != k {
				t.Fatalf("wrong path: %v", out.Paths[i])
			}
		}
		return out.Paths
	}
	paths := run(map[string]any{"tunnel_id": tun.ID})
	if paths[2]["throughput_scope"] != "wattunnel_engine" || paths[0]["throughput_scope"] != nil || !strings.Contains(fmt.Sprint(paths[0]["reason"]), "latency only") {
		t.Errorf("missing benchmark measurement scope: %v", paths)
	}
	if paths[0]["available"] != true || paths[0]["latency_ms"] != 42.0 || paths[0]["throughput_mbps"] != nil || paths[1]["available"] != false || paths[1]["reason"] == nil || paths[1]["latency_ms"] != nil || paths[2]["available"] != true || paths[2]["latency_ms"] != 58.0 || paths[2]["throughput_mbps"] != 95.2 || paths[2]["exit_ip"] != "203.0.113.9" {
		t.Fatalf("measurements: %v", paths)
	}
	cfg := xray.Settings{Enabled: true, Outbounds: []xray.Outbound{{Tag: "paris", Enabled: true}}}
	if err := p.DB.PutJSON(config.KeyXray, cfg); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	paths = run(map[string]any{"edge_node_id": edge.ID, "xray_tag": "paris"})
	if paths[1]["throughput_scope"] != nil || !strings.Contains(fmt.Sprint(paths[1]["reason"]), "latency only") || paths[2]["throughput_scope"] != nil {
		t.Errorf("wrong benchmark measurement scope: %v", paths)
	}
	if paths[1]["available"] != true || paths[1]["latency_ms"] != 52.0 || paths[1]["throughput_mbps"] != nil {
		t.Fatalf("Xray: %v", paths[1])
	}
	for _, i := range []int{0, 2} {
		v := paths[i]
		if v["available"] != false || v["error"] == nil && v["reason"] == nil || v["throughput_mbps"] != nil || v["latency_ms"] != nil {
			t.Errorf("failed probe: %v", v)
		}
	}
	body, bad, rpc := mcpCallTool(t, h, tok, "benchmark_wattunnel", map[string]any{"edge_node_id": edge.ID, "bytes": 3 << 20})
	var report struct{ Paths []map[string]any }
	if bad || json.Unmarshal([]byte(body), &report) != nil || len(report.Paths) != 3 || report.Paths[1]["latency_ms"] != 52.0 || strings.Contains(body, tun.PSK) {
		t.Errorf("MCP benchmark: %s", rpc)
	}
}

func TestWatTunnelBenchmarkNoTunnel(t *testing.T) {
	p := wtIntegrationPanel(t)
	h, tok := wtDiagAPI(t, p)
	mux := http.NewServeMux()
	edge := wtDiagNode(t, p, mux)
	mux.HandleFunc("POST /v1/probe", func(w http.ResponseWriter, r *http.Request) {
		var req node.ServiceProbeRequest
		if readJSON(r, &req) != nil || req.URL != "https://example.org/health" {
			http.Error(w, "unexpected target", 400)
			return
		}
		fmt.Fprint(w, `{"status":"ok","ms":14}`)
	})
	tun := store.WatTunnel{Name: "mgmt", Purpose: wattunnel.PurposeMgmt, ExitNodeID: edge.ID, Enabled: true}
	if _, err := p.DB.SaveWatTunnel(t.Context(), &tun); err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/wattunnel/benchmark"
	if rec := doAPI(t, h, "POST", path, tok, map[string]any{"tunnel_id": tun.ID}); rec.Code != 400 {
		t.Errorf("accepted management tunnel: %d", rec.Code)
	}
	rec := doAPI(t, h, "POST", path, tok, map[string]any{"edge_node_id": edge.ID, "target_url": "https://example.org/health"})
	var out struct {
		TunnelID *int64 `json:"tunnel_id"`
		Paths    []map[string]any
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.TunnelID != nil || len(out.Paths) != 3 || out.Paths[0]["latency_ms"] != 14.0 || out.Paths[2]["available"] != false || out.Paths[2]["reason"] == nil {
		t.Errorf("benchmark without tunnel: %d %s", rec.Code, rec.Body)
	}
}

func TestWatTunnelBenchmarkAccess(t *testing.T) {
	w, h, tok, g := setupIntegrityPanel(t)
	_, reseller := createTestReseller(t, w, h, tok, "wtReseller", 10, 100, []int64{g.ID})
	for _, tc := range []struct{ method, path, name string }{
		{"GET", "tunnels/1/history", "get_wattunnel_history"},
		{"POST", "tunnels/1/carrier-toggle", "toggle_wattunnel_carrier"},
		{"POST", "benchmark", "benchmark_wattunnel"},
	} {
		if rec := doAPI(t, h, tc.method, "/api/v1/wattunnel/"+tc.path, reseller, nil); rec.Code != 403 {
			t.Errorf("%s: %d", tc.path, rec.Code)
		}
		if _, bad, rpc := mcpCallTool(t, h, reseller, tc.name, map[string]any{}); !bad || !strings.Contains(rpc, "unknown tool") {
			t.Errorf("%s: %s", tc.name, rpc)
		}
	}
}
