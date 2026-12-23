package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func postDiagnosticsProbe(t *testing.T, w *webServer, body map[string]any, status int, out any) {
	t.Helper()
	rec := doJSONReq(t, w.diagnosticsProbe, http.MethodPost, "/api/v1/diagnostics/probe", nil, body)
	if rec.Code != status {
		t.Fatalf("status %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
		t.Fatalf("decode response: %v: %s", err, rec.Body.String())
	}
}

func TestDiagnosticsProbeValidation(t *testing.T) {
	w := &webServer{p: &Panel{}}
	for _, tc := range []struct {
		body map[string]any
		want string
	}{
		{map[string]any{"domain": "  "}, "domain is required"},
		{map[string]any{"domain": "example.com", "node_id": -1}, "invalid node_id"},
		{map[string]any{"domain": "example.com", "timeout_ms": -1}, "timeout_ms"},
		{map[string]any{"domain": "example.com", "timeout_ms": 99, "node_id": 0}, "timeout_ms"},
		{map[string]any{"domain": "example.com", "timeout_ms": 30001, "tcp_only": true}, "timeout_ms"},
	} {
		var got map[string]string
		postDiagnosticsProbe(t, w, tc.body, http.StatusBadRequest, &got)
		if !strings.Contains(got["error"], tc.want) {
			t.Errorf("%v: got error %q, want %q", tc.body, got["error"], tc.want)
		}
	}
}

func TestDiagnosticsProbeLocal(t *testing.T) {
	// A rejected suffix exercises the local probe without consulting external DNS.
	w := &webServer{p: &Panel{}}
	for _, body := range []map[string]any{
		{"domain": " test.internal ", "node_id": 0, "timeout_ms": 100},
		{"domain": "test.internal", "node_id": 0, "tcp_only": true, "timeout_ms": 30000},
		{"domain": "test.internal", "tcp_only": true},
	} {
		var got probe.DomainProbeResult
		postDiagnosticsProbe(t, w, body, http.StatusOK, &got)
		if got.Domain != "test.internal" || got.Err != "invalid or non-public domain" || got.ProbedAt == 0 ||
			got.ExecutionOrigin != "local_panel" || got.NodeID == nil || *got.NodeID != 0 || got.ResolverType != "system" {
			t.Errorf("%v: unexpected local result %+v", body, got)
		}
	}
}

func TestDiagnosticsProbeDualVantage(t *testing.T) {
	p := &Panel{DB: store.OpenTestDB(t)}
	local, remote := seedDiscoveryTestNodes(t, p.DB, "IR", "DE")
	t.Cleanup(func() { discoveryStates.Delete(p) })
	discoveryStateFor(p).probeFn = func(ctx context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error) {
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 2*time.Second {
			t.Error("dual-vantage probe did not inherit requested deadline")
		}
		res := probe.DomainProbeResult{Domain: domain, ProbedAt: time.Now().UnixMilli()}
		if n.Local {
			res.DNSPoisoned = true
			res.DNSIPs = []string{"10.10.34.35"}
		} else {
			res.TCP443OK, res.TLSOK, res.HTTPStatus = true, true, http.StatusOK
		}
		return res, nil
	}
	var got DualVantageProbeResult
	postDiagnosticsProbe(t, &webServer{p: p}, map[string]any{"domain": "example.com", "timeout_ms": 2000}, http.StatusOK, &got)
	if got.IRNodeID != local.ID || got.ForeignNodeID != remote.ID || !got.IRResult.DNSPoisoned ||
		got.ForeignResult.HTTPStatus != 200 || got.Status != "filtered" || got.Coverage.Partial {
		t.Fatalf("dual-vantage response changed: %+v", got)
	}
	if saved, err := p.DB.GetDomainProbe(t.Context(), got.Domain); err != nil || saved != nil {
		t.Fatalf("diagnostic probe should not persist a discovery result: %+v, %v", saved, err)
	}
}

func TestDiagnosticsProbeNodeSelection(t *testing.T) {
	p := &Panel{DB: store.OpenTestDB(t)}
	local, remote := seedDiscoveryTestNodes(t, p.DB, "IR", "DE")
	w := &webServer{p: p}
	for _, id := range []int64{0, local.ID} {
		var got probe.DomainProbeResult
		postDiagnosticsProbe(t, w, map[string]any{"domain": "test.internal", "node_id": id}, http.StatusOK, &got)
		if got.ExecutionOrigin != "local_panel" || got.NodeID == nil || *got.NodeID != id || got.NodeName != local.Name || got.ResolverType != "system" {
			t.Fatalf("node %d: unexpected local identity %+v", id, got)
		}
	}

	var missing map[string]string
	postDiagnosticsProbe(t, w, map[string]any{"domain": "example.com", "node_id": remote.ID + 1}, http.StatusNotFound, &missing)
	if missing["error"] != "node not found" {
		t.Fatal(missing)
	}

	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	requests := make(chan node.DomainProbeRequest, 4)
	addr := managementServer(t, ca, remote.ID, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		var req node.DomainProbeRequest
		if r.Method != http.MethodPost || r.URL.Path != "/v1/probe/domain" || json.NewDecoder(r.Body).Decode(&req) != nil {
			t.Errorf("unexpected RPC: %s %s", r.Method, r.URL.Path)
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.Domain == "fail.example" {
			http.Error(rw, "sensitive upstream detail", http.StatusBadGateway)
			return
		}
		requests <- req
		// Older nodes return no origin metadata.
		writeJSON(rw, probe.DomainProbeResult{Domain: req.Domain, TCP443OK: true, LatencyMS: 17})
	}))
	r := newRemoteNode(remote.ID)
	r.client = node.NewClient(remote.ID, addr.IP.String(), addr.Port, ca, nil)
	defer r.client.Close()
	p.nodes = newNodeManager(p)
	p.nodes.remote[remote.ID] = r

	checkOffline := func(status int) {
		t.Helper()
		var got map[string]string
		postDiagnosticsProbe(t, w, map[string]any{"domain": "test.internal", "node_id": remote.ID}, status, &got)
		if got["error"] != fmt.Sprintf("node %q (id=%d) is offline or unreachable", remote.Name, remote.ID) {
			t.Fatalf("unexpected offline error: %v", got)
		}
	}
	checkOffline(http.StatusServiceUnavailable) // Client exists but has no healthy connection.
	r.cfg.Version, r.pushed, r.hello.Config = 1, 1, 1
	r.seenOnce, r.reachable, r.apiResponsive, r.authOK = true, true, true, true
	r.lastSeen, r.lastPollOK = time.Now(), time.Now()

	for _, tc := range []struct {
		timeout any
		tcpOnly bool
		wantMS  int
	}{
		{125, true, 125},
		{30000, false, 30000},
		{0, false, 5000},
		{nil, true, 5000},
	} {
		body := map[string]any{"domain": " example.com ", "node_id": remote.ID, "tcp_only": tc.tcpOnly}
		if tc.timeout != nil {
			body["timeout_ms"] = tc.timeout
		}
		var got probe.DomainProbeResult
		postDiagnosticsProbe(t, w, body, http.StatusOK, &got)
		select {
		case req := <-requests:
			if req.Domain != "example.com" || req.TimeoutMS != tc.wantMS || req.TCPOnly != tc.tcpOnly {
				t.Fatalf("body %v sent unexpected RPC %+v", body, req)
			}
		default:
			t.Fatal("remote probe did not reach requested node")
		}
		if got.Domain != "example.com" || !got.TCP443OK || got.LatencyMS != 17 || got.ExecutionOrigin != "remote_node" ||
			got.NodeID == nil || *got.NodeID != remote.ID || got.NodeName != remote.Name || got.ResolverType != "system" {
			t.Fatalf("remote probe result: %+v", got)
		}
	}

	var failed map[string]string
	postDiagnosticsProbe(t, w, map[string]any{"domain": "fail.example", "node_id": remote.ID}, http.StatusBadGateway, &failed)
	if !strings.Contains(failed["error"], remote.Name) || strings.Contains(failed["error"], "sensitive") {
		t.Fatalf("unexpected RPC failure response: %v", failed)
	}
	r.client.Close()
	checkOffline(http.StatusBadGateway) // Connection lost after the last healthy snapshot.
	r.client = nil
	checkOffline(http.StatusServiceUnavailable)
}
