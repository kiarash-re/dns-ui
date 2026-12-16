package panel

import (
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestEdgeLinkSamples(t *testing.T) {
	now := time.Now().UTC()
	path := monitorPath{Source: 7, Target: 9}
	batch := node.EdgeProbeResult{Sent: 3, Received: 2, SamplesMS: []int64{95, -1, 727}}
	got := edgeLinkSamples(path, batch, 12, now)
	if len(got) != 3 || got[0].LatencyMS != 95 || got[1].Outcome != "fail" || got[2].LatencyMS != 727 {
		t.Fatalf("lost link samples: %+v", got)
	}
	for i, o := range got {
		if o.ResolverID != 7 || o.VantageID != "7" || o.EdgeID != 9 || o.PolicyRevision != "12" || o.ObservedAt.After(now) || !o.ExpiresAt.After(now) || i > 0 && !got[i-1].ObservedAt.Before(o.ObservedAt) {
			t.Fatalf("bad attribution: %+v", o)
		}
	}
	pair := edgeLinkSamples(path, node.EdgeProbeResult{Sent: 2, Received: 2, SamplesMS: []int64{41, 41}}, 12, now)
	cfg := defaultEdgeQuality()
	if got := measureQuality(cfg, edgeQualityMetric{}, pair, now.Unix()); got.Good != 1 {
		t.Fatal("two identical measurements should qualify")
	}
	cfg.MinSamples = 3
	if got := measureQuality(cfg, edgeQualityMetric{}, pair, now.Unix()); got.State != "unknown" {
		t.Fatal("accepted sparse batch")
	}
	for _, invalid := range []node.EdgeProbeResult{
		{Sent: 3, Received: 3, TCPMS: 41},
		{Sent: 3, Received: 2, SamplesMS: []int64{41, 41}},
		{Sent: 3, Received: 3, SamplesMS: batch.SamplesMS},
		{Sent: 3, Received: 2, SamplesMS: batch.SamplesMS, Unsupported: true},
		{Sent: 3, Received: 2, SamplesMS: batch.SamplesMS, EnrollmentError: "expired"},
		{Sent: 3, Received: 2, SamplesMS: []int64{95, -2, 727}},
	} {
		if got := edgeLinkSamples(path, invalid, 12, now); len(got) != 0 {
			t.Errorf("accepted %+v", invalid)
		}
	}
}

// Exercise the real panel -> resolver RPC, including two peers under the same
// resolver. No packets leave the loopback test server.
func TestEdgeLinkSamplingRPC(t *testing.T) {
	p, _ := openTestPanel(t)
	p.pathVersion.Store(17)
	src := &store.Node{Name: "resolver", DNS: true, Info: store.NodeInfo{CC: "IR"}}
	a := &store.Node{Name: "primary", L7: true, Addr: "1.1.1.1", Info: store.NodeInfo{CC: "DE"}}
	b := &store.Node{Name: "standby", L7: true, Addr: "8.8.8.8", Info: store.NodeInfo{CC: "TR"}}
	for _, n := range []*store.Node{src, a, b} {
		n.Enabled, n.Joined, n.CertSerial, n.APIPort = true, true, "abc", 443
		if err := p.DB.SaveNode(n); err != nil {
			t.Fatal(err)
		}
	}
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var changed atomic.Bool
	addr := managementServer(t, ca, src.ID, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in node.EdgeProbeRequest
		if r.URL.Path != "/v1/probe/edge" || json.NewDecoder(r.Body).Decode(&in) != nil || (in.PeerID != a.ID && in.PeerID != b.ID) {
			t.Error("unexpected probe", r.URL.Path, in)
			w.WriteHeader(400)
			return
		}
		if changed.Load() {
			p.pathVersion.Store(18)
		}
		ms := []int64{95, 120, 727}
		if in.PeerID == b.ID {
			ms = []int64{40, 41, 42}
		}
		writeJSON(w, node.EdgeProbeResult{Sent: 3, Received: 3, SamplesMS: ms})
	}))
	remote := newRemoteNode(src.ID)
	remote.client = node.NewClient(src.ID, addr.IP.String(), addr.Port, ca, nil)
	defer remote.client.Close()
	p.nodes = &nodeManager{p: p, remote: map[int64]*remoteNode{src.ID: remote}}
	cfg := monitorSettings{Enabled: true, Paths: []monitorPath{{Source: src.ID, Target: a.ID}, {Source: src.ID, Target: b.ID}}}
	if err := p.DB.PutJSON(monitorKey, cfg); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	rows := p.edgeQualityObservations(t.Context())
	byLink := qualitySamples(rows, start, time.Now(), 17)
	if len(rows) != 6 || len(byLink) != 2 || rows[2].LatencyMS != 727 || rows[5].LatencyMS != 42 {
		t.Fatalf("unexpected primary and standby samples: %+v", rows)
	}
	changed.Store(true)
	if got := p.edgeQualityObservations(t.Context()); len(got) != 0 || p.pathRevision() != 18 {
		t.Fatal("mixed revision batch was not dropped")
	}
}
