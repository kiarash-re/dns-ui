package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestPacketwayHealthContract(t *testing.T) {
	now := time.Now().UTC()
	var o packetwayHealthObservation
	raw := `{"schema_version":1,"observed_at":"` + now.Add(-time.Minute).Format(time.RFC3339) + `","expires_at":"` + now.Add(time.Minute).Format(time.RFC3339) + `","vantage_id":"network-a","resolver_id":1,"group_id":2,"edge_id":3,"hostname":"Play.Example.","protocol":"https","stage":"application","outcome":"pass","latency_ms":2.5,"synthetic":true,"policy_revision":"rev"}`
	if err := json.Unmarshal([]byte(raw), &o); err != nil {
		t.Fatal(err)
	}
	stale := o
	stale.ExpiresAt = now
	zero := o
	zero.GroupID = 0
	p := &Panel{packetwayObservations: func() []packetwayHealthObservation { return []packetwayHealthObservation{o, o, stale, zero} }}
	if got := p.packetwayHealth(); len(got) != 1 || got[0].Hostname != "play.example" {
		t.Fatal(got)
	}
}
func TestPacketwayTelemetryAttribution(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Minute)
	at := now.Add(-time.Minute)
	p := &Panel{Logs: logs.New(nil, 64, nil)}
	q := logs.Query{ResolverID: 7, TS: at.UnixMilli(), NodeID: 3, GroupID: 2, Client: "192.0.2.1", Layer: logs.L7, Name: "test.example"}
	p.Logs.AddQuery(q)
	c := logs.Conn{TS: q.TS + 1, End: q.TS + 2, NodeID: 3, GroupID: 2, Client: q.Client, Layer: logs.L7, Dest: q.Name, Result: "timeout"}
	p.Logs.AddConn(c)
	p.Logs.AddConn(c)
	c.GroupID = 0
	p.Logs.AddConn(c)
	k := routingKey{7, 2, "2"}
	m := map[routingKey][]packetwaySample{k: {{EdgeID: 3, At: at}}}
	p.attachPacketwayConnections(&snapshot{}, now, m)
	if m[k][0].Connections != 1 || m[k][0].Timeouts != 1 {
		t.Fatal(m)
	}
	q.ResolverID = 8
	p.Logs.AddQuery(q)
	p.attachPacketwayConnections(&snapshot{}, now, m)
	if m[k][0].Connections != 0 {
		t.Fatal("ambiguous resolver attributed")
	}
}
func TestPacketwayRouteBoundary(t *testing.T) {
	p, _ := openTestPanel(t)
	ws := newWebServer(p)
	mux := http.NewServeMux()
	ws.mountPacketway(mux)
	mux.Handle("/", ws.app())
	for _, path := range []string{"/api/v1/status", "/api/v1/packetway/reports", "/api/v1/packetway/costs", "/api/v1/packetway/routing", "/public/", "/public/status"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		want := 401
		if path[1] == 'p' {
			want = 404
		}
		if w.Code != want {
			t.Fatalf("%s %d", path, w.Code)
		}
	}
}

func TestPacketwayStrictStartup(t *testing.T) {
	p := &Panel{}
	s := &snapshot{routing: routingConfig{Enabled: true, Mode: "active", Affinity: true, Strict: true}}
	g := &store.Group{ID: 1, Layer: "L7"}
	for _, snap := range []*routingSnapshot{nil, {revisions: map[int64]string{1: "old"}}} {
		p.pwSnapshot.Store(snap)
		pol := p.servicePolicy(s, g, 2, nil)
		if !pol.Strict || len(pol.Exits) != 0 {
			t.Fatal("strict policy not preserved")
		}
	}
}
