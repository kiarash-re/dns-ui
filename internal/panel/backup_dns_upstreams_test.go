package panel

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestSnapNodeDNSUpstreamsLegacyJSON(t *testing.T) {
	var n snapNode
	if err := json.Unmarshal([]byte(`{"id":42,"name":"legacy","dns":true}`), &n); err != nil {
		t.Fatal(err)
	}
	if len(n.DNSUpstreams) != 0 || len(n.DNSUpstreamsHealth) != 0 {
		t.Fatalf("unexpected upstream fields: %+v", n)
	}
	b, err := json.Marshal(n)
	if err != nil || strings.Contains(string(b), "dns_upstreams") {
		t.Fatalf("legacy backup should omit both fields: %s, %v", b, err)
	}
	var got snapNode
	if err := json.Unmarshal(b, &got); err != nil || got.ID != 42 || got.Name != "legacy" || !got.DNS {
		t.Fatalf("legacy round trip: %+v, %v", got, err)
	}
	for _, raw := range []json.RawMessage{got.DNSUpstreams, got.DNSUpstreamsHealth, {}, []byte(" \n"), []byte(" null "), []byte(`""`), []byte("{}")} {
		if got := restoreDNSUpstreamJSON(raw); got != "{}" {
			t.Errorf("restore of %q yielded %q", raw, got)
		}
	}
}

func TestSnapNodeDNSUpstreamsJSON(t *testing.T) {
	const cfg = `{"mode":"custom","upstreams":["192.0.2.1","tcp://192.0.2.2"],"engine":{"mode":"custom","upstreams":["tls://dns.example"]}}`
	const health = `{"status":"ok","origin_node_id":42,"results":[{"upstream":"192.0.2.1","protocol":"udp","status":"ok","latency_ms":1.5,"cache_bypassed":true}],"extra":7}`
	var n snapNode
	if err := json.Unmarshal([]byte(`{"id":42,"dns_upstreams":`+cfg+`,"dns_upstreams_health":`+health+`}`), &n); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(n)
	if err != nil {
		t.Fatal(err)
	}
	var got snapNode
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != 42 || restoreDNSUpstreamJSON(got.DNSUpstreams) != cfg || restoreDNSUpstreamJSON(got.DNSUpstreamsHealth) != health {
		t.Fatalf("node JSON lost upstream data: %s", b)
	}
}

func TestBackupDNSUpstreamsPersistence(t *testing.T) {
	if strings.TrimSpace(os.Getenv("DNS_UI_TEST_DATABASE_URL")) == "" {
		t.Skip("set DNS_UI_TEST_DATABASE_URL to run PostgreSQL tests")
	}
	ctx := t.Context()
	p := &Panel{DB: store.OpenTestDB(t)}
	n := &store.Node{
		Name: "resolver", DNS: true,
		DNSUpstreams: store.NodeDNSUpstreamsConfig{Mode: "custom", Upstreams: []string{"192.0.2.1"},
			Engine: &store.EngineDNSUpstreamsConfig{Mode: "custom", Upstreams: []string{"tls://dns.example"}}},
		DNSUpstreamsHealth: &store.NodeDNSUpstreamHealth{Status: "ok", TestedAt: 123, LatencyMS: 1.25},
	}
	if err := p.DB.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	snap, err := p.exportSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.importSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	got, err := p.DB.Node(n.ID)
	if err != nil || !reflect.DeepEqual(got.DNSUpstreams, n.DNSUpstreams) || !reflect.DeepEqual(got.DNSUpstreamsHealth, n.DNSUpstreamsHealth) {
		t.Fatalf("restored node: %+v, %v", got, err)
	}
	snap.Nodes[0].DNSUpstreams, snap.Nodes[0].DNSUpstreamsHealth = nil, nil
	if err := p.importSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	var defaults bool
	err = p.DB.Pool.QueryRow(ctx, `SELECT dns_upstreams = '{}'::jsonb AND dns_upstreams_health = '{}'::jsonb FROM nodes WHERE id=$1`, n.ID).Scan(&defaults)
	if err != nil || !defaults {
		t.Fatalf("legacy restore defaults: %t, %v", defaults, err)
	}

	// Staged restore can run before startup has applied migration 20.
	tx, err := p.DB.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `ALTER TABLE nodes DROP COLUMN dns_upstreams, DROP COLUMN dns_upstreams_health`); err != nil {
		t.Fatal(err)
	}
	snap.Nodes[0].DNSUpstreamsHealth = json.RawMessage(`{"status":"ok"}`)
	if err := importSnapshotTx(ctx, tx, snap); err == nil || !strings.Contains(err.Error(), "migration 20") {
		t.Fatalf("unexpected restore result on pre-20 schema: %v", err)
	}
	snap.Nodes[0].DNSUpstreamsHealth = nil
	if err := importSnapshotTx(ctx, tx, snap); err != nil {
		t.Fatalf("legacy restore on pre-20 schema: %v", err)
	}
}
