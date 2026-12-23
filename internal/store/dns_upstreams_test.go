package store

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestResolveEffectiveUpstreams(t *testing.T) {
	global := []string{"192.0.2.1", "192.0.2.2"}
	node := []string{"tcp://192.0.2.3", "tls://dns.example"}
	engine := []string{"https://dns.example/dns-query"}
	custom := &EngineDNSUpstreamsConfig{Mode: "custom", Upstreams: engine}
	for _, tc := range []struct {
		name                    string
		cfg                     NodeDNSUpstreamsConfig
		dns, engine             []string
		dnsSource, engineSource string
	}{
		{"missing config", NodeDNSUpstreamsConfig{}, global, global, "global", "global"},
		{"explicit inheritance", NodeDNSUpstreamsConfig{Mode: "inherit", Upstreams: node, Engine: &EngineDNSUpstreamsConfig{Mode: "inherit", Upstreams: engine}}, global, global, "global", "global"},
		{"node only", NodeDNSUpstreamsConfig{Mode: "custom", Upstreams: node}, node, node, "node_custom", "node_custom"},
		{"engine inherits node", NodeDNSUpstreamsConfig{Mode: "custom", Upstreams: node, Engine: &EngineDNSUpstreamsConfig{Mode: "inherit", Upstreams: engine}}, node, node, "node_custom", "node_custom"},
		{"engine only", NodeDNSUpstreamsConfig{Engine: custom}, global, engine, "global", "engine_custom"},
		{"both custom", NodeDNSUpstreamsConfig{Mode: "custom", Upstreams: node, Engine: custom}, node, engine, "node_custom", "engine_custom"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveEffectiveUpstreams(global, tc.cfg)
			want := EffectiveDNSUpstreams{
				GlobalUpstreams:           global,
				NodeMode:                  "inherit",
				NodeConfiguredUpstreams:   []string{},
				EffectiveDNSUpstreams:     tc.dns,
				DNSSource:                 tc.dnsSource,
				EngineMode:                "inherit",
				EngineConfiguredUpstreams: []string{},
				EffectiveEngineUpstreams:  tc.engine,
				EngineSource:              tc.engineSource,
				InheritsGlobal:            tc.dnsSource == "global",
				EngineInheritsNode:        tc.engineSource != "engine_custom",
			}
			if !want.InheritsGlobal {
				want.NodeMode, want.NodeConfiguredUpstreams = "custom", node
			}
			if !want.EngineInheritsNode {
				want.EngineMode, want.EngineConfiguredUpstreams = "custom", engine
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
	}
	empty := ResolveEffectiveUpstreams(nil, NodeDNSUpstreamsConfig{})
	if empty.GlobalUpstreams == nil || empty.EffectiveDNSUpstreams == nil || empty.EffectiveEngineUpstreams == nil {
		t.Fatalf("empty lists should encode as arrays: %+v", empty)
	}
}

func TestResolveEffectiveUpstreamsIsolation(t *testing.T) {
	global, node, engine := []string{"192.0.2.1"}, []string{"192.0.2.2"}, []string{"192.0.2.3"}
	cfg := NodeDNSUpstreamsConfig{Mode: "custom", Upstreams: node, Engine: &EngineDNSUpstreamsConfig{Mode: "custom", Upstreams: engine}}
	got := ResolveEffectiveUpstreams(global, cfg)
	got.GlobalUpstreams[0] = "changed"
	got.NodeConfiguredUpstreams[0] = "changed"
	got.EngineConfiguredUpstreams[0] = "changed"
	if got.EffectiveDNSUpstreams[0] != "192.0.2.2" || got.EffectiveEngineUpstreams[0] != "192.0.2.3" {
		t.Fatal("configured and effective lists share storage")
	}
	got.EffectiveDNSUpstreams[0], got.EffectiveEngineUpstreams[0] = "dns", "engine"
	if global[0] != "192.0.2.1" || node[0] != "192.0.2.2" || engine[0] != "192.0.2.3" {
		t.Fatal("result aliases an input")
	}

	cfg.Engine = nil
	global[0] = "192.0.2.4"
	got = ResolveEffectiveUpstreams(global, cfg)
	got.EffectiveEngineUpstreams[0] = "changed"
	if !slices.Equal(got.EffectiveDNSUpstreams, node) || node[0] != "192.0.2.2" {
		t.Fatal("changing the global or inherited engine list changed custom node DNS")
	}
	cfg.Mode = "inherit"
	got = ResolveEffectiveUpstreams(global, cfg)
	if !slices.Equal(got.EffectiveDNSUpstreams, global) || !slices.Equal(got.EffectiveEngineUpstreams, global) || len(got.NodeConfiguredUpstreams) != 0 {
		t.Fatalf("reset did not pick up latest global settings: %+v", got)
	}
	got.EffectiveDNSUpstreams[0] = "changed"
	if got.GlobalUpstreams[0] != "192.0.2.4" || got.EffectiveEngineUpstreams[0] != "192.0.2.4" || global[0] != "192.0.2.4" {
		t.Fatal("inherited lists share storage")
	}
}

func TestValidateNodeDNSUpstreams(t *testing.T) {
	list := []string{
		" 192.0.2.1 ", "192.0.2.2:5353", "2001:db8::1", "[2001:db8::2]:5353",
		"udp://192.0.2.3:65535", "tcp://[2001:db8::3]:1", "tls://DNS.example",
		"tls://[2001:db8::4]:8853", "https://dns.example:8443/dns-query", "https://[2001:db8::5]/dns-query",
	}
	cfg := NodeDNSUpstreamsConfig{Mode: " custom ", Upstreams: list,
		Engine: &EngineDNSUpstreamsConfig{Mode: " custom\t", Upstreams: []string{" 192.0.2.1\n"}}}
	got, err := ValidateNodeDNSUpstreams(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != "custom" || got.Upstreams[0] != "192.0.2.1" || !slices.Equal(got.Upstreams[1:], list[1:]) ||
		got.Engine.Mode != "custom" || !slices.Equal(got.Engine.Upstreams, []string{"192.0.2.1"}) {
		t.Fatalf("unexpected normalized config: %+v, engine %+v", got, got.Engine)
	}
	if list[0] != " 192.0.2.1 " || cfg.Engine.Mode != " custom\t" || cfg.Engine.Upstreams[0] != " 192.0.2.1\n" {
		t.Fatal("normalization modified input")
	}
	cfg.Mode, cfg.Engine.Mode = " ", " inherit "
	got, err = ValidateNodeDNSUpstreams(cfg)
	if err != nil || got.Mode != "inherit" || len(got.Upstreams) != 0 || got.Engine.Mode != "inherit" || len(got.Engine.Upstreams) != 0 {
		t.Fatalf("expected cleared inherited lists, got %+v, engine %+v, error %v", got, got.Engine, err)
	}
}

func TestValidateNodeDNSUpstreamsRejectsInvalidSettings(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		list       []string
	}{
		{"invalid mode", "automatic", []string{"192.0.2.1"}},
		{"empty list", "custom", nil},
		{"blank entry", "custom", []string{"192.0.2.1", " \t"}},
		{"duplicate", "custom", []string{"tls://DNS.example ", " tls://dns.example"}},
		{"duplicate default port", "custom", []string{"192.0.2.1", "udp://192.0.2.1:53"}},
		{"duplicate host case", "custom", []string{"https://DNS.EXAMPLE/query", "https://dns.example/query"}},
		{"invalid host", "custom", []string{"not a host"}},
		{"bad IP", "custom", []string{"999.300.2.1"}},
		{"broken IPv6", "custom", []string{"[2001:db8::1"}},
		{"missing host", "custom", []string{"tls://:853"}},
		{"missing DoH host", "custom", []string{"https:///dns-query"}},
		{"unsupported scheme", "custom", []string{"http://dns.example/dns-query"}},
		{"unknown protocol", "custom", []string{"quic://192.0.2.1"}},
		{"zero port", "custom", []string{"192.0.2.1:0"}},
		{"port overflow", "custom", []string{"tcp://dns.example:65536"}},
		{"bad port", "custom", []string{"udp://dns.example:abc"}},
		{"bad DoH port", "custom", []string{"https://dns.example:99999/query"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateNodeDNSUpstreams(NodeDNSUpstreamsConfig{Mode: tc.mode, Upstreams: tc.list}); err == nil {
				t.Error("node accepted invalid settings")
			}
			cfg := NodeDNSUpstreamsConfig{Engine: &EngineDNSUpstreamsConfig{Mode: tc.mode, Upstreams: tc.list}}
			if _, err := ValidateNodeDNSUpstreams(cfg); err == nil || !strings.Contains(err.Error(), "engine") {
				t.Errorf("expected engine validation error, got %v", err)
			}
		})
	}
}

func TestNodeDNSUpstreamsJSON(t *testing.T) {
	var cfg NodeDNSUpstreamsConfig
	if err := json.Unmarshal([]byte(`{}`), &cfg); err != nil || !cfg.IsZero() {
		t.Fatalf("legacy config: %+v, %v", cfg, err)
	}
	normalized := cfg.Normalized()
	if normalized.Mode != "inherit" || normalized.Engine == nil || normalized.Engine.Mode != "inherit" {
		t.Fatalf("missing config did not inherit: %+v", normalized)
	}
	if (NodeDNSUpstreamsConfig{Mode: "inherit"}).IsZero() {
		t.Fatal("explicit reset should be distinguishable from omitted configuration")
	}
	n := Node{
		DNSUpstreams: NodeDNSUpstreamsConfig{Mode: "custom", Upstreams: []string{"192.0.2.1"},
			Engine: &EngineDNSUpstreamsConfig{Mode: "custom", Upstreams: []string{"tls://dns.example"}}},
		DNSUpstreamsHealth: &NodeDNSUpstreamHealth{
			Status: "ok", Mode: "custom", Domain: "example.com", QType: "A", TestedAt: 123,
			OriginNodeID: 8, OriginNodeName: "node", SelectedUpstream: "192.0.2.1", LatencyMS: 1.25,
			Results: []NodeDNSUpstreamProbeItem{{Upstream: "192.0.2.1", Protocol: "udp", Status: "ok", LatencyMS: 1.25,
				Rcode: "NOERROR", ARecords: []string{"192.0.2.2"}, AAAARecords: []string{"2001:db8::1"},
				CNAMERecords: []string{"www.example.com"}, Truncated: true, TCPRetry: true, AttemptOrder: 1}},
		},
	}
	b, err := json.Marshal(n)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"dns_upstreams":`, `"dns_upstreams_health":`, `"cache_bypassed":false`, `"aaaa_records":`} {
		if !strings.Contains(string(b), key) {
			t.Errorf("missing %s in %s", key, b)
		}
	}
	var roundTrip Node
	if err := json.Unmarshal(b, &roundTrip); err != nil || !reflect.DeepEqual(roundTrip, n) {
		t.Fatalf("node round trip: %+v, %v", roundTrip, err)
	}
	b, err = json.Marshal(Node{})
	if err != nil || strings.Contains(string(b), "dns_upstreams_health") {
		t.Fatalf("empty node health: %s, %v", b, err)
	}
}

// Exercise the real pgx JSONB codec at the positions selected by nodeCols
// without requiring a running PostgreSQL server.
type dnsUpstreamNodeRow map[string]string

func (row dnsUpstreamNodeRow) Scan(dest ...any) error {
	cols := strings.Split(nodeCols, ",")
	if len(cols) != len(dest) {
		return errors.New("nodeCols and scanNode differ in length")
	}
	codecs := pgtype.NewMap()
	for name, raw := range row {
		i := slices.Index(cols, name)
		if i == -1 {
			return errors.New("missing node column " + name)
		}
		if err := codecs.Scan(pgtype.JSONBOID, pgtype.TextFormatCode, []byte(raw), dest[i]); err != nil {
			return err
		}
	}
	return nil
}

func TestScanNodeDNSUpstreams(t *testing.T) {
	row := dnsUpstreamNodeRow{"dns_upstreams": "{}"}
	for _, raw := range []string{"", "{}", "null"} {
		row["dns_upstreams_health"] = raw
		got, err := scanNode(row)
		if err != nil || !got.DNSUpstreams.IsZero() || got.DNSUpstreamsHealth != nil {
			t.Fatalf("scan health %q: %+v, %v", raw, got, err)
		}
	}
	row["dns_upstreams"] = `{"mode":"custom","upstreams":["192.0.2.1"]}`
	row["dns_upstreams_health"] = `{"status":"ok","latency_ms":1.25}`
	got, err := scanNode(row)
	if err != nil || got.DNSUpstreams.Mode != "custom" || !slices.Equal(got.DNSUpstreams.Upstreams, []string{"192.0.2.1"}) ||
		got.DNSUpstreamsHealth == nil || got.DNSUpstreamsHealth.Status != "ok" || got.DNSUpstreamsHealth.LatencyMS != 1.25 {
		t.Fatalf("scan upstreams: %+v, %v", got, err)
	}
}

func TestNodeDNSUpstreamsPersistence(t *testing.T) {
	if strings.TrimSpace(os.Getenv("DNS_UI_TEST_DATABASE_URL")) == "" {
		t.Skip("set DNS_UI_TEST_DATABASE_URL to run PostgreSQL tests")
	}
	db := OpenTestDB(t)
	ctx := t.Context()
	var id int64
	if err := db.Pool.QueryRow(ctx, `INSERT INTO nodes (name, created) VALUES ('legacy', now()) RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	legacy, err := db.Node(id)
	if err != nil || !legacy.DNSUpstreams.IsZero() || legacy.DNSUpstreamsHealth != nil {
		t.Fatalf("migration defaults: %+v, %v", legacy, err)
	}
	n := &Node{Name: "resolver", Local: true, Enabled: true,
		DNSUpstreams: NodeDNSUpstreamsConfig{Mode: " custom ", Upstreams: []string{" 192.0.2.1 "},
			Engine: &EngineDNSUpstreamsConfig{Mode: "custom", Upstreams: []string{"tls://dns.example"}}},
		DNSUpstreamsHealth: &NodeDNSUpstreamHealth{Status: "ok", TestedAt: 123, LatencyMS: 1.25}}
	if err := db.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		got, err := db.Node(n.ID)
		if err != nil || got.Name != n.Name || !reflect.DeepEqual(got.DNSUpstreams, n.DNSUpstreams) || !reflect.DeepEqual(got.DNSUpstreamsHealth, n.DNSUpstreamsHealth) {
			t.Fatalf("persisted node: %+v, want %+v, error %v", got, n, err)
		}
	}
	check()
	if n.DNSUpstreams.Upstreams[0] != "192.0.2.1" {
		t.Fatal("saved config was not normalized")
	}
	// Generic SaveNode on an existing row must preserve DNSUpstreams and DNSUpstreamsHealth
	// so concurrent unrelated updates (GRE, PATCH, MCP) can never clobber DNS settings or health.
	stale := *n
	stale.DNSUpstreams = NodeDNSUpstreamsConfig{Mode: "custom", Upstreams: []string{"192.0.2.2"}}
	stale.DNSUpstreamsHealth = &NodeDNSUpstreamHealth{Status: "failed"}
	if err := db.SaveNode(&stale); err != nil {
		t.Fatal(err)
	}
	check()
	bad := NodeDNSUpstreamsConfig{Mode: "custom"}
	if err := db.SaveNode(&Node{ID: n.ID, Name: n.Name, DNSUpstreams: bad}); err == nil {
		t.Fatal("SaveNode accepted invalid upstreams")
	}
	if err := db.UpdateNodeDNSUpstreams(n.ID, bad); err == nil {
		t.Fatal("targeted update accepted invalid upstreams")
	}
	check()
	n.DNSUpstreams = (NodeDNSUpstreamsConfig{Mode: "inherit"}).Normalized()
	if err := db.UpdateNodeDNSUpstreams(n.ID, n.DNSUpstreams); err != nil {
		t.Fatal(err)
	}
	check()
	n.DNSUpstreamsHealth = &NodeDNSUpstreamHealth{Status: "ok", Results: []NodeDNSUpstreamProbeItem{{Upstream: "192.0.2.3", CacheBypassed: true}}}
	if err := db.UpdateNodeDNSUpstreamsHealth(n.ID, n.DNSUpstreamsHealth); err != nil {
		t.Fatal(err)
	}
	check()
	policy, err := db.ReadPolicy(nil)
	if err != nil || len(policy.Nodes) != 2 || !reflect.DeepEqual(policy.Nodes[0].DNSUpstreams, n.DNSUpstreams) ||
		!reflect.DeepEqual(policy.Nodes[0].DNSUpstreamsHealth, n.DNSUpstreamsHealth) {
		t.Fatalf("policy node fields: %+v, %v", policy.Nodes, err)
	}
	n.DNSUpstreamsHealth = nil
	if err := db.UpdateNodeDNSUpstreamsHealth(n.ID, nil); err != nil {
		t.Fatal(err)
	}
	check()
	if err := db.UpdateNodeDNSUpstreams(-1, n.DNSUpstreams); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing node config update: %v", err)
	}
	if err := db.UpdateNodeDNSUpstreamsHealth(-1, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing node health update: %v", err)
	}
}
