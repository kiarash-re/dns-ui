package store_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/panel"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
)

func TestWatTunnelSettings(t *testing.T) {
	want := wattunnel.CoreSettings{Repo: wattunnel.DefaultRepo, PinnedVersion: wattunnel.DefaultPinnedVersion, AutoHeal: true, DefaultMTU: 1360}
	for _, raw := range []string{"", "{}", "null", `{"enabled":true,"default_mtu":"bad"}`, `{"repo":" ","pinned_version":"","default_mtu":-1}`} {
		if got := config.ReadWatTunnel(raw); got != want {
			t.Errorf("defaults for %q: %+v", raw, got)
		}
	}
	got := config.ReadWatTunnel(`{"enabled":true,"auto_heal":false,"default_mtu":1320,"repo":"test/repo","pinned_version":"v1"}`)
	if !got.Enabled || got.AutoHeal || got.DefaultMTU != 1320 || got.Repo != "test/repo" || got.PinnedVersion != "v1" {
		t.Errorf("overrides: %+v", got)
	}
}

func TestWatTunnelJSON(t *testing.T) {
	const secret = "provisioning-secret"
	for _, model := range []any{
		store.WatTunnel{PSK: secret, HasPSK: true},
		store.NodeWTMgmtConfig{PSK: secret},
		store.Node{MgmtWT: store.NodeWTMgmtConfig{PSK: secret}},
	} {
		raw, err := json.Marshal(model)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), secret) || strings.Contains(string(raw), `"psk"`) {
			t.Errorf("%T exposed PSK", model)
		}
	}
	var wt store.WatTunnel
	if err := json.Unmarshal([]byte(`{"psk":"injected"}`), &wt); err != nil || wt.PSK != "" {
		t.Fatalf("public JSON accepted provisioning key: %v", err)
	}
}

func TestWatTunnelValidation(t *testing.T) {
	valid := store.WatTunnel{Name: "edge", EntryNodeID: 1, ExitNodeID: 2}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*store.WatTunnel){
		"name":     func(w *store.WatTunnel) { w.Name = " " },
		"purpose":  func(w *store.WatTunnel) { w.Purpose = "other" },
		"endpoint": func(w *store.WatTunnel) { w.ExitNodeID = 1 },
		"carrier":  func(w *store.WatTunnel) { w.Carrier = "bogus" },
		"reverse":  func(w *store.WatTunnel) { w.Carrier, w.ReverseMode = "gre", true },
		"slot":     func(w *store.WatTunnel) { w.RouteSlot = 16 },
		"port":     func(w *store.WatTunnel) { w.WGListenPort = 65536 },
		"revision": func(w *store.WatTunnel) { w.DesiredRev = -1 },
		"advanced": func(w *store.WatTunnel) { w.Advanced = json.RawMessage("[]") },
		"secret":   func(w *store.WatTunnel) { w.Advanced = json.RawMessage(`{"PSK":"secret"}`) },
	} {
		w := valid
		change(&w)
		if w.Validate() == nil {
			t.Errorf("accepted invalid %s", name)
		}
	}
	for _, c := range []store.NodeWTMgmtConfig{{FallbackMode: "wattunnel"}, {TransportPort: -1}, {TunnelID: -1}, {Advanced: json.RawMessage(`{"key":"secret"}`)}} {
		if c.Validate() == nil {
			t.Error("accepted invalid management settings")
		}
	}
	for mode, want := range map[string]string{"": "direct", "other": "direct", "xray": "xray", "gre4": "gre4", "gre6": "gre6", " WatTunnel ": "wattunnel"} {
		n := store.Node{MgmtMode: mode}
		if got := n.EffectiveMgmtMode(); got != want {
			t.Errorf("mode %q normalized to %q, want %q", mode, got, want)
		}
	}
}

func TestWatTunnelPerLegPortValidation(t *testing.T) {
	for _, ports := range []string{`{"":443}`, `{" ":443}`, `{"tcp":0}`, `{"tls":-1}`, `{"tcp":65536}`} {
		w := store.WatTunnel{Name: "edge", EntryNodeID: 1, ExitNodeID: 2, Carrier: "tcp+tls"}
		if err := json.Unmarshal([]byte(`{"per_leg_ports":`+ports+`}`), &w); err != nil {
			t.Fatal(err)
		}
		if err := w.Validate(); err == nil {
			t.Errorf("accepted invalid per_leg_ports %s", ports)
		}
	}
}

func TestWatTunnelPerLegPortPersistence(t *testing.T) {
	db := store.OpenTestDB(t, func(c *store.Config) { c.ExecMode = "exec" })
	ctx := t.Context()
	w := store.WatTunnel{Name: "bond", EntryNodeID: 1, ExitNodeID: 2, Carrier: "tcp+tls"}
	for _, ports := range []map[string]int{{"tcp": 1, "tls": 65535}, {"tcp": 8443, "tls": 443}, nil} {
		w.PerLegPorts = ports
		if _, err := db.SaveWatTunnel(ctx, &w); err != nil {
			t.Fatal(err)
		}
		got, err := db.GetWatTunnel(ctx, w.ID)
		if err != nil || !reflect.DeepEqual(*got, w) {
			t.Fatalf("round trip %v: %v", ports, err)
		}
		if ports == nil {
			var empty bool
			if err := db.Pool.QueryRow(ctx, "SELECT per_leg_ports='{}'::jsonb FROM wattunnel_tunnels WHERE id=$1", w.ID).Scan(&empty); err != nil || !empty {
				t.Fatalf("nil ports must be stored as an empty object: %v", err)
			}
		}
		if ports["tls"] == 65535 {
			if _, err := db.NextFreeLocalPort(ctx, 65535); err == nil {
				t.Fatal("allocated a disabled tunnel's leg port")
			}
		}
	}
}

func TestWatTunnelMigration(t *testing.T) {
	ctx := t.Context()
	db := store.OpenTestDB(t)
	var migrated bool
	if err := db.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version=21)`).Scan(&migrated); err != nil || !migrated {
		t.Fatalf("migration 21 missing: %v", err)
	}
	if err := db.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version=22)`).Scan(&migrated); err != nil || !migrated {
		t.Fatalf("migration 22 missing: %v", err)
	}
	if err := db.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version=23)`).Scan(&migrated); err != nil || !migrated {
		t.Fatalf("migration 23 missing: %v", err)
	}
	var indexes int
	if err := db.Pool.QueryRow(ctx, `SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema()
		AND indexname IN ('idx_wattunnel_tunnels_entry','idx_wattunnel_tunnels_exit','idx_wattunnel_tunnels_purpose','idx_wattunnel_events_tunnel_ts')`).Scan(&indexes); err != nil || indexes != 4 {
		t.Fatalf("indexes=%d: %v", indexes, err)
	}
	var id int64
	if err := db.Pool.QueryRow(ctx, `INSERT INTO wattunnel_tunnels(name,entry_node_id,exit_node_id) VALUES('defaults',1,2) RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	w, err := db.GetWatTunnel(ctx, id)
	if err != nil || !w.Enabled || w.Purpose != wattunnel.PurposeEdgeTraffic || w.ExitMode != store.WTExitModeManaged || w.ExternalEndpoint != "" || w.ExternalWGPub != "" || w.IPv6Enabled || w.IPv6Subnet != "" || w.WGEntryIP6 != "" || w.WGExitIP6 != "" || w.Carrier != "auto" || w.WGMTU != 1360 || w.DesiredRev != 1 || w.DeployStatus != "pending" || w.HasPSK || w.DeployStages == nil || string(w.Advanced) != "{}" || string(w.HealthState) != "{}" || string(w.StatsSnapshot) != "{}" {
		t.Fatalf("incorrect tunnel defaults: %+v, %v", w, err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO nodes(name,created) VALUES('old',now());
		INSERT INTO groups(name,node_id,created,updated) SELECT 'old',id,now(),now() FROM nodes WHERE name='old'`); err != nil {
		t.Fatal(err)
	}
	nodes, err := db.Nodes()
	if err != nil || len(nodes) != 1 || nodes[0].WTEntry || nodes[0].WTExit || !reflect.DeepEqual(nodes[0].MgmtWT, store.NodeWTMgmtConfig{}) || !reflect.DeepEqual(nodes[0].MgmtWTState, store.NodeWTMgmtState{}) {
		t.Fatalf("incorrect legacy node defaults: %v", err)
	}
	groups, err := db.Groups()
	if err != nil || len(groups) != 1 || groups[0].WTTunnelID != 0 || groups[0].WTFailOpen {
		t.Fatalf("incorrect legacy group defaults: %v", err)
	}
}

func TestWatTunnelNodeAndGroup(t *testing.T) {
	db := store.OpenTestDB(t)
	n := &store.Node{Name: "entry", WTEntry: true, MgmtMode: " WatTunnel ",
		MgmtWT:      store.NodeWTMgmtConfig{Enabled: true, TunnelID: 8, Carrier: "tcp", Reverse: true, TransportPort: 443, LocalBindPort: 4411, MetricsPort: 4412, FallbackMode: "direct", PSK: "node-secret", Advanced: json.RawMessage(`{"lanes": 2}`)},
		MgmtWTState: store.NodeWTMgmtState{Status: "ok", Active: true, LastVerifiedAt: 123, LatencyMs: 1.2, Stages: []store.WTStageResult{{Stage: "test", Status: "ok", DurationMs: 3}}}}
	if err := db.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	g := &store.Group{Name: "routed", Layer: "L7", NodeID: n.ID, WTTunnelID: 8, WTFailOpen: true}
	if err := db.SaveGroup(g); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		got, err := db.Node(n.ID)
		if err != nil || got.WTEntry != n.WTEntry || got.WTExit != n.WTExit || got.MgmtMode != store.MgmtModeWatTunnel || !reflect.DeepEqual(got.MgmtWT, n.MgmtWT) || !reflect.DeepEqual(got.MgmtWTState, n.MgmtWTState) {
			t.Fatalf("node round trip %d: %v", i, err)
		}
		group, err := db.Group(g.ID)
		if err != nil || group.WTTunnelID != g.WTTunnelID || group.WTFailOpen != g.WTFailOpen {
			t.Fatalf("group round trip %d: %v", i, err)
		}
		if i == 0 {
			n.WTEntry, n.WTExit, n.MgmtWT.PSK, n.MgmtWTState.Status = false, true, "rotated", "pending"
			g.WTTunnelID, g.WTFailOpen = 9, false
			if err := db.SaveNode(n); err != nil {
				t.Fatal(err)
			}
			if err := db.SaveGroup(g); err != nil {
				t.Fatal(err)
			}
		}
	}
	n.MgmtWT.PSK = ""
	if err := db.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	if got, err := db.Node(n.ID); err != nil || got.MgmtWT.PSK != "rotated" {
		t.Fatalf("redacted update lost the node key: %v", err)
	}
	n.MgmtWT = store.NodeWTMgmtConfig{}
	if err := db.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	if got, err := db.Node(n.ID); err != nil || got.MgmtWT.PSK != "" {
		t.Fatalf("removed management configuration retained the key: %v", err)
	}
}

func TestWatTunnelCRUD(t *testing.T) {
	ctx := t.Context()
	db := store.OpenTestDB(t, func(c *store.Config) { c.ExecMode = "exec" })
	w := store.WatTunnel{Name: "edge", EntryNodeID: 1, ExitNodeID: 2, Enabled: true, PSK: "secret", WGEnabled: true, WGIface: "dnswt1", WGSubnet: "10.0.0.0/30", WGEntryIP: "10.0.0.2", WGExitIP: "10.0.0.1", WGEntryPub: "entry", WGExitPub: "exit", WGListenPort: 51820, RouteSlot: 1, RouteTable: 261, FWMark: 0x0d610000, Advanced: json.RawMessage(`{"lanes": 2}`)}
	id, err := db.SaveWatTunnel(ctx, &w)
	if err != nil || id == 0 || w.ID != id || !w.HasPSK || w.CreatedAt.IsZero() || w.WGMTU != 1360 || w.DesiredRev != 1 || w.DeployStatus != "pending" {
		t.Fatalf("save: %v", err)
	}
	got, err := db.GetWatTunnelByName(ctx, "edge")
	if err != nil || !reflect.DeepEqual(*got, w) {
		t.Fatalf("lookup mismatch: %v", err)
	}
	dup := w
	dup.ID = 0
	if _, err := db.SaveWatTunnel(ctx, &dup); err == nil {
		t.Fatal("duplicate name accepted")
	}
	w.Name, w.Enabled, w.DesiredRev, w.PSK = "renamed", false, 2, ""
	oldTime := w.UpdatedAt
	if saved, err := db.SaveWatTunnel(ctx, &w); err != nil || saved != id || !w.UpdatedAt.After(oldTime) || w.PSK != "secret" {
		t.Fatalf("update: %v", err)
	}
	stages := []store.WTStageResult{{Stage: "deploy", Status: "failed", Message: "retry", DurationMs: 5}}
	if err := db.UpdateWatTunnelRuntime(ctx, id, "failed", stages, "retry", 2, 1, []byte(`{"ok":false}`), []byte(`{"bytes":42}`)); err != nil {
		t.Fatal(err)
	}
	list, err := db.ListWatTunnels(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v", err)
	}
	v := list[0]
	if v.Name != w.Name || v.Enabled || v.DesiredRev != 2 || v.AppliedEntryRev != 2 || v.AppliedExitRev != 1 || v.DeployStatus != "failed" || v.LastError != "retry" || !reflect.DeepEqual(v.DeployStages, stages) || string(v.HealthState) != `{"ok": false}` || string(v.StatsSnapshot) != `{"bytes": 42}` {
		t.Fatal("runtime or configuration mismatch")
	}
	raw, err := json.Marshal(v)
	if err != nil || strings.Contains(string(raw), "secret") || !strings.Contains(string(raw), `"has_psk":true`) {
		t.Fatalf("PSK redaction: %v", err)
	}
	if err := db.DeleteWatTunnel(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetWatTunnel(ctx, id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted tunnel lookup: %v", err)
	}
	if err := db.UpdateWatTunnelRuntime(ctx, id, "ok", nil, "", 1, 1, nil, nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing runtime target: %v", err)
	}
}

func TestWatTunnelEvents(t *testing.T) {
	ctx := t.Context()
	db := store.OpenTestDB(t)
	at := time.Now().UTC().Truncate(time.Second)
	for _, ev := range []store.WatTunnelEvent{
		{TunnelID: 1, TS: at, Action: "start"},
		{TunnelID: 1, TS: at, Action: "end", Level: "warn", Message: "retry", Detail: json.RawMessage(`{"n":2}`)},
		{TunnelID: 2, Action: "other"},
	} {
		if err := db.AddWatTunnelEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	got, err := db.ListWatTunnelEvents(ctx, 1, 1)
	if err != nil || len(got) != 1 || got[0].Action != "end" || got[0].Level != "warn" || got[0].Message != "retry" || string(got[0].Detail) != `{"n": 2}` {
		t.Fatalf("latest event: %+v, %v", got, err)
	}
	got, err = db.ListWatTunnelEvents(ctx, 0, 0)
	if err != nil || len(got) != 3 || got[2].Level != "info" || string(got[2].Detail) != "{}" {
		t.Fatalf("all events: %+v, %v", got, err)
	}
}

func TestWatTunnelAllocation(t *testing.T) {
	ctx := t.Context()
	db := store.OpenTestDB(t)
	if _, err := db.Pool.Exec(ctx, `INSERT INTO wattunnel_tunnels(name,entry_node_id,exit_node_id,route_slot)
		SELECT 'edge-'||i,1,2,i FROM generate_series(1,15) i WHERE i<>3`); err != nil {
		t.Fatal(err)
	}
	for entry, want := range map[int64]int{1: 3, 2: 1} {
		if got, err := db.NextFreeRouteSlot(ctx, entry); err != nil || got != want {
			t.Fatalf("entry %d got slot %d, want %d: %v", entry, got, want, err)
		}
	}
	w := store.WatTunnel{Name: "last", EntryNodeID: 1, ExitNodeID: 2, RouteSlot: 3, LocalBindPort: 65534, MetricsPort: 65535}
	if _, err := db.SaveWatTunnel(ctx, &w); err != nil {
		t.Fatal(err)
	}
	if _, err := db.NextFreeRouteSlot(ctx, 1); err == nil {
		t.Fatal("allocated slot past capacity")
	}
	for _, base := range []int{0, 65534, 65536} {
		if _, err := db.NextFreeLocalPort(ctx, base); err == nil {
			t.Errorf("allocated invalid or reserved port from %d", base)
		}
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	base := l.Addr().(*net.TCPAddr).Port
	if base < 65532 {
		if err := db.SaveNode(&store.Node{Name: "reserved", MgmtWT: store.NodeWTMgmtConfig{LocalBindPort: base + 1}}); err != nil {
			t.Fatal(err)
		}
		if port, err := db.NextFreeLocalPort(ctx, base); err != nil || port <= base+1 {
			t.Fatalf("listener or saved node port collision: %d, %v", port, err)
		}
	}
}

// Exercise the public archive path, including staging and sequence reseeding.
func TestWatTunnelBackupRestore(t *testing.T) {
	ctx := t.Context()
	cfg, _ := store.TestDBConfig(t)
	p, err := panel.OpenWithConfig(t.TempDir(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	t.Setenv("DNS_UI_DATABASE_URL", cfg.URL)
	if _, err := pki.LoadOrCreateCA(filepath.Join(p.Dir, "pki")); err != nil {
		t.Fatal(err)
	}
	db := p.DB
	if err := db.SetAdmin("admin", "test-password"); err != nil {
		t.Fatal(err)
	}
	n := store.Node{Name: "entry"}
	if err := db.SaveNode(&n); err != nil {
		t.Fatal(err)
	}
	g := store.Group{Name: "edge", NodeID: n.ID}
	if err := db.SaveGroup(&g); err != nil {
		t.Fatal(err)
	}
	var legacy, archive bytes.Buffer
	// Empty WatTunnel fields and tables are omitted, as in pre-21 archives.
	if err := p.WriteBackup(&legacy, ""); err != nil {
		t.Fatal(err)
	}
	w := store.WatTunnel{Name: "edge", EntryNodeID: n.ID, ExitNodeID: n.ID + 1, PSK: "tunnel-key", DeployStages: []store.WTStageResult{{Stage: "verify", Status: "ok"}}}
	w.Carrier = "tcp+tls"
	w.PerLegPorts = map[string]int{"tcp": 443, "tls": 8443}
	id, err := db.SaveWatTunnel(ctx, &w)
	if err != nil {
		t.Fatal(err)
	}
	n.WTEntry, n.WTExit, n.MgmtMode = true, true, store.MgmtModeWatTunnel
	n.MgmtWT = store.NodeWTMgmtConfig{TunnelID: id, PSK: "node-key", Enabled: true}
	n.MgmtWTState = store.NodeWTMgmtState{Active: true, Status: "ok"}
	if err := db.SaveNode(&n); err != nil {
		t.Fatal(err)
	}
	g.WTTunnelID, g.WTFailOpen = id, true
	if err := db.SaveGroup(&g); err != nil {
		t.Fatal(err)
	}
	if err := db.AddWatTunnelEvent(ctx, store.WatTunnelEvent{TunnelID: id, Action: "deploy"}); err != nil {
		t.Fatal(err)
	}
	const password = "test-backup-password"
	if err := p.WriteBackup(&archive, password); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteWatTunnel(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := p.Restore(&archive, password); err != nil {
		t.Fatal(err)
	}
	// Startup can activate an archive before running the new migration.
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE wattunnel_events RENAME TO hidden_wt_events`); err != nil {
		t.Fatal(err)
	}
	if err := panel.ApplyStagedRestore(p.Dir); err == nil || !strings.Contains(err.Error(), "migration 21") {
		t.Fatalf("expected migration 21 safeguard: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE hidden_wt_events RENAME TO wattunnel_events`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE wattunnel_tunnels RENAME COLUMN per_leg_ports TO hidden_ports`); err != nil {
		t.Fatal(err)
	}
	if err := panel.ApplyStagedRestore(p.Dir); err == nil || !strings.Contains(err.Error(), "migration 22") {
		t.Fatalf("expected migration 22 safeguard: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE wattunnel_tunnels RENAME COLUMN hidden_ports TO per_leg_ports`); err != nil {
		t.Fatal(err)
	}
	if err := panel.ApplyStagedRestore(p.Dir); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetWatTunnel(ctx, id)
	if err != nil || !reflect.DeepEqual(*got, w) {
		t.Fatalf("restored tunnel or provisioning key mismatch: %v", err)
	}
	node, err := db.Node(n.ID)
	if err != nil || !node.WTEntry || !node.WTExit || node.MgmtMode != store.MgmtModeWatTunnel || !reflect.DeepEqual(node.MgmtWT, n.MgmtWT) || !reflect.DeepEqual(node.MgmtWTState, n.MgmtWTState) {
		t.Fatalf("restored node mismatch: %v", err)
	}
	group, err := db.Group(g.ID)
	if err != nil || group.WTTunnelID != id || !group.WTFailOpen {
		t.Fatalf("restored group mismatch: %v", err)
	}
	w.ID, w.Name = 0, "next"
	if _, err := db.SaveWatTunnel(ctx, &w); !errors.Is(err, store.ErrWTConflict) {
		t.Fatalf("restored ports not reserved: %v", err)
	}
	w.PerLegPorts = map[string]int{"tcp": 444, "tls": 8444}
	if next, err := db.SaveWatTunnel(ctx, &w); err != nil || next <= id {
		t.Fatalf("tunnel sequence: %d, %v", next, err)
	}
	if err := db.AddWatTunnelEvent(ctx, store.WatTunnelEvent{TunnelID: id, Action: "verify"}); err != nil {
		t.Fatal(err)
	}
	events, err := db.ListWatTunnelEvents(ctx, id, 10)
	if err != nil || len(events) != 2 || events[1].Action != "deploy" || events[0].ID <= events[1].ID {
		t.Fatalf("event sequence: %+v, %v", events, err)
	}
	if err := p.Restore(&legacy, ""); err != nil {
		t.Fatal(err)
	}
	if err := panel.ApplyStagedRestore(p.Dir); err != nil {
		t.Fatal(err)
	}
	var clean bool
	if err := db.Pool.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM wattunnel_tunnels) AND NOT EXISTS(SELECT 1 FROM wattunnel_events)
		AND EXISTS(SELECT 1 FROM nodes WHERE NOT wt_entry AND NOT wt_exit AND mgmt_wt='{}' AND mgmt_wt_state='{}')
		AND EXISTS(SELECT 1 FROM groups WHERE wt_tunnel_id=0 AND NOT wt_fail_open)`).Scan(&clean); err != nil || !clean {
		t.Fatalf("legacy snapshot retained WatTunnel data: %v", err)
	}
}

func TestWatTunnelDisabledPortReservations(t *testing.T) {
	db := store.OpenTestDB(t)
	ctx := t.Context()
	row := store.WatTunnel{Name: "reserved", Carrier: "tcp+tls", EntryNodeID: 1, ExitNodeID: 2, TransportPort: 4560, PerLegPorts: map[string]int{"tcp": 4561}}
	if _, err := db.SaveWatTunnel(ctx, &row); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, carrier string
		ports         map[string]int
		metrics       int
	}{
		{"duplicate", "tcp+tls", map[string]int{"tcp": 4570, "tls": 4570}, 0},
		{"own scalar", "tcp+tls", map[string]int{"tcp": 4570}, 4570},
		{"wrong leg", "tcp+tls", map[string]int{"udp": 4571}, 0},
		{"portless", "fortress", map[string]int{"icmp": 4572}, 0},
		{"non-bond", "udp", map[string]int{"udp": 4573}, 0},
		{"other scalar", "tcp+tls", map[string]int{"tcp": 4560}, 0},
		{"other leg", "tcp+tls", map[string]int{"tcp": 4561}, 0},
		{"scalar over leg", "udp", nil, 4561},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := store.WatTunnel{Name: tc.name, Carrier: tc.carrier, EntryNodeID: 1, ExitNodeID: 2, MetricsPort: tc.metrics, PerLegPorts: tc.ports}
			if _, err := db.SaveWatTunnel(ctx, &w); err == nil {
				t.Errorf("saved invalid disabled row %s", tc.name)
			}
		})
	}
}

func TestWatTunnelNodeLegFallbackReservation(t *testing.T) {
	db := store.OpenTestDB(t)
	var c store.NodeWTMgmtConfig
	if err := json.Unmarshal([]byte(`{"carrier":"tcp+tls","per_leg_ports":{"tls":65535}}`), &c); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveNode(&store.Node{Name: "fallback", MgmtWT: c}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.NextFreeLocalPort(t.Context(), 65535); err == nil {
		t.Error("allocated fallback management leg port")
	}
}

func TestWatTunnelExternalExitValidation(t *testing.T) {
	_, pub, err := wattunnel.GenerateWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, otherPub, err := wattunnel.GenerateWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	valid := store.WatTunnel{
		Name:             "ext-edge",
		Purpose:          wattunnel.PurposeEdgeTraffic,
		EntryNodeID:      1,
		ExitNodeID:       0,
		ExitMode:         store.WTExitModeExternal,
		ExternalEndpoint: "exit.example.com:443",
		ExternalWGPub:    pub,
		WGEnabled:        true,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid external tunnel rejected: %v", err)
	}

	// IPv6 literal endpoint and WGExitPub fallback are valid.
	ipv6Ep := valid
	ipv6Ep.ExternalEndpoint = "[2001:db8::1]:8443"
	if err := ipv6Ep.Validate(); err != nil {
		t.Fatalf("valid IPv6 literal endpoint rejected: %v", err)
	}
	wgPubFallback := valid
	wgPubFallback.ExternalWGPub = ""
	wgPubFallback.WGExitPub = pub
	if err := wgPubFallback.Validate(); err != nil {
		t.Fatalf("WGExitPub fallback rejected: %v", err)
	}
	draft := valid
	draft.WGEnabled = false
	draft.ExternalWGPub = ""
	if err := draft.Validate(); err != nil {
		t.Fatalf("draft external tunnel without WG rejected: %v", err)
	}

	for name, mutate := range map[string]func(*store.WatTunnel){
		"bad_exit_mode":     func(w *store.WatTunnel) { w.ExitMode = "hybrid" },
		"nonzero_exit_node": func(w *store.WatTunnel) { w.ExitNodeID = 2 },
		"missing_entry":     func(w *store.WatTunnel) { w.EntryNodeID = 0 },
		"mgmt_external":     func(w *store.WatTunnel) { w.Purpose = wattunnel.PurposeMgmt },
		"empty_endpoint":    func(w *store.WatTunnel) { w.ExternalEndpoint = "" },
		"no_port_endpoint":  func(w *store.WatTunnel) { w.ExternalEndpoint = "exit.example.com" },
		"zero_port":         func(w *store.WatTunnel) { w.ExternalEndpoint = "exit.example.com:0" },
		"high_port":         func(w *store.WatTunnel) { w.ExternalEndpoint = "exit.example.com:70000" },
		"space_in_endpoint": func(w *store.WatTunnel) { w.ExternalEndpoint = "exit.example.com:443 extra" },
		"ctrl_in_endpoint":  func(w *store.WatTunnel) { w.ExternalEndpoint = "exit.example.com\n:443" },
		"hash_in_endpoint":  func(w *store.WatTunnel) { w.ExternalEndpoint = "exit#comment:443" },
		"empty_host":        func(w *store.WatTunnel) { w.ExternalEndpoint = ":443" },
		"missing_wg_pub":    func(w *store.WatTunnel) { w.ExternalWGPub = ""; w.WGExitPub = "" },
		"bad_wg_pub":        func(w *store.WatTunnel) { w.ExternalWGPub = "not-a-valid-wg-key" },
		"mismatch_wg_pub":   func(w *store.WatTunnel) { w.WGExitPub = otherPub },
	} {
		t.Run(name, func(t *testing.T) {
			w := valid
			mutate(&w)
			if w.Validate() == nil {
				t.Errorf("accepted invalid external tunnel case %s", name)
			}
		})
	}
}

func TestWatTunnelIPv6ValidationAndDerivation(t *testing.T) {
	cidr, entry, exit, err := store.AllocateTunnelSubnetIPv6(1)
	if err != nil || cidr != "fd14:214:1::/126" || entry != "fd14:214:1::2" || exit != "fd14:214:1::1" {
		t.Fatalf("id=1 allocation: %q %q %q %v", cidr, entry, exit, err)
	}
	cidr, entry, exit, err = store.AllocateTunnelSubnetIPv6(42)
	if err != nil || cidr != "fd14:214:2a::/126" || entry != "fd14:214:2a::2" || exit != "fd14:214:2a::1" {
		t.Fatalf("id=42 allocation: %q %q %q %v", cidr, entry, exit, err)
	}
	for _, badID := range []int64{0, -1, 65536} {
		if _, _, _, err := store.AllocateTunnelSubnetIPv6(badID); err == nil {
			t.Errorf("accepted bad tunnel ID %d", badID)
		}
	}

	// Explicit ULA subnet auto-fills entry/exit when omitted (/112../126 allowed).
	for _, validCIDR := range []string{
		"fd00:1234:5678::/112",
		"fd00:1234:5678::/120",
		"fd00:1234:5678::/126",
	} {
		c, en, ex, err := store.ValidateTunnelSubnetIPv6(validCIDR, "", "")
		if err != nil || c != validCIDR || en != "fd00:1234:5678::2" || ex != "fd00:1234:5678::1" {
			t.Fatalf("explicit ULA validation (%s): %q %q %q %v", validCIDR, c, en, ex, err)
		}
	}

	for name, tc := range map[string][3]string{
		"global_unicast": {"2001:db8:1::/126", "", ""},
		"link_local":     {"fe80::/126", "", ""},
		"ipv4_cidr":      {"10.214.0.4/30", "", ""},
		"unmasked":       {"fd14:214:1::1/126", "", ""},
		"too_wide_7":     {"fc00::/7", "", ""},
		"too_wide_48":    {"fd14:214:1::/48", "", ""},
		"too_wide_64":    {"fd14:214:1::/64", "", ""},
		"too_wide_111":   {"fd14:214:1::/111", "", ""},
		"too_narrow_127": {"fd14:214:1::/127", "", ""},
		"too_narrow_128": {"fd14:214:1::/128", "", ""},
		"zone_endpoint":  {"fd14:214:1::/126", "fd14:214:1::2%eth0", "fd14:214:1::1"},
		"same_endpoints": {"fd14:214:1::/126", "fd14:214:1::1", "fd14:214:1::1"},
		"out_of_subnet":  {"fd14:214:1::/126", "fd14:214:2::2", "fd14:214:1::1"},
		"network_addr":   {"fd14:214:1::/126", "fd14:214:1::", "fd14:214:1::1"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, _, err := store.ValidateTunnelSubnetIPv6(tc[0], tc[1], tc[2]); err == nil {
				t.Errorf("accepted invalid IPv6 subnet case %s: %v", name, tc)
			}
		})
	}
}

func TestWatTunnelExternalExitAndIPv6CRUD(t *testing.T) {
	ctx := t.Context()
	db := store.OpenTestDB(t, func(c *store.Config) { c.ExecMode = "exec" })
	_, pub, err := wattunnel.GenerateWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	w := store.WatTunnel{
		Name:             "ext-v6",
		EntryNodeID:      1,
		ExitNodeID:       0,
		ExitMode:         store.WTExitModeExternal,
		ExternalEndpoint: "203.0.113.50:443",
		ExternalWGPub:    pub,
		Carrier:          "tls",
		Enabled:          true,
		PSK:              "ext-secret-psk",
		WGEnabled:        true,
		WGIface:          "dnswt1",
		WGSubnet:         "10.214.0.4/30",
		WGEntryIP:        "10.214.0.6",
		WGExitIP:         "10.214.0.5",
		WGListenPort:     51820,
		IPv6Enabled:      true,
	}
	id, err := db.SaveWatTunnel(ctx, &w)
	if err != nil || id == 0 {
		t.Fatalf("save external IPv6 tunnel: %v", err)
	}
	wantCIDR, wantEntry6, wantExit6, err := store.AllocateTunnelSubnetIPv6(id)
	if err != nil {
		t.Fatal(err)
	}
	if w.IPv6Subnet != wantCIDR || w.WGEntryIP6 != wantEntry6 || w.WGExitIP6 != wantExit6 {
		t.Fatalf("auto-derived IPv6 mismatch: got %q %q %q, want %q %q %q", w.IPv6Subnet, w.WGEntryIP6, w.WGExitIP6, wantCIDR, wantEntry6, wantExit6)
	}
	if w.WGExitPub != pub {
		t.Fatalf("expected WGExitPub synced to ExternalWGPub, got %q", w.WGExitPub)
	}

	got, err := db.GetWatTunnel(ctx, id)
	if err != nil || !reflect.DeepEqual(*got, w) {
		t.Fatalf("round-trip mismatch: got %+v, want %+v, err=%v", got, w, err)
	}

	// Explicit ULA subnet update.
	w.IPv6Subnet = "fd14:214:cafe::/126"
	w.WGEntryIP6 = ""
	w.WGExitIP6 = ""
	if _, err := db.SaveWatTunnel(ctx, &w); err != nil {
		t.Fatalf("update explicit ULA subnet: %v", err)
	}
	got, err = db.GetWatTunnel(ctx, id)
	if err != nil || got.IPv6Subnet != "fd14:214:cafe::/126" || got.WGEntryIP6 != "fd14:214:cafe::2" || got.WGExitIP6 != "fd14:214:cafe::1" {
		t.Fatalf("explicit ULA round-trip mismatch: %+v, err=%v", got, err)
	}
}

func TestWatTunnelExternalBackupRestoreAndPreV2Compat(t *testing.T) {
	ctx := t.Context()
	cfg, _ := store.TestDBConfig(t)
	p, err := panel.OpenWithConfig(t.TempDir(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	t.Setenv("DNS_UI_DATABASE_URL", cfg.URL)
	if _, err := pki.LoadOrCreateCA(filepath.Join(p.Dir, "pki")); err != nil {
		t.Fatal(err)
	}
	db := p.DB
	if err := db.SetAdmin("admin", "test-password"); err != nil {
		t.Fatal(err)
	}
	n := store.Node{Name: "entry"}
	if err := db.SaveNode(&n); err != nil {
		t.Fatal(err)
	}
	_, pub, err := wattunnel.GenerateWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	const secretPSK = "super-secret-external-psk-123456"
	ext := store.WatTunnel{
		Name:             "ext-backup",
		EntryNodeID:      n.ID,
		ExitNodeID:       0,
		ExitMode:         store.WTExitModeExternal,
		ExternalEndpoint: "ext.example.net:8443",
		ExternalWGPub:    pub,
		Carrier:          "tls",
		Enabled:          true,
		PSK:              secretPSK,
		WGEnabled:        true,
		IPv6Enabled:      true,
	}
	id, err := db.SaveWatTunnel(ctx, &ext)
	if err != nil {
		t.Fatal(err)
	}

	// Plaintext backup must strip WatTunnel PSK.
	var plainArchive bytes.Buffer
	if err := p.WriteBackup(&plainArchive, ""); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(plainArchive.Bytes(), []byte(secretPSK)) {
		t.Fatal("plaintext backup leaked WatTunnel PSK")
	}

	// Encrypted backup must preserve external fields, IPv6 fields, and PSK.
	const password = "v2-backup-password"
	var encArchive bytes.Buffer
	if err := p.WriteBackup(&encArchive, password); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteWatTunnel(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := p.Restore(&encArchive, password); err != nil {
		t.Fatal(err)
	}
	// Safeguard: missing migration 23 column must fail clearly when restoring v2 data.
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE wattunnel_tunnels RENAME COLUMN exit_mode TO hidden_exit_mode`); err != nil {
		t.Fatal(err)
	}
	if err := panel.ApplyStagedRestore(p.Dir); err == nil || !strings.Contains(err.Error(), "migration 23") {
		t.Fatalf("expected migration 23 safeguard: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE wattunnel_tunnels RENAME COLUMN hidden_exit_mode TO exit_mode`); err != nil {
		t.Fatal(err)
	}
	if err := panel.ApplyStagedRestore(p.Dir); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetWatTunnel(ctx, id)
	if err != nil || !reflect.DeepEqual(*got, ext) {
		t.Fatalf("restored external tunnel mismatch: got %+v, want %+v, err=%v", got, ext, err)
	}

	// Restoring plaintext backup succeeds and clears PSK while keeping external/IPv6 fields.
	if err := p.Restore(&plainArchive, ""); err != nil {
		t.Fatal(err)
	}
	if err := panel.ApplyStagedRestore(p.Dir); err != nil {
		t.Fatal(err)
	}
	gotPlain, err := db.GetWatTunnel(ctx, id)
	if err != nil || gotPlain.PSK != "" || gotPlain.HasPSK || gotPlain.ExitMode != store.WTExitModeExternal || gotPlain.ExternalEndpoint != ext.ExternalEndpoint || gotPlain.ExternalWGPub != pub || !gotPlain.IPv6Enabled || gotPlain.IPv6Subnet != ext.IPv6Subnet {
		t.Fatalf("restored plaintext tunnel mismatch: %+v, err=%v", gotPlain, err)
	}
}
