package panel

import (
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func setupLiveRemoteNode(desired engine.Config, pushedVer, pushedClients int64) (*nodeManager, *store.Node, *remoteNode) {
	m := newNodeManager(&Panel{})
	n := &store.Node{ID: 42, Name: "edge-1", Enabled: true, Joined: true}
	r := newRemoteNode(n.ID)
	r.cfg = desired
	r.pushed = pushedVer
	r.pushedClients = pushedClients
	r.reachable = true
	r.apiResponsive = true
	r.authOK = true
	now := time.Now()
	r.lastSeen = now
	r.lastPollOK = now
	r.lastSyncOK = now
	m.remote[n.ID] = r
	return m, n, r
}

func observeAndMarkSeen(r *remoteNode, h node.Hello) {
	r.observeHello(h)
	r.seenOnce = true
}

func TestRemoteNodeConfigStatusDesiredAppliedDurable(t *testing.T) {
	desired := engine.Config{Version: 12, ClientRevision: 3}

	t.Run("converged new peer is synced and eligible", func(t *testing.T) {
		m, n, r := setupLiveRemoteNode(desired, 12, 3)
		observeAndMarkSeen(r, node.Hello{
			Version:        "0.9.0",
			Started:        100,
			Config:         12,
			ClientRevision: 3,
			ClientDeltas:   true,
			ConfigStatus: &node.ConfigStatus{
				Desired: node.ConfigRevision{Version: 12, ClientRevision: 3},
				Applied: node.ConfigRevision{Version: 12, ClientRevision: 3},
				Durable: node.ConfigRevision{Version: 12, ClientRevision: 3},
			},
		})
		l := m.live(n)
		if !l.Synced || !l.TrafficEligible || l.HealthState != "online" || l.ConfigDegraded || l.ConfigSaveErr != "" {
			t.Fatalf("expected healthy converged node, got %+v", l)
		}
		want := node.ConfigRevision{Version: 12, ClientRevision: 3}
		if l.DesiredConfig == nil || *l.DesiredConfig != want ||
			l.AppliedConfig == nil || *l.AppliedConfig != want ||
			l.DurableConfig == nil || *l.DurableConfig != want {
			t.Fatalf("unexpected revision triplet: desired=%+v applied=%+v durable=%+v", l.DesiredConfig, l.AppliedConfig, l.DurableConfig)
		}
		if r.needsSync() {
			t.Fatal("converged node should not need sync")
		}
	})

	t.Run("save failure surfaces in live status and triggers resync", func(t *testing.T) {
		m, n, r := setupLiveRemoteNode(desired, 12, 3)
		observeAndMarkSeen(r, node.Hello{
			Version:        "0.9.0",
			Started:        100,
			Config:         12,
			ClientRevision: 3,
			ClientDeltas:   true,
			Errors:         "save config: disk full",
			ConfigStatus: &node.ConfigStatus{
				Desired: node.ConfigRevision{Version: 12, ClientRevision: 3},
				Applied: node.ConfigRevision{Version: 12, ClientRevision: 3},
				Durable: node.ConfigRevision{Version: 11, ClientRevision: 0},
				SaveErr: "save config: disk full",
			},
		})
		l := m.live(n)
		if l.Synced || l.TrafficEligible || l.HealthState != "config_error" {
			t.Fatalf("expected config_error/unsynced on save failure, got %+v", l)
		}
		if l.ConfigSaveErr != "save config: disk full" || l.Error != "save config: disk full" {
			t.Fatalf("save error not surfaced: %+v", l)
		}
		if l.AppliedConfig == nil || l.AppliedConfig.Version != 12 || l.DurableConfig == nil || l.DurableConfig.Version != 11 {
			t.Fatalf("expected applied=12 durable=11, got applied=%+v durable=%+v", l.AppliedConfig, l.DurableConfig)
		}
		if !r.needsSync() {
			t.Fatal("node with stale durable revision must need sync")
		}
	})

	t.Run("durable behind without error string is degraded and unsynced", func(t *testing.T) {
		m, n, r := setupLiveRemoteNode(desired, 12, 3)
		observeAndMarkSeen(r, node.Hello{
			Version:        "0.9.0",
			Started:        100,
			Config:         12,
			ClientRevision: 3,
			ClientDeltas:   true,
			ConfigStatus: &node.ConfigStatus{
				Desired: node.ConfigRevision{Version: 12, ClientRevision: 3},
				Applied: node.ConfigRevision{Version: 12, ClientRevision: 3},
				Durable: node.ConfigRevision{Version: 12, ClientRevision: 2},
			},
		})
		l := m.live(n)
		if l.Synced || l.HealthState != "degraded" {
			t.Fatalf("expected unsynced degraded when durable lags applied, got %+v", l)
		}
		if !r.needsSync() {
			t.Fatal("durable lag must trigger resync")
		}
	})

	t.Run("degraded node is not synced and not eligible", func(t *testing.T) {
		m, n, r := setupLiveRemoteNode(desired, 12, 3)
		observeAndMarkSeen(r, node.Hello{
			Version:        "0.9.0",
			Started:        100,
			Config:         11,
			ClientRevision: 0,
			ClientDeltas:   true,
			ConfigStatus: &node.ConfigStatus{
				Desired:  node.ConfigRevision{Version: 12, ClientRevision: 3},
				Applied:  node.ConfigRevision{Version: 11, ClientRevision: 0},
				Durable:  node.ConfigRevision{Version: 11, ClientRevision: 0},
				Degraded: true,
			},
		})
		l := m.live(n)
		if l.Synced || l.TrafficEligible || !l.ConfigDegraded || l.HealthState != "config_error" {
			t.Fatalf("expected degraded config_error, got %+v", l)
		}
		if !r.needsSync() {
			t.Fatal("degraded node must need sync")
		}
	})

	t.Run("restart booting older durable config triggers resync", func(t *testing.T) {
		m, n, r := setupLiveRemoteNode(desired, 12, 3)
		observeAndMarkSeen(r, node.Hello{
			Version:        "0.9.0",
			Started:        100,
			Config:         12,
			ClientRevision: 3,
			ClientDeltas:   true,
			ConfigStatus: &node.ConfigStatus{
				Desired: node.ConfigRevision{Version: 12, ClientRevision: 3},
				Applied: node.ConfigRevision{Version: 12, ClientRevision: 3},
				Durable: node.ConfigRevision{Version: 12, ClientRevision: 3},
			},
		})
		if !m.live(n).Synced {
			t.Fatal("expected initially synced")
		}
		// Node restarts (Started changes) and boots durable v11.
		observeAndMarkSeen(r, node.Hello{
			Version:        "0.9.0",
			Started:        200,
			Config:         11,
			ClientRevision: 0,
			ClientDeltas:   true,
			ConfigStatus: &node.ConfigStatus{
				Desired: node.ConfigRevision{Version: 11},
				Applied: node.ConfigRevision{Version: 11},
				Durable: node.ConfigRevision{Version: 11},
			},
		})
		l := m.live(n)
		if l.Synced || l.TrafficEligible || !r.needsSync() {
			t.Fatalf("expected unsynced and needsSync after restart to v11, got %+v", l)
		}
	})
}

func TestRemoteNodeOlderPeerCompatibility(t *testing.T) {
	desired := engine.Config{Version: 10, ClientRevision: 4}

	t.Run("older peer with client deltas omits durable and stays synced", func(t *testing.T) {
		m, n, r := setupLiveRemoteNode(desired, 10, 4)
		observeAndMarkSeen(r, node.Hello{
			Version:        "0.8.5",
			Started:        100,
			Config:         10,
			ClientRevision: 4,
			ClientDeltas:   true,
		})
		l := m.live(n)
		if !l.Synced || !l.TrafficEligible || l.HealthState != "online" {
			t.Fatalf("older peer with client deltas should be online/synced, got %+v", l)
		}
		if l.DurableConfig != nil {
			t.Fatalf("older peer must not fabricate durable config: %+v", l.DurableConfig)
		}
		if l.DesiredConfig == nil || *l.DesiredConfig != (node.ConfigRevision{Version: 10, ClientRevision: 4}) ||
			l.AppliedConfig == nil || *l.AppliedConfig != (node.ConfigRevision{Version: 10, ClientRevision: 4}) {
			t.Fatalf("unexpected desired/applied for older peer: desired=%+v applied=%+v", l.DesiredConfig, l.AppliedConfig)
		}
	})

	t.Run("legacy peer without client deltas omits durable and matches version only", func(t *testing.T) {
		m, n, r := setupLiveRemoteNode(desired, 10, 4)
		observeAndMarkSeen(r, node.Hello{
			Version: "0.7.0",
			Started: 100,
			Config:  10,
		})
		l := m.live(n)
		if !l.Synced || !l.TrafficEligible || l.HealthState != "online" {
			t.Fatalf("legacy peer should remain online/synced, got %+v", l)
		}
		if l.DurableConfig != nil {
			t.Fatalf("legacy peer must not fabricate durable config: %+v", l.DurableConfig)
		}
		if l.AppliedConfig == nil || l.AppliedConfig.Version != 10 {
			t.Fatalf("expected applied version 10, got %+v", l.AppliedConfig)
		}
	})

	t.Run("older peer with hello errors is config_error and ineligible", func(t *testing.T) {
		m, n, r := setupLiveRemoteNode(desired, 10, 4)
		observeAndMarkSeen(r, node.Hello{
			Version: "0.8.5",
			Started: 100,
			Config:  10,
			Errors:  "dns failed",
		})
		l := m.live(n)
		if l.Synced || l.TrafficEligible || l.HealthState != "config_error" {
			t.Fatalf("older peer with errors should be config_error, got %+v", l)
		}
	})
}
