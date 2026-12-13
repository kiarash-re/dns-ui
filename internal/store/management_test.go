package store

import "testing"

func TestManagementSettings(t *testing.T) {
	n := Node{}
	defaults := NodeMgmtSettings{"auto", 5000, 15000, 30000, 3, 3, 30, 90}
	if n.EffectiveMgmtSettings() != defaults || n.ValidateMgmtSettings() != nil {
		t.Fatal("invalid defaults")
	}
	for _, invalid := range []NodeMgmtSettings{{Protocol: "http3"}, {ConnectTimeoutMS: 999}, {RequestTimeoutMS: 120001}, {ConfigSyncTimeoutMS: 4999}, {PollIntervalSec: -1}, {HealthIntervalSec: 61}, {KeepAliveSec: 4}, {IdleConnTimeoutSec: 601}} {
		n.MgmtSettings = invalid
		if n.ValidateMgmtSettings() == nil || n.EffectiveMgmtSettings() != defaults {
			t.Fatalf("unsafe settings %+v", invalid)
		}
	}
}

func TestManagementSettingsRoundTrip(t *testing.T) {
	db := OpenTestDB(t)
	n := &Node{Name: "test", Addr: "192.0.2.1", MgmtSettings: NodeMgmtSettings{Protocol: "http1", HealthIntervalSec: 5}}
	for _, p := range []string{"http1", "h2"} {
		n.MgmtSettings.Protocol = p
		if err := db.SaveNode(n); err != nil {
			t.Fatal(err)
		}
		got, err := db.Node(n.ID)
		if err != nil || got.MgmtSettings != n.MgmtSettings {
			t.Fatalf("round trip %+v %v", got, err)
		}
	}
}
