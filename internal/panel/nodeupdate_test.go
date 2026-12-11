package panel

import (
	"context"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/node"
)

func TestUpdateSlot(t *testing.T) {
	m := &nodeManager{}
	if !m.updateSlot(false) {
		t.Fatal("the first update must get the slot")
	}
	if m.updateSlot(false) || m.updateSlot(true) {
		t.Fatal("a second update must wait while one runs")
	}
	m.releaseUpdateSlot()
	if m.updateSlot(false) {
		t.Fatal("an automatic update must wait for the gap after the previous one")
	}
	if !m.updateSlot(true) {
		t.Fatal("a manual update does not wait for the gap")
	}
	m.updRunning, m.updLast = false, time.Now().Add(-updateGap-time.Second)
	if !m.updateSlot(false) {
		t.Fatal("after the gap an automatic update may run")
	}
}

func TestUpdatedNodeMustConfirmResentConfig(t *testing.T) {
	for _, change := range []struct {
		name  string
		hello node.Hello
	}{
		{"new binary", node.Hello{Version: "v0.8.0", Started: 1, Config: 7}},
		{"same binary restarted", node.Hello{Version: "v0.7.1", Started: 2, Config: 7}},
	} {
		t.Run(change.name, func(t *testing.T) {
			r := newRemoteNode(1)
			r.cfg.Version, r.pushed, r.seenOnce = 7, 7, true
			r.hello = node.Hello{Version: "v0.7.1", Started: 1, Config: 7}
			r.observeHello(change.hello)
			if r.synced() {
				t.Fatal("a refreshed process has not received a full configuration")
			}
			r.pushed = 7
			r.observeHello(change.hello)
			if !r.synced() {
				t.Fatal("the resent configuration was confirmed by the new process")
			}
		})
	}
}

func TestWaitForNodeUpdateRequiresReadiness(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := newNodeManager(&Panel{ctx: ctx})
	r := newRemoteNode(1)
	m.remote[r.id] = r
	r.cfg.Version, r.pushed = 7, 7
	r.lastSeen = time.Now()
	r.observeHello(node.Hello{Version: "v0.8.0", Config: 6})
	if err := m.waitForNodeUpdate(r, "v0.8.0"); err == nil {
		t.Fatal("an update must wait for the node to apply the config")
	}
	if r.pushed != 0 {
		t.Fatal("an unconfirmed config must be resent")
	}
	r.pushed = 7
	r.observeHello(node.Hello{Version: "v0.8.0", Config: 7, Errors: "apply failed"})
	if err := m.waitForNodeUpdate(r, "v0.8.0"); err == nil {
		t.Fatal("an update must wait for the config error to clear")
	}
	r.observeHello(node.Hello{Version: "v0.8.0", Config: 7})
	r.lastSeen = time.Now().Add(-nodeHealthyAge)
	if err := m.waitForNodeUpdate(r, "v0.8.0"); err == nil {
		t.Fatal("an update must wait for a recent poll")
	}
	r.lastSeen = time.Now()
	if err := m.waitForNodeUpdate(r, "v0.8.0"); err != nil {
		t.Fatalf("healthy node did not complete update: %v", err)
	}
}
