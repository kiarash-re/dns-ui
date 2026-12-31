package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/store"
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

func TestRollingUpdate(t *testing.T) {
	for _, kind := range []string{"healthy", "retry", "rollback", "watchdog rollback", "late healthy", "unreachable", "wrong version", "config error", "push failed"} {
		t.Run(kind, func(t *testing.T) {
			ca, err := pki.LoadOrCreateCA(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			p := &Panel{CA: ca, ctx: t.Context(), Log: slog.Default()}
			p.nodes = newNodeManager(p)
			p.web = &webServer{p: p}
			alerts := make(chan string, 1)
			tg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var msg struct{ Text string }
				if r.URL.Path != "/bottest/sendMessage" || json.NewDecoder(r.Body).Decode(&msg) != nil {
					t.Error("bad telegram request")
				}
				alerts <- msg.Text
				writeJSON(w, map[string]bool{"ok": true})
			}))
			defer tg.Close()
			p.telegramAPIBase = tg.URL
			var mu sync.Mutex
			var events []string
			record := func(event string) { mu.Lock(); defer mu.Unlock(); events = append(events, event) }
			first := make(chan struct{}, 1)
			release := make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			var nodes []*store.Node
			for id := int64(1); id <= 3; id++ {
				n := &store.Node{ID: id, Name: fmt.Sprintf("edge-%d", id), Enabled: true, Joined: true}
				nodes = append(nodes, n)
				rn := newRemoteNode(id)
				rn.name = n.Name
				rn.cfg.Version, rn.pushed = 7, 7
				rn.hello = node.Hello{Version: "old", Started: 1, Config: 7}
				if kind == "retry" && id == 2 {
					rn.hello.RolledBack, rn.hello.RolledBackAt, rn.hello.LastRollbackReason = true, 1, "prior failure"
				}
				var oldProcess sync.Once
				rn.lastSeen = time.Now()
				rn.reachable, rn.apiResponsive, rn.authOK, rn.seenOnce = true, true, true, true
				mux := http.NewServeMux()
				mux.HandleFunc("POST /v1/update", func(w http.ResponseWriter, r *http.Request) {
					record(fmt.Sprintf("push%d", id))
					if id == 2 && kind == "push failed" {
						http.Error(w, "rejected", 500)
						return
					}
					writeJSON(w, map[string]bool{"ok": true})
				})
				mux.HandleFunc("GET /v1/hello", func(w http.ResponseWriter, r *http.Request) {
					if id == 1 {
						select {
						case first <- struct{}{}:
						default:
						}
						select {
						case <-release:
						case <-r.Context().Done():
							return
						}
					}
					h := node.Hello{Version: versionString(), Started: 2, Config: 7}
					if id == 2 {
						switch kind {
						case "retry":
							servedOld := false
							oldProcess.Do(func() { writeJSON(w, rn.hello); servedOld = true })
							if servedOld {
								return
							}
						case "rollback":
							writeJSON(w, map[string]any{"version": "old", "started": 3, "rolled_back": true, "last_rollback_reason": "TLS listener failed"})
							return
						case "watchdog rollback", "late healthy":
							// The first probe expires before systemd restarts the node.
							expired := false
							oldProcess.Do(func() {
								<-r.Context().Done()
								expired = true
							})
							if expired {
								return
							}
							if kind == "watchdog rollback" {
								writeJSON(w, node.Hello{Version: "old", Started: 3, RolledBack: true, RolledBackAt: time.Now().Unix(), LastRollbackReason: "startup health check timed out"})
								return
							}
						case "unreachable":
							http.Error(w, "offline", 503)
							return
						case "wrong version":
							h.Version = "old"
						case "config error":
							h.Errors = "config rejected"
						}
					}
					// The ordinary health loop has seen the restart and resent config.
					rn.mu.Lock()
					rn.observeHello(h)
					rn.pushed = 7
					rn.lastSeen = time.Now()
					rn.mu.Unlock()
					record(fmt.Sprintf("hello%d", id))
					writeJSON(w, h)
				})
				wtTestServer(t, p, n, mux)
				rn.client = node.NewClient(id, "127.0.0.1", n.APIPort, ca, nil)
				t.Cleanup(rn.client.Close)
				p.nodes.remote[id] = rn
			}
			nodes = append(nodes, &store.Node{ID: 4, Local: true}, &store.Node{ID: 5}, &store.Node{ID: 6, Enabled: true}, &store.Node{ID: 7, Enabled: true, Joined: true})
			nodes[6].Info.Docker = true
			roll := p.nodes.rolling()
			roll.nodes = func() ([]*store.Node, error) { return nodes, nil }
			roll.baseURL = func() string { return "https://panel/" }
			roll.audit = func(store.AuditEntry) {}
			roll.telegram = func() config.Telegram { return config.Telegram{Enabled: true, Token: "test", ChatID: "1"} }
			roll.grace, roll.interval, roll.reconcile = 500*time.Millisecond, 10*time.Millisecond, 250*time.Millisecond
			state, err := p.StartRollingUpdate(nil)
			if err != nil || !state.Active || len(state.Nodes) != 7 {
				t.Fatalf("start: %+v %v", state, err)
			}
			for _, n := range state.Nodes[3:] {
				if n.Status != "skipped" || n.Reason == "" {
					t.Fatalf("skip: %+v", n)
				}
			}
			select {
			case <-first:
			case <-time.After(3 * time.Second):
				t.Fatal("no first verification")
			}
			state = p.RollingUpdateStatus()
			if state.Nodes[0].Status != "verifying" || state.Nodes[1].Status != "queued" {
				t.Fatalf("premature update: %+v", state)
			}
			state.Nodes[1].Status = "corrupt"
			routes := p.web.rollingUpdateRoutes()
			if len(routes) != 2 {
				t.Fatal("missing rolling routes")
			}
			for _, rt := range routes {
				if rt.Path != "/nodes/rolling-update" || rt.Auth != "admin" || rt.AllowReseller {
					t.Fatalf("route: %+v", rt)
				}
				w := httptest.NewRecorder()
				rt.h(w, httptest.NewRequest(rt.Method, rt.Path, nil))
				if rt.Method == "POST" && w.Code != 409 {
					t.Fatalf("concurrent update returned %d", w.Code)
				}
				if rt.Method == "GET" && (w.Code != 200 || !strings.Contains(w.Body.String(), "queued") || strings.Contains(w.Body.String(), "corrupt")) {
					t.Fatal(w.Body.String())
				}
			}
			unblock()
			deadline := time.Now().Add(3 * time.Second)
			for state = p.RollingUpdateStatus(); state.Active && time.Now().Before(deadline); state = p.RollingUpdateStatus() {
				time.Sleep(time.Millisecond)
			}
			if state.Active || state.FinishedAt == 0 || state.TargetVersion != versionString() {
				t.Fatalf("did not finish: %+v", state)
			}
			mu.Lock()
			got := strings.Join(events, " ")
			mu.Unlock()
			if kind == "healthy" || kind == "retry" {
				if got != "push1 hello1 push2 hello2 push3 hello3" || state.Halted || state.Nodes[2].Status != "updated" {
					t.Fatalf("sequence: %s %+v", got, state)
				}
				return
			}
			failed := state.Nodes[1]
			if !state.Halted || failed.Reason == "" || !strings.Contains(state.HaltReason, failed.Reason) || state.Nodes[2].Status != "halted" || strings.Contains(got, "push3") {
				t.Fatalf("failed to halt: %s %+v", got, state)
			}
			if kind == "config error" && failed.Reason != "config rejected" {
				t.Errorf("lost config error: %s", failed.Reason)
			}
			if kind == "wrong version" && !strings.Contains(failed.Reason, "old") {
				t.Errorf("lost observed version: %s", failed.Reason)
			}
			if kind == "unreachable" && !strings.Contains(failed.Reason, "offline") {
				t.Errorf("lost connection error: %s", failed.Reason)
			}
			if kind == "late healthy" && !strings.Contains(got, "hello2") {
				t.Fatal("no fresh probe during rollback reconciliation")
			}
			if kind == "watchdog rollback" {
				if failed.Status != "rolled_back" || failed.Reason != "startup health check timed out" {
					t.Fatalf("watchdog rollback: %+v", failed)
				}
			} else if kind == "rollback" {
				if failed.Status != "rolled_back" || failed.Reason != "TLS listener failed" {
					t.Fatalf("rollback: %+v", failed)
				}
			} else if failed.Status != "failed" {
				t.Fatalf("failed: %+v", failed)
			}
			p.nodes.updMu.Lock()
			p.nodes.updLast = time.Time{}
			p.nodes.updMu.Unlock()
			if p.nodes.updateSlot(false) {
				t.Fatal("automatic updater bypassed halt")
			}
			select {
			case msg := <-alerts:
				if !strings.Contains(msg, state.HaltReason) {
					t.Fatal(msg)
				}
			case <-time.After(time.Second):
				t.Fatal("missing telegram alert")
			}
		})
	}
}

func TestRollingUpdateSelection(t *testing.T) {
	p := &Panel{ctx: t.Context()}
	p.nodes = newNodeManager(p)
	p.web = &webServer{p: p}
	p.nodes.rolling().nodes = func() ([]*store.Node, error) { return []*store.Node{{ID: 1, Local: true}, {ID: 2}, {ID: 3}}, nil }
	state, err := p.StartRollingUpdate([]int64{2})
	if err != nil || state.Active || len(state.Nodes) != 1 || state.Nodes[0].NodeID != 2 || state.Nodes[0].Status != "skipped" {
		t.Fatalf("selection: %+v %v", state, err)
	}
	for _, rt := range p.web.rollingUpdateRoutes() {
		if rt.Method != "POST" {
			continue
		}
		for _, body := range []string{`{"node_id":[2]}`, `{"node_ids":[0]}`, `{}{}`, `null`, `{"node_ids":[999]}`} {
			w := httptest.NewRecorder()
			rt.h(w, httptest.NewRequest("POST", rt.Path, strings.NewReader(body)))
			if w.Code != 400 {
				t.Errorf("%s returned %d", body, w.Code)
			}
		}
	}
}

func TestRollingUpdateEmptySelection(t *testing.T) {
	p := &Panel{ctx: t.Context()}
	p.nodes = newNodeManager(p)
	w := &webServer{p: p}
	// A valid all-node request reaches the busy check. Empty IDs must
	// fail validation before competing for the fleet slot.
	if !p.nodes.updateSlot(true) {
		t.Fatal("could not reserve update slot")
	}
	defer p.nodes.releaseUpdateSlot()
	if _, err := p.StartRollingUpdate([]int64{}); err == nil || err.Error() != "node_ids cannot be empty" {
		t.Errorf("empty selection reached update slot: %v", err)
	}
	for _, body := range []string{`{}`, `{"node_ids":[]}`} {
		rec := httptest.NewRecorder()
		w.startRollingUpdate(rec, httptest.NewRequest("POST", "/nodes/rolling-update", strings.NewReader(body)))
		if body == "{}" {
			if rec.Code != http.StatusConflict {
				t.Fatalf("omitted node_ids rejected: %d %s", rec.Code, rec.Body)
			}
			continue
		}
		var reply struct{ Error string }
		if rec.Code != http.StatusBadRequest || json.Unmarshal(rec.Body.Bytes(), &reply) != nil || reply.Error != "node_ids cannot be empty" {
			t.Fatalf("empty node_ids: %d %s", rec.Code, rec.Body)
		}
	}
}

func TestRollingUpdateSkipReasonCodes(t *testing.T) {
	p := &Panel{ctx: t.Context()}
	p.nodes = newNodeManager(p)
	p.nodes.rolling().nodes = func() ([]*store.Node, error) {
		nodes := []*store.Node{{ID: 1, Local: true}, {ID: 2}, {ID: 3, Enabled: true},
			{ID: 4, Enabled: true, Joined: true}, {ID: 5, Enabled: true, Joined: true}, {ID: 6, Enabled: true, Joined: true}}
		nodes[3].Info.Docker = true
		nodes[4].Info.Version = versionString()
		return nodes, nil
	}
	state, err := p.nodes.startRollingUpdate(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(state.Nodes)
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Status string
		Reason string
		Code   string `json:"reason_code"`
	}
	want := []string{"local_panel", "disabled", "unjoined", "docker_image", "already_current", "not_ready"}
	if err := json.Unmarshal(data, &rows); err != nil || len(rows) != len(want) {
		t.Fatalf("skip rows: %s %v", data, err)
	}
	for i, row := range rows {
		if row.Status != "skipped" || row.Reason == "" || row.Code != want[i] {
			t.Errorf("expected %s, got %+v", want[i], row)
		}
	}
}
