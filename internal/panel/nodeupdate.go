package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/version"
)

// Nodes follow the panel's version. With "Update nodes too" on, a node that answers with
// another version than the panel's is moved to the panel's version after a poll, however the
// panel itself was updated (from Settings, by install.sh, by hand). A node that was offline
// catches up when it is back. The panel's own binary serves nodes of its CPU type; other ones
// get the release from GitHub, checked against its sha256sums.txt.
const (
	updateSettle       = 30 * time.Second // the panel runs this long first, so a broken release stays put
	updateGap          = 20 * time.Second // between two node updates: one node at a time
	updateRetry        = time.Hour        // after a failed attempt, or one the node did not take
	updateReadyTimeout = time.Minute
)

// syncVersion starts an update of r when it runs another version than the panel. A node in
// Docker is left alone: its image is what gets updated (the node card says so).
func (m *nodeManager) syncVersion(r *remoteNode, ver, arch string, docker bool) {
	if ver == versionString() || docker {
		r.mu.Lock()
		if !r.updating && (docker || r.synced()) {
			r.updErr = ""
		}
		r.mu.Unlock()
		return
	}
	if ver == "" || time.Since(m.p.Started) < updateSettle || !config.LoadUpdate(m.p.DB).NodesToo {
		return
	}
	r.mu.Lock()
	wait := r.updating || time.Since(r.updTry) < updateRetry
	r.mu.Unlock()
	if wait || !m.updateSlot(false) {
		return
	}
	go m.updateNode(r, arch, ver)
}

// updateSlot reserves the one node update that may run. A manual update (now) does not wait
// for the gap after the previous one.
func (m *nodeManager) updateSlot(now bool) bool {
	m.updMu.Lock()
	defer m.updMu.Unlock()
	if roll, ok := rollingManagers.Load(m); !now && ok && roll.(*rollingUpdater).state.Halted {
		return false
	}
	if m.updRunning || (!now && time.Since(m.updLast) < updateGap) {
		return false
	}
	m.updRunning, m.updLast = true, time.Now()
	return true
}

func (m *nodeManager) releaseUpdateSlot() {
	m.updMu.Lock()
	m.updRunning, m.updLast = false, time.Now()
	m.updMu.Unlock()
}

func (m *nodeManager) updateNode(r *remoteNode, arch, from string) {
	defer m.releaseUpdateSlot()
	_ = m.updateNodeAndWait(r, arch, from, nil)
}

// updateNodeAndWait runs while the caller owns the fleet update slot. The node must report
// the new version and confirm current configuration before the update is recorded as successful.
func (m *nodeManager) updateNodeAndWait(r *remoteNode, arch, from string, verifying func()) error {
	roll := m.rolling()
	r.mu.Lock()
	r.updating, r.updTry, r.updErr = true, time.Now(), ""
	c, name := r.client, r.name
	if r.hello.Arch != "" {
		arch = r.hello.Arch
	}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.updating = false
		r.mu.Unlock()
	}()
	if arch == "" {
		arch = runtime.GOARCH
	}
	ctx, cancel := context.WithTimeout(m.p.ctx, 8*time.Minute)
	defer cancel()
	err := errors.New("node is not connected")
	if c != nil {
		var sum string
		if sum, err = binarySum(ctx, arch); err == nil {
			err = c.Update(ctx, roll.baseURL()+"dl/dns-ui-linux-"+arch, sum)
		}
	}
	want := versionString()
	if err == nil {
		if verifying != nil {
			verifying()
		}
		err = m.waitForNodeUpdate(r, want)
	}
	details := name + ", " + from + " to " + want
	if err != nil {
		r.mu.Lock()
		r.updErr = err.Error()
		r.mu.Unlock()
		m.p.Log.Warn("node update failed", "comp", "node:"+name, "err", err)
		roll.audit(store.AuditEntry{Kind: "node", Event: "Node update failed", Details: details + ": " + err.Error(), Result: "failed"})
		return err
	}
	m.p.Log.Info("node updated", "comp", "node:"+name, "version", want)
	roll.audit(store.AuditEntry{Kind: "node", Event: "Node updated", Details: details})
	return nil
}

func (m *nodeManager) waitForNodeUpdate(r *remoteNode, want string) error {
	roll := m.rolling()
	ctx, cancel := context.WithTimeout(m.p.ctx, roll.grace)
	defer cancel()
	t := time.NewTicker(roll.interval)
	defer t.Stop()
	var lastErr error
	reconciling := false
	r.mu.Lock()
	before, attempt := r.hello, r.updTry.Unix()
	r.mu.Unlock()
	for {
		if m.get(r.id) != r {
			return errors.New("node disconnected while updating")
		}
		r.mu.Lock()
		c, h := r.client, r.hello
		r.mu.Unlock()
		// The regular health loop owns config reconciliation. Probe independently
		// so a cached version cannot advance the fleet after a failed restart.
		var err error
		if c != nil {
			h, err = c.Hello(ctx)
		}
		r.mu.Lock()
		synced := r.synced() && r.hello.Version == h.Version && r.hello.Started == h.Started
		healthy := !r.lastSeen.IsZero() && time.Since(r.lastSeen) < nodeHealthyAge && !r.unhealthy
		msg := r.err
		same := r.client == c
		r.mu.Unlock()
		if !same || m.get(r.id) != r {
			return errors.New("node disconnected while updating")
		}
		switch {
		case err != nil:
			msg = err.Error()
		// During a retry the old process can still answer for a short time
		// after accepting the update. Only ignore its known historical failure.
		case h.RolledBack && before.RolledBack && h.Started == before.Started && h.RolledBackAt > 0 && h.RolledBackAt == before.RolledBackAt && h.RolledBackAt < attempt:
			msg = "waiting for node restart"
		case h.RolledBack:
			reason := h.LastRollbackReason
			if reason == "" {
				reason = "node rolled back to .prev"
			}
			return &nodeRollbackError{reason}
		case h.LastRollbackReason != "":
			return errors.New(h.LastRollbackReason)
		case h.Errors != "":
			msg = h.Errors
		case h.ConfigStatus != nil && (h.ConfigStatus.Degraded || h.ConfigStatus.ApplyErr != "" || h.ConfigStatus.SaveErr != ""):
			msg = fmt.Sprintf("degraded configuration: %s %s", h.ConfigStatus.ApplyErr, h.ConfigStatus.SaveErr)
		case !reconciling && (c == nil || ctx.Err() == nil) && healthy && synced && h.Version == want:
			return nil
		}
		if !reconciling && (lastErr == nil || ctx.Err() == nil) {
			if msg != "" {
				lastErr = errors.New(msg)
			} else {
				lastErr = fmt.Errorf("waiting for healthy, synced %s (version %q, healthy %t, synced %t): %w", want, h.Version, healthy, synced, context.DeadlineExceeded)
			}
		}
		select {
		case <-ctx.Done():
			if reconciling || m.p.ctx.Err() != nil || roll.reconcile <= 0 {
				return lastErr
			}
			// The node's watchdog starts after the first restart. Allow the
			// restored process to report rollback, without extending readiness.
			reconciling = true
			ctx, cancel = context.WithTimeout(m.p.ctx, roll.reconcile)
			defer cancel()
		case <-t.C:
		}
	}
}

type nodeRollbackError struct{ reason string }

func (e *nodeRollbackError) Error() string { return e.reason }

// dockerImage reports whether this panel runs in the Docker image.
func dockerImage() bool { return version.Docker() }

type RollingUpdateNode struct {
	NodeID     int64  `json:"node_id"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	Reason     string `json:"reason,omitempty"`
	ReasonCode string `json:"reason_code,omitempty"`
}

type RollingUpdateState struct {
	Active        bool                `json:"active"`
	Halted        bool                `json:"halted"`
	HaltReason    string              `json:"halt_reason"`
	TargetVersion string              `json:"target_version"`
	StartedAt     int64               `json:"started_at"`
	FinishedAt    int64               `json:"finished_at"`
	Nodes         []RollingUpdateNode `json:"nodes"`
}

type rollingUpdater struct {
	state                      RollingUpdateState // protected by nodeManager.updMu, like the update slot
	grace, interval, reconcile time.Duration
	nodes                      func() ([]*store.Node, error)
	baseURL                    func() string
	telegram                   func() config.Telegram
	audit                      func(store.AuditEntry)
}

// One status snapshot per running manager, released when the panel shuts down.
var rollingManagers sync.Map

func (m *nodeManager) rolling() *rollingUpdater {
	if v, ok := rollingManagers.Load(m); ok {
		return v.(*rollingUpdater)
	}
	p := m.p
	v, loaded := rollingManagers.LoadOrStore(m, &rollingUpdater{
		state: RollingUpdateState{Nodes: []RollingUpdateNode{}},
		grace: updateReadyTimeout, interval: 2 * time.Second, reconcile: 15 * time.Second,
		nodes: p.DB.Nodes, baseURL: func() string { return p.web.baseURL(nil) },
		telegram: func() config.Telegram { return config.LoadTelegram(p.DB) }, audit: p.DB.Audit,
	})
	if !loaded && p.ctx != nil {
		context.AfterFunc(p.ctx, func() { rollingManagers.Delete(m) })
	}
	return v.(*rollingUpdater)
}

func (p *Panel) RollingUpdateStatus() RollingUpdateState {
	m := p.nodes
	m.updMu.Lock()
	defer m.updMu.Unlock()
	state := m.rolling().state
	state.Nodes = slices.Clone(state.Nodes)
	return state
}

var errUpdateBusy = errors.New("another node update is already running")
var errNodeSelection = errors.New("invalid or unknown node ID")
var errEmptyNodeSelection = errors.New("node_ids cannot be empty")

type rollingTarget struct {
	index  int
	n      *store.Node
	remote *remoteNode
}

func (p *Panel) StartRollingUpdate(ids []int64) (RollingUpdateState, error) {
	return p.nodes.startRollingUpdate(ids, false)
}

// The original update-all endpoint promises to queue only online nodes.
func (m *nodeManager) updateAllOutdated() ([]string, error) {
	state, err := m.startRollingUpdate(nil, true)
	queued := []string{}
	for _, n := range state.Nodes {
		if n.Status == "queued" {
			queued = append(queued, n.Name)
		}
	}
	return queued, err
}

func (m *nodeManager) startRollingUpdate(ids []int64, onlineOnly bool) (RollingUpdateState, error) {
	if ids != nil && len(ids) == 0 {
		return RollingUpdateState{}, errEmptyNodeSelection
	}
	if !m.updateSlot(true) {
		return RollingUpdateState{}, errUpdateBusy
	}
	roll := m.rolling()
	nodes, err := roll.nodes()
	if err != nil {
		m.releaseUpdateSlot()
		return RollingUpdateState{}, err
	}
	selected := make(map[int64]bool, len(ids))
	for _, id := range ids {
		selected[id] = true
	}
	state := RollingUpdateState{TargetVersion: versionString(), StartedAt: time.Now().Unix(), Nodes: []RollingUpdateNode{}}
	var todo []rollingTarget
	for _, n := range nodes {
		if len(ids) > 0 && !selected[n.ID] {
			continue
		}
		delete(selected, n.ID)
		item := RollingUpdateNode{NodeID: n.ID, Name: n.Name, Status: "skipped"}
		switch {
		case n.Local:
			item.ReasonCode, item.Reason = "local_panel", "local panel"
		case !n.Enabled:
			item.ReasonCode, item.Reason = "disabled", "disabled"
		case !n.Joined:
			item.ReasonCode, item.Reason = "unjoined", "unjoined"
		default:
			live := m.live(n)
			switch {
			case live.Docker:
				item.ReasonCode, item.Reason = "docker_image", "Docker image"
			case live.Version == state.TargetVersion:
				item.ReasonCode, item.Reason = "already_current", "already current"
			case onlineOnly && (live.Status != "ok" || live.Updating || live.Version == ""):
				item.ReasonCode, item.Reason = "not_ready", "not ready"
			default:
				item.Status = "queued"
				todo = append(todo, rollingTarget{len(state.Nodes), n, m.get(n.ID)})
			}
		}
		state.Nodes = append(state.Nodes, item)
	}
	if len(selected) != 0 {
		m.releaseUpdateSlot()
		return RollingUpdateState{}, errNodeSelection
	}
	state.Active = len(todo) > 0
	m.updMu.Lock()
	if !state.Active {
		state.FinishedAt = time.Now().Unix()
		m.updRunning, m.updLast = false, time.Now()
		// An empty selection must not unblock an earlier failed rollout.
		state.Halted, state.HaltReason = roll.state.Halted, roll.state.HaltReason
	}
	roll.state = state
	roll.state.Nodes = slices.Clone(state.Nodes)
	m.updMu.Unlock()
	if state.Active {
		go m.runRollingUpdate(roll, todo)
	}
	return state, nil
}

func (m *nodeManager) runRollingUpdate(roll *rollingUpdater, todo []rollingTarget) {
	state := &roll.state
	for _, target := range todo {
		setStatus := func(status string) {
			m.updMu.Lock()
			state.Nodes[target.index].Status = status
			m.updMu.Unlock()
		}
		setStatus("updating")
		n, r := target.n, target.remote
		live := m.live(n)
		var err error
		if r == nil || m.get(n.ID) != r || live.Status != "ok" || live.Docker || live.Updating {
			err = errors.New("node is no longer ready for update")
		} else {
			err = m.updateNodeAndWait(r, n.Info.Arch, live.Version, func() { setStatus("verifying") })
		}
		if err == nil {
			setStatus("updated")
			continue
		}
		reason := n.Name + ": " + err.Error()
		m.updMu.Lock()
		failed := &state.Nodes[target.index]
		failed.Status, failed.Reason = "failed", err.Error()
		var rollback *nodeRollbackError
		if errors.As(err, &rollback) {
			failed.Status = "rolled_back"
		}
		state.Halted, state.HaltReason = true, reason
		for i := range state.Nodes {
			if state.Nodes[i].Status == "queued" {
				state.Nodes[i].Status, state.Nodes[i].Reason = "halted", reason
			}
		}
		m.updMu.Unlock()
		m.p.Log.Warn("rolling node update stopped", "node", n.Name, "err", err)
		roll.audit(store.AuditEntry{Kind: "node", Event: "Rolling node update stopped", Details: reason, Result: "failed"})
		go func() {
			if tg := roll.telegram(); tg.Enabled {
				ctx, cancel := context.WithTimeout(m.p.ctx, 15*time.Second)
				defer cancel()
				_ = m.p.tgSend(ctx, tg, "Rolling node update halted: "+reason)
			}
		}()
		break
	}
	m.updMu.Lock()
	state.Active, state.FinishedAt = false, time.Now().Unix()
	m.updRunning, m.updLast = false, time.Now()
	m.updMu.Unlock()
}

func (w *webServer) rollingUpdateRoutes() []route {
	return []route{
		{Method: "GET", Path: "/nodes/rolling-update", Group: "Nodes", Title: "Rolling update status", Auth: "admin", h: func(rw http.ResponseWriter, _ *http.Request) { writeJSON(rw, w.p.RollingUpdateStatus()) }},
		{Method: "POST", Path: "/nodes/rolling-update", Group: "Nodes", Title: "Start rolling node update", Auth: "admin", Body: `{"node_ids":[2,3]}`, h: w.startRollingUpdate},
	}
}

func (w *webServer) startRollingUpdate(rw http.ResponseWriter, r *http.Request) {
	var in *struct {
		NodeIDs *[]int64 `json:"node_ids"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(rw, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	var ids []int64
	if err := dec.Decode(&in); err != io.EOF {
		if err != nil || in == nil || dec.Decode(new(any)) != io.EOF {
			writeErr(rw, 400, "expected an object with optional node_ids")
			return
		}
		if in.NodeIDs != nil {
			ids = *in.NodeIDs
		}
	}
	state, err := w.p.StartRollingUpdate(ids)
	if err != nil {
		code := 500
		if errors.Is(err, errUpdateBusy) {
			code = 409
		}
		if errors.Is(err, errNodeSelection) || errors.Is(err, errEmptyNodeSelection) {
			code = 400
		}
		writeErr(rw, code, err.Error())
		return
	}
	w.audit(r, "node", "Rolling node update started", fmt.Sprintf("target %s, node IDs %v", state.TargetVersion, ids), "ok")
	writeJSON(rw, state)
}
