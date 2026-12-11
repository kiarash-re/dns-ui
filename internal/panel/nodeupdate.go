package panel

import (
	"context"
	"errors"
	"runtime"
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
	updateSettle = 30 * time.Second // the panel runs this long first, so a broken release stays put
	updateGap    = 20 * time.Second // between two node updates: one node at a time
	updateRetry  = time.Hour        // after a failed attempt, or one the node did not take
)

// syncVersion starts an update of r when it runs another version than the panel. A node in
// Docker is left alone: its image is what gets updated (the node card says so).
func (m *nodeManager) syncVersion(r *remoteNode, ver, arch string, docker bool) {
	if ver == versionString() || docker {
		r.mu.Lock()
		r.updErr = ""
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
	if m.updRunning || (!now && time.Since(m.updLast) < updateGap) {
		return false
	}
	m.updRunning, m.updLast = true, time.Now()
	return true
}

// updateNode tells the node to fetch the panel's version, check its SHA-256 and restart. It
// holds the slot from updateSlot and frees it when done.
func (m *nodeManager) updateNode(r *remoteNode, arch, from string) error {
	r.mu.Lock()
	r.updating, r.updTry = true, time.Now()
	c, name := r.client, r.name
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.updating = false
		r.mu.Unlock()
		m.updMu.Lock()
		m.updRunning, m.updLast = false, time.Now()
		m.updMu.Unlock()
	}()
	if arch == "" {
		arch = runtime.GOARCH
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	err := errors.New("node is not connected")
	if c != nil {
		var sum string
		if sum, err = binarySum(ctx, arch); err == nil {
			err = c.Update(ctx, m.p.web.baseURL(nil)+"dl/dns-ui-linux-"+arch, sum)
		}
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	r.mu.Lock()
	r.updErr = msg
	r.mu.Unlock()
	details := name + ", " + from + " to " + versionString()
	if err != nil {
		m.p.Log.Warn("node update failed", "comp", "node:"+name, "err", err)
		m.p.DB.Audit(store.AuditEntry{Kind: "node", Event: "Node update failed", Details: details + ": " + msg, Result: "failed"})
		return err
	}
	m.p.Log.Info("node updated", "comp", "node:"+name, "version", versionString())
	m.p.DB.Audit(store.AuditEntry{Kind: "node", Event: "Node updated", Details: details})
	return nil
}

// dockerImage reports whether this panel runs in the Docker image.
func dockerImage() bool { return version.Docker() }

// updateAllOutdated snapshots all outdated online non-Docker remote nodes and updates them
// sequentially (one at a time), waiting up to 90s for each node to come back online on the
// panel's version before starting the next.
func (m *nodeManager) updateAllOutdated() ([]string, error) {
	if !m.updateAllRunning.CompareAndSwap(false, true) {
		return nil, errors.New("a rolling update is already running")
	}
	nodes, err := m.p.DB.Nodes()
	if err != nil {
		m.updateAllRunning.Store(false)
		return nil, err
	}
	type item struct {
		node *store.Node
		rn   *remoteNode
		arch string
		ver  string
	}
	wantVer := versionString()
	var todo []item
	var queued []string
	for _, n := range nodes {
		if n.Local || !n.Enabled || !n.Joined {
			continue
		}
		rn := m.get(n.ID)
		lv := m.live(n)
		if rn == nil || lv.Status != "ok" || lv.Docker || lv.Updating || lv.Version == "" || lv.Version == wantVer {
			continue
		}
		todo = append(todo, item{node: n, rn: rn, arch: n.Info.Arch, ver: lv.Version})
		queued = append(queued, n.Name)
	}
	if len(todo) == 0 {
		m.updateAllRunning.Store(false)
		return []string{}, nil
	}
	go func() {
		defer m.updateAllRunning.Store(false)
		for _, it := range todo {
			// Wait up to 60s to acquire the single-node update slot.
			deadline := time.Now().Add(60 * time.Second)
			acquired := false
			for time.Now().Before(deadline) {
				if m.updateSlot(true) {
					acquired = true
					break
				}
				time.Sleep(time.Second)
			}
			if !acquired {
				continue
			}
			if err := m.updateNode(it.rn, it.arch, it.ver); err != nil {
				continue
			}
			// Wait up to 90s for the node to return online running wantVer before proceeding.
			waitUntil := time.Now().Add(90 * time.Second)
			for time.Now().Before(waitUntil) {
				time.Sleep(2 * time.Second)
				lv := m.live(it.node)
				if lv.Status == "ok" && lv.Version == wantVer {
					break
				}
			}
		}
	}()
	return queued, nil
}
