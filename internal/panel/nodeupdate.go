package panel

import (
	"context"
	"errors"
	"fmt"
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
	updateSettle       = 30 * time.Second // the panel runs this long first, so a broken release stays put
	updateGap          = 20 * time.Second // between two node updates: one node at a time
	updateRetry        = time.Hour        // after a failed attempt, or one the node did not take
	updateReadyTimeout = 90 * time.Second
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
	_ = m.updateNodeAndWait(r, arch, from)
}

// updateNodeAndWait runs while the caller owns the fleet update slot. The node must report
// the new version and confirm current configuration before the update is recorded as successful.
func (m *nodeManager) updateNodeAndWait(r *remoteNode, arch, from string) error {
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
			err = c.Update(ctx, m.p.web.baseURL(nil)+"dl/dns-ui-linux-"+arch, sum)
		}
	}
	want := versionString()
	if err == nil {
		err = m.waitForNodeUpdate(r, want)
	}
	details := name + ", " + from + " to " + want
	if err != nil {
		r.mu.Lock()
		r.updErr = err.Error()
		r.mu.Unlock()
		m.p.Log.Warn("node update failed", "comp", "node:"+name, "err", err)
		m.p.DB.Audit(store.AuditEntry{Kind: "node", Event: "Node update failed", Details: details + ": " + err.Error(), Result: "failed"})
		return err
	}
	m.p.Log.Info("node updated", "comp", "node:"+name, "version", want)
	m.p.DB.Audit(store.AuditEntry{Kind: "node", Event: "Node updated", Details: details})
	return nil
}

func (m *nodeManager) waitForNodeUpdate(r *remoteNode, want string) error {
	ctx, cancel := context.WithTimeout(m.p.ctx, updateReadyTimeout)
	defer cancel()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		if m.get(r.id) != r {
			return errors.New("node disconnected while updating")
		}
		r.mu.Lock()
		ver, msg, synced := r.hello.Version, r.err, r.synced()
		healthy := !r.lastSeen.IsZero() && time.Since(r.lastSeen) < nodeHealthyAge && !r.unhealthy
		r.mu.Unlock()
		if healthy && synced && ver == want {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for healthy, synced %s (version %q, healthy %t, synced %t, node error %q): %w", want, ver, healthy, synced, msg, ctx.Err())
		case <-t.C:
		}
	}
}

// dockerImage reports whether this panel runs in the Docker image.
func dockerImage() bool { return version.Docker() }

// updateAllOutdated snapshots all outdated online non-Docker remote nodes and updates them
// sequentially (one at a time), waiting up to 90s for each node to come back online on the
// panel's version before starting the next.
func (m *nodeManager) updateAllOutdated() ([]string, error) {
	if !m.updateSlot(true) {
		return nil, errors.New("another node update is already running")
	}
	nodes, err := m.p.DB.Nodes()
	if err != nil {
		m.releaseUpdateSlot()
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
		m.releaseUpdateSlot()
		return []string{}, nil
	}
	go func() {
		defer m.releaseUpdateSlot()
		for _, it := range todo {
			var err error
			if m.get(it.node.ID) != it.rn || m.live(it.node).Status != "ok" {
				err = errors.New("node went offline before its update")
			} else {
				err = m.updateNodeAndWait(it.rn, it.arch, it.ver)
			}
			if err != nil {
				details := it.node.Name + ": " + err.Error()
				m.p.Log.Warn("rolling node update stopped", "node", it.node.Name, "err", err)
				m.p.DB.Audit(store.AuditEntry{Kind: "node", Event: "Rolling node update stopped", Details: details, Result: "failed"})
				return
			}
		}
	}()
	return queued, nil
}
