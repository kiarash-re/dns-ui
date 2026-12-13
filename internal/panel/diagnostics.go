package panel

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

type diagnosticInput struct {
	Mode     string `json:"mode"`
	Test     string `json:"test"`
	Protocol string `json:"protocol"`
	Count    int    `json:"count"`
}

func (in diagnosticInput) validate(full bool) error {
	if in.Mode != "direct" && in.Mode != "current" {
		return errors.New("mode must be direct or current")
	}
	switch in.Protocol {
	case "", "auto", "h2", "http1":
	default:
		return errors.New("invalid protocol")
	}
	switch in.Test {
	case "", "single", "repeated", "persistent", "protocol_compare", "payload", "config_dryrun":
		return nil
	case "full":
		if full {
			return nil
		}
	}
	return errors.New("invalid diagnostic test")
}

var diagnosticRuns = struct {
	sync.Mutex
	active map[int64]bool
}{active: map[int64]bool{}}
var errDiagnosticBusy = errors.New("diagnostics already running or capacity reached")

func acquireDiagnostic(id int64) (func(), error) {
	diagnosticRuns.Lock()
	defer diagnosticRuns.Unlock()
	if diagnosticRuns.active[id] || len(diagnosticRuns.active) >= 4 {
		return nil, errDiagnosticBusy
	}
	diagnosticRuns.active[id] = true
	return func() { diagnosticRuns.Lock(); delete(diagnosticRuns.active, id); diagnosticRuns.Unlock() }, nil
}

func (w *webServer) runDiagnostics(ctx context.Context, n *store.Node, in diagnosticInput) (any, error) {
	if n.Local || !n.Joined {
		return nil, errors.New("diagnostics require a joined remote node")
	}
	release, err := acquireDiagnostic(n.ID)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	mode := in.Mode
	if mode == "current" {
		mode = n.EffectiveMgmtMode()
	}
	target := *n
	if in.Protocol != "" {
		target.MgmtSettings.Protocol = in.Protocol
	}
	c := w.p.managementClient(&target, mode)
	defer c.Close()
	groups, clients := 0, 0
	if r := w.p.nodes.get(n.ID); r != nil {
		r.mu.Lock()
		groups, clients = len(r.cfg.Groups), len(r.cfg.Clients)
		r.mu.Unlock()
	}
	tests := []string{in.Test}
	if in.Test == "full" {
		tests = []string{"single", "repeated", "persistent", "protocol_compare", "payload", "config_dryrun"}
	}
	report := map[string]any{}
	for _, test := range tests {
		var result any
		switch test {
		case "", "single":
			result = c.DiagnoseSingle(ctx)
		case "repeated":
			result = c.DiagnoseRepeated(ctx, in.Count)
		case "persistent":
			result = c.DiagnosePersistent(ctx, in.Count)
		case "protocol_compare":
			result = c.DiagnoseProtocolCompare(ctx, in.Count)
		case "payload":
			result = c.DiagnosePayloads(ctx)
		case "config_dryrun":
			result = c.DiagnoseConfigDryRun(ctx, groups, clients)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if len(tests) == 1 {
			return result, nil
		}
		report[test] = result
	}
	return report, nil
}

func (w *webServer) diagnosticHistory(n *store.Node) map[string]any {
	l := w.p.nodes.live(n)
	traces := []node.RequestTrace{}
	if c, err := w.p.nodes.clientFor(n.ID); err == nil {
		traces = c.RecentTraces()
	}
	return map[string]any{
		"node_id":            n.ID,
		"health_state":       l.HealthState,
		"traffic_eligible":   l.TrafficEligible,
		"reachable":          l.Reachable,
		"api_responsive":     l.APIResponsive,
		"auth_ok":            l.AuthOK,
		"synced":             l.Synced,
		"last_health_ok":     l.LastHealthOK,
		"last_sync_ok":       l.LastSyncOK,
		"last_poll_ok":       l.LastPollOK,
		"sync_error":         l.SyncError,
		"health_error":       l.HealthError,
		"poll_error":         l.PollError,
		"sync_retry_count":   l.SyncRetryCount,
		"next_sync_retry_at": l.NextSyncRetryAt,
		"recent_traces":      traces,
	}
}

func (w *webServer) nodeDiagnosticHistory(rw http.ResponseWriter, r *http.Request) {
	n, err := w.p.DB.Node(pathID(r))
	if err != nil || n.Local {
		writeErr(rw, 404, "no such remote node")
		return
	}
	writeJSON(rw, w.diagnosticHistory(n))
}
