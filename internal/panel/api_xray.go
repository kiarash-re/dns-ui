package panel

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/xray"
)

const maxXrayCASRetries = 8

var (
	errXrayNoChange      = errors.New("no xray settings change")
	errXraySubStale      = errors.New("subscription changed or was deleted during sync")
	errXrayFailoverStale = errors.New("xray active outbound changed concurrently; skipping stale failover write")
)

type xrayValidationError struct {
	Err error
}

func (e *xrayValidationError) Error() string { return e.Err.Error() }
func (e *xrayValidationError) Unwrap() error { return e.Err }

type xrayApplyError struct {
	Err error
}

func (e *xrayApplyError) Error() string { return e.Err.Error() }
func (e *xrayApplyError) Unwrap() error { return e.Err }

func writeJSONCode(rw http.ResponseWriter, code int, v any) {
	rw.Header().Set("Content-Type", "application/json")
	rw.Header().Set("Cache-Control", "no-store")
	rw.WriteHeader(code)
	_ = json.NewEncoder(rw).Encode(v)
}

func readXraySettingsRev(db *store.DB) (xray.Settings, string, error) {
	v := xray.DefaultSettings()
	rev, err := db.GetVersionedJSON(config.KeyXray, &v)
	if err != nil {
		return xray.Settings{}, "", err
	}
	v.Normalize()
	return v, rev, nil
}

// mutateXraySettings performs an optimistic-concurrency update of config.KeyXray using
// DB.GetVersionedJSON and DB.PutVersionedJSON. When expectedRev is non-empty, a mismatch
// fails immediately with store.ErrSettingConflict without retrying. When expectedRev is
// empty, concurrent modifications retry against the fresh row up to maxXrayCASRetries.
func mutateXraySettings(db *store.DB, expectedRev string, mutate func(cfg *xray.Settings) error) (xray.Settings, string, error) {
	expectedRev = strings.TrimSpace(expectedRev)
	attempts := maxXrayCASRetries
	if expectedRev != "" {
		attempts = 1
	}
	for i := 0; i < attempts; i++ {
		cfg, rev, err := readXraySettingsRev(db)
		if err != nil {
			return xray.Settings{}, "", err
		}
		if expectedRev != "" && rev != expectedRev {
			return xray.Settings{}, "", store.ErrSettingConflict
		}
		if err := mutate(&cfg); err != nil {
			if errors.Is(err, errXrayNoChange) {
				return cfg, rev, nil
			}
			return xray.Settings{}, "", err
		}
		cfg.Normalize()
		newRev, err := db.PutVersionedJSON(config.KeyXray, cfg, rev)
		if err == nil {
			return cfg, newRev, nil
		}
		if errors.Is(err, store.ErrSettingConflict) {
			if expectedRev != "" {
				return xray.Settings{}, "", store.ErrSettingConflict
			}
			continue
		}
		return xray.Settings{}, "", err
	}
	return xray.Settings{}, "", store.ErrSettingConflict
}

func writeXrayMutateErr(rw http.ResponseWriter, err error) {
	var ve *xrayValidationError
	switch {
	case errors.As(err, &ve):
		writeErr(rw, 400, ve.Error())
	case errors.Is(err, store.ErrNotFound):
		writeErr(rw, 404, err.Error())
	case errors.Is(err, store.ErrSettingConflict), errors.Is(err, errXraySubStale):
		writeErr(rw, 409, err.Error())
	default:
		writeErr(rw, 500, err.Error())
	}
}

func (p *Panel) applyLocalXray(cfg xray.Settings) error {
	if p.Xray == nil {
		return nil
	}
	local, err := p.DB.LocalNode()
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			if !cfg.Enabled {
				p.Xray.Stop()
			}
			return nil
		}
		return fmt.Errorf("read local node: %w", err)
	}
	if local != nil && local.Xray {
		return p.Xray.Apply(cfg)
	}
	if !cfg.Enabled {
		p.Xray.Stop()
	}
	return nil
}

// saveXrayDelays merges delay probe metadata into current DB settings without clobbering
// concurrent edits, deletions or subscriptions.
func (p *Panel) saveXrayDelays(results []xray.TestResult, checkedAt int64) error {
	if len(results) == 0 {
		return nil
	}
	byID := make(map[string]xray.TestResult, len(results))
	for _, r := range results {
		if r.ID != "" {
			byID[r.ID] = r
		}
	}
	if len(byID) == 0 {
		return nil
	}
	_, _, err := mutateXraySettings(p.DB, "", func(cfg *xray.Settings) error {
		changed := false
		for i := range cfg.Outbounds {
			if r, ok := byID[cfg.Outbounds[i].ID]; ok {
				cfg.Outbounds[i].DelayMS = r.DelayMS
				cfg.Outbounds[i].LastCheck = checkedAt
				cfg.Outbounds[i].LastError = r.Error
				changed = true
			}
		}
		if !changed {
			return errXrayNoChange
		}
		return nil
	})
	return err
}

// saveXrayFailoverActiveTag persists a pinned active_tag switch only if Xray and failover
// are still enabled, ActiveTag still equals from, and the target tag still exists and is enabled.
func (p *Panel) saveXrayFailoverActiveTag(from, to string) error {
	_, _, err := mutateXraySettings(p.DB, "", func(cfg *xray.Settings) error {
		if !cfg.Enabled || !cfg.Failover {
			return errXrayFailoverStale
		}
		if cfg.ActiveTag != from {
			return errXrayFailoverStale
		}
		var exists bool
		for _, o := range cfg.Outbounds {
			if o.Enabled && o.Tag == to && len(o.RawJSON) > 0 {
				exists = true
				break
			}
		}
		if !exists {
			return errXrayFailoverStale
		}
		cfg.ActiveTag = to
		return nil
	})
	return err
}

func syncRawJSONTag(raw json.RawMessage, tag string) json.RawMessage {
	var rawMap map[string]any
	if json.Unmarshal(raw, &rawMap) == nil {
		rawMap["tag"] = tag
		if b, err := json.Marshal(rawMap); err == nil {
			return b
		}
	}
	return raw
}

type xrayNodeView struct {
	ID     int64        `json:"id"`
	Name   string       `json:"name"`
	Local  bool         `json:"local"`
	Addr   string       `json:"addr"`
	CC     string       `json:"cc"`
	Online bool         `json:"online"`
	Status *xray.Status `json:"status"`
}

func (w *webServer) setXrayDelays(nodeID int64, results []xray.TestResult) {
	if nodeID <= 0 || len(results) == 0 {
		return
	}
	w.xrayDelayMu.Lock()
	defer w.xrayDelayMu.Unlock()
	if w.xrayDelays == nil {
		w.xrayDelays = map[int64]map[string]xray.TestResult{}
	}
	m := w.xrayDelays[nodeID]
	if m == nil {
		m = map[string]xray.TestResult{}
		w.xrayDelays[nodeID] = m
	}
	for _, res := range results {
		if res.Tag != "" {
			m[res.Tag] = res
		}
	}
}

func (w *webServer) snapshotXrayDelays() map[int64]map[string]xray.TestResult {
	w.xrayDelayMu.RLock()
	defer w.xrayDelayMu.RUnlock()
	out := make(map[int64]map[string]xray.TestResult, len(w.xrayDelays))
	for nid, m := range w.xrayDelays {
		cp := make(map[string]xray.TestResult, len(m))
		for tag, res := range m {
			cp[tag] = res
		}
		out[nid] = cp
	}
	return out
}

func (w *webServer) xrayStatus() xray.Status {
	if w.p.Xray == nil {
		return xray.Status{}
	}
	return w.p.Xray.Status()
}

func (w *webServer) xrayState(rw http.ResponseWriter, r *http.Request) {
	cfg, rev, err := readXraySettingsRev(w.p.DB)
	if err != nil {
		writeErr(rw, 500, "could not read xray settings: "+err.Error())
		return
	}
	allNodes, err := w.p.DB.Nodes()
	if err != nil {
		writeErr(rw, 500, "could not read nodes: "+err.Error())
		return
	}
	xrayNodes := make([]xrayNodeView, 0)
	for _, n := range allNodes {
		if !n.Enabled || !n.Xray {
			continue
		}
		v := xrayNodeView{
			ID:    n.ID,
			Name:  n.Name,
			Local: n.Local,
			Addr:  n.Addr,
		}
		if a, err := netip.ParseAddr(n.Addr); err == nil {
			v.CC = w.p.Country(a)
		}
		if n.Local {
			st := w.xrayStatus()
			v.Status = &st
			v.Online = true
		} else if w.p.nodes != nil {
			lv := w.p.nodes.live(n)
			v.Online = lv.Status == "ok"
			v.Status = lv.Xray
		}
		xrayNodes = append(xrayNodes, v)
	}
	writeJSON(rw, map[string]any{
		"status":      w.xrayStatus(),
		"settings":    cfg,
		"revision":    rev,
		"nodes":       xrayNodes,
		"node_delays": w.snapshotXrayDelays(),
	})
}

func (w *webServer) xrayPutSettings(rw http.ResponseWriter, r *http.Request) {
	var patch struct {
		Revision            string  `json:"revision"`
		Enabled             *bool   `json:"enabled"`
		MirrorURL           *string `json:"mirror_url"`
		TUNName             *string `json:"tun_name"`
		TUNAddr             *string `json:"tun_addr"`
		TUNMTU              *int    `json:"tun_mtu"`
		SocksPort           *int    `json:"socks_port"`
		ActiveTag           *string `json:"active_tag"`
		Failover            *bool   `json:"failover"`
		FailoverIntervalSec *int    `json:"failover_interval_sec"`
		FailoverTestURL     *string `json:"failover_test_url"`
		KillSwitch          *bool   `json:"kill_switch"`
		LogLevel            *string `json:"log_level"`
	}
	if err := readJSON(r, &patch); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	cur, newRev, err := mutateXraySettings(w.p.DB, patch.Revision, func(cfg *xray.Settings) error {
		if patch.Enabled != nil {
			cfg.Enabled = *patch.Enabled
		}
		if patch.MirrorURL != nil {
			cfg.MirrorURL = strings.TrimSpace(*patch.MirrorURL)
		}
		if patch.TUNName != nil {
			cfg.TUNName = strings.TrimSpace(*patch.TUNName)
		}
		if patch.TUNAddr != nil {
			cfg.TUNAddr = strings.TrimSpace(*patch.TUNAddr)
		}
		if patch.TUNMTU != nil {
			cfg.TUNMTU = *patch.TUNMTU
		}
		if patch.SocksPort != nil {
			cfg.SocksPort = *patch.SocksPort
		}
		if patch.ActiveTag != nil {
			cfg.ActiveTag = strings.TrimSpace(*patch.ActiveTag)
		}
		if patch.Failover != nil {
			cfg.Failover = *patch.Failover
		}
		if patch.FailoverIntervalSec != nil {
			cfg.FailoverIntervalSec = *patch.FailoverIntervalSec
		}
		if patch.FailoverTestURL != nil {
			cfg.FailoverTestURL = strings.TrimSpace(*patch.FailoverTestURL)
		}
		if patch.KillSwitch != nil {
			cfg.KillSwitch = *patch.KillSwitch
		}
		if patch.LogLevel != nil {
			cfg.LogLevel = strings.TrimSpace(*patch.LogLevel)
		}
		cfg.Normalize()
		if cfg.Enabled && len(cfg.Outbounds) > 0 && w.p.Xray != nil {
			if err := w.p.Xray.ValidateConfig(*cfg); err != nil {
				return &xrayValidationError{Err: err}
			}
		}
		return nil
	})
	if err != nil {
		writeXrayMutateErr(rw, err)
		return
	}
	applyErr := w.p.applyLocalXray(cur)
	w.p.xrayGen.Add(1)
	w.p.Rebuild()
	if applyErr != nil && cur.Enabled {
		if w.p.Log != nil {
			w.p.Log.Warn("xray apply", "comp", "xray", "err", applyErr)
		}
		w.audit(r, "change", "Xray settings changed", "local apply failed: "+applyErr.Error(), "saved")
		writeJSONCode(rw, 500, map[string]any{
			"error":       "settings saved, but local Xray apply failed: " + applyErr.Error(),
			"saved":       true,
			"apply_error": applyErr.Error(),
			"status":      w.xrayStatus(),
			"settings":    cur,
			"revision":    newRev,
		})
		return
	}
	w.audit(r, "change", "Xray settings changed", "", "saved")
	writeJSON(rw, map[string]any{"status": w.xrayStatus(), "settings": cur, "revision": newRev})
}
