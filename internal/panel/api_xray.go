package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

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

func (w *webServer) xrayAction(rw http.ResponseWriter, r *http.Request) {
	act := r.PathValue("action")
	var cfg xray.Settings
	var applyErr error
	switch act {
	case "start":
		var err error
		cfg, _, err = mutateXraySettings(w.p.DB, "", func(c *xray.Settings) error {
			c.Enabled = true
			c.Normalize()
			if w.p.Xray != nil {
				if err := w.p.Xray.ValidateConfig(*c); err != nil {
					return &xrayValidationError{Err: err}
				}
			}
			return nil
		})
		if err != nil {
			writeXrayMutateErr(rw, err)
			return
		}
		applyErr = w.p.applyLocalXray(cfg)
	case "stop":
		var err error
		cfg, _, err = mutateXraySettings(w.p.DB, "", func(c *xray.Settings) error {
			c.Enabled = false
			return nil
		})
		if err != nil {
			writeXrayMutateErr(rw, err)
			return
		}
		if w.p.Xray != nil {
			w.p.Xray.Stop()
		}
	case "restart":
		var err error
		cfg, _, err = readXraySettingsRev(w.p.DB)
		if err != nil {
			writeErr(rw, 500, "could not read xray settings: "+err.Error())
			return
		}
		applyErr = w.p.applyLocalXray(cfg)
	default:
		writeErr(rw, 404, "unknown action")
		return
	}
	w.p.xrayGen.Add(1)
	w.p.Rebuild()
	if applyErr != nil {
		w.audit(r, "system", "Xray "+act, "failed: "+applyErr.Error(), "error")
		writeJSONCode(rw, 400, map[string]any{
			"error":       applyErr.Error(),
			"saved":       act != "restart",
			"apply_error": applyErr.Error(),
			"status":      w.xrayStatus(),
		})
		return
	}
	w.audit(r, "system", "Xray "+act, "", "ok")
	writeJSON(rw, w.xrayStatus())
}

func (w *webServer) xrayLogs(rw http.ResponseWriter, r *http.Request) {
	n := 200
	if q := r.URL.Query().Get("n"); q != "" {
		if v, err := strconv.Atoi(q); err == nil && v > 0 && v <= 500 {
			n = v
		}
	}
	writeJSON(rw, map[string]any{"lines": w.p.Xray.Logs(n)})
}

func (w *webServer) xrayVersions(rw http.ResponseWriter, r *http.Request) {
	cfg, _, err := readXraySettingsRev(w.p.DB)
	if err != nil {
		writeErr(rw, 500, "could not read xray settings: "+err.Error())
		return
	}
	mirror := r.URL.Query().Get("mirror")
	if mirror == "" {
		mirror = cfg.MirrorURL
	}
	rels, err := xray.ListReleases(r.Context(), mirror)
	if err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	cur, installed := w.p.Xray.InstalledVersion()
	writeJSON(rw, map[string]any{"installed": installed, "current": cur, "releases": rels})
}

func (w *webServer) resolveXrayTargetNode(raw string) (*store.Node, error) {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if raw == "" || raw == "local" {
		return nil, nil // panel / local server
	}
	nid, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || nid <= 0 {
		return nil, errors.New("invalid node_id")
	}
	n, err := w.p.DB.Node(nid)
	if err != nil {
		return nil, errors.New("no such node")
	}
	if n.Local {
		return nil, nil
	}
	return n, nil
}

func (w *webServer) xrayInstallVersion(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Version string          `json:"version"`
		Mirror  string          `json:"mirror"`
		NodeID  json.RawMessage `json:"node_id"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	var rawNodeID string
	if len(in.NodeID) > 0 {
		var s string
		if json.Unmarshal(in.NodeID, &s) == nil {
			rawNodeID = s
		} else {
			var n int64
			if json.Unmarshal(in.NodeID, &n) == nil && n > 0 {
				rawNodeID = strconv.FormatInt(n, 10)
			}
		}
	}
	if rawNodeID == "" {
		rawNodeID = r.URL.Query().Get("node_id")
	}
	targetNode, err := w.resolveXrayTargetNode(rawNodeID)
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	cfg, _, err := readXraySettingsRev(w.p.DB)
	if err != nil {
		writeErr(rw, 500, "could not read xray settings: "+err.Error())
		return
	}
	mirror := strings.TrimSpace(in.Mirror)
	if mirror == "" {
		mirror = cfg.MirrorURL
	}
	ver := strings.TrimSpace(in.Version)
	if targetNode != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
		defer cancel()
		if err := w.p.nodes.xrayUpdate(ctx, targetNode.ID, ver, mirror); err != nil {
			writeErr(rw, 502, err.Error())
			return
		}
		w.audit(r, "system", "Xray-core installed", targetNode.Name+": "+ver, "ok")
		writeJSON(rw, map[string]any{"ok": true, "version": ver, "node": targetNode.Name})
		return
	}
	ver, err = w.p.Xray.InstallVersion(r.Context(), ver, mirror)
	if err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	var applyErr error
	if cfg.Enabled {
		applyErr = w.p.applyLocalXray(cfg)
		w.p.xrayGen.Add(1)
	}
	w.p.Rebuild()
	if applyErr != nil {
		if w.p.Log != nil {
			w.p.Log.Warn("xray apply after install", "comp", "xray", "err", applyErr)
		}
		w.audit(r, "system", "Xray-core installed", ver+" (apply failed: "+applyErr.Error()+")", "error")
		writeJSONCode(rw, 500, map[string]any{
			"error":       "Xray-core installed, but local apply failed: " + applyErr.Error(),
			"installed":   true,
			"version":     ver,
			"apply_error": applyErr.Error(),
			"status":      w.xrayStatus(),
		})
		return
	}
	w.audit(r, "system", "Xray-core installed", ver, "ok")
	writeJSON(rw, map[string]any{"ok": true, "version": ver, "status": w.xrayStatus()})
}

func (w *webServer) xrayUploadBinary(rw http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(128 << 20); err != nil {
		writeErr(rw, 400, "invalid upload: "+err.Error())
		return
	}
	rawNodeID := r.FormValue("node_id")
	if rawNodeID == "" {
		rawNodeID = r.URL.Query().Get("node_id")
	}
	targetNode, err := w.resolveXrayTargetNode(rawNodeID)
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	f, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(rw, 400, "file field is required")
		return
	}
	defer f.Close()
	if targetNode != nil {
		data, err := io.ReadAll(io.LimitReader(f, 128<<20))
		if err != nil {
			writeErr(rw, 400, "read upload: "+err.Error())
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Minute)
		defer cancel()
		ver, err := w.p.nodes.xrayUpload(ctx, targetNode.ID, hdr.Filename, data)
		if err != nil {
			writeErr(rw, 502, err.Error())
			return
		}
		w.audit(r, "system", "Xray-core uploaded", targetNode.Name+": "+ver+" ("+hdr.Filename+")", "ok")
		writeJSON(rw, map[string]any{"ok": true, "version": ver, "node": targetNode.Name})
		return
	}
	ver, err := w.p.Xray.InstallUploaded(f, hdr.Filename)
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	cfg, _, err := readXraySettingsRev(w.p.DB)
	if err != nil {
		writeErr(rw, 500, "Xray-core uploaded, but failed to read xray settings: "+err.Error())
		return
	}
	var applyErr error
	if cfg.Enabled {
		applyErr = w.p.applyLocalXray(cfg)
		w.p.xrayGen.Add(1)
	}
	w.p.Rebuild()
	if applyErr != nil {
		if w.p.Log != nil {
			w.p.Log.Warn("xray apply after upload", "comp", "xray", "err", applyErr)
		}
		w.audit(r, "system", "Xray-core uploaded", ver+" ("+hdr.Filename+", apply failed: "+applyErr.Error()+")", "error")
		writeJSONCode(rw, 500, map[string]any{
			"error":       "Xray-core uploaded, but local apply failed: " + applyErr.Error(),
			"installed":   true,
			"version":     ver,
			"apply_error": applyErr.Error(),
			"status":      w.xrayStatus(),
		})
		return
	}
	w.audit(r, "system", "Xray-core uploaded", ver+" ("+hdr.Filename+")", "ok")
	writeJSON(rw, map[string]any{"ok": true, "version": ver, "status": w.xrayStatus()})
}

func (w *webServer) xrayAddOutbound(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Revision string          `json:"revision"`
		Name     string          `json:"name"`
		Tag      string          `json:"tag"`
		URI      string          `json:"uri"`
		RawJSON  json.RawMessage `json:"raw_json"`
		Enabled  *bool           `json:"enabled"`
		Priority int             `json:"priority"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	if strings.TrimSpace(in.URI) != "" {
		var lines []string
		for _, ln := range strings.Split(in.URI, "\n") {
			ln = strings.TrimSpace(ln)
			if ln == "" || strings.HasPrefix(ln, "#") {
				continue
			}
			lines = append(lines, ln)
		}
		if len(lines) > 1 {
			var parsed []xray.Outbound
			var parseErrs []string
			for _, ln := range lines {
				ob, err := xray.ParseURI(ln)
				if err != nil {
					parseErrs = append(parseErrs, err.Error())
					continue
				}
				if in.Enabled != nil {
					ob.Enabled = *in.Enabled
				}
				parsed = append(parsed, *ob)
			}
			if len(parsed) == 0 {
				msg := "no valid share links found"
				if len(parseErrs) > 0 {
					msg = parseErrs[0]
				}
				writeErr(rw, 400, msg)
				return
			}
			var added []xray.Outbound
			next, newRev, err := mutateXraySettings(w.p.DB, in.Revision, func(cfg *xray.Settings) error {
				added = make([]xray.Outbound, 0, len(parsed))
				pool := append([]xray.Outbound{}, cfg.Outbounds...)
				for _, base := range parsed {
					ob := base
					ob.Tag = xray.UniqueTag(ob.Tag, pool, "")
					ob.Priority = len(pool) + 1
					ob.RawJSON = syncRawJSONTag(ob.RawJSON, ob.Tag)
					pool = append(pool, ob)
					added = append(added, ob)
				}
				cfg.Outbounds = pool
				if w.p.Xray != nil {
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
			var applyErr error
			if next.Enabled {
				applyErr = w.p.applyLocalXray(next)
			}
			w.p.xrayGen.Add(1)
			w.p.Rebuild()
			if applyErr != nil {
				w.audit(r, "change", "Xray outbounds imported", fmt.Sprintf("%d added (apply failed: %v)", len(added), applyErr), "saved")
				writeJSONCode(rw, 500, map[string]any{
					"error":       "outbounds saved, but local Xray apply failed: " + applyErr.Error(),
					"saved":       true,
					"apply_error": applyErr.Error(),
					"added":       added,
					"count":       len(added),
					"errors":      parseErrs,
					"revision":    newRev,
					"status":      w.xrayStatus(),
				})
				return
			}
			w.audit(r, "change", "Xray outbounds imported", fmt.Sprintf("%d added", len(added)), "saved")
			writeJSON(rw, map[string]any{"ok": true, "added": added, "count": len(added), "errors": parseErrs, "revision": newRev})
			return
		}
		if len(lines) == 1 {
			in.URI = lines[0]
		}
	}

	var parsedOB *xray.Outbound
	var err error
	if strings.TrimSpace(in.URI) != "" {
		parsedOB, err = xray.ParseURI(in.URI)
		if err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
		if strings.TrimSpace(in.Name) != "" {
			parsedOB.Name = strings.TrimSpace(in.Name)
		}
		if strings.TrimSpace(in.Tag) != "" {
			parsedOB.Tag = in.Tag
		}
	} else if len(in.RawJSON) > 0 {
		parsedOB, err = xray.ParseRawJSON(in.RawJSON, in.Tag, in.Name)
		if err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
	} else {
		writeErr(rw, 400, "provide a share link (uri) or raw_json")
		return
	}
	if in.Enabled != nil {
		parsedOB.Enabled = *in.Enabled
	}

	var savedOB xray.Outbound
	next, newRev, err := mutateXraySettings(w.p.DB, in.Revision, func(cfg *xray.Settings) error {
		ob := *parsedOB
		ob.Tag = xray.UniqueTag(ob.Tag, cfg.Outbounds, "")
		if in.Priority > 0 {
			ob.Priority = in.Priority
		} else {
			ob.Priority = len(cfg.Outbounds) + 1
		}
		ob.RawJSON = syncRawJSONTag(ob.RawJSON, ob.Tag)
		cfg.Outbounds = append(append([]xray.Outbound{}, cfg.Outbounds...), ob)
		if w.p.Xray != nil {
			if err := w.p.Xray.ValidateConfig(*cfg); err != nil {
				return &xrayValidationError{Err: err}
			}
		}
		savedOB = ob
		return nil
	})
	if err != nil {
		writeXrayMutateErr(rw, err)
		return
	}
	var applyErr error
	if next.Enabled {
		applyErr = w.p.applyLocalXray(next)
	}
	w.p.xrayGen.Add(1)
	w.p.Rebuild()
	if applyErr != nil {
		w.audit(r, "change", "Xray outbound added", savedOB.Tag+" (apply failed: "+applyErr.Error()+")", "saved")
		writeJSONCode(rw, 500, map[string]any{
			"error":       "outbound saved, but local Xray apply failed: " + applyErr.Error(),
			"saved":       true,
			"apply_error": applyErr.Error(),
			"outbound":    savedOB,
			"revision":    newRev,
			"status":      w.xrayStatus(),
		})
		return
	}
	w.audit(r, "change", "Xray outbound added", savedOB.Tag+" ("+savedOB.Protocol+")", "saved")
	writeJSON(rw, savedOB)
}

func (w *webServer) xrayUpdateOutbound(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Revision string          `json:"revision"`
		Name     string          `json:"name"`
		Tag      string          `json:"tag"`
		URI      string          `json:"uri"`
		RawJSON  json.RawMessage `json:"raw_json"`
		Enabled  *bool           `json:"enabled"`
		Priority *int            `json:"priority"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	var updatedOB xray.Outbound
	next, newRev, err := mutateXraySettings(w.p.DB, in.Revision, func(cfg *xray.Settings) error {
		idx := -1
		for i := range cfg.Outbounds {
			if cfg.Outbounds[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("%w: outbound not found", store.ErrNotFound)
		}
		cur := cfg.Outbounds[idx]
		oldTag := cur.Tag
		if strings.TrimSpace(in.URI) != "" && in.URI != cur.URI {
			parsed, err := xray.ParseURI(in.URI)
			if err != nil {
				return &xrayValidationError{Err: err}
			}
			cur.URI = parsed.URI
			cur.RawJSON = parsed.RawJSON
			cur.Protocol = parsed.Protocol
			cur.Address = parsed.Address
			cur.Port = parsed.Port
			cur.Source = "uri"
		} else if len(in.RawJSON) > 0 {
			parsed, err := xray.ParseRawJSON(in.RawJSON, in.Tag, in.Name)
			if err != nil {
				return &xrayValidationError{Err: err}
			}
			cur.RawJSON = parsed.RawJSON
			cur.Protocol = parsed.Protocol
			cur.Address = parsed.Address
			cur.Port = parsed.Port
		}
		if strings.TrimSpace(in.Name) != "" {
			cur.Name = strings.TrimSpace(in.Name)
		}
		if strings.TrimSpace(in.Tag) != "" && in.Tag != cur.Tag {
			cur.Tag = xray.UniqueTag(in.Tag, cfg.Outbounds, cur.ID)
		}
		if in.Enabled != nil {
			cur.Enabled = *in.Enabled
		}
		if in.Priority != nil {
			cur.Priority = *in.Priority
		}
		cur.RawJSON = syncRawJSONTag(cur.RawJSON, cur.Tag)
		obs := append([]xray.Outbound{}, cfg.Outbounds...)
		obs[idx] = cur
		cfg.Outbounds = obs
		if cfg.ActiveTag == oldTag && cur.Tag != oldTag {
			cfg.ActiveTag = cur.Tag
		}
		if cfg.Enabled && w.p.Xray != nil {
			if err := w.p.Xray.ValidateConfig(*cfg); err != nil {
				return &xrayValidationError{Err: err}
			}
		}
		updatedOB = cur
		return nil
	})
	if err != nil {
		writeXrayMutateErr(rw, err)
		return
	}
	var applyErr error
	if next.Enabled {
		applyErr = w.p.applyLocalXray(next)
	}
	w.p.xrayGen.Add(1)
	w.p.Rebuild()
	if applyErr != nil {
		w.audit(r, "change", "Xray outbound updated", updatedOB.Tag+" (apply failed: "+applyErr.Error()+")", "saved")
		writeJSONCode(rw, 500, map[string]any{
			"error":       "outbound saved, but local Xray apply failed: " + applyErr.Error(),
			"saved":       true,
			"apply_error": applyErr.Error(),
			"outbound":    updatedOB,
			"revision":    newRev,
			"status":      w.xrayStatus(),
		})
		return
	}
	w.audit(r, "change", "Xray outbound updated", updatedOB.Tag, "saved")
	writeJSON(rw, updatedOB)
}

func (w *webServer) xrayDeleteOutbound(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	expectedRev := r.URL.Query().Get("revision")
	var removed xray.Outbound
	cfg, newRev, err := mutateXraySettings(w.p.DB, expectedRev, func(c *xray.Settings) error {
		var found bool
		kept := make([]xray.Outbound, 0, len(c.Outbounds))
		for _, o := range c.Outbounds {
			if o.ID == id {
				removed = o
				found = true
				continue
			}
			kept = append(kept, o)
		}
		if !found {
			return fmt.Errorf("%w: outbound not found", store.ErrNotFound)
		}
		c.Outbounds = kept
		if c.ActiveTag == removed.Tag {
			c.ActiveTag = "auto"
		}
		return nil
	})
	if err != nil {
		writeXrayMutateErr(rw, err)
		return
	}
	var applyErr error
	if cfg.Enabled {
		applyErr = w.p.applyLocalXray(cfg)
	}
	w.p.xrayGen.Add(1)
	w.p.Rebuild()
	if applyErr != nil {
		w.audit(r, "change", "Xray outbound deleted", removed.Tag+" (apply failed: "+applyErr.Error()+")", "saved")
		writeJSONCode(rw, 500, map[string]any{
			"error":       "outbound deleted, but local Xray apply failed: " + applyErr.Error(),
			"saved":       true,
			"apply_error": applyErr.Error(),
			"revision":    newRev,
			"status":      w.xrayStatus(),
		})
		return
	}
	w.audit(r, "change", "Xray outbound deleted", removed.Tag, "saved")
	writeJSON(rw, map[string]any{"ok": true, "revision": newRev})
}

func (w *webServer) xrayActivateOutbound(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	expectedRev := r.URL.Query().Get("revision")
	var tag string
	cfg, newRev, err := mutateXraySettings(w.p.DB, expectedRev, func(c *xray.Settings) error {
		tag = ""
		for _, o := range c.Outbounds {
			if o.ID == id {
				tag = o.Tag
				break
			}
		}
		if tag == "" {
			return fmt.Errorf("%w: outbound not found", store.ErrNotFound)
		}
		c.ActiveTag = tag
		if c.Enabled && w.p.Xray != nil {
			if err := w.p.Xray.ValidateConfig(*c); err != nil {
				return &xrayValidationError{Err: err}
			}
		}
		return nil
	})
	if err != nil {
		writeXrayMutateErr(rw, err)
		return
	}
	var applyErr error
	if cfg.Enabled {
		applyErr = w.p.applyLocalXray(cfg)
	}
	w.p.xrayGen.Add(1)
	w.p.Rebuild()
	if applyErr != nil {
		w.audit(r, "change", "Xray active outbound changed", tag+" (apply failed: "+applyErr.Error()+")", "saved")
		writeJSONCode(rw, 500, map[string]any{
			"error":       "active outbound saved, but local Xray apply failed: " + applyErr.Error(),
			"saved":       true,
			"apply_error": applyErr.Error(),
			"active_tag":  tag,
			"revision":    newRev,
			"status":      w.xrayStatus(),
		})
		return
	}
	w.audit(r, "change", "Xray active outbound changed", tag, "saved")
	writeJSON(rw, map[string]any{"ok": true, "active_tag": tag, "revision": newRev, "status": w.xrayStatus()})
}

func parseXrayNodeTarget(r *http.Request) string {
	target := strings.TrimSpace(r.URL.Query().Get("node_id"))
	if target == "" && r.Body != nil {
		var body struct {
			NodeID json.RawMessage `json:"node_id"`
		}
		if readJSON(r, &body) == nil && len(body.NodeID) > 0 {
			var s string
			if json.Unmarshal(body.NodeID, &s) == nil {
				target = strings.TrimSpace(s)
			} else {
				var n int64
				if json.Unmarshal(body.NodeID, &n) == nil && n > 0 {
					target = strconv.FormatInt(n, 10)
				}
			}
		}
	}
	return strings.ToLower(target)
}

func (w *webServer) runXrayTest(ctx context.Context, target, tag string, cfg xray.Settings) (map[int64][]xray.TestResult, []xray.TestResult, int, error) {
	tagToID := make(map[string]string, len(cfg.Outbounds))
	for _, o := range cfg.Outbounds {
		tagToID[o.Tag] = o.ID
	}
	fillIDs := func(list []xray.TestResult) []xray.TestResult {
		for i := range list {
			if list[i].ID == "" {
				list[i].ID = tagToID[list[i].Tag]
			}
		}
		return list
	}

	nodes, err := w.p.DB.Nodes()
	if err != nil {
		return nil, nil, 500, fmt.Errorf("read nodes: %w", err)
	}
	var local *store.Node
	for _, n := range nodes {
		if n.Local {
			local = n
			break
		}
	}

	runLocal := func() []xray.TestResult {
		if local != nil && local.Xray && cfg.Enabled && !w.p.Xray.Status().Running {
			if err := w.p.Xray.Apply(cfg); err != nil {
				if tag != "" {
					res := []xray.TestResult{{ID: tagToID[tag], Tag: tag, OK: false, DelayMS: -1, Error: "xray start failed: " + err.Error()}}
					w.setXrayDelays(local.ID, res)
					return res
				}
			}
		}
		var res []xray.TestResult
		if tag != "" {
			res = []xray.TestResult{w.p.Xray.TestOutbound(ctx, tag)}
		} else {
			res = w.p.Xray.TestAll(ctx)
		}
		res = fillIDs(res)
		if local != nil {
			w.setXrayDelays(local.ID, res)
		}
		return res
	}

	if target == "" || target == "local" {
		res := runLocal()
		byNode := map[int64][]xray.TestResult{}
		if local != nil {
			byNode[local.ID] = res
		}
		return byNode, res, 200, nil
	}

	if target == "all" {
		var targets []*store.Node
		for _, n := range nodes {
			if !n.Enabled || !n.Xray {
				continue
			}
			if n.Local || (w.p.nodes != nil && w.p.nodes.live(n).Status == "ok") {
				targets = append(targets, n)
			}
		}
		byNode := make(map[int64][]xray.TestResult, len(targets))
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, n := range targets {
			n := n
			wg.Add(1)
			go func() {
				defer wg.Done()
				var res []xray.TestResult
				if n.Local {
					res = runLocal()
				} else {
					rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
					defer cancel()
					got, err := w.p.nodes.xrayTest(rctx, n.ID, tag)
					if err != nil {
						if tag != "" {
							got = []xray.TestResult{{ID: tagToID[tag], Tag: tag, OK: false, DelayMS: -1, Error: err.Error()}}
						}
					} else {
						got = fillIDs(got)
						w.setXrayDelays(n.ID, got)
					}
					res = got
				}
				mu.Lock()
				byNode[n.ID] = res
				mu.Unlock()
			}()
		}
		wg.Wait()
		var flat []xray.TestResult
		if local != nil && len(byNode[local.ID]) > 0 {
			flat = byNode[local.ID]
		} else {
			for _, n := range targets {
				flat = append(flat, byNode[n.ID]...)
			}
		}
		if flat == nil {
			flat = []xray.TestResult{}
		}
		return byNode, flat, 200, nil
	}

	nid, err := strconv.ParseInt(target, 10, 64)
	if err != nil || nid <= 0 {
		return nil, nil, 400, errors.New("invalid node_id")
	}
	if local != nil && nid == local.ID {
		res := runLocal()
		return map[int64][]xray.TestResult{local.ID: res}, res, 200, nil
	}
	n, err := w.p.DB.Node(nid)
	if err != nil {
		return nil, nil, 404, errors.New("no such node")
	}
	rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	got, err := w.p.nodes.xrayTest(rctx, n.ID, tag)
	if err != nil {
		return nil, nil, 502, err
	}
	got = fillIDs(got)
	w.setXrayDelays(n.ID, got)
	return map[int64][]xray.TestResult{n.ID: got}, got, 200, nil
}

func (w *webServer) xrayTestOutbound(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg, _, err := readXraySettingsRev(w.p.DB)
	if err != nil {
		writeErr(rw, 500, "could not read xray settings: "+err.Error())
		return
	}
	idx := -1
	for i := range cfg.Outbounds {
		if cfg.Outbounds[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeErr(rw, 404, "outbound not found")
		return
	}
	target := parseXrayNodeTarget(r)
	byNode, flat, code, err := w.runXrayTest(r.Context(), target, cfg.Outbounds[idx].Tag, cfg)
	if err != nil {
		writeErr(rw, code, err.Error())
		return
	}
	resp := map[string]any{
		"ok":      true,
		"results": flat,
		"by_node": byNode,
	}
	if len(flat) > 0 {
		primary := flat[0]
		resp["id"] = primary.ID
		resp["tag"] = primary.Tag
		resp["delay_ms"] = primary.DelayMS
		if primary.Error != "" {
			resp["error"] = primary.Error
		}
		if target != "all" {
			resp["ok"] = primary.OK
		}
	}
	writeJSON(rw, resp)
}

func (w *webServer) xrayTestAll(rw http.ResponseWriter, r *http.Request) {
	cfg, _, err := readXraySettingsRev(w.p.DB)
	if err != nil {
		writeErr(rw, 500, "could not read xray settings: "+err.Error())
		return
	}
	target := parseXrayNodeTarget(r)
	byNode, flat, code, err := w.runXrayTest(r.Context(), target, "", cfg)
	if err != nil {
		writeErr(rw, code, err.Error())
		return
	}
	writeJSON(rw, map[string]any{
		"ok":      true,
		"results": flat,
		"by_node": byNode,
	})
}

func (w *webServer) xrayNodeRestart(rw http.ResponseWriter, r *http.Request) {
	n, err := w.p.DB.Node(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such node")
		return
	}
	if n.Local {
		if !n.Xray {
			writeErr(rw, 400, "Xray is disabled on this server")
			return
		}
		cfg, _, err := readXraySettingsRev(w.p.DB)
		if err != nil {
			writeErr(rw, 500, "could not read xray settings: "+err.Error())
			return
		}
		if err := w.p.Xray.Apply(cfg); err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
		w.p.notifyXrayChanged()
		w.audit(r, "system", "Xray restarted", n.Name, "ok")
		writeJSON(rw, map[string]any{"ok": true, "status": w.xrayStatus()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := w.p.nodes.xrayRestart(ctx, n.ID); err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	w.audit(r, "system", "Xray restarted", n.Name, "ok")
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) xrayNodeLogs(rw http.ResponseWriter, r *http.Request) {
	n, err := w.p.DB.Node(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such node")
		return
	}
	lines := 200
	if q := r.URL.Query().Get("n"); q != "" {
		if v, err := strconv.Atoi(q); err == nil && v > 0 && v <= 500 {
			lines = v
		}
	} else if q := r.URL.Query().Get("lines"); q != "" {
		if v, err := strconv.Atoi(q); err == nil && v > 0 && v <= 500 {
			lines = v
		}
	}
	if n.Local {
		writeJSON(rw, map[string]any{"lines": w.p.Xray.Logs(lines)})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	logLines, err := w.p.nodes.xrayLogs(ctx, n.ID, lines)
	if err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	if logLines == nil {
		logLines = []xray.LogLine{}
	}
	writeJSON(rw, map[string]any{"lines": logLines})
}

func (w *webServer) xrayNodeUpdate(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Version string `json:"version"`
		Mirror  string `json:"mirror"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	n, err := w.p.DB.Node(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such node")
		return
	}
	cfg, _, err := readXraySettingsRev(w.p.DB)
	if err != nil {
		writeErr(rw, 500, "could not read xray settings: "+err.Error())
		return
	}
	mirror := strings.TrimSpace(in.Mirror)
	if mirror == "" {
		mirror = cfg.MirrorURL
	}
	ver := strings.TrimSpace(in.Version)
	if n.Local {
		installed, err := w.p.Xray.InstallVersion(r.Context(), ver, mirror)
		if err != nil {
			writeErr(rw, 502, err.Error())
			return
		}
		var applyErr error
		if n.Xray && cfg.Enabled {
			applyErr = w.p.Xray.Apply(cfg)
			w.p.xrayGen.Add(1)
		}
		w.p.Rebuild()
		if applyErr != nil {
			if w.p.Log != nil {
				w.p.Log.Warn("xray apply after update", "comp", "xray", "err", applyErr)
			}
			w.audit(r, "system", "Xray-core updated", n.Name+": "+installed+" (apply failed: "+applyErr.Error()+")", "error")
			writeJSONCode(rw, 500, map[string]any{
				"error":       "Xray-core updated, but local apply failed: " + applyErr.Error(),
				"installed":   true,
				"version":     installed,
				"apply_error": applyErr.Error(),
				"status":      w.xrayStatus(),
			})
			return
		}
		w.audit(r, "system", "Xray-core updated", n.Name+": "+installed, "ok")
		writeJSON(rw, map[string]any{"ok": true, "version": installed})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if err := w.p.nodes.xrayUpdate(ctx, n.ID, ver, mirror); err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	w.audit(r, "system", "Xray-core updated", n.Name+": "+ver, "ok")
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) xrayAddSub(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Revision  string `json:"revision"`
		Name      string `json:"name"`
		URL       string `json:"url"`
		Enabled   *bool  `json:"enabled"`
		IntervalH int    `json:"interval_h"`
		SyncNow   bool   `json:"sync_now"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	in.URL = strings.TrimSpace(in.URL)
	if in.Name == "" || in.URL == "" {
		writeErr(rw, 400, "name and url are required")
		return
	}
	en := true
	if in.Enabled != nil {
		en = *in.Enabled
	}
	sub := xray.Subscription{
		ID:        store.RandomAlnum(10),
		Name:      in.Name,
		URL:       in.URL,
		Enabled:   en,
		IntervalH: in.IntervalH,
	}
	_, _, err := mutateXraySettings(w.p.DB, in.Revision, func(cfg *xray.Settings) error {
		cfg.Subscriptions = append(append([]xray.Subscription{}, cfg.Subscriptions...), sub)
		return nil
	})
	if err != nil {
		writeXrayMutateErr(rw, err)
		return
	}
	if in.SyncNow {
		updated, syncErr := w.p.syncXraySub(r.Context(), sub.ID)
		if syncErr != nil {
			var applyErr *xrayApplyError
			switch {
			case errors.As(syncErr, &applyErr):
				w.audit(r, "change", "Xray subscription added", sub.Name+" (synced, apply failed: "+applyErr.Error()+")", "saved")
				writeJSONCode(rw, 500, map[string]any{
					"error":        "subscription added and synced, but local Xray apply failed: " + applyErr.Error(),
					"saved":        true,
					"synced":       true,
					"apply_error":  applyErr.Error(),
					"subscription": updated,
					"status":       w.xrayStatus(),
				})
				return
			case errors.Is(syncErr, errXraySubStale), errors.Is(syncErr, store.ErrSettingConflict):
				w.audit(r, "change", "Xray subscription added", sub.Name+" (sync stale)", "saved")
				writeJSONCode(rw, 409, map[string]any{
					"error":        "subscription saved, but initial sync was superseded: " + syncErr.Error(),
					"saved":        true,
					"synced":       false,
					"sync_error":   syncErr.Error(),
					"subscription": sub,
				})
				return
			default:
				w.audit(r, "change", "Xray subscription added", sub.Name+" (sync failed: "+syncErr.Error()+")", "saved")
				if updated.ID == "" {
					updated = sub
				}
				writeJSONCode(rw, 502, map[string]any{
					"error":        "subscription saved, but initial sync failed: " + syncErr.Error(),
					"saved":        true,
					"synced":       false,
					"sync_error":   syncErr.Error(),
					"subscription": updated,
				})
				return
			}
		}
		sub = updated
	}
	w.audit(r, "change", "Xray subscription added", sub.Name, "saved")
	writeJSON(rw, sub)
}

func (w *webServer) xrayUpdateSub(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Revision  string `json:"revision"`
		Name      string `json:"name"`
		URL       string `json:"url"`
		Enabled   *bool  `json:"enabled"`
		IntervalH *int   `json:"interval_h"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	var updatedSub xray.Subscription
	_, _, err := mutateXraySettings(w.p.DB, in.Revision, func(cfg *xray.Settings) error {
		idx := -1
		for i := range cfg.Subscriptions {
			if cfg.Subscriptions[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("%w: subscription not found", store.ErrNotFound)
		}
		subs := append([]xray.Subscription{}, cfg.Subscriptions...)
		if strings.TrimSpace(in.Name) != "" {
			subs[idx].Name = strings.TrimSpace(in.Name)
		}
		if strings.TrimSpace(in.URL) != "" {
			subs[idx].URL = strings.TrimSpace(in.URL)
		}
		if in.Enabled != nil {
			subs[idx].Enabled = *in.Enabled
		}
		if in.IntervalH != nil {
			subs[idx].IntervalH = *in.IntervalH
		}
		cfg.Subscriptions = subs
		updatedSub = subs[idx]
		return nil
	})
	if err != nil {
		writeXrayMutateErr(rw, err)
		return
	}
	writeJSON(rw, updatedSub)
}

func (w *webServer) xrayDeleteSub(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	expectedRev := r.URL.Query().Get("revision")
	cfg, newRev, err := mutateXraySettings(w.p.DB, expectedRev, func(c *xray.Settings) error {
		var found bool
		subs := make([]xray.Subscription, 0, len(c.Subscriptions))
		for _, s := range c.Subscriptions {
			if s.ID == id {
				found = true
				continue
			}
			subs = append(subs, s)
		}
		if !found {
			return fmt.Errorf("%w: subscription not found", store.ErrNotFound)
		}
		source := "sub:" + id
		kept := make([]xray.Outbound, 0, len(c.Outbounds))
		removedTags := map[string]bool{}
		for _, o := range c.Outbounds {
			if o.Source == source {
				removedTags[o.Tag] = true
				continue
			}
			kept = append(kept, o)
		}
		c.Subscriptions = subs
		c.Outbounds = kept
		if c.ActiveTag != "" && c.ActiveTag != "auto" && removedTags[c.ActiveTag] {
			c.ActiveTag = "auto"
		}
		return nil
	})
	if err != nil {
		writeXrayMutateErr(rw, err)
		return
	}
	var applyErr error
	if cfg.Enabled {
		applyErr = w.p.applyLocalXray(cfg)
	}
	w.p.xrayGen.Add(1)
	w.p.Rebuild()
	if applyErr != nil {
		w.audit(r, "change", "Xray subscription deleted", id+" (apply failed: "+applyErr.Error()+")", "saved")
		writeJSONCode(rw, 500, map[string]any{
			"error":       "subscription deleted, but local Xray apply failed: " + applyErr.Error(),
			"saved":       true,
			"apply_error": applyErr.Error(),
			"revision":    newRev,
			"status":      w.xrayStatus(),
		})
		return
	}
	w.audit(r, "change", "Xray subscription deleted", id, "saved")
	writeJSON(rw, map[string]any{"ok": true, "revision": newRev})
}

func (w *webServer) xraySyncSub(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sub, err := w.p.syncXraySub(r.Context(), id)
	if err != nil {
		var applyErr *xrayApplyError
		switch {
		case errors.As(err, &applyErr):
			w.audit(r, "system", "Xray subscription synced", sub.Name+" (apply failed: "+applyErr.Error()+")", "error")
			writeJSONCode(rw, 500, map[string]any{
				"error":        "subscription synced, but local Xray apply failed: " + applyErr.Error(),
				"saved":        true,
				"synced":       true,
				"apply_error":  applyErr.Error(),
				"subscription": sub,
				"status":       w.xrayStatus(),
			})
			return
		case errors.Is(err, store.ErrNotFound):
			writeErr(rw, 404, "subscription not found")
			return
		case errors.Is(err, errXraySubStale), errors.Is(err, store.ErrSettingConflict):
			writeErr(rw, 409, err.Error())
			return
		default:
			writeErr(rw, 502, err.Error())
			return
		}
	}
	w.audit(r, "system", "Xray subscription synced", sub.Name, "ok")
	writeJSON(rw, sub)
}

func (p *Panel) syncXraySub(ctx context.Context, id string) (xray.Subscription, error) {
	cfg, _, err := readXraySettingsRev(p.DB)
	if err != nil {
		return xray.Subscription{}, err
	}
	idx := -1
	for i := range cfg.Subscriptions {
		if cfg.Subscriptions[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return xray.Subscription{}, store.ErrNotFound
	}
	// Snapshot subscription identity and fetch outside any DB write/lock.
	fetchedSub := cfg.Subscriptions[idx]
	fetchedMirror := cfg.MirrorURL

	obs, fetchErr := xray.FetchSubscription(ctx, fetchedSub, fetchedMirror, nil)
	syncTS := time.Now().Unix()

	var updatedSub xray.Subscription
	committedCfg, _, mergeErr := mutateXraySettings(p.DB, "", func(cur *xray.Settings) error {
		curIdx := -1
		for i := range cur.Subscriptions {
			if cur.Subscriptions[i].ID == id {
				curIdx = i
				break
			}
		}
		if curIdx < 0 {
			return fmt.Errorf("%w: subscription %s was deleted during sync", errXraySubStale, id)
		}
		curSub := cur.Subscriptions[curIdx]
		if curSub.URL != fetchedSub.URL {
			return fmt.Errorf("%w: subscription %s URL changed during sync", errXraySubStale, id)
		}
		if fetchedSub.Enabled && !curSub.Enabled {
			return fmt.Errorf("%w: subscription %s was disabled during sync", errXraySubStale, id)
		}
		if curSub.LastSync != fetchedSub.LastSync {
			return fmt.Errorf("%w: subscription %s was already synced concurrently", errXraySubStale, id)
		}

		ts := syncTS
		if ts <= curSub.LastSync {
			ts = curSub.LastSync + 1
		}
		curSub.LastSync = ts

		subs := append([]xray.Subscription{}, cur.Subscriptions...)
		if fetchErr != nil {
			curSub.LastError = fetchErr.Error()
			subs[curIdx] = curSub
			cur.Subscriptions = subs
			updatedSub = curSub
			return nil
		}

		curSub.LastError = ""
		curSub.LastCount = len(obs)
		subs[curIdx] = curSub
		cur.Subscriptions = subs
		updatedSub = curSub

		source := "sub:" + id
		kept := make([]xray.Outbound, 0, len(cur.Outbounds)+len(obs))
		removedTags := map[string]bool{}
		for _, o := range cur.Outbounds {
			if o.Source == source {
				removedTags[o.Tag] = true
				continue
			}
			kept = append(kept, o)
		}
		pool := kept
		for _, base := range obs {
			ob := base
			ob.Source = source
			ob.Tag = xray.UniqueTag(ob.Tag, pool, "")
			ob.RawJSON = syncRawJSONTag(ob.RawJSON, ob.Tag)
			pool = append(pool, ob)
		}
		cur.Outbounds = pool
		if cur.ActiveTag != "" && cur.ActiveTag != "auto" && removedTags[cur.ActiveTag] {
			stillExists := false
			for _, o := range cur.Outbounds {
				if o.Tag == cur.ActiveTag {
					stillExists = true
					break
				}
			}
			if !stillExists {
				cur.ActiveTag = "auto"
			}
		}
		return nil
	})
	if mergeErr != nil {
		return xray.Subscription{}, mergeErr
	}
	if fetchErr != nil {
		return updatedSub, fetchErr
	}

	p.xrayGen.Add(1)
	p.Rebuild()
	if committedCfg.Enabled {
		if err := p.applyLocalXray(committedCfg); err != nil {
			return updatedSub, &xrayApplyError{Err: err}
		}
	}
	return updatedSub, nil
}
