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

func (w *webServer) localXrayEnabled() bool {
	local, err := w.p.DB.LocalNode()
	return err == nil && local != nil && local.Xray
}

func (w *webServer) xrayState(rw http.ResponseWriter, r *http.Request) {
	cfg := config.LoadXray(w.p.DB)
	allNodes, _ := w.p.DB.Nodes()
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
			st := w.p.Xray.Status()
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
		"status":      w.p.Xray.Status(),
		"settings":    cfg,
		"nodes":       xrayNodes,
		"node_delays": w.snapshotXrayDelays(),
	})
}

func (w *webServer) xrayPutSettings(rw http.ResponseWriter, r *http.Request) {
	cur := config.LoadXray(w.p.DB)
	var patch struct {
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
	if patch.Enabled != nil {
		cur.Enabled = *patch.Enabled
	}
	if patch.MirrorURL != nil {
		cur.MirrorURL = strings.TrimSpace(*patch.MirrorURL)
	}
	if patch.TUNName != nil {
		cur.TUNName = strings.TrimSpace(*patch.TUNName)
	}
	if patch.TUNAddr != nil {
		cur.TUNAddr = strings.TrimSpace(*patch.TUNAddr)
	}
	if patch.TUNMTU != nil {
		cur.TUNMTU = *patch.TUNMTU
	}
	if patch.SocksPort != nil {
		cur.SocksPort = *patch.SocksPort
	}
	if patch.ActiveTag != nil {
		cur.ActiveTag = strings.TrimSpace(*patch.ActiveTag)
	}
	if patch.Failover != nil {
		cur.Failover = *patch.Failover
	}
	if patch.FailoverIntervalSec != nil {
		cur.FailoverIntervalSec = *patch.FailoverIntervalSec
	}
	if patch.FailoverTestURL != nil {
		cur.FailoverTestURL = strings.TrimSpace(*patch.FailoverTestURL)
	}
	if patch.KillSwitch != nil {
		cur.KillSwitch = *patch.KillSwitch
	}
	if patch.LogLevel != nil {
		cur.LogLevel = strings.TrimSpace(*patch.LogLevel)
	}
	cur.Normalize()
	if cur.Enabled && len(cur.Outbounds) > 0 {
		if err := w.p.Xray.ValidateConfig(cur); err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
	}
	if err := w.p.DB.PutJSON(config.KeyXray, cur); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	if w.localXrayEnabled() {
		if err := w.p.Xray.Apply(cur); err != nil && cur.Enabled {
			w.p.Log.Warn("xray apply", "comp", "xray", "err", err)
		}
	} else if !cur.Enabled {
		w.p.Xray.Stop()
	}
	w.p.xrayGen.Add(1)
	w.p.Rebuild()
	w.audit(r, "change", "Xray settings changed", "", "saved")
	writeJSON(rw, map[string]any{"status": w.p.Xray.Status(), "settings": cur})
}

func (w *webServer) xrayAction(rw http.ResponseWriter, r *http.Request) {
	act := r.PathValue("action")
	cfg := config.LoadXray(w.p.DB)
	var err error
	switch act {
	case "start":
		cfg.Enabled = true
		w.p.DB.PutJSON(config.KeyXray, cfg)
		if w.localXrayEnabled() {
			err = w.p.Xray.Apply(cfg)
		}
	case "stop":
		cfg.Enabled = false
		w.p.DB.PutJSON(config.KeyXray, cfg)
		w.p.Xray.Stop()
	case "restart":
		if w.localXrayEnabled() {
			err = w.p.Xray.Apply(cfg)
		}
	default:
		writeErr(rw, 404, "unknown action")
		return
	}
	w.p.xrayGen.Add(1)
	w.p.Rebuild()
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	w.audit(r, "system", "Xray "+act, "", "ok")
	writeJSON(rw, w.p.Xray.Status())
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
	cfg := config.LoadXray(w.p.DB)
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
	cfg := config.LoadXray(w.p.DB)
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
	if w.localXrayEnabled() && cfg.Enabled {
		if err := w.p.Xray.Apply(cfg); err != nil {
			w.p.Log.Warn("xray apply after install", "comp", "xray", "err", err)
		}
		w.p.xrayGen.Add(1)
	}
	w.p.Rebuild()
	w.audit(r, "system", "Xray-core installed", ver, "ok")
	writeJSON(rw, map[string]any{"ok": true, "version": ver, "status": w.p.Xray.Status()})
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
	cfg := config.LoadXray(w.p.DB)
	if w.localXrayEnabled() && cfg.Enabled {
		if err := w.p.Xray.Apply(cfg); err != nil {
			w.p.Log.Warn("xray apply after upload", "comp", "xray", "err", err)
		}
		w.p.xrayGen.Add(1)
	}
	w.p.Rebuild()
	w.audit(r, "system", "Xray-core uploaded", ver+" ("+hdr.Filename+")", "ok")
	writeJSON(rw, map[string]any{"ok": true, "version": ver, "status": w.p.Xray.Status()})
}

func (w *webServer) xrayAddOutbound(rw http.ResponseWriter, r *http.Request) {
	var in struct {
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
	cfg := config.LoadXray(w.p.DB)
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
			next := cfg
			next.Outbounds = append([]xray.Outbound{}, cfg.Outbounds...)
			var added []xray.Outbound
			var parseErrs []string
			for _, ln := range lines {
				ob, err := xray.ParseURI(ln)
				if err != nil {
					parseErrs = append(parseErrs, err.Error())
					continue
				}
				ob.Tag = xray.UniqueTag(ob.Tag, next.Outbounds, "")
				if in.Enabled != nil {
					ob.Enabled = *in.Enabled
				}
				ob.Priority = len(next.Outbounds) + 1
				var rawMap map[string]any
				if json.Unmarshal(ob.RawJSON, &rawMap) == nil {
					rawMap["tag"] = ob.Tag
					if b, err := json.Marshal(rawMap); err == nil {
						ob.RawJSON = b
					}
				}
				next.Outbounds = append(next.Outbounds, *ob)
				added = append(added, *ob)
			}
			if len(added) == 0 {
				msg := "no valid share links found"
				if len(parseErrs) > 0 {
					msg = parseErrs[0]
				}
				writeErr(rw, 400, msg)
				return
			}
			if err := w.p.Xray.ValidateConfig(next); err != nil {
				writeErr(rw, 400, err.Error())
				return
			}
			if err := w.p.DB.PutJSON(config.KeyXray, next); err != nil {
				writeErr(rw, 500, err.Error())
				return
			}
			if next.Enabled && w.localXrayEnabled() {
				_ = w.p.Xray.Apply(next)
			}
			w.p.xrayGen.Add(1)
			w.p.Rebuild()
			w.audit(r, "change", "Xray outbounds imported", fmt.Sprintf("%d added", len(added)), "saved")
			writeJSON(rw, map[string]any{"ok": true, "added": added, "count": len(added), "errors": parseErrs})
			return
		}
		if len(lines) == 1 {
			in.URI = lines[0]
		}
	}
	var ob *xray.Outbound
	var err error
	if strings.TrimSpace(in.URI) != "" {
		ob, err = xray.ParseURI(in.URI)
		if err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
		if strings.TrimSpace(in.Name) != "" {
			ob.Name = strings.TrimSpace(in.Name)
		}
		if strings.TrimSpace(in.Tag) != "" {
			ob.Tag = in.Tag
		}
	} else if len(in.RawJSON) > 0 {
		ob, err = xray.ParseRawJSON(in.RawJSON, in.Tag, in.Name)
		if err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
	} else {
		writeErr(rw, 400, "provide a share link (uri) or raw_json")
		return
	}
	ob.Tag = xray.UniqueTag(ob.Tag, cfg.Outbounds, "")
	if in.Enabled != nil {
		ob.Enabled = *in.Enabled
	}
	if in.Priority > 0 {
		ob.Priority = in.Priority
	} else {
		ob.Priority = len(cfg.Outbounds) + 1
	}
	// Keep tag synchronized inside RawJSON.
	var rawMap map[string]any
	if json.Unmarshal(ob.RawJSON, &rawMap) == nil {
		rawMap["tag"] = ob.Tag
		if b, err := json.Marshal(rawMap); err == nil {
			ob.RawJSON = b
		}
	}

	next := cfg
	next.Outbounds = append(append([]xray.Outbound{}, cfg.Outbounds...), *ob)
	if err := w.p.Xray.ValidateConfig(next); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	if err := w.p.DB.PutJSON(config.KeyXray, next); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	if next.Enabled && w.localXrayEnabled() {
		_ = w.p.Xray.Apply(next)
	}
	w.p.xrayGen.Add(1)
	w.p.Rebuild()
	w.audit(r, "change", "Xray outbound added", ob.Tag+" ("+ob.Protocol+")", "saved")
	writeJSON(rw, ob)
}

func (w *webServer) xrayUpdateOutbound(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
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
	cfg := config.LoadXray(w.p.DB)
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
	cur := cfg.Outbounds[idx]
	if strings.TrimSpace(in.URI) != "" && in.URI != cur.URI {
		parsed, err := xray.ParseURI(in.URI)
		if err != nil {
			writeErr(rw, 400, err.Error())
			return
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
			writeErr(rw, 400, err.Error())
			return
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
	var rawMap map[string]any
	if json.Unmarshal(cur.RawJSON, &rawMap) == nil {
		rawMap["tag"] = cur.Tag
		if b, err := json.Marshal(rawMap); err == nil {
			cur.RawJSON = b
		}
	}
	next := cfg
	next.Outbounds = append([]xray.Outbound{}, cfg.Outbounds...)
	next.Outbounds[idx] = cur
	if next.Enabled {
		if err := w.p.Xray.ValidateConfig(next); err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
	}
	if err := w.p.DB.PutJSON(config.KeyXray, next); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	if next.Enabled && w.localXrayEnabled() {
		_ = w.p.Xray.Apply(next)
	}
	w.p.xrayGen.Add(1)
	w.p.Rebuild()
	w.audit(r, "change", "Xray outbound updated", cur.Tag, "saved")
	writeJSON(rw, cur)
}

func (w *webServer) xrayDeleteOutbound(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg := config.LoadXray(w.p.DB)
	var removed *xray.Outbound
	kept := make([]xray.Outbound, 0, len(cfg.Outbounds))
	for _, o := range cfg.Outbounds {
		if o.ID == id {
			cp := o
			removed = &cp
			continue
		}
		kept = append(kept, o)
	}
	if removed == nil {
		writeErr(rw, 404, "outbound not found")
		return
	}
	cfg.Outbounds = kept
	if cfg.ActiveTag == removed.Tag {
		cfg.ActiveTag = "auto"
	}
	if err := w.p.DB.PutJSON(config.KeyXray, cfg); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	if cfg.Enabled && w.localXrayEnabled() {
		_ = w.p.Xray.Apply(cfg)
	}
	w.p.xrayGen.Add(1)
	w.p.Rebuild()
	w.audit(r, "change", "Xray outbound deleted", removed.Tag, "saved")
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) xrayActivateOutbound(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg := config.LoadXray(w.p.DB)
	var tag string
	for _, o := range cfg.Outbounds {
		if o.ID == id {
			tag = o.Tag
			break
		}
	}
	if tag == "" {
		writeErr(rw, 404, "outbound not found")
		return
	}
	cfg.ActiveTag = tag
	if err := w.p.DB.PutJSON(config.KeyXray, cfg); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	if cfg.Enabled && w.localXrayEnabled() {
		if err := w.p.Xray.Apply(cfg); err != nil {
			writeErr(rw, 500, err.Error())
			return
		}
	}
	w.p.xrayGen.Add(1)
	w.p.Rebuild()
	w.audit(r, "change", "Xray active outbound changed", tag, "saved")
	writeJSON(rw, map[string]any{"ok": true, "active_tag": tag, "status": w.p.Xray.Status()})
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

	nodes, _ := w.p.DB.Nodes()
	var local *store.Node
	for _, n := range nodes {
		if n.Local {
			local = n
			break
		}
	}

	runLocal := func() []xray.TestResult {
		if local != nil && local.Xray && cfg.Enabled && !w.p.Xray.Status().Running {
			if err := w.p.Xray.Apply(cfg); err == nil {
				time.Sleep(300 * time.Millisecond)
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
	cfg := config.LoadXray(w.p.DB)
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
	cfg := config.LoadXray(w.p.DB)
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
		cfg := config.LoadXray(w.p.DB)
		if err := w.p.Xray.Apply(cfg); err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
		w.p.notifyXrayChanged()
		w.audit(r, "system", "Xray restarted", n.Name, "ok")
		writeJSON(rw, map[string]any{"ok": true, "status": w.p.Xray.Status()})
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
	cfg := config.LoadXray(w.p.DB)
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
		if n.Xray && cfg.Enabled {
			if err := w.p.Xray.Apply(cfg); err != nil {
				w.p.Log.Warn("xray apply after update", "comp", "xray", "err", err)
			}
			w.p.xrayGen.Add(1)
		}
		w.p.Rebuild()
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
	cfg := config.LoadXray(w.p.DB)
	cfg.Subscriptions = append(cfg.Subscriptions, sub)
	if err := w.p.DB.PutJSON(config.KeyXray, cfg); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	if in.SyncNow {
		if updated, err := w.p.syncXraySub(r.Context(), sub.ID); err == nil {
			sub = updated
		}
	}
	w.audit(r, "change", "Xray subscription added", sub.Name, "saved")
	writeJSON(rw, sub)
}

func (w *webServer) xrayUpdateSub(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Name      string `json:"name"`
		URL       string `json:"url"`
		Enabled   *bool  `json:"enabled"`
		IntervalH *int   `json:"interval_h"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	cfg := config.LoadXray(w.p.DB)
	idx := -1
	for i := range cfg.Subscriptions {
		if cfg.Subscriptions[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeErr(rw, 404, "subscription not found")
		return
	}
	if strings.TrimSpace(in.Name) != "" {
		cfg.Subscriptions[idx].Name = strings.TrimSpace(in.Name)
	}
	if strings.TrimSpace(in.URL) != "" {
		cfg.Subscriptions[idx].URL = strings.TrimSpace(in.URL)
	}
	if in.Enabled != nil {
		cfg.Subscriptions[idx].Enabled = *in.Enabled
	}
	if in.IntervalH != nil {
		cfg.Subscriptions[idx].IntervalH = *in.IntervalH
	}
	if err := w.p.DB.PutJSON(config.KeyXray, cfg); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	writeJSON(rw, cfg.Subscriptions[idx])
}

func (w *webServer) xrayDeleteSub(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg := config.LoadXray(w.p.DB)
	var found bool
	subs := make([]xray.Subscription, 0, len(cfg.Subscriptions))
	for _, s := range cfg.Subscriptions {
		if s.ID == id {
			found = true
			continue
		}
		subs = append(subs, s)
	}
	if !found {
		writeErr(rw, 404, "subscription not found")
		return
	}
	source := "sub:" + id
	kept := make([]xray.Outbound, 0, len(cfg.Outbounds))
	for _, o := range cfg.Outbounds {
		if o.Source != source {
			kept = append(kept, o)
		}
	}
	cfg.Subscriptions = subs
	cfg.Outbounds = kept
	if err := w.p.DB.PutJSON(config.KeyXray, cfg); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	if cfg.Enabled && w.localXrayEnabled() {
		_ = w.p.Xray.Apply(cfg)
	}
	w.p.xrayGen.Add(1)
	w.p.Rebuild()
	w.audit(r, "change", "Xray subscription deleted", id, "saved")
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) xraySyncSub(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sub, err := w.p.syncXraySub(r.Context(), id)
	if err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	w.audit(r, "system", "Xray subscription synced", sub.Name, "ok")
	writeJSON(rw, sub)
}

func (p *Panel) syncXraySub(ctx context.Context, id string) (xray.Subscription, error) {
	cfg := config.LoadXray(p.DB)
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
	sub := cfg.Subscriptions[idx]
	obs, err := xray.FetchSubscription(ctx, sub, cfg.MirrorURL, cfg.Outbounds)
	sub.LastSync = time.Now().Unix()
	if err != nil {
		sub.LastError = err.Error()
		cfg.Subscriptions[idx] = sub
		p.DB.PutJSON(config.KeyXray, cfg)
		return sub, err
	}
	sub.LastError = ""
	sub.LastCount = len(obs)
	cfg.Subscriptions[idx] = sub
	source := "sub:" + id
	kept := make([]xray.Outbound, 0, len(cfg.Outbounds)+len(obs))
	for _, o := range cfg.Outbounds {
		if o.Source != source {
			kept = append(kept, o)
		}
	}
	cfg.Outbounds = append(kept, obs...)
	if err := p.DB.PutJSON(config.KeyXray, cfg); err != nil {
		return sub, err
	}
	if cfg.Enabled {
		if local, err := p.DB.LocalNode(); err == nil && local != nil && local.Xray {
			_ = p.Xray.Apply(cfg)
		}
	}
	p.Rebuild()
	return sub, nil
}
