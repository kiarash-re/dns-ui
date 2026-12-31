package panel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/xray"
)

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
