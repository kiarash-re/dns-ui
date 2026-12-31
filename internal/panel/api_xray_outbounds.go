package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/xray"
)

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
