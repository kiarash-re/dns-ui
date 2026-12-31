package panel

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/xray"
)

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
