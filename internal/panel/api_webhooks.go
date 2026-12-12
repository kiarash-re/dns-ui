package panel

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/webhook"
)

type webhookOut struct {
	ID        int64    `json:"id"`
	Name      string   `json:"name"`
	URL       string   `json:"url"`
	HasSecret bool     `json:"has_secret"`
	Enabled   bool     `json:"enabled"`
	Events    []string `json:"events"`
	Created   int64    `json:"created"`
}

func webhookView(h *store.Webhook) webhookOut {
	evs := h.Events
	if evs == nil {
		evs = []string{}
	}
	return webhookOut{
		ID:        h.ID,
		Name:      h.Name,
		URL:       h.URL,
		HasSecret: h.Secret != "",
		Enabled:   h.Enabled,
		Events:    evs,
		Created:   h.Created,
	}
}

func (w *webServer) listWebhooks(rw http.ResponseWriter, r *http.Request) {
	hooks, err := w.p.DB.Webhooks()
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	out := make([]webhookOut, 0, len(hooks))
	for _, h := range hooks {
		out = append(out, webhookView(h))
	}
	writeJSON(rw, out)
}

func (w *webServer) saveWebhook(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Name        string   `json:"name"`
		URL         string   `json:"url"`
		Secret      string   `json:"secret"`
		ClearSecret bool     `json:"clear_secret"`
		Enabled     *bool    `json:"enabled"`
		Events      []string `json:"events"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	id := pathID(r)
	h := &store.Webhook{Enabled: true}
	if id != 0 {
		var err error
		if h, err = w.p.DB.Webhook(id); err != nil {
			writeErr(rw, 404, "no such webhook")
			return
		}
	}
	h.Name = strings.TrimSpace(in.Name)
	if h.Name == "" {
		writeErr(rw, 400, "enter a webhook name")
		return
	}
	rawURL := strings.TrimSpace(in.URL)
	if _, err := probe.ValidateWebhookURL(rawURL, false); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	h.URL = rawURL
	if in.ClearSecret {
		h.Secret = ""
	} else if in.Secret != "" {
		h.Secret = in.Secret
	}
	if in.Enabled != nil {
		h.Enabled = *in.Enabled
	}
	events := make([]string, 0, len(in.Events))
	seen := map[string]bool{}
	for _, ev := range in.Events {
		ev = strings.TrimSpace(ev)
		if ev == "" || seen[ev] {
			continue
		}
		if !webhook.ValidEvent(ev) {
			writeErr(rw, 400, "unknown webhook event: "+ev)
			return
		}
		seen[ev] = true
		events = append(events, ev)
	}
	h.Events = events
	if err := w.p.DB.SaveWebhook(h); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	ev := "Webhook changed"
	if id == 0 {
		ev = "Webhook added"
	}
	w.audit(r, "change", ev, h.Name, "saved")
	writeJSON(rw, webhookView(h))
}

func (w *webServer) deleteWebhook(rw http.ResponseWriter, r *http.Request) {
	h, err := w.p.DB.Webhook(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such webhook")
		return
	}
	if err := w.p.DB.DeleteWebhook(h.ID); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	w.audit(r, "change", "Webhook deleted", h.Name, "saved")
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) testWebhook(rw http.ResponseWriter, r *http.Request) {
	h, err := w.p.DB.Webhook(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such webhook")
		return
	}
	d := w.p.Webhooks
	if d == nil {
		d = webhook.New(w.p.DB, w.p.Log)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	status, err := d.SendTest(ctx, h)
	if err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	w.audit(r, "change", "Webhook tested", h.Name, "ok")
	writeJSON(rw, map[string]any{"ok": true, "status": status})
}
