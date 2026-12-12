package panel

import (
	"net/http"
	"strings"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func (w *webServer) listTemplates(rw http.ResponseWriter, r *http.Request) {
	ts, err := w.p.DB.Templates()
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	a := reqAdmin(r)
	if isSuperadmin(a) {
		writeJSON(rw, ts)
		return
	}
	out := make([]*store.Template, 0, len(ts))
	for _, t := range ts {
		if templateAllowedForAdmin(a, t) {
			out = append(out, t)
		}
	}
	writeJSON(rw, out)
}

func (w *webServer) getTemplate(rw http.ResponseWriter, r *http.Request) {
	t, err := w.p.DB.Template(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such template")
		return
	}
	if !templateAllowedForAdmin(reqAdmin(r), t) {
		writeErr(rw, 403, "template is not available for this reseller")
		return
	}
	writeJSON(rw, t)
}

func (w *webServer) saveTemplate(rw http.ResponseWriter, r *http.Request) {
	var in store.Template
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	id := pathID(r)
	t := &store.Template{Reset: "month", MaxDevices: 3, DurationDays: 30}
	if id != 0 {
		var err error
		if t, err = w.p.DB.Template(id); err != nil {
			writeErr(rw, 404, "no such template")
			return
		}
	}
	t.Name = strings.TrimSpace(in.Name)
	if t.Name == "" {
		writeErr(rw, 400, "enter a template name")
		return
	}
	if in.LimitGB < 0 || in.SpeedMbps < 0 || in.DurationDays < 0 {
		writeErr(rw, 400, "limits and duration cannot be negative")
		return
	}
	if in.MaxDevices < 0 || in.MaxDevices > 100 {
		writeErr(rw, 400, "max devices must be between 1 and 100")
		return
	}
	t.LimitGB = in.LimitGB
	t.SpeedMbps = in.SpeedMbps
	t.DurationDays = in.DurationDays
	if in.MaxDevices == 0 {
		t.MaxDevices = 3
	} else {
		t.MaxDevices = in.MaxDevices
	}
	switch in.Reset {
	case "never", "month", "week", "day":
		t.Reset = in.Reset
	default:
		t.Reset = "month"
	}
	t.AllGroups = in.AllGroups || len(in.Groups) == 0
	t.Groups = []int64{}
	if !t.AllGroups {
		gs, _ := w.p.DB.Groups()
		ok := map[int64]bool{}
		for _, g := range gs {
			ok[g.ID] = true
		}
		for _, gid := range in.Groups {
			if ok[gid] {
				t.Groups = append(t.Groups, gid)
			}
		}
	}
	t.OnHoldDefault = in.OnHoldDefault
	if err := w.p.DB.SaveTemplate(t); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	ev := "Template changed"
	if id == 0 {
		ev = "Template added"
	}
	w.audit(r, "change", ev, t.Name, "saved")
	writeJSON(rw, t)
}

func (w *webServer) deleteTemplate(rw http.ResponseWriter, r *http.Request) {
	t, err := w.p.DB.Template(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such template")
		return
	}
	if err := w.p.DB.DeleteTemplate(t.ID); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	w.audit(r, "change", "Template deleted", t.Name, "saved")
	writeJSON(rw, map[string]bool{"ok": true})
}
