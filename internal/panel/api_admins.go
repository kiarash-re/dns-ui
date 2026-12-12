package panel

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

type adminOut struct {
	*store.Admin
	ClientCount int     `json:"client_count"`
	AllocatedGB float64 `json:"allocated_gb"`
	UsedBytes   int64   `json:"used_bytes"`
}

func (w *webServer) adminView(ctx context.Context, a *store.Admin) adminOut {
	out := adminOut{Admin: a}
	cnt, alloc, used, err := w.p.DB.OwnerQuotaUsage(ctx, a.ID)
	if err == nil {
		out.ClientCount = cnt
		out.AllocatedGB = alloc
		out.UsedBytes = used
	}
	return out
}

func (w *webServer) listAdmins(rw http.ResponseWriter, r *http.Request) {
	admins, err := w.p.DB.Admins()
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out := make([]adminOut, 0, len(admins))
	for _, a := range admins {
		out = append(out, w.adminView(ctx, a))
	}
	writeJSON(rw, out)
}

func (w *webServer) createAdmin(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Username        string  `json:"username"`
		Password        string  `json:"password"`
		Role            string  `json:"role"`
		Enabled         *bool   `json:"enabled"`
		MaxClients      int     `json:"max_clients"`
		MaxTrafficGB    float64 `json:"max_traffic_gb"`
		AllowedGroupIDs []int64 `json:"allowed_group_ids"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	user := strings.TrimSpace(in.Username)
	if user == "" {
		writeErr(rw, 400, "enter a username")
		return
	}
	if err := store.PasswordOK(in.Password); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	role := strings.TrimSpace(in.Role)
	if role == "" {
		role = "reseller"
	}
	if role != "superadmin" && role != "reseller" {
		writeErr(rw, 400, "role must be superadmin or reseller")
		return
	}
	if in.MaxClients < 0 || in.MaxTrafficGB < 0 {
		writeErr(rw, 400, "quotas cannot be negative")
		return
	}
	hash, err := store.HashPassword(in.Password)
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	groups := filterValidGroups(w.p.DB, in.AllowedGroupIDs)
	a := &store.Admin{
		Username:        user,
		PassHash:        hash,
		Role:            role,
		Enabled:         enabled,
		MaxClients:      in.MaxClients,
		MaxTrafficGB:    in.MaxTrafficGB,
		AllowedGroupIDs: groups,
	}
	if err := w.p.DB.CreateAdmin(a); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	w.audit(r, "change", "Admin added", a.Username+" ("+a.Role+")", "saved")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	writeJSON(rw, w.adminView(ctx, a))
}

func (w *webServer) updateAdmin(rw http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	a, err := w.p.DB.Admin(id)
	if err != nil {
		writeErr(rw, 404, "no such admin")
		return
	}
	var in struct {
		Username        *string  `json:"username"`
		Password        *string  `json:"password"`
		Role            *string  `json:"role"`
		Enabled         *bool    `json:"enabled"`
		MaxClients      *int     `json:"max_clients"`
		MaxTrafficGB    *float64 `json:"max_traffic_gb"`
		AllowedGroupIDs *[]int64 `json:"allowed_group_ids"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	wasSuperEnabled := a.Enabled && a.IsSuperadmin()
	if in.Username != nil {
		u := strings.TrimSpace(*in.Username)
		if u == "" {
			writeErr(rw, 400, "enter a username")
			return
		}
		a.Username = u
	}
	if in.Role != nil {
		role := strings.TrimSpace(*in.Role)
		if role != "superadmin" && role != "reseller" {
			writeErr(rw, 400, "role must be superadmin or reseller")
			return
		}
		a.Role = role
	}
	if in.Enabled != nil {
		a.Enabled = *in.Enabled
	}
	if in.MaxClients != nil {
		if *in.MaxClients < 0 {
			writeErr(rw, 400, "quotas cannot be negative")
			return
		}
		a.MaxClients = *in.MaxClients
	}
	if in.MaxTrafficGB != nil {
		if *in.MaxTrafficGB < 0 {
			writeErr(rw, 400, "quotas cannot be negative")
			return
		}
		a.MaxTrafficGB = *in.MaxTrafficGB
	}
	if in.AllowedGroupIDs != nil {
		a.AllowedGroupIDs = filterValidGroups(w.p.DB, *in.AllowedGroupIDs)
	}
	nowSuperEnabled := a.Enabled && a.IsSuperadmin()
	if wasSuperEnabled && !nowSuperEnabled {
		n, err := w.p.DB.EnabledSuperadminCount()
		if err != nil {
			writeErr(rw, 500, err.Error())
			return
		}
		if n <= 1 {
			writeErr(rw, 400, "cannot disable or demote the last enabled superadmin")
			return
		}
	}
	passChanged := false
	if in.Password != nil && *in.Password != "" {
		if err := store.PasswordOK(*in.Password); err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
		h, err := store.HashPassword(*in.Password)
		if err != nil {
			writeErr(rw, 500, err.Error())
			return
		}
		a.PassHash = h
		passChanged = true
	}
	if err := w.p.DB.UpdateAdmin(a); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	if !a.Enabled || passChanged {
		w.p.DB.DeleteAdminSessions(a.ID)
	}
	w.audit(r, "change", "Admin changed", a.Username+" ("+a.Role+")", "saved")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	writeJSON(rw, w.adminView(ctx, a))
}

func (w *webServer) deleteAdmin(rw http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	if id == adminID(r) {
		writeErr(rw, 400, "cannot delete your own account")
		return
	}
	a, err := w.p.DB.Admin(id)
	if err != nil {
		writeErr(rw, 404, "no such admin")
		return
	}
	if a.Enabled && a.IsSuperadmin() {
		n, err := w.p.DB.EnabledSuperadminCount()
		if err != nil {
			writeErr(rw, 500, err.Error())
			return
		}
		if n <= 1 {
			writeErr(rw, 400, "cannot delete the last enabled superadmin")
			return
		}
	}
	if err := w.p.DB.DeleteAdmin(a.ID); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	w.audit(r, "change", "Admin deleted", a.Username, "saved")
	writeJSON(rw, map[string]bool{"ok": true})
}

func filterValidGroups(db *store.DB, ids []int64) []int64 {
	if len(ids) == 0 {
		return []int64{}
	}
	gs, _ := db.Groups()
	ok := make(map[int64]bool, len(gs))
	for _, g := range gs {
		ok[g.ID] = true
	}
	seen := map[int64]bool{}
	out := make([]int64, 0, len(ids))
	for _, gid := range ids {
		if ok[gid] && !seen[gid] {
			seen[gid] = true
			out = append(out, gid)
		}
	}
	return out
}
