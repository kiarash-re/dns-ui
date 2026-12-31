package panel

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

type clientOut struct {
	*store.Client
	CCs             []string `json:"ccs"`
	Blocked         bool     `json:"blocked"`
	Throttled       bool     `json:"throttled"`
	ActiveDevices   int      `json:"active_devices"`
	EffectiveStatus string   `json:"effective_status"`
}

func (w *webServer) clientView(c *store.Client) clientOut {
	o := clientOut{Client: c, Blocked: clientBlocked(c), EffectiveStatus: c.EffectiveStatus(time.Now())}
	o.Throttled = !o.Blocked && c.Status != "on_hold" && c.LimitGB > 0 && float64(c.UsedBytes) >= c.LimitGB*1e9
	if w.p.DNS != nil {
		o.ActiveDevices = w.p.DNS.LearnedCount(c.ID)
	}
	for _, ip := range c.IPs {
		s := ip
		if p, err := netip.ParsePrefix(ip); err == nil {
			s = p.Addr().String()
		}
		cc := ""
		if a, err := netip.ParseAddr(s); err == nil {
			cc = w.p.Country(a)
		}
		o.CCs = append(o.CCs, cc)
	}
	if o.CCs == nil {
		o.CCs = []string{}
	}
	return o
}

func (w *webServer) listClients(rw http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	paged := q.Has("page") || q.Has("limit")
	in := store.ClientSearch{Query: strings.TrimSpace(q.Get("q")), Status: q.Get("status"), Sort: q.Get("sort")}
	if admin := reqAdmin(r); admin != nil && !isSuperadmin(admin) {
		in.OwnerID = &admin.ID
	}
	if paged {
		in.Page, in.Limit = 1, 50
		for _, option := range []struct {
			name string
			dest *int
			max  int
		}{{"page", &in.Page, 1_000_000_000}, {"limit", &in.Limit, 200}} {
			if v := q.Get(option.name); v != "" {
				n, err := strconv.Atoi(v)
				if err != nil || n < 1 || n > option.max {
					writeErr(rw, 400, "invalid "+option.name)
					return
				}
				*option.dest = n
			}
		}
		if in.Sort == "" {
			in.Sort = "name"
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	cs, total, err := w.p.DB.SearchClients(ctx, in)
	if err != nil {
		if errors.Is(err, store.ErrClientSearch) {
			writeErr(rw, 400, err.Error())
			return
		}
		writeErr(rw, 500, err.Error())
		return
	}
	out := make([]clientOut, 0, len(cs))
	for _, c := range cs {
		out = append(out, w.clientView(c))
	}
	if paged {
		writeJSON(rw, map[string]any{"items": out, "total": total, "page": in.Page, "limit": in.Limit})
		return
	}
	writeJSON(rw, out)
}

func (w *webServer) getClient(rw http.ResponseWriter, r *http.Request) {
	c, err := w.p.DB.Client(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such client")
		return
	}
	if !canAccessClient(reqAdmin(r), c) {
		writeErr(rw, 403, "forbidden")
		return
	}
	writeJSON(rw, w.clientView(c))
}

func (w *webServer) saveClient(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		store.Client
		OwnerID    json.RawMessage `json:"owner_id"` // omitted preserves ownership, null clears it
		Enabled    *bool           `json:"enabled"`
		TemplateID int64           `json:"template_id"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	admin := reqAdmin(r)
	if admin != nil && !isSuperadmin(admin) {
		defer w.p.lockOwner(admin.ID)()
	}
	id := pathID(r)
	c := &store.Client{Reset: "month", Status: "active", Enabled: true}
	var existing *store.Client
	if id != 0 {
		var err error
		if c, err = w.p.DB.Client(id); err != nil {
			writeErr(rw, 404, "no such client")
			return
		}
		if !canAccessClient(admin, c) {
			writeErr(rw, 403, "forbidden")
			return
		}
		cp := *c
		existing = &cp
	}
	if in.TemplateID > 0 {
		tpl, err := w.p.DB.Template(in.TemplateID)
		if err != nil {
			writeErr(rw, 404, "no such template")
			return
		}
		if !templateAllowedForAdmin(admin, tpl) {
			writeErr(rw, 403, "template is not allowed for this reseller")
			return
		}
		applyTemplateToClient(c, tpl, time.Now())
		if in.LimitGB == 0 {
			in.LimitGB = c.LimitGB
		}
		if in.SpeedMbps == 0 {
			in.SpeedMbps = c.SpeedMbps
		}
		if in.Reset == "" {
			in.Reset = c.Reset
		}
		if in.Expires == "" {
			in.Expires = c.Expires
		}
		if in.Status == "" {
			in.Status = c.Status
		}
		if in.OnHoldDays == 0 {
			in.OnHoldDays = c.OnHoldDays
		}
		if in.MaxDevices == 0 {
			in.MaxDevices = c.MaxDevices
		}
		if !in.AllGroups && len(in.Groups) == 0 {
			in.AllGroups = c.AllGroups
			in.Groups = c.Groups
		}
	}
	c.Name = strings.TrimSpace(in.Name)
	if c.Name == "" {
		writeErr(rw, 400, "enter a name")
		return
	}
	if in.Enabled != nil {
		c.Enabled = *in.Enabled
	}
	c.IPs = nil
	seen := map[string]bool{}
	for _, s := range in.IPs {
		if strings.TrimSpace(s) == "" {
			continue
		}
		v, ok := validIPOrPrefix(s)
		if !ok {
			writeErr(rw, 400, s+" is not an IP address or range")
			return
		}
		if !seen[v] {
			seen[v] = true
			c.IPs = append(c.IPs, v)
		}
	}
	allowEmptyIPs := config.LoadGeneral(w.p.DB).ClientPortal
	if !allowEmptyIPs {
		for _, l := range config.LoadDNS(w.p.DB).Listeners {
			if l.Enabled && (l.Proto == "doh" || l.Proto == "dot") {
				allowEmptyIPs = true
				break
			}
		}
	}
	if len(c.IPs) == 0 && !allowEmptyIPs {
		writeErr(rw, 400, "enter at least one IP")
		return
	}
	if c.IPs == nil {
		c.IPs = []string{}
	}
	validIn := filterValidGroups(w.p.DB, in.Groups)
	if !in.AllGroups && len(in.Groups) > 0 && len(validIn) == 0 {
		writeErr(rw, 400, "none of the selected DNS groups exist")
		return
	}
	c.AllGroups = in.AllGroups || (isSuperadmin(admin) && len(in.Groups) == 0)
	c.Groups = []int64{}
	if !c.AllGroups {
		c.Groups = validIn
	}
	if !finiteNonNeg(in.LimitGB) || !finiteNonNeg(in.SpeedMbps) {
		writeErr(rw, 400, "limits cannot be negative")
		return
	}
	if in.MaxDevices < 0 || in.MaxDevices > 100 {
		writeErr(rw, 400, "max devices must be between 1 and 100")
		return
	}
	if in.MaxDevices == 0 {
		c.MaxDevices = 3
	} else {
		c.MaxDevices = in.MaxDevices
	}
	c.LimitGB, c.SpeedMbps = in.LimitGB, in.SpeedMbps
	switch in.Reset {
	case "never", "month", "week", "day":
		c.Reset = in.Reset
	default:
		c.Reset = "month"
	}
	c.Expires = strings.TrimSpace(in.Expires)
	if c.Expires != "" {
		if _, err := time.Parse("2006-01-02", c.Expires); err != nil {
			writeErr(rw, 400, "the expiry date must look like 2027-03-01")
			return
		}
	}
	if in.OnHoldDays < 0 || in.OnHoldDays > 3650 {
		writeErr(rw, 400, "on_hold_days must be between 0 and 3650")
		return
	}
	c.OnHoldDays = in.OnHoldDays
	if in.Status != "" {
		switch in.Status {
		case "active", "on_hold", "disabled", "expired", "limited":
			c.Status = in.Status
		default:
			writeErr(rw, 400, "invalid client status")
			return
		}
	}
	if !c.Enabled {
		c.Status = "disabled"
	} else if c.Status == "disabled" || c.Status == "" {
		c.Status = "active"
	}
	if in.NextPlan != nil {
		np, err := normalizeNextPlan(w.p.DB, r.Context(), admin, in.NextPlan, existing)
		if err != nil {
			writeErr(rw, 400, "next_plan: "+err.Error())
			return
		}
		c.NextPlan = np
	} else {
		c.NextPlan = nil
	}
	if !isSuperadmin(admin) {
		ownerID := admin.ID
		c.OwnerID = &ownerID
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		if err := validateResellerClient(ctx, w.p.DB, admin, c.AllGroups, c.Groups, c.LimitGB, c.NextPlan, existing, 0, 0); err != nil {
			writeErr(rw, 403, err.Error())
			return
		}
	} else if in.OwnerID != nil {
		var ownerID *int64
		if err := json.Unmarshal(in.OwnerID, &ownerID); err != nil {
			writeErr(rw, 400, "invalid owner_id")
			return
		}
		c.OwnerID = ownerID
	}
	transferred := existing != nil && ((existing.OwnerID == nil) != (c.OwnerID == nil) ||
		(existing.OwnerID != nil && c.OwnerID != nil && *existing.OwnerID != *c.OwnerID))
	if transferred {
		if c.AuthKey != "" {
			c.AuthKey = store.RandomAlnum(24)
		}
		// A full client PUT can echo the old portal registration alongside
		// static addresses. Do not silently convert it into a static grant.
		if ip, err := netip.ParseAddr(existing.AuthIP); err == nil {
			host := netip.PrefixFrom(ip, ip.BitLen()).String()
			c.IPs = slices.DeleteFunc(c.IPs, func(s string) bool { return s == ip.String() || s == host })
		}
		c.AuthIP = ""
	}
	if err := w.p.DB.SaveClient(c); err != nil {
		if errors.Is(err, store.ErrAddressConflict) || errors.Is(err, store.ErrOwnerQuota) {
			writeErr(rw, http.StatusConflict, err.Error())
			return
		}
		writeErr(rw, 500, err.Error())
		return
	}
	if transferred && w.p.DNS != nil {
		// syncClients only updates the IP index when no engine is running.
		if w.p.Engine == nil {
			w.p.DNS.UpdateClients([]dnssrv.ClientUpdate{dnsClient(c)}, nil)
		}
		// Prune before syncClients rebuilds the engine's merged IP list.
		keep := make(map[int64]bool)
		for id := range w.p.DNS.AllLearned() {
			keep[id] = true
		}
		delete(keep, c.ID)
		w.p.DNS.PruneLearned(keep)
	}
	w.p.syncClients(c.ID)
	ev := "Client changed"
	if id == 0 {
		ev = "Client added"
	}
	w.audit(r, "change", ev, c.Name, "saved")
	writeJSON(rw, w.clientView(c))
}

func (w *webServer) toggleClient(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	admin := reqAdmin(r)
	if admin != nil && !isSuperadmin(admin) {
		defer w.p.lockOwner(admin.ID)()
	}
	c, err := w.p.DB.Client(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such client")
		return
	}
	if !canAccessClient(admin, c) {
		writeErr(rw, 403, "forbidden")
		return
	}
	c.Enabled = in.Enabled
	if in.Enabled && c.Status == "disabled" {
		c.Status = "active"
	} else if !in.Enabled {
		c.Status = "disabled"
	}
	if err := w.p.DB.SaveClient(c); err != nil {
		if errors.Is(err, store.ErrAddressConflict) || errors.Is(err, store.ErrOwnerQuota) {
			writeErr(rw, http.StatusConflict, err.Error())
			return
		}
		writeErr(rw, 500, err.Error())
		return
	}
	w.p.syncClients(c.ID)
	state := "disabled"
	if in.Enabled {
		state = "enabled"
	}
	w.audit(r, "change", "Client changed", c.Name+": "+state, "saved")
	writeJSON(rw, w.clientView(c))
}

func (w *webServer) deleteClient(rw http.ResponseWriter, r *http.Request) {
	c, err := w.p.DB.Client(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such client")
		return
	}
	if !canAccessClient(reqAdmin(r), c) {
		writeErr(rw, 403, "forbidden")
		return
	}
	if err := w.p.DB.DeleteClient(c.ID); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	w.p.syncClients(c.ID)
	w.audit(r, "change", "Client deleted", c.Name, "saved")
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) resetClient(rw http.ResponseWriter, r *http.Request) {
	c, err := w.p.DB.Client(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such client")
		return
	}
	if !canAccessClient(reqAdmin(r), c) {
		writeErr(rw, 403, "forbidden")
		return
	}
	if err := w.p.DB.ResetClientUsage(c.ID); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	w.p.syncClients(c.ID)
	w.audit(r, "change", "Client changed", c.Name+": usage reset", "saved")
	c, err = w.p.DB.Client(c.ID)
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	writeJSON(rw, w.clientView(c))
}

func parseAsPrefix(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}
