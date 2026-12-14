package panel

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func writeClientSaveErr(rw http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrAddressConflict) || errors.Is(err, store.ErrOwnerQuota) {
		writeErr(rw, http.StatusConflict, err.Error())
		return
	}
	writeErr(rw, http.StatusInternalServerError, err.Error())
}

func (w *webServer) bulkClients(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		IDs        []int64 `json:"ids"`
		Action     string  `json:"action"`
		Days       int     `json:"days"`
		AllGroups  bool    `json:"all_groups"`
		Groups     []int64 `json:"groups"`
		TemplateID int64   `json:"template_id"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	if len(in.IDs) == 0 {
		writeErr(rw, 400, "select at least one client")
		return
	}
	if len(in.IDs) > 1000 {
		writeErr(rw, 400, "at most 1000 clients per bulk action")
		return
	}
	// Deduplicate IDs
	seen := map[int64]bool{}
	ids := make([]int64, 0, len(in.IDs))
	for _, id := range in.IDs {
		if id > 0 && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		writeErr(rw, 400, "select at least one valid client")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	admin := reqAdmin(r)
	if admin != nil && !isSuperadmin(admin) {
		defer w.p.lockOwner(admin.ID)()
	}
	clients, err := w.p.DB.ClientsByID(ctx, ids)
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	if len(clients) != len(ids) {
		writeErr(rw, 404, "one or more selected clients do not exist")
		return
	}
	for _, c := range clients {
		if !canAccessClient(admin, c) {
			writeErr(rw, 403, "forbidden: one or more selected clients belong to another admin")
			return
		}
	}

	action := strings.ToLower(strings.TrimSpace(in.Action))
	var tpl *store.Template
	if action == "applytemplate" || action == "apply_template" {
		if in.TemplateID <= 0 {
			writeErr(rw, 400, "template_id is required")
			return
		}
		tpl, err = w.p.DB.Template(in.TemplateID)
		if err != nil {
			writeErr(rw, 404, "no such template")
			return
		}
		if !templateAllowedForAdmin(admin, tpl) {
			writeErr(rw, 403, "template is not allowed for this reseller")
			return
		}
		if !isSuperadmin(admin) && admin.MaxTrafficGB > 0 {
			_, curAlloc, _, err := w.p.DB.OwnerQuotaUsage(ctx, admin.ID)
			if err != nil {
				writeErr(rw, 500, err.Error())
				return
			}
			deltaGB := 0.0
			for _, c := range clients {
				oldEff := effectiveClientLimitGB(c.LimitGB, c.NextPlan)
				newEff := effectiveClientLimitGB(tpl.LimitGB, c.NextPlan)
				deltaGB += newEff - oldEff
			}
			if curAlloc+deltaGB > admin.MaxTrafficGB+1e-9 {
				writeErr(rw, 400, fmt.Sprintf("reseller traffic quota exceeded (%.1f / %.1f GB)", curAlloc+deltaGB, admin.MaxTrafficGB))
				return
			}
		}
	}

	var validGroups []int64
	if action == "setgroups" || action == "set_groups" {
		validGroups = filterValidGroups(w.p.DB, in.Groups)
		if !in.AllGroups && len(in.Groups) > 0 && len(validGroups) == 0 {
			writeErr(rw, 400, "none of the selected DNS groups exist")
			return
		}
		if err := resellerGroupsAllowed(admin, in.AllGroups, validGroups); err != nil {
			writeErr(rw, 403, err.Error())
			return
		}
	}

	if (action == "extenddays" || action == "extend_days") && (in.Days < 1 || in.Days > 3650) {
		writeErr(rw, 400, "days must be between 1 and 3650")
		return
	}

	now := time.Now().UTC()
	switch action {
	case "enable":
		for _, c := range clients {
			c.Enabled = true
			if c.Status == "disabled" {
				c.Status = "active"
			}
		}
		if err := w.p.DB.BulkSaveClients(ctx, clients); err != nil {
			writeClientSaveErr(rw, err)
			return
		}
	case "disable":
		for _, c := range clients {
			c.Enabled = false
			c.Status = "disabled"
		}
		if err := w.p.DB.BulkSaveClients(ctx, clients); err != nil {
			writeClientSaveErr(rw, err)
			return
		}
	case "delete":
		if err := w.p.DB.BulkDeleteClients(ctx, ids); err != nil {
			writeErr(rw, 500, err.Error())
			return
		}
	case "resetusage", "reset_usage":
		if err := w.p.DB.BulkResetClientUsage(ctx, ids); err != nil {
			writeErr(rw, 500, err.Error())
			return
		}
	case "extenddays", "extend_days":
		for _, c := range clients {
			base := now
			if c.Expires != "" {
				if parsed, err := time.Parse("2006-01-02", c.Expires); err == nil && parsed.After(now) {
					base = parsed
				}
			}
			c.Expires = base.AddDate(0, 0, in.Days).Format("2006-01-02")
			if c.Status == "expired" && c.Enabled {
				c.Status = "active"
			}
		}
		if err := w.p.DB.BulkSaveClients(ctx, clients); err != nil {
			writeClientSaveErr(rw, err)
			return
		}
	case "setgroups", "set_groups":
		for _, c := range clients {
			c.AllGroups = in.AllGroups || (isSuperadmin(admin) && len(validGroups) == 0)
			if c.AllGroups {
				c.Groups = []int64{}
			} else {
				c.Groups = validGroups
			}
		}
		if err := w.p.DB.BulkSaveClients(ctx, clients); err != nil {
			writeClientSaveErr(rw, err)
			return
		}
	case "applytemplate", "apply_template":
		for _, c := range clients {
			applyTemplateToClient(c, tpl, now)
		}
		if err := w.p.DB.BulkSaveClients(ctx, clients); err != nil {
			writeClientSaveErr(rw, err)
			return
		}
	default:
		writeErr(rw, 400, "unknown bulk action: "+action)
		return
	}

	affected := len(clients)
	w.p.syncClients(ids...)
	w.audit(r, "change", "Clients bulk "+action, fmt.Sprintf("%d client(s)", affected), "saved")
	writeJSON(rw, map[string]any{"ok": true, "affected": affected})
}

func applyTemplateToClient(c *store.Client, t *store.Template, now time.Time) {
	c.LimitGB = t.LimitGB
	c.SpeedMbps = t.SpeedMbps
	c.Reset = t.Reset
	c.AllGroups = t.AllGroups
	if t.AllGroups {
		c.Groups = []int64{}
	} else {
		c.Groups = append([]int64(nil), t.Groups...)
	}
	c.MaxDevices = t.MaxDevices
	if c.MaxDevices <= 0 {
		c.MaxDevices = 3
	}
	if t.OnHoldDefault {
		c.Enabled = true
		c.Status = "on_hold"
		c.OnHoldDays = t.DurationDays
		c.Expires = ""
	} else {
		c.OnHoldDays = 0
		if t.DurationDays > 0 {
			c.Expires = now.AddDate(0, 0, t.DurationDays).Format("2006-01-02")
		} else {
			c.Expires = ""
		}
		if c.Enabled && (c.Status == "on_hold" || c.Status == "expired") {
			c.Status = "active"
		}
	}
}

func csvSafe(s string) string {
	if s != "" && (s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@' || s[0] == '\t' || s[0] == '\r') {
		return "'" + s
	}
	return s
}

func (w *webServer) exportClients(rw http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		writeErr(rw, 400, "format must be csv or json")
		return
	}
	includePortal := q.Get("portal") == "1" || q.Get("portal") == "true"

	in := store.ClientSearch{
		Query:  strings.TrimSpace(q.Get("q")),
		Status: q.Get("status"),
		Sort:   q.Get("sort"),
	}
	admin := reqAdmin(r)
	if !isSuperadmin(admin) {
		in.OwnerID = &admin.ID
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	cs, _, err := w.p.DB.SearchClients(ctx, in)
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}

	portalBase := ""
	if includePortal {
		gen := config.LoadGeneral(w.p.DB)
		if gen.ClientPortal {
			portalBase = w.portalURL(r, "")
		}
	}

	if format == "json" {
		type exportItem struct {
			Name       string   `json:"name"`
			Enabled    bool     `json:"enabled"`
			Status     string   `json:"status"`
			OnHoldDays int      `json:"on_hold_days,omitempty"`
			IPs        []string `json:"ips"`
			AllGroups  bool     `json:"all_groups"`
			Groups     []int64  `json:"groups"`
			LimitGB    float64  `json:"limit_gb"`
			SpeedMbps  float64  `json:"speed_mbps"`
			Reset      string   `json:"reset"`
			Expires    string   `json:"expires"`
			MaxDevices int      `json:"max_devices"`
			UsedBytes  int64    `json:"used_bytes"`
			PortalURL  string   `json:"portal_url,omitempty"`
		}
		items := make([]exportItem, 0, len(cs))
		for _, c := range cs {
			item := exportItem{
				Name:       c.Name,
				Enabled:    c.Enabled,
				Status:     c.EffectiveStatus(time.Now()),
				OnHoldDays: c.OnHoldDays,
				IPs:        c.IPs,
				AllGroups:  c.AllGroups,
				Groups:     c.Groups,
				LimitGB:    c.LimitGB,
				SpeedMbps:  c.SpeedMbps,
				Reset:      c.Reset,
				Expires:    c.Expires,
				MaxDevices: c.EffectiveMaxDevices(),
				UsedBytes:  c.UsedBytes,
			}
			if portalBase != "" && c.AuthKey != "" {
				item.PortalURL = portalBase + "#" + c.AuthKey
			}
			items = append(items, item)
		}
		rw.Header().Set("Content-Type", "application/json")
		rw.Header().Set("Content-Disposition", `attachment; filename="dns-ui-clients.json"`)
		_ = json.NewEncoder(rw).Encode(items)
		return
	}

	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	hdr := []string{"name", "enabled", "status", "on_hold_days", "ips", "all_groups", "groups", "limit_gb", "speed_mbps", "reset", "expires", "max_devices", "used_bytes"}
	if includePortal {
		hdr = append(hdr, "portal_url")
	}
	_ = cw.Write(hdr)
	for _, c := range cs {
		gstrs := make([]string, len(c.Groups))
		for i, g := range c.Groups {
			gstrs[i] = strconv.FormatInt(g, 10)
		}
		row := []string{
			csvSafe(c.Name),
			strconv.FormatBool(c.Enabled),
			c.EffectiveStatus(time.Now()),
			strconv.Itoa(c.OnHoldDays),
			strings.Join(c.IPs, ";"),
			strconv.FormatBool(c.AllGroups),
			strings.Join(gstrs, ";"),
			strconv.FormatFloat(c.LimitGB, 'f', -1, 64),
			strconv.FormatFloat(c.SpeedMbps, 'f', -1, 64),
			c.Reset,
			c.Expires,
			strconv.Itoa(c.EffectiveMaxDevices()),
			strconv.FormatInt(c.UsedBytes, 10),
		}
		if includePortal {
			u := ""
			if portalBase != "" && c.AuthKey != "" {
				u = portalBase + "#" + c.AuthKey
			}
			row = append(row, u)
		}
		_ = cw.Write(row)
	}
	cw.Flush()
	rw.Header().Set("Content-Type", "text/csv; charset=utf-8")
	rw.Header().Set("Content-Disposition", `attachment; filename="dns-ui-clients.csv"`)
	_, _ = rw.Write(buf.Bytes())
}

type importClientRow struct {
	Name       string   `json:"name"`
	Enabled    *bool    `json:"enabled"`
	Status     string   `json:"status"`
	OnHoldDays int      `json:"on_hold_days"`
	IPs        []string `json:"ips"`
	AllGroups  *bool    `json:"all_groups"`
	Groups     []int64  `json:"groups"`
	LimitGB    *float64 `json:"limit_gb"`
	SpeedMbps  *float64 `json:"speed_mbps"`
	Reset      string   `json:"reset"`
	Expires    string   `json:"expires"`
	MaxDevices int      `json:"max_devices"`
	Invalid    string   `json:"-"`
}

func parseImportCSV(data string) ([]importClientRow, error) {
	cr := csv.NewReader(strings.NewReader(strings.TrimSpace(data)))
	cr.TrimLeadingSpace = true
	cr.FieldsPerRecord = -1
	records, err := cr.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("invalid CSV: %w", err)
	}
	if len(records) < 2 {
		return nil, fmt.Errorf("CSV must include a header row and at least one client")
	}
	col := map[string]int{}
	for i, h := range records[0] {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	get := func(rec []string, name string) string {
		i, ok := col[name]
		if !ok || i >= len(rec) {
			return ""
		}
		return strings.TrimSpace(rec[i])
	}
	out := make([]importClientRow, 0, len(records)-1)
	for _, rec := range records[1:] {
		if len(rec) == 0 || (len(rec) == 1 && strings.TrimSpace(rec[0]) == "") {
			continue
		}
		row := importClientRow{
			Name:    get(rec, "name"),
			Status:  get(rec, "status"),
			Reset:   get(rec, "reset"),
			Expires: get(rec, "expires"),
		}
		if v := get(rec, "enabled"); v != "" {
			b := v == "true" || v == "1" || v == "yes"
			row.Enabled = &b
		}
		if v := get(rec, "on_hold_days"); v != "" {
			row.OnHoldDays, _ = strconv.Atoi(v)
		}
		if v := get(rec, "ips"); v != "" {
			for _, ip := range strings.FieldsFunc(v, func(r rune) bool { return r == ';' || r == ',' || r == ' ' }) {
				if ip != "" {
					row.IPs = append(row.IPs, ip)
				}
			}
		}
		if v := get(rec, "all_groups"); v != "" {
			b := v == "true" || v == "1" || v == "yes"
			row.AllGroups = &b
		}
		if v := get(rec, "groups"); v != "" {
			for _, gs := range strings.FieldsFunc(v, func(r rune) bool { return r == ';' || r == ',' }) {
				if gid, err := strconv.ParseInt(strings.TrimSpace(gs), 10, 64); err == nil && gid > 0 {
					row.Groups = append(row.Groups, gid)
				}
			}
		}
		if v := get(rec, "limit_gb"); v != "" {
			if f, err := strconv.ParseFloat(v, 64); err == nil && finiteNonNeg(f) {
				row.LimitGB = &f
			} else {
				row.Invalid = "invalid limit_gb"
			}
		}
		if v := get(rec, "speed_mbps"); v != "" {
			if f, err := strconv.ParseFloat(v, 64); err == nil && finiteNonNeg(f) {
				row.SpeedMbps = &f
			} else {
				row.Invalid = "invalid speed_mbps"
			}
		}
		if v := get(rec, "max_devices"); v != "" {
			row.MaxDevices, _ = strconv.Atoi(v)
		}
		out = append(out, row)
	}
	return out, nil
}

func (w *webServer) importClients(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Format     string            `json:"format"`
		Data       string            `json:"data"`
		Items      []importClientRow `json:"items"`
		DryRun     bool              `json:"dry_run"`
		TemplateID int64             `json:"template_id"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	rows := in.Items
	if len(rows) == 0 {
		format := strings.ToLower(strings.TrimSpace(in.Format))
		if format == "" {
			if strings.HasPrefix(strings.TrimSpace(in.Data), "[") {
				format = "json"
			} else {
				format = "csv"
			}
		}
		switch format {
		case "json":
			if err := json.Unmarshal([]byte(in.Data), &rows); err != nil {
				writeErr(rw, 400, "invalid JSON array: "+err.Error())
				return
			}
		case "csv":
			var err error
			rows, err = parseImportCSV(in.Data)
			if err != nil {
				writeErr(rw, 400, err.Error())
				return
			}
		default:
			writeErr(rw, 400, "format must be csv or json")
			return
		}
	}
	if len(rows) == 0 {
		writeErr(rw, 400, "no clients to import")
		return
	}
	if len(rows) > 1000 {
		writeErr(rw, 400, "at most 1000 clients per import")
		return
	}

	admin := reqAdmin(r)
	if admin != nil && !isSuperadmin(admin) {
		defer w.p.lockOwner(admin.ID)()
	}
	var tpl *store.Template
	if in.TemplateID > 0 {
		var err error
		tpl, err = w.p.DB.Template(in.TemplateID)
		if err != nil {
			writeErr(rw, 404, "no such template")
			return
		}
		if !templateAllowedForAdmin(admin, tpl) {
			writeErr(rw, 403, "template is not allowed for this reseller")
			return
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

	existing, err := w.p.DB.Clients()
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	existingNames := map[string]bool{}
	var existingPrefixes []struct {
		pf   netip.Prefix
		name string
	}
	for _, o := range existing {
		existingNames[strings.ToLower(o.Name)] = true
		for _, ip := range o.IPs {
			if pf, ok := parseAsPrefix(ip); ok {
				shown := o.Name
				if !canAccessClient(admin, o) {
					shown = ""
				}
				existingPrefixes = append(existingPrefixes, struct {
					pf   netip.Prefix
					name string
				}{pf, shown})
			}
		}
	}

	type importIssue struct {
		Row   int    `json:"row"`
		Name  string `json:"name"`
		Error string `json:"error"`
	}
	var toCreate []*store.Client
	var issues []importIssue
	var conflicts []importIssue
	batchNames := map[string]bool{}
	var batchPrefixes []struct {
		pf   netip.Prefix
		name string
	}
	now := time.Now().UTC()
	extraGB := 0.0
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var ownerCount int
	var ownerAllocGB float64
	if !isSuperadmin(admin) {
		var qerr error
		ownerCount, ownerAllocGB, _, qerr = w.p.DB.OwnerQuotaUsage(ctx, admin.ID)
		if qerr != nil {
			writeErr(rw, 500, qerr.Error())
			return
		}
	}

	for idx, row := range rows {
		rowNum := idx + 1
		name := strings.TrimSpace(row.Name)
		if name == "" {
			issues = append(issues, importIssue{Row: rowNum, Error: "missing name"})
			continue
		}
		low := strings.ToLower(name)
		if existingNames[low] || batchNames[low] {
			conflicts = append(conflicts, importIssue{Row: rowNum, Name: name, Error: "duplicate client name"})
			continue
		}
		if row.Invalid != "" {
			issues = append(issues, importIssue{Row: rowNum, Name: name, Error: row.Invalid})
			continue
		}
		if (row.LimitGB != nil && !finiteNonNeg(*row.LimitGB)) || (row.SpeedMbps != nil && !finiteNonNeg(*row.SpeedMbps)) ||
			row.MaxDevices < 0 || row.MaxDevices > 100 || row.OnHoldDays < 0 || row.OnHoldDays > 3650 {
			issues = append(issues, importIssue{Row: rowNum, Name: name, Error: "limits, devices or on-hold days out of range"})
			continue
		}
		switch row.Reset {
		case "", "never", "month", "week", "day":
		default:
			issues = append(issues, importIssue{Row: rowNum, Name: name, Error: "invalid reset"})
			continue
		}
		switch row.Status {
		case "", "active", "on_hold", "disabled":
		default:
			issues = append(issues, importIssue{Row: rowNum, Name: name, Error: "invalid status"})
			continue
		}
		c := &store.Client{
			Name:       name,
			Enabled:    true,
			Status:     "active",
			Reset:      "month",
			MaxDevices: 3,
			IPs:        []string{},
			Groups:     []int64{},
		}
		if tpl != nil {
			applyTemplateToClient(c, tpl, now)
		}
		if row.Enabled != nil {
			c.Enabled = *row.Enabled
		}
		if row.Status != "" {
			c.Status = strings.ToLower(strings.TrimSpace(row.Status))
		}
		if row.OnHoldDays > 0 {
			c.OnHoldDays = row.OnHoldDays
		}
		if row.LimitGB != nil {
			c.LimitGB = *row.LimitGB
		}
		if row.SpeedMbps != nil {
			c.SpeedMbps = *row.SpeedMbps
		}
		if row.Reset != "" {
			c.Reset = row.Reset
		}
		if row.Expires != "" {
			if _, err := time.Parse("2006-01-02", row.Expires); err != nil {
				issues = append(issues, importIssue{Row: rowNum, Name: name, Error: "invalid expiry date"})
				continue
			}
			c.Expires = row.Expires
		}
		if row.MaxDevices > 0 {
			c.MaxDevices = row.MaxDevices
		}
		if row.AllGroups != nil {
			c.AllGroups = *row.AllGroups
		}
		if len(row.Groups) > 0 {
			c.Groups = filterValidGroups(w.p.DB, row.Groups)
			if row.AllGroups == nil {
				c.AllGroups = false
			}
		} else if tpl == nil && row.AllGroups == nil && isSuperadmin(admin) {
			c.AllGroups = true
		}

		ipErr := ""
		conflictErr := ""
		var rowPrefixes []netip.Prefix
		seenIP := map[string]bool{}
		for _, rawIP := range row.IPs {
			v, ok := validIPOrPrefix(rawIP)
			if !ok {
				ipErr = rawIP + " is not a valid IP/CIDR"
				break
			}
			if seenIP[v] {
				continue
			}
			seenIP[v] = true
			c.IPs = append(c.IPs, v)
			if pf, ok := parseAsPrefix(v); ok {
				rowPrefixes = append(rowPrefixes, pf)
			}
		}
		if ipErr != "" {
			issues = append(issues, importIssue{Row: rowNum, Name: name, Error: ipErr})
			continue
		}
		if len(c.IPs) == 0 && !allowEmptyIPs {
			issues = append(issues, importIssue{Row: rowNum, Name: name, Error: "at least one IP is required"})
			continue
		}
		for _, rpf := range rowPrefixes {
			for _, ep := range existingPrefixes {
				if rpf.Overlaps(ep.pf) {
					conflictErr = "IP overlaps an existing client"
					if ep.name != "" {
						conflictErr += " " + ep.name
					}
					break
				}
			}
			if conflictErr != "" {
				break
			}
			for _, bp := range batchPrefixes {
				if rpf.Overlaps(bp.pf) {
					conflictErr = "IP overlaps imported row " + bp.name
					break
				}
			}
			if conflictErr != "" {
				break
			}
		}
		if conflictErr != "" {
			conflicts = append(conflicts, importIssue{Row: rowNum, Name: name, Error: conflictErr})
			continue
		}
		if !isSuperadmin(admin) {
			ownerID := admin.ID
			c.OwnerID = &ownerID
			if err := resellerGroupsAllowed(admin, c.AllGroups, c.Groups); err != nil {
				issues = append(issues, importIssue{Row: rowNum, Name: name, Error: err.Error()})
				continue
			}
			if admin.MaxClients > 0 && ownerCount+len(toCreate)+1 > admin.MaxClients {
				issues = append(issues, importIssue{Row: rowNum, Name: name, Error: fmt.Sprintf("reseller client quota exceeded (%d / %d)", ownerCount+len(toCreate)+1, admin.MaxClients)})
				continue
			}
			if admin.MaxTrafficGB > 0 {
				if c.LimitGB <= 0 {
					issues = append(issues, importIssue{Row: rowNum, Name: name, Error: "resellers with a traffic quota cannot create unlimited clients"})
					continue
				}
				if ownerAllocGB+extraGB+c.LimitGB > admin.MaxTrafficGB+1e-9 {
					issues = append(issues, importIssue{Row: rowNum, Name: name, Error: fmt.Sprintf("reseller traffic quota exceeded (%.1f / %.1f GB)", ownerAllocGB+extraGB+c.LimitGB, admin.MaxTrafficGB)})
					continue
				}
			}
			extraGB += c.LimitGB
		}
		batchNames[low] = true
		for _, rpf := range rowPrefixes {
			batchPrefixes = append(batchPrefixes, struct {
				pf   netip.Prefix
				name string
			}{rpf, name})
		}
		toCreate = append(toCreate, c)
	}

	if issues == nil {
		issues = []importIssue{}
	}
	if conflicts == nil {
		conflicts = []importIssue{}
	}
	if in.DryRun {
		writeJSON(rw, map[string]any{
			"dry_run":   true,
			"valid":     len(toCreate),
			"conflicts": conflicts,
			"errors":    issues,
			"preview":   toCreate,
		})
		return
	}
	if len(toCreate) == 0 {
		writeErr(rw, 400, "no valid clients to import")
		return
	}
	if err := w.p.DB.BulkSaveClients(ctx, toCreate); err != nil {
		writeClientSaveErr(rw, err)
		return
	}
	newIDs := make([]int64, 0, len(toCreate))
	for _, c := range toCreate {
		newIDs = append(newIDs, c.ID)
	}
	if len(newIDs) > 0 {
		w.p.syncClients(newIDs...)
		w.audit(r, "change", "Clients imported", fmt.Sprintf("%d client(s)", len(newIDs)), "saved")
	}
	writeJSON(rw, map[string]any{
		"ok":        true,
		"created":   len(newIDs),
		"ids":       newIDs,
		"conflicts": conflicts,
		"errors":    issues,
	})
}
