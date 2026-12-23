package panel

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

type monitorNodeOption struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Country string `json:"country"`
	Source  bool   `json:"source"`
	Target  bool   `json:"target"`
	DNS     bool   `json:"dns"`
}

type monitorGroupOption struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	DefaultURL string `json:"default_url,omitempty"`
}

func (w *webServer) monitorReport(rw http.ResponseWriter, r *http.Request) {
	report, err := w.p.MonitorReport(r.Context())
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not load monitoring evidence")
		return
	}
	writeJSON(rw, report)
}

func (w *webServer) probesGet(rw http.ResponseWriter, _ *http.Request) {
	p := w.p
	s, err := p.monitoring()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not read monitoring settings")
		return
	}
	data, err := p.monitoringData()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not read monitoring state")
		return
	}
	storeGroups, err := p.DB.Groups()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not load DNS groups")
		return
	}
	storeNodes, err := p.DB.Nodes()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not load nodes")
		return
	}
	groups := make([]monitorGroupOption, 0, len(storeGroups))
	for _, g := range storeGroups {
		groups = append(groups, monitorGroupOption{ID: g.ID, Name: g.Name, DefaultURL: representative(g)})
	}
	nodes := make([]monitorNodeOption, 0, len(storeNodes))
	for _, n := range storeNodes {
		cc := strings.ToUpper(p.monitorCountry(n))
		_, peer := monitorPeer(n)
		nodes = append(nodes, monitorNodeOption{ID: n.ID, Name: n.Name, Country: cc, DNS: n.DNS,
			Source: cc == "IR" && !n.Local && n.Enabled && n.Joined && (n.DNS || n.L4 || n.L7),
			Target: cc != "" && (cc != "IR" || n.Xray) && peer})
	}
	results := []monitorResult{}
	suggestions := []monitorSuggestion{}
	p.monitor.mu.RLock()
	if s.Enabled && s.Revision == p.monitor.revision {
		for _, entries := range []map[monitorKeyPair]monitorResult{p.monitor.services, p.monitor.paths} {
			for _, r := range entries {
				results = append(results, r)
			}
		}
		cutoff := time.Now().AddDate(0, 0, -30).Unix()
		for _, suggestion := range p.monitor.suggestions {
			if data.Dismissed[monitorKeyFor(suggestion.GroupID, suggestion.Domain)] < cutoff {
				suggestions = append(suggestions, suggestion)
			}
		}
	}
	p.monitor.mu.RUnlock()
	slices.SortFunc(results, func(a, b monitorResult) int {
		if a.GroupID != b.GroupID {
			return cmp.Compare(a.GroupID, b.GroupID)
		}
		if a.Source != b.Source {
			return cmp.Compare(a.Source, b.Source)
		}
		return cmp.Compare(a.Target, b.Target)
	})
	writeJSON(rw, map[string]any{"settings": s, "groups": groups, "nodes": nodes, "results": results, "suggestions": suggestions})
}

func (p *Panel) validateMonitoring(s *monitorSettings, groups []*store.Group, nodes []*store.Node) error {
	if s.Minutes < 5 || s.Minutes > 15 {
		return errors.New("probe interval must be between 5 and 15 minutes")
	}
	if s.CDNGBPerHour <= 0 || s.CDNGBPerHour > 10000 {
		return errors.New("CDN alert threshold must be between 0 and 10000 GB per hour")
	}
	if len(s.Groups) > 64 || len(s.Paths) > 32 {
		return errors.New("monitoring supports up to 64 group overrides and 32 enrolled paths")
	}
	groupIDs := make(map[int64]bool, len(groups))
	for _, g := range groups {
		groupIDs[g.ID] = true
	}
	seenGroups := make(map[int64]bool, len(s.Groups))
	kept := make([]monitorGroup, 0, len(s.Groups))
	for _, g := range s.Groups {
		if !groupIDs[g.ID] || seenGroups[g.ID] {
			return fmt.Errorf("unknown or repeated DNS group %d", g.ID)
		}
		seenGroups[g.ID] = true
		for _, raw := range []*string{&g.URL, &g.Subscription} {
			*raw = strings.TrimSpace(*raw)
			if *raw != "" {
				u, err := probe.HTTPSURL(*raw)
				if err != nil {
					return fmt.Errorf("group %d: %w", g.ID, err)
				}
				*raw = u.String()
			}
		}
		if g.AutoApply && g.Subscription == "" {
			return fmt.Errorf("group %d needs a subscription URL for automatic updates", g.ID)
		}
		if g.URL != "" || g.Subscription != "" || g.AutoExclude {
			kept = append(kept, g)
		}
	}
	s.Groups = kept
	byID := make(map[int64]*store.Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}
	pairs := make(map[monitorKeyPair]bool, len(s.Paths))
	for _, path := range s.Paths {
		key := monitorKeyPair{path.Source, path.Target}
		if _, ok := p.validMonitorPath(byID[path.Source], byID[path.Target]); !ok || pairs[key] {
			return errors.New("each path must connect a distinct enrolled Iran DNS or Edge node to an enrolled foreign Edge")
		}
		if path.Failover && !byID[path.Source].DNS {
			return errors.New("enable DNS on the path’s Iran node to use automatic DNS failover")
		}
		pairs[key] = true
	}
	if s.Paths == nil {
		s.Paths = []monitorPath{}
	}
	return nil
}

func (w *webServer) probesPut(rw http.ResponseWriter, r *http.Request) {
	p := w.p
	var s monitorSettings
	if err := readJSON(r, &s); err != nil {
		writeErr(rw, http.StatusBadRequest, "invalid monitoring settings")
		return
	}
	p.monitor.ops.Lock()
	defer p.monitor.ops.Unlock()
	old, err := p.monitoring()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not read monitoring settings")
		return
	}
	if s.Revision != old.Revision {
		writeErr(rw, http.StatusConflict, "monitoring settings changed; reload them before saving")
		return
	}
	groups, err := p.DB.Groups()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not load DNS groups")
		return
	}
	nodes, err := p.DB.Nodes()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not load nodes")
		return
	}
	if err := p.validateMonitoring(&s, groups, nodes); err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	s.Revision = max(old.Revision+1, time.Now().UnixMilli())
	if err := p.DB.PutJSON(monitorKey, s); err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not save monitoring settings")
		return
	}
	p.monitor.mu.Lock()
	p.monitor.revision = s.Revision
	p.monitor.services = make(map[monitorKeyPair]monitorResult)
	p.monitor.paths = make(map[monitorKeyPair]monitorResult)
	p.monitor.suggestions = nil
	p.monitor.evidenceFindings = nil
	p.monitor.evidenceCoverage = ReportCoverage{}
	p.monitor.evidenceAt = time.Time{}
	p.monitor.mu.Unlock()
	p.Rebuild()
	w.audit(r, "change", "DNS monitoring settings changed", fmt.Sprintf("Monitoring enabled: %t", s.Enabled), "ok")
	writeJSON(rw, s)
}

type subscriptionAction struct {
	ID       int64  `json:"group_id"`
	Revision string `json:"revision"`
}

func (w *webServer) probesPreview(rw http.ResponseWriter, r *http.Request) {
	var in subscriptionAction
	if err := readJSON(r, &in); err != nil || in.ID <= 0 {
		writeErr(rw, http.StatusBadRequest, "a DNS group is required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	diff, _, _, _, err := w.p.fetchSubscription(ctx, in.ID, 0)
	if err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(rw, diff)
}

func (w *webServer) probesApply(rw http.ResponseWriter, r *http.Request) {
	var in subscriptionAction
	if err := readJSON(r, &in); err != nil || in.ID <= 0 || len(in.Revision) != 64 {
		writeErr(rw, http.StatusBadRequest, "a current subscription preview is required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	diff, err := w.p.applySubscription(ctx, in.ID, in.Revision, 0)
	if errors.Is(err, errMonitorChanged) {
		writeErr(rw, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	if len(diff.Add)+len(diff.Remove) > 0 {
		w.audit(r, "change", "DNS subscription applied", fmt.Sprintf("Group %d: added %d, removed %d, bypassed %d", in.ID, len(diff.Add), len(diff.Remove), diff.Filtered), "ok")
	}
	writeJSON(rw, diff)
}

func (w *webServer) probesSuggestion(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		GroupID int64  `json:"group_id"`
		Domain  string `json:"domain"`
		Action  string `json:"action"`
	}
	if err := readJSON(r, &in); err != nil || in.GroupID <= 0 || (in.Action != "dismiss" && in.Action != "add") {
		writeErr(rw, http.StatusBadRequest, "invalid suggested domain action")
		return
	}
	domain, ok := probe.Domain(in.Domain)
	if !ok {
		writeErr(rw, http.StatusBadRequest, "invalid suggested domain")
		return
	}
	p := w.p
	p.monitor.ops.Lock()
	defer p.monitor.ops.Unlock()
	p.monitor.mu.RLock()
	available := slices.ContainsFunc(p.monitor.suggestions, func(s monitorSuggestion) bool { return s.GroupID == in.GroupID && s.Domain == domain })
	p.monitor.mu.RUnlock()
	if !available {
		writeErr(rw, http.StatusNotFound, "the suggested domain is no longer available")
		return
	}
	data, err := p.monitoringData()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not read monitoring state")
		return
	}
	now := time.Now()
	for key, at := range data.Dismissed {
		if at < now.AddDate(0, 0, -30).Unix() {
			delete(data.Dismissed, key)
		}
	}
	key := monitorKeyFor(in.GroupID, domain)
	if len(data.Dismissed) >= 5000 && data.Dismissed[key] == 0 {
		var oldest string
		for key, at := range data.Dismissed {
			if oldest == "" || at < data.Dismissed[oldest] {
				oldest = key
			}
		}
		delete(data.Dismissed, oldest)
	}
	data.Dismissed[key] = now.Unix()
	if in.Action == "dismiss" {
		if err := p.DB.PutJSON(monitorStateKey, data); err != nil {
			writeErr(rw, http.StatusInternalServerError, "could not dismiss the suggestion")
			return
		}
	} else {
		g, err := p.DB.Group(in.GroupID)
		if err != nil {
			writeErr(rw, http.StatusNotFound, "DNS group is unavailable")
			return
		}
		dns := config.DefaultDNS()
		if err := p.DB.GetJSON(config.KeyDNS, &dns); err != nil {
			writeErr(rw, http.StatusInternalServerError, "could not read the global bypass list")
			return
		}
		if subscriptionFilter(dns.GlobalBypassDomains, g.ExcludeDomains, p.geoSite()).Match(domain) != 0 {
			writeErr(rw, http.StatusConflict, "the domain matches a direct bypass rule")
			return
		}
		domains := g.Domains
		if !slices.Contains(domains, domain) {
			domains = append(slices.Clone(g.Domains), domain)
		}
		if err := p.saveSubscription(r.Context(), g, dns.GlobalBypassDomains, domains, data); err != nil {
			writeErr(rw, http.StatusConflict, "the DNS group changed; try again")
			return
		}
		p.Rebuild()
		w.audit(r, "change", "Suggested domain added to DNS group", g.Name+": "+domain, "ok")
	}
	writeJSON(rw, map[string]bool{"ok": true})
}
