package panel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/geo"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/jackc/pgx/v5"
)

type monitorData struct {
	Managed   map[string][]string `json:"managed"`
	Dismissed map[string]int64    `json:"dismissed"`
}

type subscriptionDiff struct {
	GroupID  int64    `json:"group_id"`
	Add      []string `json:"add"`
	Remove   []string `json:"remove"`
	Filtered int      `json:"filtered"`
	Revision string   `json:"revision"`
	managed  []string
	domains  []string
}

var errMonitorChanged = errors.New("group or monitoring settings changed; load a new preview")

func (p *Panel) monitoringData() (monitorData, error) {
	s := monitorData{Managed: make(map[string][]string), Dismissed: make(map[string]int64)}
	err := p.DB.GetJSON(monitorStateKey, &s)
	return s, err
}

func subscriptionFilter(global, excluded []string, geo *geo.Site) *match.Matcher {
	return match.Build([]match.Group{{ID: 1, Domains: global}, {ID: 2, Domains: excluded}}, geo)
}

func (p *Panel) geoSite() *geo.Site {
	if p.Geo != nil && p.Geo.Get() != nil {
		return p.Geo.Get().Site
	}
	return nil
}

func (p *Panel) subscriptionFilters(groups []*store.Group) (map[int64]*match.Matcher, error) {
	dns := config.DefaultDNS()
	if err := p.DB.GetJSON(config.KeyDNS, &dns); err != nil {
		return nil, err
	}
	filters := make(map[int64]*match.Matcher, len(groups))
	site := p.geoSite()
	for _, g := range groups {
		filters[g.ID] = subscriptionFilter(dns.GlobalBypassDomains, g.ExcludeDomains, site)
	}
	return filters, nil
}

func makeSubscriptionDiff(g *store.Group, candidates, previouslyManaged []string, excluded *match.Matcher) subscriptionDiff {
	d := subscriptionDiff{GroupID: g.ID, Add: []string{}, Remove: []string{}, managed: []string{}, domains: []string{}}
	wanted := make(map[string]bool, len(candidates))
	for _, domain := range candidates {
		if excluded.Match(domain) != 0 {
			d.Filtered++
			continue
		}
		wanted[domain] = true
	}
	oldManaged := make(map[string]bool, len(previouslyManaged))
	for _, domain := range previouslyManaged {
		oldManaged[domain] = true
	}
	present := make(map[string]bool, len(g.Domains))
	for _, rule := range g.Domains {
		if oldManaged[rule] {
			if !wanted[rule] {
				d.Remove = append(d.Remove, rule)
				continue
			}
			d.managed = append(d.managed, rule)
		}
		d.domains = append(d.domains, rule)
		if exact, ok := probe.Domain(strings.TrimPrefix(rule, "full:")); ok {
			present[exact] = true
		}
	}
	for _, domain := range candidates {
		if wanted[domain] && !present[domain] {
			d.Add = append(d.Add, domain)
			d.managed = append(d.managed, domain)
			d.domains = append(d.domains, domain)
			present[domain] = true
		}
	}
	return d
}

func (p *Panel) fetchSubscription(ctx context.Context, id int64, revision int64) (subscriptionDiff, *store.Group, monitorData, []string, error) {
	if p.monitor.fetching.Add(1) > 2 {
		p.monitor.fetching.Add(-1)
		return subscriptionDiff{}, nil, monitorData{}, nil, errors.New("subscription fetch capacity reached; try again shortly")
	}
	defer p.monitor.fetching.Add(-1)
	s, err := p.monitoring()
	if err != nil || revision != 0 && s.Revision != revision {
		return subscriptionDiff{}, nil, monitorData{}, nil, errMonitorChanged
	}
	url := ""
	for _, g := range s.Groups {
		if g.ID == id {
			url = g.Subscription
			break
		}
	}
	if url == "" {
		return subscriptionDiff{}, nil, monitorData{}, nil, errors.New("save a subscription URL for this group first")
	}
	candidates, err := probe.Subscription(ctx, url)
	if err != nil {
		return subscriptionDiff{}, nil, monitorData{}, nil, err
	}
	g, err := p.DB.Group(id)
	if err != nil {
		return subscriptionDiff{}, nil, monitorData{}, nil, errors.New("DNS group is unavailable")
	}
	data, err := p.monitoringData()
	if err != nil {
		return subscriptionDiff{}, nil, monitorData{}, nil, err
	}
	dns := config.DefaultDNS()
	if err := p.DB.GetJSON(config.KeyDNS, &dns); err != nil {
		return subscriptionDiff{}, nil, monitorData{}, nil, err
	}
	diff := p.subscriptionDiff(s, g, candidates, dns.GlobalBypassDomains, data)
	return diff, g, data, dns.GlobalBypassDomains, nil
}

func (p *Panel) subscriptionDiff(s monitorSettings, g *store.Group, candidates, global []string, data monitorData) subscriptionDiff {
	owned := data.Managed[strconv.FormatInt(g.ID, 10)]
	filter := subscriptionFilter(global, g.ExcludeDomains, p.geoSite())
	diff := makeSubscriptionDiff(g, candidates, owned, filter)
	raw, _ := json.Marshal([]any{s.Revision, g.ID, g.Domains, g.ExcludeDomains, global, owned, diff.domains, diff.managed, diff.Filtered})
	sum := sha256.Sum256(raw)
	diff.Revision = hex.EncodeToString(sum[:])
	return diff
}

func groupSettingsTx(ctx context.Context, tx pgx.Tx, key string, v any) error {
	var value []byte
	err := tx.QueryRow(ctx, `SELECT value FROM settings WHERE key=$1 FOR SHARE`, key).Scan(&value)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(value, v)
}

// A transaction commits list ownership and changes to groups.domains together. It also checks
// that the bypass lists still match the filter used for the preview.
func (p *Panel) saveSubscription(ctx context.Context, old *store.Group, global, domains []string, data monitorData) error {
	if domains == nil {
		domains = []string{}
	}
	domainJSON, err := json.Marshal(domains)
	if err != nil {
		return err
	}
	stateJSON, err := json.Marshal(data)
	if err != nil {
		return err
	}
	tx, err := p.DB.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var current, excludes []string
	if err := tx.QueryRow(ctx, `SELECT domains, exclude_domains FROM groups WHERE id=$1 FOR UPDATE`, old.ID).Scan(&current, &excludes); err != nil {
		return err
	}
	// Provide a row to lock even before DNS settings are first customized.
	if _, err := tx.Exec(ctx, `INSERT INTO settings(key,value) VALUES ($1,'{}'::jsonb) ON CONFLICT (key) DO NOTHING`, config.KeyDNS); err != nil {
		return err
	}
	dns := config.DefaultDNS()
	if err := groupSettingsTx(ctx, tx, config.KeyDNS, &dns); err != nil {
		return err
	}
	if !slices.Equal(current, old.Domains) || !slices.Equal(excludes, old.ExcludeDomains) || !slices.Equal(dns.GlobalBypassDomains, global) {
		return errMonitorChanged
	}
	if !slices.Equal(current, domains) {
		if _, err := tx.Exec(ctx, `UPDATE groups SET domains=$2::jsonb, updated=now() WHERE id=$1`, old.ID, string(domainJSON)); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO settings (key, value) VALUES ($1,$2::jsonb) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, monitorStateKey, string(stateJSON)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *Panel) applySubscription(ctx context.Context, id int64, expected string, settingsRevision int64) (subscriptionDiff, error) {
	p.monitor.ops.Lock()
	defer p.monitor.ops.Unlock()
	diff, g, data, global, err := p.fetchSubscription(ctx, id, settingsRevision)
	if err != nil {
		return diff, err
	}
	if expected != "" && diff.Revision != expected {
		return diff, errMonitorChanged
	}
	if len(diff.Add)+len(diff.Remove) == 0 {
		return diff, nil
	}
	data.Managed[strconv.FormatInt(g.ID, 10)] = diff.managed
	if err := p.saveSubscription(ctx, g, global, diff.domains, data); err != nil {
		return diff, err
	}
	p.Rebuild()
	return diff, nil
}

func (p *Panel) updateSubscriptions(ctx context.Context, s monitorSettings) {
	for _, g := range s.Groups {
		if g.Subscription == "" || !g.AutoApply {
			continue
		}
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		diff, err := p.applySubscription(c, g.ID, "", s.Revision)
		cancel()
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, errMonitorChanged) {
				p.Log.Warn("domain subscription update failed", "comp", "probe", "group", g.ID)
			}
			continue
		}
		if len(diff.Add)+len(diff.Remove) > 0 {
			p.DB.Audit(store.AuditEntry{Kind: "system", Event: "DNS subscription applied", Details: fmt.Sprintf("Group %d: added %d, removed %d, bypassed %d", g.ID, len(diff.Add), len(diff.Remove), diff.Filtered)})
		}
	}
}
