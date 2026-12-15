package panel

import (
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/packetway"
)

type connectionWindow struct {
	key          routingKey
	edge, minute int64
}
type connectionTotals struct{ total, timeouts int }

// Resolve only unambiguous matches in the bounded in-memory log rings.
// Client values stay in this call and are never exported or persisted here.
func (p *Panel) attachPacketwayConnections(s *snapshot, now time.Time, samples map[routingKey][]packetwaySample) {
	if len(samples) == 0 || p.Logs == nil {
		return
	}
	local := int64(0)
	for _, n := range s.nodes {
		if n.Local {
			local = n.ID
		}
	}
	type path struct {
		client, host string
		group, edge  int64
	}
	type source struct{ resolver, at int64 }
	hosts := map[path][]source{}
	end := now.Truncate(time.Minute).UnixMilli()
	start := end - 3*60000
	normalize := func(h string) string { return strings.ToLower(strings.TrimSuffix(h, ".")) }
	for _, q := range p.Logs.LastQueries(50000) {
		if q.TS < start-60000 || q.TS >= end || q.Layer != logs.L7 || q.GroupID <= 0 || q.NodeID <= 0 || q.Rcode != 0 || q.Client == "" {
			continue
		}
		resolver := q.ResolverID
		if resolver == 0 {
			resolver = local
		}
		key := path{q.Client, normalize(q.Name), q.GroupID, q.NodeID}
		if len(hosts[key]) <= 64 {
			hosts[key] = append(hosts[key], source{resolver, q.TS})
		}
	}
	totals := map[connectionWindow]connectionTotals{}
	seen := map[logs.Conn]bool{}
	for _, c := range p.Logs.RecentConns(0, 50000) {
		if c.TS < start || c.TS >= end || c.Layer != logs.L7 || c.GroupID <= 0 || c.End == 0 {
			continue
		}
		c.ID = 0
		if seen[c] {
			continue
		}
		seen[c] = true
		host := normalize(c.Dest)
		sources := hosts[path{c.Client, host, c.GroupID, c.NodeID}]
		if len(sources) > 64 {
			continue
		}
		var resolver int64
		for _, q := range sources {
			if q.at > c.TS || c.TS-q.at > 60000 {
				continue
			}
			if resolver != 0 && resolver != q.resolver {
				resolver = 0
				break
			}
			resolver = q.resolver
		}
		if resolver == 0 {
			continue
		}
		k := routingKey{resolver, c.GroupID, packetway.Service(host, c.GroupID, s.routing.Hosts[c.GroupID])}
		if len(samples[k]) == 0 {
			continue
		}
		w := connectionWindow{k, c.NodeID, c.TS / 60000}
		v := totals[w]
		v.total++
		if strings.Contains(strings.ToLower(c.Result), "timeout") {
			v.timeouts++
		}
		totals[w] = v
	}
	for k, events := range samples {
		for i, e := range events {
			w := connectionWindow{k, e.EdgeID, e.At.Unix() / 60}
			v := totals[w]
			events[i].Connections = v.total
			events[i].Timeouts = v.timeouts
			delete(totals, w)
		}
	}
}
