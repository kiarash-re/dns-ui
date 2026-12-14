package panel

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestDomainDetailValidation(t *testing.T) {
	for _, q := range []DomainDetailQuery{{Domain: "https://example.com"}, {Domain: "example.com", Kind: "oops"}, {Domain: "example.com", GroupID: -1}, {Domain: "example.com", NodeID: -1}, {Domain: "example.com", Limit: 101}, {Domain: "example.com", Offset: -1}} {
		if _, err := validateDomainDetail(q); err == nil {
			t.Fatalf("accepted %+v", q)
		}
	}
	q, err := validateDomainDetail(DomainDetailQuery{Domain: "EXAMPLE.COM."})
	if err != nil || q.Domain != "example.com" || q.Limit != 25 {
		t.Fatalf("normalization: %+v %v", q, err)
	}
}

func TestDomainDetailIsolationAndPagination(t *testing.T) {
	p, node, g, other, _ := seedPolicyReviewFixture(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	ctx := t.Context()
	for i, v := range []struct {
		domain, client string
		group          int64
	}{{"api.example.com", "192.0.2.1", g.ID}, {"api.example.com", "192.0.2.2", other.ID}, {"other.example.com", "192.0.2.1", g.ID}} {
		_, err := p.DB.Pool.Exec(ctx, `INSERT INTO dns_logs(id,ts,client,domain,qtype,group_id,node_id,layer,rcode,answer) VALUES ($1,$2,$3,$4,1,$5,$6,1,0,'1.2.3.4')`, int64(800+i), now.Add(-time.Hour), v.client, v.domain, v.group, node.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := p.DB.Pool.Exec(ctx, `INSERT INTO conn_logs(id,ts,end_ts,layer,client,dest,node_id,group_id,up,down,result) VALUES (900,$1,$2,1,'192.0.2.1','api.example.com',$3,0,10,20,'closed')`, now.Add(-time.Minute*30), now.Add(-time.Minute*29), node.ID)
	if err != nil {
		t.Fatal(err)
	}
	opts := activeL7FanoutOptions{FetchLocal: func(string) ([]engine.ActiveL7Conn, bool) { return nil, true }}
	q := DomainDetailQuery{Domain: "API.EXAMPLE.COM.", GroupID: g.ID, Limit: 1}
	one, err := p.domainDetailAt(ctx, q, now, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(one.Events) != 1 || one.Events[0].Client != "192.0.2.1" || len(one.Diagnostics) != 1 || one.Diagnostics[0].Scope.Client != "192.0.2.1" {
		t.Fatalf("isolation: %+v", one)
	}
	if one.Diagnostics[0].Category == DiagCatL7OK || one.Diagnostics[0].Category == DiagCatL7NoConn {
		t.Fatalf("unscoped connection misclassified: %+v", one.Diagnostics[0])
	}
	if !one.Partial {
		t.Fatal("missing log telemetry must be visible")
	}
	q.GroupID = 0
	a, err := p.domainDetailAt(ctx, q, now, opts)
	if err != nil {
		t.Fatal(err)
	}
	q.Offset = 1
	b, err := p.domainDetailAt(ctx, q, now, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !a.HasMore || len(a.Events) != 1 || len(b.Events) != 1 || reflect.DeepEqual(a.Events[0], b.Events[0]) {
		t.Fatalf("pagination: %+v %+v", a.Events, b.Events)
	}
	if !reflect.DeepEqual(a.Diagnostics, b.Diagnostics) || !reflect.DeepEqual(a.Route, b.Route) {
		t.Fatal("pagination changed diagnostics or current route")
	}
	q.Kind = "probe"
	c, err := p.domainDetailAt(ctx, q, now, opts)
	if err != nil || !reflect.DeepEqual(a.Diagnostics, c.Diagnostics) || !reflect.DeepEqual(a.Route, c.Route) {
		t.Fatalf("kind affected independent data: %v", err)
	}
}

func TestDomainDetailTransport(t *testing.T) {
	w, h, tok, group := setupIntegrityPanel(t)
	_, reseller := createTestReseller(t, w, h, tok, "detailRes", 10, 100, []int64{group.ID})
	endpoint := "/api/v1/domains/detail?domain=api.example.com&kind=dns&limit=2"
	if rec := doAPI(t, h, http.MethodGet, endpoint, reseller, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("reseller HTTP %d", rec.Code)
	}
	if _, bad, rpc := mcpCallTool(t, h, reseller, "get_domain_detail", map[string]any{"domain": "api.example.com"}); !bad || !strings.Contains(rpc, "unknown tool") {
		t.Fatalf("reseller MCP: %q", rpc)
	}
	for _, suffix := range []string{"&group_id=-1", "&node_id=no", "&offset=-1", "&limit=101", "&kind=bad"} {
		rec := doAPI(t, h, http.MethodGet, "/api/v1/domains/detail?domain=api.example.com"+suffix, tok, nil)
		if rec.Code != 400 {
			t.Fatalf("%s: %d %s", suffix, rec.Code, rec.Body)
		}
	}
	rec := doAPI(t, h, http.MethodGet, endpoint, tok, nil)
	if rec.Code != 200 {
		t.Fatalf("REST: %d %s", rec.Code, rec.Body)
	}
	var rest DomainDetailResult
	if err := json.Unmarshal(rec.Body.Bytes(), &rest); err != nil {
		t.Fatal(err)
	}
	text, bad, rpc := mcpCallTool(t, h, tok, "get_domain_detail", map[string]any{"domain": "api.example.com", "kind": "dns", "limit": 2})
	if bad || rpc != "" {
		t.Fatalf("MCP: %s %s", text, rpc)
	}
	var got DomainDetailResult
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatal(err)
	}
	rest.CheckedAt = 0
	got.CheckedAt = 0
	if !reflect.DeepEqual(rest, got) {
		t.Fatalf("REST/MCP mismatch: %+v %+v", rest, got)
	}
}

func TestDomainDetailActiveOnlyExactScope(t *testing.T) {
	p, node, g, other, _ := seedPolicyReviewFixture(t)
	now := time.Now().UTC()
	opts := activeL7FanoutOptions{FetchLocal: func(string) ([]engine.ActiveL7Conn, bool) {
		return []engine.ActiveL7Conn{
			{Client: "192.0.2.1", Host: "API.EXAMPLE.COM.", GroupID: g.ID, Count: 1},
			{Client: "192.0.2.2", Host: "api.example.com", GroupID: other.ID, Count: 1},
			{Client: "192.0.2.3", Host: "other.example.com", GroupID: g.ID, Count: 1},
		}, true
	}}
	out, err := p.domainDetailAt(t.Context(), DomainDetailQuery{Domain: "api.example.com", GroupID: g.ID, NodeID: node.ID}, now, opts)
	if err != nil || len(out.Diagnostics) != 1 || out.Diagnostics[0].Scope.Client != "192.0.2.1" || out.Diagnostics[0].L7ActiveConns != 1 {
		t.Fatalf("active-only isolation: %+v %v", out.Diagnostics, err)
	}
}

func TestDomainDetailCorrelatesOverlappingConnections(t *testing.T) {
	p, node, g, other, _ := seedPolicyReviewFixture(t)
	// Keep the fixture within the active TimescaleDB retention window.
	now := time.Now().UTC().Truncate(time.Second)
	dns := now.Add(-time.Hour)
	ctx := t.Context()
	_, err := p.DB.Pool.Exec(ctx, `INSERT INTO dns_logs(id,ts,client,domain,qtype,group_id,node_id,layer,rcode,answer) VALUES
 (800,$1,'192.0.2.1','api.example.com',1,$2,$4,1,0,'1.2.3.4'),(801,$1,'192.0.2.1','api.example.com',1,$3,$4,1,0,'1.2.3.4')`, dns, g.ID, other.ID, node.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.DB.Pool.Exec(ctx, `INSERT INTO conn_logs(id,ts,end_ts,layer,client,dest,node_id,group_id,up,down,result) VALUES
 (900,$1,$2,1,'192.0.2.1','api.example.com',$5,$6,100,100,'closed'),
 (901,$3,$4,1,'192.0.2.1','api.example.com',$5,$6,0,0,'failed'),
 (902,$1,$4,1,'192.0.2.1','api.example.com',$5,$7,7,8,'closed'),
 (903,$3,$8,1,'192.0.2.1','api.example.com',$5,$6,900,900,'closed')`, dns.Add(-time.Hour), dns.Add(-time.Minute), dns.Add(time.Minute), dns.Add(2*time.Minute), node.ID, g.ID, other.ID, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	opts := activeL7FanoutOptions{FetchLocal: func(string) ([]engine.ActiveL7Conn, bool) { return nil, true }}
	for _, tc := range []struct {
		group    int64
		category string
	}{{g.ID, DiagCatL7Failed}, {other.ID, DiagCatL7OK}} {
		out, err := p.domainDetailAt(ctx, DomainDetailQuery{Domain: "api.example.com", GroupID: tc.group, NodeID: node.ID}, now, opts)
		if err != nil || len(out.Diagnostics) != 1 || out.Diagnostics[0].Category != tc.category {
			t.Fatalf("group %d: %+v %v", tc.group, out.Diagnostics, err)
		}
		for _, w := range out.Warnings {
			if w == "Connection timing is ambiguous" {
				t.Fatalf("obsolete warning: %v", out.Warnings)
			}
		}
	}
}

func TestDomainDetailProbeRetentionWarning(t *testing.T) {
	p, _, g, _, _ := seedPolicyReviewFixture(t)
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	ctx := t.Context()
	for i := 0; i < 100; i++ {
		if err := p.DB.UpsertDomainProbe(ctx, store.DomainProbe{Domain: "api.example.com", Status: "open", CheckedAt: now.Add(-time.Duration(i) * time.Minute).UnixMilli()}); err != nil {
			t.Fatal(err)
		}
	}
	opts := activeL7FanoutOptions{FetchLocal: func(string) ([]engine.ActiveL7Conn, bool) { return nil, true }}
	const warning = "Probe history reached the 100-observation retention limit and may be incomplete"
	for _, tc := range []struct {
		kind  string
		group int64
		want  bool
	}{{"all", 0, true}, {"probe", 0, true}, {"", 0, true}, {"dns", 0, false}, {"probe", g.ID, false}} {
		out, err := p.domainDetailAt(ctx, DomainDetailQuery{Domain: "api.example.com", Kind: tc.kind, GroupID: tc.group, Limit: 1, Offset: 10}, now, opts)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, w := range out.Warnings {
			if w == warning {
				found = true
			}
		}
		if found != tc.want || (found && !out.Partial) {
			t.Fatalf("kind %q group %d: %+v", tc.kind, tc.group, out)
		}
	}
}

func TestDomainDetailUnattributedL7(t *testing.T) {
	p, node, g, _, _ := seedPolicyReviewFixture(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Millisecond)
	q := DomainDetailQuery{Domain: "api.example.com", NodeID: node.ID}
	_, err := p.DB.Pool.Exec(ctx, `INSERT INTO dns_logs(id,ts,client,domain,qtype,group_id,node_id,layer,rcode,answer)
 VALUES (901,$1,'192.0.2.1',$2,1,0,$3,1,0,'192.0.2.10'),(902,$1,'192.0.2.1',$2,1,$4,$3,1,0,'192.0.2.10')`, now.Add(-time.Hour), q.Domain, node.ID, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.DB.Pool.Exec(ctx, `INSERT INTO conn_logs(id,ts,end_ts,layer,client,dest,node_id,group_id,up,down,result)
 VALUES (903,$1,$2,1,'192.0.2.1',$3,$4,0,10,20,'closed')`, now.Add(-30*time.Minute), now.Add(-time.Minute), q.Domain, node.ID)
	if err != nil {
		t.Fatal(err)
	}
	opts := activeL7FanoutOptions{FetchLocal: func(string) ([]engine.ActiveL7Conn, bool) {
		return []engine.ActiveL7Conn{{Client: "192.0.2.2", Host: q.Domain, GroupID: 0, Count: 2}}, true
	}}
	out, err := p.domainDetailAt(ctx, q, now, opts)
	if err != nil {
		t.Fatal(err)
	}
	var closed, active, known bool
	for _, d := range out.Diagnostics {
		switch {
		case d.GroupID == g.ID:
			known = d.L7Conns == 0 && d.Category != DiagCatL7OK && d.Category != DiagCatL7NoConn
		case d.GroupID == 0 && d.Scope.Client == "192.0.2.1":
			closed = d.Category == DiagCatL7OK && d.L7Conns == 1
		case d.GroupID == 0 && d.Scope.Client == "192.0.2.2":
			active = d.Category == DiagCatL7Active && d.L7ActiveConns == 2
		}
	}
	if !closed || !active || !known || len(out.Diagnostics) != 3 {
		t.Fatalf("unattributed observations: %+v", out.Diagnostics)
	}
	q.GroupID = g.ID
	filtered, err := p.domainDetailAt(ctx, q, now, opts)
	if err != nil || len(filtered.Diagnostics) != 1 || filtered.Diagnostics[0].GroupID != g.ID || filtered.Diagnostics[0].L7Conns != 0 {
		t.Fatalf("group filter: %+v %v", filtered.Diagnostics, err)
	}
}

func TestDomainDetailUnattributedAlongsideKnownDNS(t *testing.T) {
	p, node, g, _, _ := seedPolicyReviewFixture(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Millisecond)
	q := DomainDetailQuery{Domain: "api.example.com", NodeID: node.ID}
	_, err := p.DB.Pool.Exec(ctx, `INSERT INTO dns_logs(id,ts,client,domain,qtype,group_id,node_id,layer,rcode,answer)
 VALUES (901,$1,'192.0.2.1',$2,1,$4,$3,1,0,'192.0.2.10'),(902,$1,'192.0.2.2',$2,1,$4,$3,1,0,'192.0.2.10')`, now.Add(-time.Hour), q.Domain, node.ID, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.DB.Pool.Exec(ctx, `INSERT INTO conn_logs(id,ts,end_ts,layer,client,dest,node_id,group_id,up,down,result)
 VALUES (903,$1,$2,1,'192.0.2.1',$3,$4,0,10,20,'closed')`, now.Add(-30*time.Minute), now.Add(-time.Minute), q.Domain, node.ID)
	if err != nil {
		t.Fatal(err)
	}
	opts := activeL7FanoutOptions{FetchLocal: func(string) ([]engine.ActiveL7Conn, bool) {
		return []engine.ActiveL7Conn{{Client: "192.0.2.2", Host: q.Domain, GroupID: 0, Count: 2}}, true
	}}
	for _, group := range []int64{0, g.ID} {
		q.GroupID = group
		out, err := p.domainDetailAt(ctx, q, now, opts)
		if err != nil {
			t.Fatal(err)
		}
		var known, closed, active int
		for _, d := range out.Diagnostics {
			if d.GroupID == g.ID {
				if d.L7Conns != 0 || d.L7ActiveConns != 0 || d.Category == DiagCatL7NoConn {
					t.Fatalf("incorrect attribution: %+v", d)
				}
				known++
			} else if d.GroupID == 0 && d.DNSQueries == 0 {
				if d.Scope.Client == "192.0.2.1" {
					closed += int(d.L7Conns)
				}
				if d.Scope.Client == "192.0.2.2" {
					active += d.L7ActiveConns
				}
			}
		}
		if known != 2 || (group == 0 && (closed != 1 || active != 2 || len(out.Diagnostics) != 4)) || (group != 0 && len(out.Diagnostics) != 2) {
			t.Fatalf("group=%d known=%d closed=%d active=%d", group, known, closed, active)
		}
	}
}
