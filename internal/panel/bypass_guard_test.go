package panel

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestBypassGuardHostAndTransferBoundaries(t *testing.T) {
	for _, host := range []string{"STORE.SteamPowered.com.", "api.example.org", "eu.api-v2.example.org", "login.foo.com", "accounts.foo.com", "auth.foo.net", "steamcommunity.com", "www.steamcommunity.com", "sso.example.com", "account.example.org"} {
		if !protectedBypassHost(host) {
			t.Errorf("unprotected %s", host)
		}
	}
	for _, host := range []string{"cdn.steamcontent.com", "dl.playstation.net", "storage.example.org", "notsteamcommunity.com", "capital.example.com"} {
		if protectedBypassHost(host) {
			t.Errorf("unexpectedly protected %s", host)
		}
	}
	const m = 1 << 20
	for _, c := range []struct {
		up, down, n int64
		want        bool
	}{
		{5 * m, 20 * m, 4, true}, {5*m + 1, 20 * m, 4, false}, {0, 20 * m, 5, false}, {0, 20*m - 1, 2, false}, {0, 100 * m, 1, false}, {0, 100 * m, 0, false}, {0, 40 * m, 2, true},
	} {
		if bypassDownloadProfile(c.up, c.down, c.n) != c.want {
			t.Errorf("unexpected classification %+v", c)
		}
	}
	if bypassAdded([]string{"LOGIN.example.org"}, []string{"login.example.org"}) || bypassAdded([]string{"api.example.org"}, nil) || !bypassAdded(nil, []string{"*.example.org"}) {
		t.Fatal("bypass delta")
	}
}

func TestBypassGuardPolicyOverrideAndRollback(t *testing.T) {
	p, _, _, _, _ := seedPolicyReviewFixture(t)
	ctx := t.Context()
	review := func(req DiscoveryReviewRequest) DiscoveryReviewResult {
		t.Helper()
		res, err := p.ReviewDiscoveredDomain(ctx, "admin", req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	req := DiscoveryReviewRequest{Mode: "preview", Domain: "store.steampowered.com", Action: "global_bypass"}
	before := review(req)
	if before.RequiresConfirmBypassRisk {
		t.Fatal("default guard active")
	}
	dns := config.DefaultDNS()
	dns.BypassGuardEnabled = true
	if err := p.DB.PutJSON(config.KeyDNS, dns); err != nil {
		t.Fatal(err)
	}
	preview := review(req)
	if preview.Revision == before.Revision || !preview.RequiresConfirmBypassRisk || preview.Persisted || !strings.Contains(strings.Join(preview.Warnings, " "), "Protected") {
		t.Fatalf("unguarded preview %+v", preview)
	}
	req.Mode = "apply"
	req.ConfirmGlobal = true
	if _, err := p.ReviewDiscoveredDomain(ctx, "admin", req); err == nil || !strings.Contains(err.Error(), "expected_revision") {
		t.Fatalf("missing preview: %v", err)
	}
	req.ExpectedRevision = preview.Revision
	if _, err := p.ReviewDiscoveredDomain(ctx, "admin", req); err == nil || !strings.Contains(err.Error(), "confirm_bypass_risk") {
		t.Fatalf("missing override: %v", err)
	}
	if len(config.LoadDNS(p.DB).GlobalBypassDomains) > 0 {
		t.Fatal("blocked request persisted")
	}
	req.ConfirmBypassRisk = true
	applied := review(req)
	if !applied.Persisted || !slices.Contains(config.LoadDNS(p.DB).GlobalBypassDomains, req.Domain) {
		t.Fatalf("apply %+v", applied)
	}
	history, err := p.ReviewHistory(ctx, req.Domain, 10, 0)
	if err != nil || len(history) != 1 || history[0].Actor != "admin" || !strings.Contains(string(history[0].Result), "requires_confirm_bypass_risk") {
		t.Fatalf("audit %+v %v", history, err)
	}
	var override bool
	if err := p.DB.Pool.QueryRow(ctx, `SELECT (details::jsonb->>'bypass_risk_override')::boolean FROM audit WHERE kind='policy_review' AND details::jsonb->>'op_id'=$1`, applied.OperationID).Scan(&override); err != nil || !override {
		t.Fatalf("missing audit override: %v", err)
	}
	inverse := DiscoveryReviewRequest{Mode: "preview", RollbackOf: applied.OperationID}
	undo := review(inverse)
	if undo.RequiresConfirmBypassRisk || !undo.RequiresConfirmGlobal {
		t.Fatalf("removing risky rule %+v", undo)
	}
	inverse.Mode = "rollback"
	inverse.ConfirmGlobal = true
	inverse.ExpectedRevision = undo.Revision
	rolled := review(inverse)
	if !rolled.Persisted || len(config.LoadDNS(p.DB).GlobalBypassDomains) > 0 {
		t.Fatalf("rollback %+v", rolled)
	}
	wildcard := review(DiscoveryReviewRequest{Domain: "cdn.steamcontent.com", Pattern: "*.steamcontent.com", Mode: "preview", Action: "global_bypass"})
	if !wildcard.RequiresConfirmWildcard || !wildcard.RequiresConfirmBypassRisk {
		t.Fatalf("wildcard %+v", wildcard)
	}
}

func TestBypassGuardSettingsAndMCP(t *testing.T) {
	w, tok := newMCPTestWeb(t)
	h := w.api()
	cfg := config.LoadAPI(w.p.DB)
	cfg.MCPEnabled = true
	cfg.MCPReadOnly = false
	if err := w.p.DB.PutJSON(config.KeyAPI, cfg); err != nil {
		t.Fatal(err)
	}
	dns := config.DefaultDNS()
	dns.GlobalBypassDomains = []string{"legacy.example.org"}
	if err := w.p.DB.PutJSON(config.KeyDNS, dns); err != nil {
		t.Fatal(err)
	}
	call := func(args map[string]any, wantErr bool) {
		t.Helper()
		txt, bad, rpc := mcpCallTool(t, h, tok, "save_dns_settings", args)
		if bad != wantErr || rpc != "" || bad && !strings.Contains(txt, "bypass guard") {
			t.Fatalf("save_dns_settings %v %s %s", bad, txt, rpc)
		}
	}
	call(map[string]any{"bypass_guard_enabled": true}, false)
	call(map[string]any{"add_bypass_domains": []string{"api.example.org"}}, true)
	call(map[string]any{"bypass_guard_enabled": false, "global_bypass_domains": []string{"*.example.org"}}, true)
	call(map[string]any{"ttl": 120}, false)
	if txt, bad, rpc := mcpCallTool(t, h, tok, "dns_action", map[string]any{"panel_dns": false, "action": "stop"}); bad || rpc != "" {
		t.Fatalf("runtime update %s %s", txt, rpc)
	}
	if got := config.LoadDNS(w.p.DB); got.PanelDNS || !got.Stopped || !got.BypassGuardEnabled || !slices.Equal(got.GlobalBypassDomains, dns.GlobalBypassDomains) {
		t.Fatalf("runtime update lost policy %+v", got)
	}
	r := httptest.NewRequest("PUT", "/settings/dns", strings.NewReader(`{"global_bypass_domains":["store.steampowered.com"], "confirm_bypass_risk":true}`))
	r.SetPathValue("section", config.KeyDNS)
	rec := httptest.NewRecorder()
	w.putSettings(rec, r)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "bypass guard") {
		t.Fatalf("HTTP %d %s", rec.Code, rec.Body.String())
	}
	if got := config.LoadDNS(w.p.DB); !got.BypassGuardEnabled || !slices.Equal(got.GlobalBypassDomains, dns.GlobalBypassDomains) {
		t.Fatalf("bypass changed %+v", got)
	}
	txt, bad, rpc := mcpCallTool(t, h, tok, "preview_domain_policy", map[string]any{"domain": "store.steampowered.com", "action": "global_bypass"})
	var prev DiscoveryReviewResult
	if bad || rpc != "" || json.Unmarshal([]byte(txt), &prev) != nil || !prev.RequiresConfirmBypassRisk {
		t.Fatalf("preview %s %s", txt, rpc)
	}
	call(map[string]any{"remove_bypass_domains": dns.GlobalBypassDomains}, false)
	if len(config.LoadDNS(w.p.DB).GlobalBypassDomains) != 0 {
		t.Fatal("removal blocked")
	}
}

func TestBypassGuardMeasuredCandidates(t *testing.T) {
	p, _, _, _, _ := seedPolicyReviewFixture(t)
	defer ClearDownloadEvidenceHooks(p)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Minute)
	RegisterDownloadClock(p, func() time.Time { return now })
	dns := config.DefaultDNS()
	dns.BypassGuardEnabled = true
	if err := p.DB.PutJSON(config.KeyDNS, dns); err != nil {
		t.Fatal(err)
	}
	hosts := []string{"cdn.steamcontent.com", "api.example.org", "slow.example.org", "tiny.example.org", "unknown.example.org"}
	paths := map[string][]string{}
	report := store.AnalyticsReport{}
	for i, host := range hosts {
		paths[host] = []string{"/file.bin"}
		report.Domains = append(report.Domains, store.AnalyticsDomain{Dest: host, NodeID: 1, AnalyticsBytes: store.AnalyticsBytes{Down: 40 << 20, Total: 40 << 20}})
		if err := p.DB.SaveDownloadEvidence(ctx, store.DownloadEvidenceRecord{Domain: host, TargetPath: "/file.bin", Status: "verified_direct", DirectOK: true, EdgeOK: true, TLSMatch: true, ContentMatch: true, ObservedAt: now.UnixMilli(), ExpiresAt: now.Add(time.Hour).UnixMilli(), EdgeNodeID: 1}); err != nil {
			t.Fatal(err)
		}
		if i == 2 {
			if err := p.DB.UpsertDomainProbe(ctx, store.DomainProbe{Domain: host, Status: "degraded_direct"}); err != nil {
				t.Fatal(err)
			}
		}
		for j := 1; j <= 2; j++ {
			ts := now.Add(-time.Duration(j) * time.Hour)
			if _, err := p.DB.Pool.Exec(ctx, `INSERT INTO roll_domain_traffic(bucket,node_id,group_id,dest,via_xray,up,down,conns) VALUES($1,1,1,$2,true,0,20971520,1)`, ts, host); err != nil {
				t.Fatal(err)
			}
			if i == 4 {
				continue
			}
			down := 20 << 20
			if i == 3 {
				down = 8192
			}
			if _, err := p.DB.Pool.Exec(ctx, `INSERT INTO conn_logs(id,ts,end_ts,node_id,client,group_id,layer,dest,result,up,down) VALUES($1,$2,$2,1,'198.51.100.10',1,1,$3,'closed',0,$4)`, i*10+j, ts, host, down); err != nil {
				t.Fatal(err)
			}
		}
	}
	RegisterApprovedDownloadArtifacts(p, paths)
	roi, err := p.buildCostROI(ctx, store.AnalyticsFilter{From: now.Add(-3 * time.Hour), To: now}, report, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(roi.BypassCandidates) != len(hosts) {
		t.Fatalf("missing candidates %+v", roi)
	}
	for _, c := range roi.BypassCandidates {
		if c.Eligible != (c.Dest == hosts[0]) || !c.Eligible && c.SuppressionReason == "" {
			t.Fatalf("candidate %+v", c)
		}
		res, err := p.ReviewDiscoveredDomain(ctx, "admin", DiscoveryReviewRequest{Mode: "preview", Domain: c.Dest, Action: "global_bypass"})
		if err != nil || res.RequiresConfirmBypassRisk == c.Eligible {
			t.Fatalf("review %+v %v", res, err)
		}
	}
}

// A listener action can race a policy review even when the panel has no DNS
// settings row yet. Both the insert and update paths must reject stale writes.
func TestBypassGuardDNSRuntimeRevision(t *testing.T) {
	p, _, _, _, _ := seedPolicyReviewFixture(t)
	for _, domain := range []string{"one.example.com", "two.example.com"} {
		stale, rev, err := config.ReadDNSRevision(p.DB)
		if err != nil {
			t.Fatal(err)
		}
		res, err := p.ReviewDiscoveredDomain(t.Context(), "admin", DiscoveryReviewRequest{Domain: domain, Action: "global_bypass", ConfirmGlobal: true})
		if err != nil || !res.Persisted {
			t.Fatalf("review %+v %v", res, err)
		}
		stale.Stopped = true
		stale.PanelDNS = false
		if _, err := p.DB.PutVersionedJSON(config.KeyDNS, stale, rev); err != store.ErrSettingConflict {
			t.Fatalf("stale runtime update: %v", err)
		}
		current, err := config.ReadDNS(p.DB)
		if err != nil || !slices.Contains(current.GlobalBypassDomains, domain) || current.Stopped || !current.PanelDNS {
			t.Fatalf("review lost %+v %v", current, err)
		}
	}
}
