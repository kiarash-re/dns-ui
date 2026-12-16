package panel

import (
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestAutomationControlledLifecycle(t *testing.T) {
	for _, scenario := range []string{"manual_rollback", "expiry", "interrupted_expiry", "partial_expiry", "recent_success", "cached_dns_success", "degraded_direct", "manual_edit", "stale_config", "notify_failure"} {
		t.Run(scenario, func(t *testing.T) { exerciseAutomation(t, scenario) })
	}
}
func exerciseAutomation(t *testing.T, scenario string) {
	p, n, g, fallback, _ := seedPolicyReviewFixture(t)
	fallback.Enabled = false
	if err := p.DB.SaveGroup(fallback); err != nil {
		t.Fatal(err)
	}
	p.Engine = engine.New(engine.Options{StateDir: t.TempDir()})
	t.Cleanup(func() { p.Engine.Close() })
	p.Logs = logs.New(p.DB, 50000, p.Log)
	p.relayKey = []byte("synthetic-test-scope")
	ctx := t.Context()
	const domain = "media.example.com"
	cfg := store.DefaultAutomationConfig()
	cfg.Default.Mode = "auto"
	cfg.Default.AllowExclude = true
	cfg.Default.Notify = scenario == "notify_failure"
	cfg.Groups[strconv.FormatInt(g.ID, 10)] = cfg.Default
	cfg, err := p.DB.SaveAutomationConfig(ctx, cfg, "admin:test")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	end := now.Add(-defaultEvidenceSettlingGrace).Truncate(5 * time.Minute)
	snap, err := p.DB.ReviewSnapshot(ctx, domain)
	if err != nil {
		t.Fatal(err)
	}
	for i := 2; i >= 0; i-- {
		until := end.Add(-time.Duration(i) * 15 * time.Minute)
		from := until.Add(-5 * time.Minute)
		_, err = p.DB.Pool.Exec(ctx, `INSERT INTO dns_logs(id,ts,client,domain,qtype,group_id,node_id,layer,rcode,answer) VALUES($1,$2,'192.0.2.1',$3,1,$4,$5,1,0,'192.0.2.2')`, i+1, from.Add(time.Minute), domain, g.ID, n.ID)
		if err != nil {
			t.Fatal(err)
		}
		_, err = p.DB.Pool.Exec(ctx, `INSERT INTO conn_logs(id,ts,end_ts,client,dest,group_id,node_id,layer,result) VALUES($1,$2,$2,'192.0.2.1',$3,$4,$5,1,'failed')`, i+1, from.Add(2*time.Minute), domain, g.ID, n.ID)
		if err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			items, err := p.automationEvidence(ctx, domain, from, until, now)
			if err != nil || len(items) != 1 {
				t.Fatalf("evidence: %v %v", items, err)
			}
			o := automationObservation(p.relaySecret(), items[0], snap.Revision, from, until)
			if _, err = p.DB.ObserveAutomation(ctx, o, cfg); err != nil {
				t.Fatal(err)
			}
		}
	}
	req := AutomationRequest{Command: "evaluate", Query: store.AutomationQuery{Domain: domain}}
	if scenario == "partial_expiry" {
		p.rebuildFn = func() (PolicyReconcileReport, error) {
			return PolicyReconcileReport{}, errors.New("injected rebuild failure")
		}
	}
	if scenario == "recent_success" || scenario == "cached_dns_success" || scenario == "degraded_direct" || scenario == "stale_config" {
		pending, e := p.Automation(ctx, "admin:test", req)
		if e != nil || len(pending.Items) != 1 {
			t.Fatal(e)
		}
		r := pending.Items[0]
		if scenario == "degraded_direct" {
			// A pending exclusion must be revalidated against old observations
			// when DIRECT quality checks are enabled after evaluation.
			ir, foreign := directHTTPResult(736), directHTTPResult(348)
			ir.Domain, foreign.Domain = domain, domain
			rawIR, _ := json.Marshal(ir)
			rawForeign, _ := json.Marshal(foreign)
			if err = p.DB.UpsertDomainProbe(ctx, store.DomainProbe{Domain: domain, Status: "open", IRResult: rawIR, ForeignResult: rawForeign}); err != nil {
				t.Fatal(err)
			}
			err = p.DB.PutJSON(discoverySettingsKey, DiscoverySettings{DirectQualityEnabled: true})
		} else if scenario == "stale_config" {
			cfg.Default.Mode = "observe"
			_, err = p.DB.SaveAutomationConfig(ctx, cfg, "admin:test")
		} else {
			at := time.Now().Add(-time.Second)
			if scenario == "cached_dns_success" {
				at = at.Add(-2 * time.Hour)
			}
			_, err = p.DB.Pool.Exec(ctx, `INSERT INTO conn_logs(id,ts,client,dest,group_id,node_id,layer,result,up) VALUES(90,$1,'192.0.2.1',$2,$3,$4,1,'closed',1)`, at, domain, g.ID, n.ID)
		}
		if err != nil {
			t.Fatal(err)
		}
		_, err = p.Automation(ctx, "admin:test", AutomationRequest{Command: "approve", ID: r.ID, Version: r.Version, OperationID: newPolicyOperationID(), ExpectedRevision: r.Revision})
		if err == nil {
			t.Fatal("unsafe approval")
		}
		if scenario != "stale_config" {
			if _, err = p.Automation(ctx, "automation", req); err != nil {
				t.Fatal(err)
			}
			saved, e := p.DB.GetAutomation(ctx, r.ID)
			if e != nil || saved.AutoEligible || saved.State == "pending_approval" {
				t.Fatal("stale suggestion", e)
			}
		}
		after, e := p.DB.ReviewSnapshot(ctx, domain)
		if e != nil || after.Revision != snap.Revision {
			t.Fatal("policy changed", e)
		}
		return
	}
	res, err := p.Automation(ctx, "automation", req)
	if err != nil || len(res.Items) != 1 {
		t.Fatalf("evaluation: %d %v", len(res.Items), err)
	}
	r := res.Items[0]
	if scenario == "notify_failure" {
		p.automationNotifications(ctx, cfg)
		current, err := p.DB.GetAutomation(ctx, r.ID)
		if err != nil || current.Version != r.Version || current.Actor != r.Actor {
			t.Fatal("delivery changed policy intent", err)
		}
		var attempts int
		if err = p.DB.Pool.QueryRow(ctx, `SELECT max((data->>'notify_attempts')::int) FROM automation_audit WHERE record_id=$1`, r.ID).Scan(&attempts); err != nil || attempts != 1 {
			t.Fatal(attempts, err)
		}
		return
	}
	if scenario == "interrupted_expiry" || scenario == "expiry" || scenario == "partial_expiry" || scenario == "manual_edit" {
		if !r.Owned || r.ExpiresAt == 0 || (scenario == "partial_expiry" && r.State != "partial") {
			t.Fatal("missing ownership or expiry", r.State)
		}
		if scenario == "manual_edit" {
			g.ExcludeDomains = []string{domain, "other.example.com"}
			if err = p.DB.SaveGroup(g); err != nil {
				t.Fatal(err)
			}
		}
		r.ExpiresAt = time.Now().Add(-time.Minute).UnixMilli()
		r.Attempts = 3
		if _, err = p.DB.SaveAutomation(ctx, r, r.Actor); err != nil {
			t.Fatal(err)
		}
		if scenario == "interrupted_expiry" {
			claimed, e := p.DB.GetAutomation(ctx, r.ID)
			if e != nil {
				t.Fatal(e)
			}
			claimed.State = "rollback_pending"
			claimed.RollbackID = newPolicyOperationID()
			claimed.RetryAt = 1
			claimed.Attempts = 0
			if _, e = p.DB.SaveAutomation(ctx, claimed, "automation"); e != nil {
				t.Fatal(e)
			}
		}
		restarted := &Panel{DB: p.DB, rebuildFn: func() (PolicyReconcileReport, error) { return PolicyReconcileReport{Applied: true}, nil }}
		restarted.nodes = newNodeManager(restarted)
		restarted.automationDue(ctx, cfg, "")
		restarted.automationDue(ctx, cfg, "")
		after, err := p.DB.GetAutomation(ctx, r.ID)
		if scenario == "manual_edit" {
			if err != nil || after.State != "conflict" {
				t.Fatal(after.State, err)
			}
			return
		}
		if err != nil || after.State != "expired" || after.Owned {
			t.Fatal(after.State, after.Reason, err)
		}
		return
	}
	if r.State != "applied" || !r.Owned || r.ExpiresAt <= r.AppliedAt {
		t.Fatalf("state=%s reason=%s observations=%d evidence=%s result=%s", r.State, r.Reason, r.Observations, r.Evidence, r.Result)
	}
	if _, err = p.Automation(ctx, "admin:test", AutomationRequest{Command: "disable"}); err != nil {
		t.Fatal(err)
	}
	if _, err = p.Automation(ctx, "automation", req); !errors.Is(err, store.ErrSettingConflict) {
		t.Fatalf("disable: %v", err)
	}
	preview, err := p.Automation(ctx, "admin:test", AutomationRequest{Command: "preview", ID: r.ID})
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Automation(ctx, "admin:test", AutomationRequest{Command: "rollback", ID: r.ID, Version: r.Version, OperationID: newPolicyOperationID(), ExpectedRevision: preview.Preview.Revision})
	if err != nil || result.Record == nil || result.Record.State != "rolled_back" {
		t.Fatalf("rollback: %+v %v", result.Record, err)
	}
}

func TestAutomationDisabledGroupsDoNotStarveSuccessVeto(t *testing.T) {
	p, _, g, other, _ := seedPolicyReviewFixture(t)
	ctx := t.Context()
	cfg := store.DefaultAutomationConfig()
	cfg.Default.Mode = "manual"
	off := cfg.Default
	off.Mode = "off"
	cfg.Groups[strconv.FormatInt(g.ID, 10)] = off
	cfg, err := p.DB.SaveAutomationConfig(ctx, cfg, "admin:test")
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.DB.Pool.Exec(ctx, `INSERT INTO automation_records(id,version,data)
 SELECT 'r'||i,1,jsonb_build_object('id','r'||i,'domain','news.example.org','state','pending_approval','group_id',CASE WHEN i=99 THEN $1::bigint ELSE $2::bigint END,'version',1) FROM generate_series(1,99)i`, other.ID, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.suppressSuccessfulDomain(ctx, "news.example.org", cfg, "automation"); err != nil {
		t.Fatal(err)
	}
	for id, state := range map[string]string{"r1": "pending_approval", "r99": "insufficient_evidence"} {
		r, err := p.DB.GetAutomation(ctx, id)
		if err != nil || r.State != state {
			t.Fatal(id, r.State, err)
		}
	}
}
