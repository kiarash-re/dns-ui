package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func seedPolicyReviewFixture(t *testing.T) (*Panel, *store.Node, *store.Group, *store.Group, *store.Group) {
	t.Helper()
	db := store.OpenTestDB(t)
	local := &store.Node{
		Name:    "Local Node",
		Local:   true,
		Enabled: true,
		Addr:    "203.0.113.10",
		L7:      true,
		L4:      true,
		Joined:  true,
		Pool:    []string{"203.0.113.20"},
	}
	if err := db.SaveNode(local); err != nil {
		t.Fatalf("SaveNode(local): %v", err)
	}

	gPrimary := &store.Group{
		Name:     "Primary L7",
		Enabled:  true,
		Position: 1,
		Domains:  []string{"*.example.com"},
		Layer:    "L7",
		NodeID:   local.ID,
		NodeIDs:  []int64{local.ID},
	}
	if err := db.SaveGroup(gPrimary); err != nil {
		t.Fatalf("SaveGroup(gPrimary): %v", err)
	}

	gFallback := &store.Group{
		Name:     "Fallback L7",
		Enabled:  true,
		Position: 2,
		Domains:  []string{"domain:example.com"},
		Layer:    "L7",
		NodeID:   local.ID,
		NodeIDs:  []int64{local.ID},
	}
	if err := db.SaveGroup(gFallback); err != nil {
		t.Fatalf("SaveGroup(gFallback): %v", err)
	}

	gL4 := &store.Group{
		Name:     "Gaming L4",
		Enabled:  true,
		Position: 3,
		Domains:  []string{},
		Layer:    "L4",
		NodeID:   local.ID,
		PoolIP:   "203.0.113.20",
		Ports:    []store.Port{{Proto: "tcp", From: 443}},
	}
	if err := db.SaveGroup(gL4); err != nil {
		t.Fatalf("SaveGroup(gL4): %v", err)
	}

	p := &Panel{DB: db}
	p.nodes = newNodeManager(p)
	// Keep tests independent of real listeners, firewall and engine processes.
	p.rebuildFn = func() (PolicyReconcileReport, error) {
		return PolicyReconcileReport{Applied: true}, nil
	}
	return p, local, gPrimary, gFallback, gL4
}

func TestPolicyReviewConcurrentCASConflictAndHTTP409(t *testing.T) {
	p, _, gPrimary, gFallback, _ := seedPolicyReviewFixture(t)
	ctx := context.Background()

	preview, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Domain:  "race.test.org",
		Action:  "add_to_group",
		GroupID: gPrimary.ID,
		Mode:    "preview",
	})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if preview.Persisted || preview.Applied || preview.Revision == "" {
		t.Fatalf("unexpected preview result: %+v", preview)
	}

	// Launch two concurrent applies for the same domain using the same ExpectedRevision.
	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		successes int
		conflicts int
	)
	for i, targetGID := range []int64{gPrimary.ID, gFallback.ID} {
		wg.Add(1)
		go func(idx int, gid int64) {
			defer wg.Done()
			_, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
				Domain:           "race.test.org",
				Action:           "add_to_group",
				GroupID:          gid,
				ExpectedRevision: preview.Revision,
				OperationID:      "op-race-" + string(rune('a'+idx)),
			})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				successes++
			case errors.Is(err, store.ErrSettingConflict):
				conflicts++
			default:
				t.Errorf("worker %d unexpected error: %v", idx, err)
			}
		}(i, targetGID)
	}
	wg.Wait()

	if successes != 1 || conflicts != 1 {
		t.Fatalf("expected 1 success and 1 CAS conflict, got successes=%d conflicts=%d", successes, conflicts)
	}

	// Verify HTTP handler maps CAS conflict to 409 Conflict.
	w := &webServer{p: p}
	body, _ := json.Marshal(DiscoveryReviewRequest{
		Domain:           "race.test.org",
		Action:           "add_to_group",
		GroupID:          gPrimary.ID,
		ExpectedRevision: preview.Revision,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/discovery/review", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	w.discoveryReview(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected HTTP 409 Conflict on stale revision, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestPolicyReviewIdempotencyAndConflict(t *testing.T) {
	p, _, gPrimary, _, _ := seedPolicyReviewFixture(t)
	ctx := context.Background()

	var rebuildCalls atomic.Int32
	p.rebuildFn = func() (PolicyReconcileReport, error) {
		rebuildCalls.Add(1)
		return PolicyReconcileReport{
			RequestedVersion: "100",
			Applied:          true,
			Nodes:            []PolicyNodeStatus{{NodeID: 1, Name: "Local Node", Status: "applied", RequestedVersion: "100", AppliedVersion: "100"}},
		}, nil
	}

	req := DiscoveryReviewRequest{
		Domain:      "idem.test.org",
		Action:      "add_to_group",
		GroupID:     gPrimary.ID,
		OperationID: "op-idem-1",
	}
	res1, err := p.ReviewDiscoveredDomain(ctx, "alice", req)
	if err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if !res1.OK || !res1.Persisted || !res1.Applied || res1.OperationID != "op-idem-1" {
		t.Fatalf("unexpected first apply result: %+v", res1)
	}

	// Duplicate with same operation_id + actor + fingerprint succeeds idempotently and still reconciles.
	res2, err := p.ReviewDiscoveredDomain(ctx, "alice", req)
	if err != nil {
		t.Fatalf("idempotent replay: %v", err)
	}
	if !res2.Changed || res2.Before.GroupID != res1.Before.GroupID || res2.OperationID != res1.OperationID || res2.Revision != res1.Revision || !res2.Applied {
		t.Fatalf("unexpected idempotent replay result: %+v vs %+v", res2, res1)
	}
	if rebuildCalls.Load() != 2 {
		t.Fatalf("expected rebuild to run on both initial apply and replay, got %d", rebuildCalls.Load())
	}

	// Same operation_id with different actor -> conflict.
	if _, err := p.ReviewDiscoveredDomain(ctx, "bob", req); !errors.Is(err, store.ErrSettingConflict) {
		t.Fatalf("expected ErrSettingConflict for mismatched actor, got %v", err)
	}

	// Same operation_id with different payload/fingerprint -> conflict.
	reqDiff := req
	reqDiff.Domain = "other.test.org"
	if _, err := p.ReviewDiscoveredDomain(ctx, "alice", reqDiff); !errors.Is(err, store.ErrSettingConflict) {
		t.Fatalf("expected ErrSettingConflict for mismatched fingerprint, got %v", err)
	}
}

func TestPolicyReviewFailedRebuildAndRetry(t *testing.T) {
	p, local, gPrimary, _, _ := seedPolicyReviewFixture(t)
	ctx := context.Background()

	var attempt atomic.Int32
	p.rebuildFn = func() (PolicyReconcileReport, error) {
		n := attempt.Add(1)
		if n == 1 {
			return PolicyReconcileReport{
				RequestedVersion: "101",
				Applied:          false,
				Partial:          false,
				Error:            "node Local Node: local engine apply failed",
				LocalError:       errors.New("local engine apply failed"),
				Nodes: []PolicyNodeStatus{{
					NodeID:           local.ID,
					Name:             local.Name,
					Status:           "failed",
					RequestedVersion: "101",
					Error:            "local engine apply failed",
				}},
			}, nil
		}
		return PolicyReconcileReport{
			RequestedVersion: "102",
			Applied:          true,
			Partial:          false,
			Nodes: []PolicyNodeStatus{{
				NodeID:           local.ID,
				Name:             local.Name,
				Status:           "applied",
				RequestedVersion: "102",
				AppliedVersion:   "102",
			}},
		}, nil
	}

	// Apply persists to DB, fails local rebuild -> returns structured result with err == nil.
	res, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Domain:      "retryme.test.org",
		Action:      "add_to_group",
		GroupID:     gPrimary.ID,
		OperationID: "op-retry-1",
	})
	if err != nil {
		t.Fatalf("expected nil error on post-persist reconcile failure, got %v", err)
	}
	if !res.Persisted || res.Applied || res.OK || res.ReconcileError == "" {
		t.Fatalf("expected Persisted=true, Applied=false, OK=false, ReconcileError!=empty, got %+v", res)
	}

	// Verify DB rule was persisted even though local engine failed.
	g, err := p.DB.Group(gPrimary.ID)
	if err != nil || !slices.Contains(g.Domains, "retryme.test.org") {
		t.Fatalf("expected retryme.test.org persisted in group, got %+v err=%v", g, err)
	}

	if dismissed, err := p.ReviewDiscoveredDomain(ctx, "bob", DiscoveryReviewRequest{Domain: "other.example.org", Action: "ignore"}); err != nil || !dismissed.Persisted {
		t.Fatalf("unrelated dismissal: %+v %v", dismissed, err)
	}
	// Retry mode must re-run rebuild even though DB rules did not change.
	retryRes, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Mode:        "retry",
		OperationID: "op-retry-1",
	})
	if err != nil {
		t.Fatalf("retry mode: %v", err)
	}
	if !retryRes.OK || !retryRes.Persisted || !retryRes.Applied || retryRes.ReconcileError != "" {
		t.Fatalf("expected retry to succeed cleanly, got %+v", retryRes)
	}
	if attempt.Load() != 2 {
		t.Fatalf("expected 2 rebuild attempts (initial + retry), got %d", attempt.Load())
	}

	// Persisted result on policy_reviews should reflect the updated applied status.
	op, err := p.DB.ReviewOperation(ctx, "op-retry-1")
	if err != nil {
		t.Fatalf("ReviewOperation: %v", err)
	}
	var saved DiscoveryReviewResult
	if err := json.Unmarshal(op.Result, &saved); err != nil {
		t.Fatalf("unmarshal saved result: %v", err)
	}
	if !saved.Applied || !saved.OK {
		t.Fatalf("expected persisted result to be updated after retry, got %+v", saved)
	}
}

func TestPolicyReviewPartialFailureOfflineRemoteNode(t *testing.T) {
	p, local, gPrimary, _, _ := seedPolicyReviewFixture(t)
	ctx := context.Background()

	// Add an enabled, joined remote node that is offline (never seen / unreachable).
	remote := &store.Node{
		Name:    "Remote DE",
		Local:   false,
		Enabled: true,
		Addr:    "198.51.100.5",
		APIPort: 8443,
		L7:      true,
		Joined:  true,
	}
	if err := p.DB.SaveNode(remote); err != nil {
		t.Fatalf("SaveNode(remote): %v", err)
	}

	// Seed a disconnected remoteNode entry in p.nodes so live() reports offline (unreachable).
	rn := newRemoteNode(remote.ID)
	rn.name = remote.Name
	rn.seenOnce = true
	rn.reachable = false
	rn.hello = node.Hello{Config: 1}
	p.nodes.mu.Lock()
	p.nodes.remote[remote.ID] = rn
	p.nodes.mu.Unlock()
	p.rebuildFn = func() (PolicyReconcileReport, error) {
		return summarizeReconcileReport("2", nil, []PolicyNodeStatus{
			{NodeID: local.ID, Name: local.Name, Status: "applied", RequestedVersion: "2", AppliedVersion: "2"},
			p.remoteNodeReconcileStatus(remote, 2, "2"),
		}), nil
	}

	res, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Domain:  "partial.test.org",
		Action:  "add_to_group",
		GroupID: gPrimary.ID,
	})
	if err != nil {
		t.Fatalf("ReviewDiscoveredDomain: %v", err)
	}
	if !res.Persisted || res.Applied || !res.Partial || res.OK {
		t.Fatalf("expected Persisted=true, Applied=false, Partial=true, OK=false, got %+v", res)
	}

	statusByID := make(map[int64]PolicyNodeStatus, len(res.Nodes))
	for _, ns := range res.Nodes {
		statusByID[ns.NodeID] = ns
	}
	if statusByID[local.ID].Status != "applied" {
		t.Fatalf("expected local node applied, got %+v", statusByID[local.ID])
	}
	if statusByID[remote.ID].Status != "offline" {
		t.Fatalf("expected remote node offline, got %+v", statusByID[remote.ID])
	}

	// HTTP handler returns 200 with structured partial-failure body.
	w := &webServer{p: p}
	body, _ := json.Marshal(DiscoveryReviewRequest{
		Domain:  "partial-http.test.org",
		Action:  "add_to_group",
		GroupID: gPrimary.ID,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/discovery/review", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	w.discoveryReview(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 for partial-failure response, got %d (%s)", rec.Code, rec.Body.String())
	}
	var httpRes DiscoveryReviewResult
	if err := json.Unmarshal(rec.Body.Bytes(), &httpRes); err != nil {
		t.Fatalf("decode HTTP response: %v", err)
	}
	if !httpRes.Persisted || !httpRes.Partial || httpRes.OK {
		t.Fatalf("unexpected HTTP partial response: %+v", httpRes)
	}
}

func TestPolicyReviewExcludeFallthroughNeverPromisesDirect(t *testing.T) {
	p, _, gPrimary, gFallback, _ := seedPolicyReviewFixture(t)
	ctx := context.Background()

	// api.example.com matches Primary L7 (*.example.com) and would fall through to Fallback L7 (domain:example.com).
	prev, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Domain:  "api.example.com",
		Action:  "exclude_from_group",
		GroupID: gPrimary.ID,
		Mode:    "preview",
	})
	if err != nil {
		t.Fatalf("preview exclude_from_group: %v", err)
	}
	if prev.Before.GroupID != gPrimary.ID || prev.Before.GroupName != gPrimary.Name {
		t.Fatalf("expected Before=%d(%s), got %+v", gPrimary.ID, gPrimary.Name, prev.Before)
	}
	if prev.After.GroupID != gFallback.ID || prev.After.GroupName != gFallback.Name {
		t.Fatalf("expected After fallthrough to %d(%s), got %+v", gFallback.ID, gFallback.Name, prev.After)
	}
	if len(prev.After.Rules) == 0 || prev.After.Rules[0] != "domain:example.com" {
		t.Fatalf("expected After.Rules to contain domain:example.com, got %+v", prev.After.Rules)
	}
	if len(prev.Warnings) == 0 || !strings.Contains(strings.ToLower(prev.Warnings[0]), "falls through") {
		t.Fatalf("expected fallthrough warning, got %+v", prev.Warnings)
	}
}

func TestPolicyReviewAtomicMoveToL4AndShadowWarning(t *testing.T) {
	p, _, gPrimary, gFallback, gL4 := seedPolicyReviewFixture(t)
	ctx := context.Background()

	// Case 1: gFallback (pos 2) also matches api.example.com, so moving from gPrimary (pos 1) to gL4 (pos 3)
	// is shadowed by gFallback -> After must show gFallback with an explicit warning!
	shadowedPrev, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Domain:        "api.example.com",
		Action:        "move_to_l4",
		GroupID:       gPrimary.ID,
		TargetGroupID: gL4.ID,
		Mode:          "preview",
	})
	if err != nil {
		t.Fatalf("preview shadowed move_to_l4: %v", err)
	}
	if shadowedPrev.OK || shadowedPrev.After.GroupID != gFallback.ID {
		t.Fatalf("expected shadowed move_to_l4 After to show %d, got %+v", gFallback.ID, shadowedPrev.After)
	}
	if len(shadowedPrev.Warnings) == 0 || !strings.Contains(strings.ToLower(shadowedPrev.Warnings[0]), "shadowed") {
		t.Fatalf("expected shadowed warning, got %+v", shadowedPrev.Warnings)
	}

	if _, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Domain: "api.example.com", Action: "move_to_l4", GroupID: gPrimary.ID, TargetGroupID: gL4.ID,
	}); err == nil {
		t.Fatal("blocked move persisted")
	}
	if snap, err := p.DB.ReviewSnapshot(ctx, "api.example.com"); err != nil || snap.Revision != shadowedPrev.Revision {
		t.Fatalf("blocked move changed the snapshot: %+v %v", snap, err)
	}

	stale := DiscoveryReviewRequest{Domain: "unmatched.example.org", Action: "move_to_l4", GroupID: gPrimary.ID, TargetGroupID: gL4.ID, Mode: "preview"}
	if prev, err := p.ReviewDiscoveredDomain(ctx, "alice", stale); err != nil || prev.OK || prev.Before.GroupID != 0 || prev.After.GroupID != gL4.ID {
		t.Fatalf("stale source preview: %+v %v", prev, err)
	}
	stale.Mode = "apply"
	if _, err := p.ReviewDiscoveredDomain(ctx, "alice", stale); err == nil {
		t.Fatal("allowed move from an unmatched group")
	}
	// Case 2: Unshadowed domain matched only by gPrimary -> move_to_l4 succeeds atomically in one transaction.
	gPrimary.Domains = append(gPrimary.Domains, "game.solo.org")
	if err := p.DB.SaveGroup(gPrimary); err != nil {
		t.Fatalf("SaveGroup: %v", err)
	}

	res, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Domain:        "game.solo.org",
		Action:        "move_to_l4",
		GroupID:       gPrimary.ID,
		TargetGroupID: gL4.ID,
	})
	if err != nil {
		t.Fatalf("apply move_to_l4: %v", err)
	}
	if !res.OK || !res.Persisted || !res.Applied {
		t.Fatalf("unexpected move_to_l4 result: %+v", res)
	}
	if res.Before.GroupID != gPrimary.ID || res.After.GroupID != gL4.ID || res.After.Layer != "L4" {
		t.Fatalf("expected Before=%d After=%d(L4), got Before=%+v After=%+v", gPrimary.ID, gL4.ID, res.Before, res.After)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("expected no warnings for unshadowed move_to_l4, got %+v", res.Warnings)
	}

	gotSrc, _ := p.DB.Group(gPrimary.ID)
	gotDst, _ := p.DB.Group(gL4.ID)
	if !slices.Contains(gotSrc.ExcludeDomains, "game.solo.org") {
		t.Fatalf("expected game.solo.org excluded from source group, got %+v", gotSrc.ExcludeDomains)
	}
	if !slices.Contains(gotDst.Domains, "game.solo.org") {
		t.Fatalf("expected game.solo.org added to target L4 group, got %+v", gotDst.Domains)
	}
}

func TestPolicyReviewPatternGuardrailsAndConfirmations(t *testing.T) {
	p, _, gPrimary, _, _ := seedPolicyReviewFixture(t)
	ctx := context.Background()

	// Rejected patterns: regex, geosite, keyword, unrelated domain, public suffix wildcards.
	badPatterns := []string{
		"regexp:^.*\\.example\\.com$",
		"geosite:google",
		"keyword:example",
		"other.org",
		"*.com",
		"*.co.uk",
		"*.ir",
		"domain:com",
		"domain:co.uk",
		"api*.example.com",
	}
	for _, pat := range badPatterns {
		_, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
			Domain:  "api.example.com",
			Action:  "add_to_group",
			GroupID: gPrimary.ID,
			Pattern: pat,
			Mode:    "preview",
		})
		if err == nil {
			t.Errorf("expected pattern %q to be rejected", pat)
		}
	}

	// Wildcard confirmation guard: preview flags RequiresConfirmWildcard without error; apply requires ConfirmWildcard=true.
	wcPrev, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Domain:  "api.news.org",
		Action:  "add_to_group",
		GroupID: gPrimary.ID,
		Pattern: "*.news.org",
		Mode:    "preview",
	})
	if err != nil {
		t.Fatalf("wildcard preview: %v", err)
	}
	if !wcPrev.RequiresConfirmWildcard || wcPrev.Scope != "wildcard" {
		t.Fatalf("expected RequiresConfirmWildcard=true and Scope=wildcard, got %+v", wcPrev)
	}
	if _, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Domain:  "api.news.org",
		Action:  "add_to_group",
		GroupID: gPrimary.ID,
		Pattern: "*.news.org",
	}); err == nil {
		t.Fatalf("expected apply without ConfirmWildcard to fail")
	}
	wcApply, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Domain:          "api.news.org",
		Action:          "add_to_group",
		GroupID:         gPrimary.ID,
		Pattern:         "*.news.org",
		ConfirmWildcard: true,
	})
	if err != nil || !wcApply.OK || !wcApply.Persisted {
		t.Fatalf("expected apply with ConfirmWildcard=true to succeed, got %+v err=%v", wcApply, err)
	}

	// Global bypass confirmation guard: preview flags RequiresConfirmGlobal without error; apply requires ConfirmGlobal=true.
	gbPrev, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Domain: "direct.news.org",
		Action: "global_bypass",
		Mode:   "preview",
	})
	if err != nil {
		t.Fatalf("global_bypass preview: %v", err)
	}
	if !gbPrev.RequiresConfirmGlobal || gbPrev.Scope != "global" || gbPrev.After.GroupName != "global_bypass" {
		t.Fatalf("unexpected global_bypass preview: %+v", gbPrev)
	}
	if _, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Domain: "direct.news.org",
		Action: "global_bypass",
	}); err == nil {
		t.Fatalf("expected global_bypass apply without ConfirmGlobal to fail")
	}
	gbApply, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Domain:        "direct.news.org",
		Action:        "global_bypass",
		ConfirmGlobal: true,
	})
	if err != nil || !gbApply.OK || !gbApply.Persisted {
		t.Fatalf("expected global_bypass apply with ConfirmGlobal=true to succeed, got %+v err=%v", gbApply, err)
	}
	dnsCfg, err := config.ReadDNS(p.DB)
	if err != nil || !slices.Contains(dnsCfg.GlobalBypassDomains, "direct.news.org") {
		t.Fatalf("expected direct.news.org in global_bypass_domains, got %+v err=%v", dnsCfg.GlobalBypassDomains, err)
	}
}

func TestPolicyReviewGuardedRollback(t *testing.T) {
	p, _, gPrimary, _, _ := seedPolicyReviewFixture(t)
	ctx := context.Background()

	// 1. Apply an exact add_to_group operation.
	applied, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Domain:      "rollback.test.org",
		Action:      "add_to_group",
		GroupID:     gPrimary.ID,
		OperationID: "op-rb-orig",
	})
	if err != nil || !applied.OK {
		t.Fatalf("apply: %+v err=%v", applied, err)
	}

	// 2. Preview rollback before any conflicting edits -> safe (OK=true, no warnings).
	rbPrev, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Mode:       "preview",
		RollbackOf: applied.OperationID,
	})
	if err != nil {
		t.Fatalf("rollback preview: %v", err)
	}
	if !rbPrev.OK || len(rbPrev.Warnings) != 0 || rbPrev.Before.GroupID != gPrimary.ID || rbPrev.After.GroupID != 0 {
		t.Fatalf("unexpected rollback preview: %+v", rbPrev)
	}

	// 3. Execute rollback -> restores previous group domains as a NEW operation.
	rbRes, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Mode:       "rollback",
		RollbackOf: applied.OperationID,
	})
	if err != nil || !rbRes.OK || !rbRes.Persisted || !rbRes.Applied {
		t.Fatalf("rollback apply: %+v err=%v", rbRes, err)
	}
	if rbRes.OperationID == "" || rbRes.OperationID == applied.OperationID {
		t.Fatalf("expected fresh operation_id for rollback, got %q", rbRes.OperationID)
	}
	g, _ := p.DB.Group(gPrimary.ID)
	if slices.Contains(g.Domains, "rollback.test.org") {
		t.Fatalf("expected rollback.test.org removed from group, got %+v", g.Domains)
	}

	// Original operation must still exist untouched in history alongside the new rollback op.
	hist, err := p.ListPolicyReviews(ctx, "rollback.test.org", 10, 0)
	if err != nil || len(hist) != 2 {
		t.Fatalf("expected 2 history entries (apply + rollback), got %d err=%v", len(hist), err)
	}

	// 4. Stale rollback: apply a new op, then modify the same group independently, then attempt rollback -> rejected!
	op2, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Domain:  "stale-rb.test.org",
		Action:  "add_to_group",
		GroupID: gPrimary.ID,
	})
	if err != nil || !op2.OK {
		t.Fatalf("op2 apply: %+v err=%v", op2, err)
	}
	g2, _ := p.DB.Group(gPrimary.ID)
	g2.Domains = append(g2.Domains, "manual-edit.test.org")
	if err := p.DB.SaveGroup(g2); err != nil {
		t.Fatalf("manual SaveGroup: %v", err)
	}

	// Preview rollback reports conflict warning and OK=false.
	stalePrev, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Mode:       "preview",
		RollbackOf: op2.OperationID,
	})
	if err != nil {
		t.Fatalf("stale rollback preview: %v", err)
	}
	if stalePrev.OK || len(stalePrev.Warnings) == 0 {
		t.Fatalf("expected stale rollback preview OK=false with conflict warning, got %+v", stalePrev)
	}

	// Apply rollback rejects with ErrSettingConflict so manual-edit.test.org is NOT clobbered.
	if _, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
		Mode:       "rollback",
		RollbackOf: op2.OperationID,
	}); !errors.Is(err, store.ErrSettingConflict) {
		t.Fatalf("expected ErrSettingConflict on stale rollback, got %v", err)
	}
	gAfter, _ := p.DB.Group(gPrimary.ID)
	if !slices.Contains(gAfter.Domains, "manual-edit.test.org") {
		t.Fatalf("stale rollback must not clobber subsequent manual edit: %+v", gAfter.Domains)
	}
}

func TestPolicyReviewRollbackConfirmationsAndReplay(t *testing.T) {
	p, _, _, _, _ := seedPolicyReviewFixture(t)
	ctx := context.Background()
	req := DiscoveryReviewRequest{
		Domain: "a.example.org", Action: "global_bypass", Pattern: "*.example.org",
		OperationID: "original", ConfirmGlobal: true, ConfirmWildcard: true,
	}
	original, err := p.ReviewDiscoveredDomain(ctx, "alice", req)
	if err != nil || !original.OK {
		t.Fatalf("apply: %+v %v", original, err)
	}
	rb := DiscoveryReviewRequest{Mode: "preview", RollbackOf: "original", OperationID: "inverse"}
	preview, err := p.ReviewDiscoveredDomain(ctx, "alice", rb)
	if err != nil || !preview.OK || !preview.RequiresConfirmWildcard || !preview.RequiresConfirmGlobal {
		t.Fatalf("preview: %+v %v", preview, err)
	}
	rb.Mode = "rollback"
	rb.ExpectedRevision = preview.Revision
	for _, confirmation := range []bool{false, true} {
		rb.ConfirmGlobal, rb.ConfirmWildcard = confirmation, !confirmation
		if _, err := p.ReviewDiscoveredDomain(ctx, "alice", rb); err == nil {
			t.Fatalf("accepted partial confirmation %+v", rb)
		}
	}
	rb.ConfirmGlobal, rb.ConfirmWildcard = true, true
	for i := 0; i < 2; i++ {
		got, err := p.ReviewDiscoveredDomain(ctx, "alice", rb)
		if err != nil || !got.OK || got.Before.GroupName != "global_bypass" || got.After.GroupName != "DIRECT" {
			t.Fatalf("rollback attempt %d: %+v %v", i, got, err)
		}
	}
	if history, err := p.ReviewHistory(ctx, req.Domain, 10, 0); err != nil || len(history) != 2 {
		t.Fatalf("unexpected history: %+v %v", history, err)
	}
	if _, err := p.ReviewDiscoveredDomain(ctx, "bob", DiscoveryReviewRequest{Mode: "retry", OperationID: rb.OperationID}); !errors.Is(err, store.ErrSettingConflict) {
		t.Fatalf("wrong actor retried rollback: %v", err)
	}
	if _, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{Mode: "retry", OperationID: req.OperationID}); !errors.Is(err, store.ErrSettingConflict) {
		t.Fatalf("stale operation reported as applied: %v", err)
	}
}

func TestPolicyReviewRuntimeUnavailable(t *testing.T) {
	p, _, g, _, _ := seedPolicyReviewFixture(t)
	p.rebuildFn = nil
	res, err := p.ReviewDiscoveredDomain(context.Background(), "alice", DiscoveryReviewRequest{
		Domain: "a.example.org", Action: "add_to_group", GroupID: g.ID,
	})
	if err != nil || !res.Persisted || res.OK || res.Applied || len(res.Nodes) != 1 || res.Nodes[0].Status != "failed" || res.Nodes[0].AppliedVersion != "" {
		t.Fatalf("missing engine reported as applied: %+v %v", res, err)
	}
}

func TestPolicyReviewLiveAcknowledgement(t *testing.T) {
	p := &Panel{}
	p.nodes = newNodeManager(p)
	n := &store.Node{ID: 5, Enabled: true, Joined: true, Name: "edge"}
	rn := newRemoteNode(n.ID)
	rn.seenOnce, rn.reachable, rn.apiResponsive, rn.authOK = true, true, true, true
	rn.cfg.Version, rn.pushed = 123, 123
	rn.lastSeen, rn.lastPollOK = time.Now(), time.Now()
	p.nodes.remote[n.ID] = rn
	p.cfgVer.Store(123)
	snap := store.ReviewSnapshot{Nodes: []*store.Node{n}}
	res := DiscoveryReviewResult{Nodes: []PolicyNodeStatus{p.remoteNodeReconcileStatus(n, 123, "123")}}
	if res.Nodes[0].Status != "queued" || p.confirmedReview(snap, &res) {
		t.Fatalf("queued version reported as applied: %+v", res)
	}
	rn.hello.Config = 123
	if !p.confirmedReview(snap, &res) || !res.OK || res.Nodes[0].Status != "applied" {
		t.Fatalf("live acknowledgement ignored: %+v", res)
	}
	rn.lastSeen = time.Now().Add(-time.Hour)
	if p.confirmedReview(snap, &res) || p.remoteNodeReconcileStatus(n, 123, "123").Status != "offline" {
		t.Fatal("stale acknowledgement accepted")
	}
}

func TestPolicyReviewNewerDecisionGuardsRollback(t *testing.T) {
	p, _, _, _, _ := seedPolicyReviewFixture(t)
	ctx := context.Background()
	for i, action := range []string{"ignore", "restore", "ignore"} {
		_, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{
			Action: action, Domain: "a.example.org", OperationID: []string{"first", "second", "third"}[i],
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{Mode: "rollback", RollbackOf: "first"}); !errors.Is(err, store.ErrSettingConflict) {
		t.Fatalf("rollback overwrote newer dismissal: %v", err)
	}
}

func TestPolicyReviewSupersededDuringRebuild(t *testing.T) {
	p, _, g, _, _ := seedPolicyReviewFixture(t)
	ctx := context.Background()
	p.rebuildFn = func() (PolicyReconcileReport, error) {
		_, err := p.ReviewDiscoveredDomain(ctx, "bob", DiscoveryReviewRequest{Action: "ignore", Domain: "a.example.org"})
		return PolicyReconcileReport{Applied: true}, err
	}
	res, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{Action: "add_to_group", GroupID: g.ID, Domain: "a.example.org"})
	if err != nil || res.OK || res.Applied || !res.Persisted || res.ReconcileError == "" {
		t.Fatalf("superseded review should retain receipt without claiming success: %+v %v", res, err)
	}
}

func TestPolicyReviewRetryRejectsNewerSameDomainDecision(t *testing.T) {
	p, _, group, _, _ := seedPolicyReviewFixture(t)
	ctx := context.Background()
	var calls atomic.Int32
	p.rebuildFn = func() (PolicyReconcileReport, error) {
		calls.Add(1)
		return PolicyReconcileReport{Error: "failed"}, nil
	}
	result, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{Domain: "stale.test.org", Action: "add_to_group", GroupID: group.ID, OperationID: "stale-original"})
	if err != nil || !result.Persisted || result.Applied {
		t.Fatalf("initial operation: %+v, %v", result, err)
	}
	_, err = p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{Domain: "stale.test.org", Action: "ignore", OperationID: "stale-newer"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{Mode: "retry", OperationID: "stale-original"})
	if !errors.Is(err, store.ErrSettingConflict) {
		t.Fatalf("expected stale retry conflict, got %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("stale retry rebuilt policy: %d calls", calls.Load())
	}
}

func TestPolicyReviewUnrelatedDismissalDuringRebuild(t *testing.T) {
	p, _, group, _, _ := seedPolicyReviewFixture(t)
	ctx := context.Background()
	started, release := make(chan struct{}), make(chan struct{})
	p.rebuildFn = func() (PolicyReconcileReport, error) {
		close(started)
		<-release
		return PolicyReconcileReport{Applied: true}, nil
	}
	type outcome struct {
		result DiscoveryReviewResult
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := p.ReviewDiscoveredDomain(ctx, "alice", DiscoveryReviewRequest{Domain: "inflight.test.org", Action: "add_to_group", GroupID: group.ID, OperationID: "inflight-original"})
		done <- outcome{result, err}
	}()
	<-started
	dismissed, err := p.ReviewDiscoveredDomain(ctx, "bob", DiscoveryReviewRequest{Domain: "unrelated.test.org", Action: "ignore", OperationID: "inflight-other"})
	close(release)
	if err != nil || !dismissed.Persisted || !dismissed.Applied {
		t.Fatalf("unrelated dismissal: %+v, %v", dismissed, err)
	}
	got := <-done
	if got.err != nil || !got.result.Persisted || !got.result.Applied || !got.result.OK {
		t.Fatalf("original reconciliation: %+v, %v", got.result, got.err)
	}
	op, err := p.DB.ReviewOperation(ctx, "inflight-original")
	if err != nil {
		t.Fatal(err)
	}
	var saved DiscoveryReviewResult
	if err := json.Unmarshal(op.Result, &saved); err != nil || !saved.Applied {
		t.Fatalf("saved result: %+v, %v", saved, err)
	}
}
