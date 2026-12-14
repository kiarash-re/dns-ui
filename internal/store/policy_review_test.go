package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func seedReviewFixture(t *testing.T, db *DB) (node *Node, l7Group, l4Group *Group) {
	t.Helper()

	node = &Node{
		Name:    "edge-1",
		Local:   true,
		Enabled: true,
		Addr:    "203.0.113.10",
		Addr6:   "2001:db8::10",
		APIPort: 8443,
		L7:      true,
		L4:      true,
		DNS:     true,
		Xray:    true,
		Pool:    []string{"10.10.0.1"},
		Joined:  true,
	}
	if err := db.SaveNode(node); err != nil {
		t.Fatalf("SaveNode: %v", err)
	}

	l7Group = &Group{
		Name:           "web-l7",
		Enabled:        true,
		Position:       1,
		Layer:          "L7",
		NodeID:         node.ID,
		NodeIDs:        []int64{node.ID},
		Domains:        []string{"example.com", "sub.example.com"},
		ExcludeDomains: []string{},
		Geosite:        []string{},
		Ports:          []Port{},
	}
	if err := db.SaveGroup(l7Group); err != nil {
		t.Fatalf("SaveGroup L7: %v", err)
	}

	l4Group = &Group{
		Name:           "tcp-l4",
		Enabled:        true,
		Position:       2,
		Layer:          "L4",
		NodeID:         node.ID,
		NodeIDs:        []int64{node.ID},
		Domains:        []string{"other.example"},
		ExcludeDomains: []string{},
		Geosite:        []string{},
		PoolIP:         "10.10.0.1",
		Ports:          []Port{{Proto: "tcp", From: 443, To: 443}},
	}
	if err := db.SaveGroup(l4Group); err != nil {
		t.Fatalf("SaveGroup L4: %v", err)
	}

	return node, l7Group, l4Group
}

func TestReviewSnapshotDeterminismAndSensitivity(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()
	node, l7Group, _ := seedReviewFixture(t, db)

	if err := db.PutJSON(policyReviewDNSKey, map[string]any{
		"ttl":                   60,
		"cache":                 true,
		"upstreams":             []string{"1.1.1.1"},
		"global_bypass_domains": []string{"bypass.ir"},
	}); err != nil {
		t.Fatalf("PutJSON dns: %v", err)
	}

	s1, err := db.ReviewSnapshot(ctx, "example.com")
	if err != nil {
		t.Fatalf("ReviewSnapshot 1: %v", err)
	}
	s2, err := db.ReviewSnapshot(ctx, "  EXAMPLE.COM. ")
	if err != nil {
		t.Fatalf("ReviewSnapshot 2: %v", err)
	}
	if s1.Revision == "" || s1.Revision != s2.Revision {
		t.Fatalf("expected identical deterministic revisions, got %q vs %q", s1.Revision, s2.Revision)
	}
	if s1.State != "pending" {
		t.Fatalf("expected missing domain_probes state to default to pending, got %q", s1.State)
	}
	if !reflect.DeepEqual(s1.Bypass, []string{"bypass.ir"}) {
		t.Fatalf("unexpected bypass: %#v", s1.Bypass)
	}

	// Unrelated DNS settings must NOT change the revision.
	if err := db.PutJSON(policyReviewDNSKey, map[string]any{
		"ttl":                   120,
		"cache":                 false,
		"upstreams":             []string{"8.8.8.8"},
		"global_bypass_domains": []string{"bypass.ir"},
	}); err != nil {
		t.Fatalf("PutJSON unrelated dns: %v", err)
	}
	sUnrelatedDNS, err := db.ReviewSnapshot(ctx, "example.com")
	if err != nil {
		t.Fatalf("ReviewSnapshot unrelated dns: %v", err)
	}
	if sUnrelatedDNS.Revision != s1.Revision {
		t.Fatalf("unrelated DNS settings changed revision: %q -> %q", s1.Revision, sUnrelatedDNS.Revision)
	}

	// Volatile node fields (info, cert, join_hash, api_port) must NOT change revision.
	node.APIPort = 9443
	node.CertSerial = "deadbeef"
	node.JoinHash = "secret-hash"
	node.Info = NodeInfo{LastSeen: time.Now().Unix(), Error: "transient timeout", Version: "1.2.3"}
	if err := db.SaveNode(node); err != nil {
		t.Fatalf("SaveNode volatile: %v", err)
	}
	sVolatileNode, err := db.ReviewSnapshot(ctx, "example.com")
	if err != nil {
		t.Fatalf("ReviewSnapshot volatile node: %v", err)
	}
	if sVolatileNode.Revision != s1.Revision {
		t.Fatalf("volatile node fields changed revision: %q -> %q", s1.Revision, sVolatileNode.Revision)
	}

	// Routing-relevant node field change MUST change revision.
	node.L4 = false
	if err := db.SaveNode(node); err != nil {
		t.Fatalf("SaveNode L4: %v", err)
	}
	sNodeChanged, err := db.ReviewSnapshot(ctx, "example.com")
	if err != nil {
		t.Fatalf("ReviewSnapshot node changed: %v", err)
	}
	if sNodeChanged.Revision == s1.Revision {
		t.Fatalf("expected routing-relevant node change to change revision")
	}

	// Group rule change MUST change revision.
	l7Group.ExcludeDomains = []string{"example.com"}
	if err := db.SaveGroup(l7Group); err != nil {
		t.Fatalf("SaveGroup exclude: %v", err)
	}
	sGroupChanged, err := db.ReviewSnapshot(ctx, "example.com")
	if err != nil {
		t.Fatalf("ReviewSnapshot group changed: %v", err)
	}
	if sGroupChanged.Revision == sNodeChanged.Revision {
		t.Fatalf("expected group rule change to change revision")
	}

	// Global bypass change MUST change revision.
	if err := db.PutJSON(policyReviewDNSKey, map[string]any{
		"ttl":                   120,
		"global_bypass_domains": []string{"bypass.ir", "local.ir"},
	}); err != nil {
		t.Fatalf("PutJSON bypass: %v", err)
	}
	sBypassChanged, err := db.ReviewSnapshot(ctx, "example.com")
	if err != nil {
		t.Fatalf("ReviewSnapshot bypass changed: %v", err)
	}
	if sBypassChanged.Revision == sGroupChanged.Revision {
		t.Fatalf("expected bypass change to change revision")
	}

	// Probe state change MUST change revision.
	if err := db.UpsertDomainProbe(ctx, DomainProbe{
		Domain: "example.com",
		Status: "filtered",
		State:  "approved",
	}); err != nil {
		t.Fatalf("UpsertDomainProbe: %v", err)
	}
	sStateChanged, err := db.ReviewSnapshot(ctx, "example.com")
	if err != nil {
		t.Fatalf("ReviewSnapshot state changed: %v", err)
	}
	if sStateChanged.State != "approved" {
		t.Fatalf("expected state approved, got %q", sStateChanged.State)
	}
	if sStateChanged.Revision == sBypassChanged.Revision {
		t.Fatalf("expected probe state change to change revision")
	}

	// ABA prevention: commit A -> B -> A and verify final revision != initial revision.
	snapA, err := db.ReviewSnapshot(ctx, "example.com")
	if err != nil {
		t.Fatalf("ReviewSnapshot A: %v", err)
	}
	opAB, err := db.CommitReview(ctx, ReviewOperation{
		ID:             "op-ab",
		Actor:          "admin",
		Domain:         "example.com",
		Action:         "ignore",
		Fingerprint:    "fp-ab",
		BeforeRevision: snapA.Revision,
		Before:         ReviewPatch{State: "approved"},
		After:          ReviewPatch{State: "ignored"},
	})
	if err != nil {
		t.Fatalf("CommitReview A->B: %v", err)
	}
	opBA, err := db.CommitReview(ctx, ReviewOperation{
		ID:             "op-ba",
		Actor:          "admin",
		Domain:         "example.com",
		Action:         "reapprove",
		Fingerprint:    "fp-ba",
		BeforeRevision: opAB.AfterRevision,
		Before:         ReviewPatch{State: "ignored"},
		After:          ReviewPatch{State: "approved"},
	})
	if err != nil {
		t.Fatalf("CommitReview B->A: %v", err)
	}
	if opBA.AfterRevision == snapA.Revision {
		t.Fatalf("ABA collision detected: revision returned to %q after A->B->A", snapA.Revision)
	}
}

func TestCommitReviewTransactionalMultiGroupBypassAndProbeEvidence(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()
	_, l7Group, l4Group := seedReviewFixture(t, db)

	if err := db.PutJSON(policyReviewDNSKey, map[string]any{
		"ttl":                   90,
		"cache":                 true,
		"panel_dns":             true,
		"upstreams":             []string{"https://1.1.1.1/dns-query"},
		"auto_learn_ttl_h":      12,
		"global_bypass_domains": []string{"existing.ir"},
	}); err != nil {
		t.Fatalf("PutJSON dns: %v", err)
	}

	checkedAt := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC).UnixMilli()
	nextCheckAt := time.Date(2026, 6, 2, 10, 0, 0, 0, time.UTC).UnixMilli()
	if err := db.UpsertDomainProbe(ctx, DomainProbe{
		Domain:        "example.com",
		RootDomain:    "example.com",
		Status:        "filtered",
		IRResult:      json.RawMessage(`{"http":0,"err":"reset"}`),
		ForeignResult: json.RawMessage(`{"http":200}`),
		Hits24h:       420,
		Bytes24h:      987654,
		Source:        "l7_no_conn",
		CheckedAt:     checkedAt,
		NextCheckAt:   nextCheckAt,
		State:         "pending",
	}); err != nil {
		t.Fatalf("UpsertDomainProbe: %v", err)
	}

	snap, err := db.ReviewSnapshot(ctx, "example.com")
	if err != nil {
		t.Fatalf("ReviewSnapshot: %v", err)
	}

	newBypass := []string{"existing.ir", "example.com"}
	committed, err := db.CommitReview(ctx, ReviewOperation{
		ID:             "op-multi-1",
		Actor:          "alice",
		Domain:         "EXAMPLE.COM.",
		Action:         "move_to_l4_and_bypass",
		Pattern:        "example.com",
		Fingerprint:    "fp-multi-1",
		BeforeRevision: snap.Revision,
		Before: ReviewPatch{
			Groups: []ReviewRules{
				{GroupID: l7Group.ID, Domains: l7Group.Domains, ExcludeDomains: l7Group.ExcludeDomains},
				{GroupID: l4Group.ID, Domains: l4Group.Domains, ExcludeDomains: l4Group.ExcludeDomains},
			},
			Bypass: &snap.Bypass,
			State:  "pending",
		},
		After: ReviewPatch{
			Groups: []ReviewRules{
				{GroupID: l7Group.ID, Domains: l7Group.Domains, ExcludeDomains: []string{"example.com"}},
				{GroupID: l4Group.ID, Domains: []string{"other.example", "example.com"}, ExcludeDomains: []string{}},
			},
			Bypass: &newBypass,
			State:  "approved",
		},
	})
	if err != nil {
		t.Fatalf("CommitReview: %v", err)
	}
	if committed.Domain != "example.com" {
		t.Fatalf("expected normalized domain example.com, got %q", committed.Domain)
	}
	if committed.AfterRevision == "" || committed.AfterRevision == snap.Revision {
		t.Fatalf("expected new after_revision, got %q (before %q)", committed.AfterRevision, snap.Revision)
	}

	// Verify both groups updated.
	gotL7, err := db.Group(l7Group.ID)
	if err != nil {
		t.Fatalf("Group L7: %v", err)
	}
	if !reflect.DeepEqual(gotL7.ExcludeDomains, []string{"example.com"}) {
		t.Fatalf("unexpected L7 exclude_domains: %#v", gotL7.ExcludeDomains)
	}
	gotL4, err := db.Group(l4Group.ID)
	if err != nil {
		t.Fatalf("Group L4: %v", err)
	}
	if !reflect.DeepEqual(gotL4.Domains, []string{"other.example", "example.com"}) {
		t.Fatalf("unexpected L4 domains: %#v", gotL4.Domains)
	}

	// Verify DNS bypass updated while preserving unrelated DNS settings.
	var dnsSettings map[string]any
	if err := db.GetJSON(policyReviewDNSKey, &dnsSettings); err != nil {
		t.Fatalf("GetJSON dns: %v", err)
	}
	if dnsSettings["ttl"] != float64(90) || dnsSettings["auto_learn_ttl_h"] != float64(12) || dnsSettings["cache"] != true {
		t.Fatalf("unrelated DNS settings were not preserved: %#v", dnsSettings)
	}
	rawBypass, _ := json.Marshal(dnsSettings["global_bypass_domains"])
	if string(rawBypass) != `["existing.ir","example.com"]` {
		t.Fatalf("unexpected global_bypass_domains: %s", string(rawBypass))
	}

	// Verify domain_probes.state updated while preserving raw probe evidence.
	probe, err := db.GetDomainProbe(ctx, "example.com")
	if err != nil || probe == nil {
		t.Fatalf("GetDomainProbe: %v (%v)", probe, err)
	}
	if probe.State != "approved" {
		t.Fatalf("expected probe state approved, got %q", probe.State)
	}
	if probe.RootDomain != "example.com" || probe.Status != "filtered" || probe.Hits24h != 420 || probe.Bytes24h != 987654 || probe.Source != "l7_no_conn" {
		t.Fatalf("probe evidence was altered: %+v", probe)
	}
	if probe.CheckedAt != checkedAt || probe.NextCheckAt != nextCheckAt {
		t.Fatalf("probe timestamps were altered: checked=%d next=%d", probe.CheckedAt, probe.NextCheckAt)
	}
	var irMap map[string]any
	if err := json.Unmarshal(probe.IRResult, &irMap); err != nil || irMap["err"] != "reset" {
		t.Fatalf("probe ir_result was altered: %s", string(probe.IRResult))
	}

	// Verify audit row created in the same transaction.
	var auditEvent, auditDetails, auditResult string
	err = db.Pool.QueryRow(ctx, `SELECT event, details, result FROM audit WHERE kind = 'policy_review' ORDER BY id DESC LIMIT 1`).
		Scan(&auditEvent, &auditDetails, &auditResult)
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if auditEvent != "move_to_l4_and_bypass" || auditResult != "ok" {
		t.Fatalf("unexpected audit event/result: %q / %q", auditEvent, auditResult)
	}
	var detailMap map[string]string
	if err := json.Unmarshal([]byte(auditDetails), &detailMap); err != nil {
		t.Fatalf("unmarshal audit details: %v", err)
	}
	if detailMap["op_id"] != "op-multi-1" || detailMap["actor"] != "alice" || detailMap["domain"] != "example.com" ||
		detailMap["before_revision"] != snap.Revision || detailMap["after_revision"] != committed.AfterRevision {
		t.Fatalf("unexpected audit details: %#v", detailMap)
	}

	// Verify atomicity on rollback: missing second group rolls back everything.
	snapAfter, err := db.ReviewSnapshot(ctx, "example.com")
	if err != nil {
		t.Fatalf("ReviewSnapshot after: %v", err)
	}
	rollbackBypass := []string{"should-not-stick.ir"}
	_, err = db.CommitReview(ctx, ReviewOperation{
		ID:             "op-rollback",
		Actor:          "alice",
		Domain:         "example.com",
		Action:         "bad_multi",
		Fingerprint:    "fp-bad",
		BeforeRevision: snapAfter.Revision,
		After: ReviewPatch{
			Groups: []ReviewRules{
				{GroupID: l7Group.ID, Domains: []string{"rolled-back.com"}, ExcludeDomains: []string{}},
				{GroupID: 999999, Domains: []string{"missing.com"}, ExcludeDomains: []string{}},
			},
			Bypass: &rollbackBypass,
			State:  "ignored",
		},
	})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing group, got %v", err)
	}
	gotL7After, _ := db.Group(l7Group.ID)
	if !reflect.DeepEqual(gotL7After.ExcludeDomains, []string{"example.com"}) {
		t.Fatalf("L7 group was not rolled back: %#v", gotL7After)
	}
	if _, err := db.ReviewOperation(ctx, "op-rollback"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected rolled-back op to be absent, got %v", err)
	}

	// Verify CommitReview inserts a minimal domain_probes row when none exists yet.
	snapNew, err := db.ReviewSnapshot(ctx, "brandnew.example")
	if err != nil {
		t.Fatalf("ReviewSnapshot brandnew: %v", err)
	}
	if _, err := db.CommitReview(ctx, ReviewOperation{
		ID:             "op-brandnew",
		Actor:          "alice",
		Domain:         "brandnew.example",
		Action:         "ignore",
		Fingerprint:    "fp-brandnew",
		BeforeRevision: snapNew.Revision,
		After:          ReviewPatch{State: "ignored"},
	}); err != nil {
		t.Fatalf("CommitReview brandnew: %v", err)
	}
	newProbe, err := db.GetDomainProbe(ctx, "brandnew.example")
	if err != nil || newProbe == nil {
		t.Fatalf("expected minimal domain_probes row to be inserted, got %v (%v)", newProbe, err)
	}
	if newProbe.State != "ignored" || newProbe.Source != "manual" {
		t.Fatalf("unexpected minimal probe row: %+v", newProbe)
	}
}

func TestCommitReviewConcurrencyCAS(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()
	_, l7Group, _ := seedReviewFixture(t, db)

	snap, err := db.ReviewSnapshot(ctx, "race.example")
	if err != nil {
		t.Fatalf("ReviewSnapshot: %v", err)
	}

	const workers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	var succeeded atomic.Int32
	var conflicts atomic.Int32
	var otherErrs atomic.Int32

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			_, err := db.CommitReview(ctx, ReviewOperation{
				ID:             fmt.Sprintf("op-race-%d", idx),
				Actor:          "admin",
				Domain:         "race.example",
				Action:         "exclude",
				Fingerprint:    fmt.Sprintf("fp-race-%d", idx),
				BeforeRevision: snap.Revision,
				After: ReviewPatch{
					Groups: []ReviewRules{
						{
							GroupID:        l7Group.ID,
							Domains:        l7Group.Domains,
							ExcludeDomains: []string{fmt.Sprintf("r%d.race.example", idx)},
						},
					},
					State: "approved",
				},
			})
			switch {
			case err == nil:
				succeeded.Add(1)
			case errors.Is(err, ErrSettingConflict):
				conflicts.Add(1)
			default:
				otherErrs.Add(1)
				t.Errorf("worker %d unexpected error: %v", idx, err)
			}
		}(i)
	}

	close(start)
	wg.Wait()

	if succeeded.Load() != 1 || conflicts.Load() != workers-1 || otherErrs.Load() != 0 {
		t.Fatalf("expected 1 success and %d conflicts, got success=%d conflicts=%d other=%d",
			workers-1, succeeded.Load(), conflicts.Load(), otherErrs.Load())
	}
}

func TestCommitReviewIdempotency(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()
	seedReviewFixture(t, db)

	snap1, err := db.ReviewSnapshot(ctx, "idem.example")
	if err != nil {
		t.Fatalf("ReviewSnapshot 1: %v", err)
	}

	op1Req := ReviewOperation{
		ID:             "op-idem-1",
		Actor:          "alice",
		Domain:         "idem.example",
		Action:         "approve",
		Fingerprint:    "fp-idem-1",
		BeforeRevision: snap1.Revision,
		Before:         ReviewPatch{State: "pending"},
		After:          ReviewPatch{State: "approved"},
	}
	op1, err := db.CommitReview(ctx, op1Req)
	if err != nil {
		t.Fatalf("CommitReview op1: %v", err)
	}

	// Move revision forward with a second operation.
	op2, err := db.CommitReview(ctx, ReviewOperation{
		ID:             "op-idem-2",
		Actor:          "bob",
		Domain:         "idem.example",
		Action:         "ignore",
		Fingerprint:    "fp-idem-2",
		BeforeRevision: op1.AfterRevision,
		Before:         ReviewPatch{State: "approved"},
		After:          ReviewPatch{State: "ignored"},
	})
	if err != nil {
		t.Fatalf("CommitReview op2: %v", err)
	}

	// Exact duplicate op1 (same ID + Actor + Fingerprint) MUST succeed even though revision moved!
	replay, err := db.CommitReview(ctx, op1Req)
	if err != nil {
		t.Fatalf("idempotent replay failed: %v", err)
	}
	if replay.ID != op1.ID || replay.AfterRevision != op1.AfterRevision || replay.CreatedAt != op1.CreatedAt {
		t.Fatalf("idempotent replay returned mismatched op: got %+v, want %+v", replay, op1)
	}

	// Current state must still reflect op2 (not reverted by replay).
	snapNow, err := db.ReviewSnapshot(ctx, "idem.example")
	if err != nil {
		t.Fatalf("ReviewSnapshot now: %v", err)
	}
	if snapNow.State != "ignored" || snapNow.Revision != op2.AfterRevision {
		t.Fatalf("idempotent replay altered state: state=%q rev=%q want ignored/%q", snapNow.State, snapNow.Revision, op2.AfterRevision)
	}

	// Mismatched actor -> ErrSettingConflict.
	badActor := op1Req
	badActor.Actor = "mallory"
	if _, err := db.CommitReview(ctx, badActor); !errors.Is(err, ErrSettingConflict) {
		t.Fatalf("expected ErrSettingConflict for mismatched actor, got %v", err)
	}

	// Mismatched fingerprint -> ErrSettingConflict.
	badFP := op1Req
	badFP.Fingerprint = "fp-different"
	if _, err := db.CommitReview(ctx, badFP); !errors.Is(err, ErrSettingConflict) {
		t.Fatalf("expected ErrSettingConflict for mismatched fingerprint, got %v", err)
	}
}

func TestSetReviewResultAndReviewOperation(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()
	seedReviewFixture(t, db)

	if _, err := db.ReviewOperation(ctx, "does-not-exist"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing op, got %v", err)
	}
	if err := db.SetReviewResult(ctx, "does-not-exist", json.RawMessage(`{"ok":true}`)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for SetReviewResult on missing op, got %v", err)
	}

	snap, err := db.ReviewSnapshot(ctx, "res.example")
	if err != nil {
		t.Fatalf("ReviewSnapshot: %v", err)
	}
	op, err := db.CommitReview(ctx, ReviewOperation{
		ID:             "op-res-1",
		Actor:          "admin",
		Domain:         "res.example",
		Action:         "ignore",
		Fingerprint:    "fp-res-1",
		BeforeRevision: snap.Revision,
		After:          ReviewPatch{State: "ignored"},
	})
	if err != nil {
		t.Fatalf("CommitReview: %v", err)
	}

	if err := db.SetReviewResult(ctx, op.ID, json.RawMessage(`{"reloaded":true,"nodes":2}`)); err != nil {
		t.Fatalf("SetReviewResult: %v", err)
	}

	got, err := db.ReviewOperation(ctx, op.ID)
	if err != nil {
		t.Fatalf("ReviewOperation: %v", err)
	}
	var resMap map[string]any
	if err := json.Unmarshal(got.Result, &resMap); err != nil {
		t.Fatalf("unmarshal result: %v (raw=%s)", err, string(got.Result))
	}
	if resMap["reloaded"] != true || resMap["nodes"] != float64(2) {
		t.Fatalf("unexpected result: %#v", resMap)
	}
}

func TestReviewHistory(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()
	seedReviewFixture(t, db)

	baseTS := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC).Unix()
	entries := []struct {
		id     string
		domain string
		ts     int64
	}{
		{"h1", "alpha.example", baseTS},
		{"h2", "beta.example", baseTS + 10},
		{"h3", "alpha.example", baseTS + 10}, // same timestamp as h2, higher seq -> comes before h2
		{"h4", "alpha.example", baseTS + 20},
	}

	for _, e := range entries {
		snap, err := db.ReviewSnapshot(ctx, e.domain)
		if err != nil {
			t.Fatalf("ReviewSnapshot %s: %v", e.id, err)
		}
		if _, err := db.CommitReview(ctx, ReviewOperation{
			ID:             e.id,
			Actor:          "admin",
			Domain:         e.domain,
			Action:         "approve",
			Fingerprint:    "fp-" + e.id,
			BeforeRevision: snap.Revision,
			After:          ReviewPatch{State: "approved"},
			CreatedAt:      e.ts,
		}); err != nil {
			t.Fatalf("CommitReview %s: %v", e.id, err)
		}
	}

	// Unfiltered history: h4, h3, h2, h1
	all, err := db.ReviewHistory(ctx, "", 0, -5)
	if err != nil {
		t.Fatalf("ReviewHistory all: %v", err)
	}
	wantAll := []string{"h4", "h3", "h2", "h1"}
	gotAll := make([]string, len(all))
	for i, op := range all {
		gotAll[i] = op.ID
	}
	if !reflect.DeepEqual(gotAll, wantAll) {
		t.Fatalf("unfiltered order mismatch: got %v, want %v", gotAll, wantAll)
	}

	// Filtered history for alpha.example (with normalization) + pagination.
	page1, err := db.ReviewHistory(ctx, "ALPHA.EXAMPLE.", 2, 0)
	if err != nil {
		t.Fatalf("ReviewHistory alpha page1: %v", err)
	}
	if len(page1) != 2 || page1[0].ID != "h4" || page1[1].ID != "h3" {
		t.Fatalf("unexpected alpha page1: %+v", page1)
	}

	page2, err := db.ReviewHistory(ctx, "alpha.example", 2, 2)
	if err != nil {
		t.Fatalf("ReviewHistory alpha page2: %v", err)
	}
	if len(page2) != 1 || page2[0].ID != "h1" {
		t.Fatalf("unexpected alpha page2: %+v", page2)
	}
}

func TestCommitReviewPreservesEmptyBypassAndUnrelatedDNSNumbers(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()
	if err := db.PutJSON("dns", map[string]any{"future_setting": int64(9007199254740993)}); err != nil {
		t.Fatal(err)
	}
	snap, err := db.ReviewSnapshot(ctx, "rollback.example")
	if err != nil {
		t.Fatal(err)
	}
	add := []string{"rollback.example"}
	op := ReviewOperation{ID: "add", Actor: "operator", Domain: add[0], Action: "global_bypass", Fingerprint: "add",
		BeforeRevision: snap.Revision, Before: ReviewPatch{Bypass: &snap.Bypass}, After: ReviewPatch{Bypass: &add}}
	if _, err := db.CommitReview(ctx, op); err != nil {
		t.Fatal(err)
	}
	stored, err := db.ReviewOperation(ctx, op.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Before.Bypass == nil || len(*stored.Before.Bypass) != 0 {
		t.Fatalf("empty bypass lost in persisted inverse: %+v", stored.Before)
	}
	reverse := ReviewOperation{ID: "reverse", Actor: "operator", Domain: op.Domain, Action: "rollback", Fingerprint: "reverse",
		BeforeRevision: stored.AfterRevision, Before: stored.After, After: stored.Before}
	if _, err := db.CommitReview(ctx, reverse); err != nil {
		t.Fatal(err)
	}
	reloaded, err := db.ReviewOperation(ctx, reverse.ID)
	if err != nil || reloaded.After.Bypass == nil || len(*reloaded.After.Bypass) != 0 {
		t.Fatalf("empty bypass lost on replay: %+v, %v", reloaded.After, err)
	}
	var dns struct {
		Future int64    `json:"future_setting"`
		Bypass []string `json:"global_bypass_domains"`
	}
	if err := db.GetJSON("dns", &dns); err != nil || dns.Future != 9007199254740993 || dns.Bypass == nil || len(dns.Bypass) > 0 {
		t.Fatalf("unexpected DNS settings after rollback: %+v, %v", dns, err)
	}
}

func TestCommitReviewConcurrentLegacyWriter(t *testing.T) {
	db := OpenTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, g, _ := seedReviewFixture(t, db)
	snap, err := db.ReviewSnapshot(ctx, "race.example")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `UPDATE groups SET domains='["legacy.example"]'::jsonb WHERE id=$1`, g.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := db.CommitReview(ctx, ReviewOperation{ID: "cas", Actor: "operator", Domain: "race.example", Action: "add_to_group", Fingerprint: "cas",
			BeforeRevision: snap.Revision, After: ReviewPatch{Groups: []ReviewRules{{GroupID: g.ID, Domains: []string{"race.example"}}}}})
		done <- err
	}()
	// Publish only once the review is blocked behind the legacy writer.
	for {
		var blocked bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))`).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("review returned before writer committed: %v", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrSettingConflict) {
		t.Fatalf("review must reject the concurrent legacy edit: %v", err)
	}
}

func TestReviewReconciliationRevisionKeepsGlobalWriteCAS(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()
	seedReviewFixture(t, db)
	before, err := db.ReviewSnapshot(ctx, "first.example")
	if err != nil {
		t.Fatal(err)
	}
	first, err := db.CommitReview(ctx, ReviewOperation{ID: "revision-first", Actor: "alice", Domain: "first.example", Action: "ignore", Fingerprint: "first", BeforeRevision: before.Revision, After: ReviewPatch{State: "ignored"}})
	if err != nil {
		t.Fatal(err)
	}
	stale, err := db.ReviewSnapshot(ctx, "first.example")
	if err != nil {
		t.Fatal(err)
	}
	other, err := db.ReviewSnapshot(ctx, "other.example")
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.CommitReview(ctx, ReviewOperation{ID: "revision-other", Actor: "bob", Domain: "other.example", Action: "ignore", Fingerprint: "other", BeforeRevision: other.Revision, After: ReviewPatch{State: "ignored"}})
	if err != nil {
		t.Fatal(err)
	}
	reconcile, err := db.ReconciliationSnapshot(ctx, "first.example")
	if err != nil {
		t.Fatal(err)
	}
	if reconcile.Revision != first.AfterRevision {
		t.Fatalf("unrelated dismissal superseded reconciliation: %s != %s", reconcile.Revision, first.AfterRevision)
	}
	current, err := db.ReviewSnapshot(ctx, "first.example")
	if err != nil {
		t.Fatal(err)
	}
	if current.Revision == stale.Revision {
		t.Fatal("unrelated review did not advance full write CAS")
	}
	_, err = db.CommitReview(ctx, ReviewOperation{ID: "revision-stale", Actor: "alice", Domain: "first.example", Action: "restore", Fingerprint: "stale", BeforeRevision: stale.Revision, After: ReviewPatch{State: "pending"}})
	if !errors.Is(err, ErrSettingConflict) {
		t.Fatalf("stale full CAS write: got %v", err)
	}
	_, err = db.CommitReview(ctx, ReviewOperation{ID: "revision-reconcile-write", Actor: "alice", Domain: "first.example", Action: "restore", Fingerprint: "reconcile", BeforeRevision: reconcile.Revision, After: ReviewPatch{State: "pending"}})
	if !errors.Is(err, ErrSettingConflict) {
		t.Fatalf("reconciliation revision accepted for write: got %v", err)
	}
	// Even a same-domain decision that leaves the state unchanged must make
	// the earlier operation stale; comparing only routing and state misses ABA.
	_, err = db.CommitReview(ctx, ReviewOperation{ID: "revision-same-domain", Actor: "alice", Domain: "first.example", Action: "ignore", Fingerprint: "same", BeforeRevision: current.Revision, After: ReviewPatch{State: "ignored"}})
	if err != nil {
		t.Fatal(err)
	}
	reconcile, err = db.ReconciliationSnapshot(ctx, "first.example")
	if err != nil {
		t.Fatal(err)
	}
	if reconcile.Revision == first.AfterRevision {
		t.Fatal("same-domain decision did not supersede reconciliation")
	}
}
