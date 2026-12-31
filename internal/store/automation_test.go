package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestAutomationEffective(t *testing.T) {
	c := DefaultAutomationConfig()
	c.Default.Mode = "auto"
	if got := c.Effective(1).Mode; got != "manual" {
		t.Fatal(got)
	}
	g := c.Default
	g.Mode = "auto"
	c.Groups["1"] = g
	if got := c.Effective(1).Mode; got != "auto" {
		t.Fatal(got)
	}
	c.Default.Mode = "observe"
	if got := c.Effective(1).Mode; got != "observe" {
		t.Fatal(got)
	}
	c.Emergency = true
	if got := c.Effective(1).Mode; got != "off" {
		t.Fatal(got)
	}
	if err := ValidateAutomationConfig(c); err != nil {
		t.Fatal(err)
	}
	g.MinObservations = 2
	c.Groups["1"] = g
	if ValidateAutomationConfig(c) == nil {
		t.Fatal("unsafe threshold accepted")
	}
}
func TestAutomationPersistenceAndConcurrency(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		testAutomationPersistenceAndConcurrency(t, OpenTestDB(t))
	})
	t.Run("pgbouncer", func(t *testing.T) {
		testAutomationPersistenceAndConcurrency(t, OpenTestDB(t, func(c *Config) { c.PgBouncer = true }))
	})
}

func testAutomationPersistenceAndConcurrency(t *testing.T, db *DB) {
	t.Helper()
	ctx := context.Background()
	cfg, err := db.AutomationConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Default.Mode = "manual"
	cfg.Default.AllowExclude = true
	cfg, err = db.SaveAutomationConfig(ctx, cfg, "admin")
	if err != nil {
		t.Fatal(err)
	}
	stale := cfg
	stale.Version--
	if _, err = db.SaveAutomationConfig(ctx, stale, "admin"); !errors.Is(err, ErrSettingConflict) {
		t.Fatalf("config CAS: %v", err)
	}
	now := time.Now().UnixMilli()
	o := AutomationObservation{ID: "one", Domain: "Example.COM", GroupID: 1, NodeID: 1, ClientHash: "hash", Layer: 7, Revision: "rev", Start: now - 1200000, End: now - 600000}
	items, err := db.ObserveAutomation(ctx, o, cfg)
	if err != nil || len(items) != 1 {
		t.Fatalf("observation %d %v", len(items), err)
	}
	o.ID = "overlap"
	o.Start += 1
	items, err = db.ObserveAutomation(ctx, o, cfg)
	if err != nil || len(items) != 1 {
		t.Fatalf("overlap %d %v", len(items), err)
	}
	r, err := db.SaveAutomation(ctx, AutomationRecord{ID: "one", Domain: "example.com", GroupID: 1, State: "pending_approval", Action: "exclude_from_group", ValidUntil: now + 60000, ConfigVersion: cfg.Version}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	r.State = "applying"
	r.OperationID = "op-one"
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := db.SaveAutomation(ctx, r, "admin"); results <- err }()
	}
	wg.Wait()
	close(results)
	success := 0
	conflict := 0
	for err := range results {
		if err == nil {
			success++
		} else if errors.Is(err, ErrSettingConflict) {
			conflict++
		} else {
			t.Fatal(err)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatal(success, conflict)
	}
	stored, err := db.GetAutomation(ctx, "one")
	if err != nil || stored.Version != 2 {
		t.Fatal(stored, err)
	}
	due, n, err := db.ListAutomation(ctx, AutomationQuery{Kind: "due"})
	if err != nil || n != 1 || len(due) != 1 {
		t.Fatal(n, err)
	}
	for i := 0; i < 2; i++ {
		r, err := db.SaveAutomation(ctx, AutomationRecord{ID: fmt.Sprint("other", i), Domain: "example.com", GroupID: 1, State: "pending_approval", Action: "exclude_from_group", ValidUntil: now + 60000, ConfigVersion: cfg.Version}, "admin")
		if err != nil {
			t.Fatal(err)
		}
		r.State = "applying"
		r.OperationID = fmt.Sprint("operation", i)
		if _, err = db.SaveAutomation(ctx, r, "admin"); !errors.Is(err, ErrSettingConflict) {
			t.Fatalf("outstanding conflict: %v", err)
		}
	}
}

func TestAutomationReviewGuardABAAndEmergency(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()
	_, g, _ := seedReviewFixture(t, db)
	cfg := DefaultAutomationConfig()
	cfg.Default.Mode = "manual"
	cfg.Default.AllowExclude = true
	cfg, err := db.SaveAutomationConfig(ctx, cfg, "admin")
	if err != nil {
		t.Fatal(err)
	}
	snap, err := db.ReviewSnapshot(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	r, err := db.SaveAutomation(ctx, AutomationRecord{ID: "intent", Domain: "example.com", GroupID: g.ID, State: "pending_approval", Action: "exclude_from_group", Revision: snap.Revision, ConfigVersion: cfg.Version, ValidUntil: time.Now().Add(time.Hour).UnixMilli()}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	r.State = "applying"
	r.OperationID = "operation"
	r, err = db.SaveAutomation(ctx, r, "admin")
	if err != nil {
		t.Fatal(err)
	}
	op := ReviewOperation{AutomationID: r.ID, ID: r.OperationID, Actor: "admin", Domain: r.Domain, Action: r.Action, Fingerprint: "fingerprint", BeforeRevision: snap.Revision, After: ReviewPatch{Groups: []ReviewRules{{GroupID: g.ID, Domains: g.Domains, ExcludeDomains: []string{"example.com"}}}}}
	g.Name = "changed"
	if err = db.SaveGroup(g); err != nil {
		t.Fatal(err)
	}
	g.Name = "web-l7"
	if err = db.SaveGroup(g); err != nil {
		t.Fatal(err)
	}
	if _, err = db.CommitReview(ctx, op); !errors.Is(err, ErrSettingConflict) {
		t.Fatalf("ABA edit accepted: %v", err)
	}
	// A new intent captures the new generation, but disabling automation still fences commit.
	r.State = "rejected"
	if _, err = db.SaveAutomation(ctx, r, "admin"); err != nil {
		t.Fatal(err)
	}
	r, err = db.SaveAutomation(ctx, AutomationRecord{ID: "second", Domain: "example.com", GroupID: g.ID, State: "pending_approval", Action: "exclude_from_group", Revision: snap.Revision, ConfigVersion: cfg.Version, ValidUntil: time.Now().Add(time.Hour).UnixMilli()}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	r.State = "applying"
	r.OperationID = "second-op"
	r, err = db.SaveAutomation(ctx, r, "admin")
	if err != nil {
		t.Fatal(err)
	}
	op.AutomationID = r.ID
	op.ID = r.OperationID
	cfg.Emergency = true
	if _, err = db.SaveAutomationConfig(ctx, cfg, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err = db.CommitReview(ctx, op); !errors.Is(err, ErrSettingConflict) {
		t.Fatalf("emergency did not fence commit: %v", err)
	}
}

func TestAutomationReviewGuardAllowsLinkedIntent(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()
	_, g, _ := seedReviewFixture(t, db)
	cfg := DefaultAutomationConfig()
	cfg.Default.Mode = "manual"
	cfg.Default.AllowExclude = true
	cfg, err := db.SaveAutomationConfig(ctx, cfg, "admin")
	if err != nil {
		t.Fatal(err)
	}
	snap, err := db.ReviewSnapshot(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	r, err := db.SaveAutomation(ctx, AutomationRecord{ID: "intent", Domain: "example.com", GroupID: g.ID, State: "pending_approval", Action: "exclude_from_group", Revision: snap.Revision, ConfigVersion: cfg.Version, ValidUntil: time.Now().Add(time.Hour).UnixMilli()}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	r.State = "applying"
	r.OperationID = "operation"
	r, err = db.SaveAutomation(ctx, r, "admin")
	if err != nil {
		t.Fatal(err)
	}
	op := ReviewOperation{AutomationID: r.ID, ID: r.OperationID, Actor: "admin", Domain: r.Domain, Action: r.Action, Fingerprint: "fingerprint", BeforeRevision: snap.Revision, After: ReviewPatch{Groups: []ReviewRules{{GroupID: g.ID, Domains: g.Domains, ExcludeDomains: []string{"example.com"}}}}}
	committed, err := db.CommitReview(ctx, op)
	if err != nil {
		t.Fatal(err)
	}
	if committed.AfterRevision == "" {
		t.Fatal("missing committed revision")
	}
	if _, err := db.CommitReview(ctx, op); err != nil {
		t.Fatalf("idempotent commit: %v", err)
	}
}

func TestAutomationHourlyLimitsAcrossRearm(t *testing.T) {
	db := OpenTestDB(t)
	ctx := t.Context()
	for _, scope := range []string{"global", "group"} {
		t.Run(scope, func(t *testing.T) {
			cfg, err := db.AutomationConfig(ctx)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Default.Mode = "manual"
			cfg.Default.AllowExclude = true
			cfg.Default.HourlyLimit = 3
			cfg.GlobalHourlyLimit = 10
			if scope == "global" {
				cfg.GlobalHourlyLimit = 1
			} else {
				cfg.Default.HourlyLimit = 1
			}
			cfg, err = db.SaveAutomationConfig(ctx, cfg, "admin")
			if err != nil {
				t.Fatal(err)
			}
			r, err := db.SaveAutomation(ctx, AutomationRecord{ID: scope, Domain: "rearm.example.org", GroupID: 1, State: "pending_approval", ConfigVersion: cfg.Version, ValidUntil: time.Now().Add(time.Hour).UnixMilli(), Action: "exclude_from_group"}, "admin")
			if err != nil {
				t.Fatal(err)
			}
			if scope == "global" {
				r.OperationID = "original"
				r.State = "applying"
				r, err = db.SaveAutomation(ctx, r, "admin")
				if err != nil {
					t.Fatal(err)
				}
				r.State = "expired"
				r, err = db.SaveAutomation(ctx, r, "admin")
				if err != nil {
					t.Fatal(err)
				}
				r.State = "pending_approval"
				r.OperationID = ""
				r, err = db.SaveAutomation(ctx, r, "admin")
				if err != nil {
					t.Fatal(err)
				}
			}
			r.OperationID = "next-" + scope
			r.State = "applying"
			if _, err = db.SaveAutomation(ctx, r, "admin"); !errors.Is(err, ErrSettingConflict) {
				t.Fatalf("limit bypass: %v", err)
			}
		})
	}
}

func TestAutomationDueKeysetAndDeliveryIsolation(t *testing.T) {
	db := OpenTestDB(t)
	ctx := t.Context()
	cfg := DefaultAutomationConfig()
	cfg.Default.Notify = true
	cfg, err := db.SaveAutomationConfig(ctx, cfg, "admin")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	for i := 0; i < 30; i++ {
		r := AutomationRecord{ID: fmt.Sprintf("due-%02d", i), State: "partial", Action: "exclude_from_group", Owned: true, ExpiresAt: now - 1, Attempts: 3, GroupID: 1, Domain: "test.example.com", ConfigVersion: cfg.Version}
		if _, err = db.SaveAutomation(ctx, r, "operator"); err != nil {
			t.Fatal(err)
		}
	}
	a, _, err := db.ListAutomation(ctx, AutomationQuery{Kind: "due", Limit: 25})
	if err != nil || len(a) != 25 {
		t.Fatal(len(a), err)
	}
	seq, event, err := db.ClaimAutomationDelivery(ctx, now+60000)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.FinishAutomationDelivery(ctx, seq, event.NotifyAttempts, 0, now); err != nil {
		t.Fatal(err)
	}
	current, err := db.GetAutomation(ctx, event.ID)
	if err != nil || current.Actor != "operator" || current.Version != 1 {
		t.Fatal("delivery changed actor/version", err)
	}
	current.State = "expired"
	current.Owned = false
	if _, err = db.SaveAutomation(ctx, current, "operator"); err != nil {
		t.Fatal(err)
	}
	b, _, err := db.ListAutomation(ctx, AutomationQuery{Kind: "due", AfterID: a[24].ID, Limit: 25})
	if err != nil || len(b) != 5 || b[0].ID != "due-25" {
		t.Fatal(len(b), err)
	}
}
