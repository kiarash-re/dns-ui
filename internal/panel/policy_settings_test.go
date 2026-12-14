package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/geo"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestH1ReadGeneralFailsClosedAndRebuildPreservesLastPolicy(t *testing.T) {
	cfg, cleanup := store.TestDBConfig(t)
	defer cleanup()

	p, err := OpenWithConfig(t.TempDir(), cfg)
	if err != nil {
		t.Fatalf("OpenWithConfig: %v", err)
	}
	defer p.Close()

	if p.Geo, err = geo.Open(t.TempDir(), false); err != nil {
		t.Fatalf("geo.Open: %v", err)
	}
	p.Engine = engine.New(engine.Options{StateDir: p.Dir, Log: p.Log, Geo: p.Geo})
	defer p.Engine.Close()
	p.DNS = dnssrv.New(p.Log, nil, nil, nil, nil)
	p.nodes = newNodeManager(p)

	// Fresh DB (absent key) returns defaults and revision "0".
	gen, rev, err := config.ReadGeneralRevision(p.DB)
	if err != nil {
		t.Fatalf("ReadGeneralRevision(fresh): %v", err)
	}
	if rev != "0" {
		t.Fatalf("expected revision '0' for absent row, got %q", rev)
	}
	if gen.Path != "/" || gen.PortalPath != "/connect" {
		t.Fatalf("unexpected defaults: %+v", gen)
	}

	// Persist whitelist=true and run an initial rebuild to establish a known-good policy.
	gen.Whitelist = true
	if _, err := p.DB.PutVersionedJSON(config.KeyGeneral, gen, rev); err != nil {
		t.Fatalf("PutVersionedJSON: %v", err)
	}
	if err := p.rebuild(); err != nil {
		t.Fatalf("initial rebuild: %v", err)
	}
	beforeVer := p.cfgVer.Load()
	beforePol := p.DNS.Policy()
	if beforePol == nil || !beforePol.Whitelist || beforeVer == 0 {
		t.Fatalf("expected initial rebuild to publish whitelist=true version>0, got ver=%d pol=%+v", beforeVer, beforePol)
	}

	// Inject corrupt JSON (null) into settings.general: ReadGeneral must error,
	// LoadGeneral must fail closed (Whitelist: true), and rebuild must preserve prior policy.
	if _, err := p.DB.Pool.Exec(context.Background(), `UPDATE settings SET value = 'null'::jsonb WHERE key = $1`, config.KeyGeneral); err != nil {
		t.Fatalf("inject null general: %v", err)
	}
	if _, _, err := config.ReadGeneralRevision(p.DB); err == nil {
		t.Fatal("expected error reading null general settings")
	}
	if fallback := config.LoadGeneral(p.DB); !fallback.Whitelist {
		t.Fatalf("expected LoadGeneral to fail closed with Whitelist=true, got %+v", fallback)
	}
	if err := p.rebuild(); err == nil {
		t.Fatal("expected rebuild to fail on corrupt general settings")
	}
	afterCorruptPol := p.DNS.Policy()
	if p.cfgVer.Load() != beforeVer || afterCorruptPol == nil || !afterCorruptPol.Whitelist {
		t.Fatalf("corrupt rebuild mutated active policy: beforeVer=%d afterVer=%d pol=%+v", beforeVer, p.cfgVer.Load(), afterCorruptPol)
	}

	// Restore valid general settings, then close the DB to simulate a connection error.
	if _, err := p.DB.Pool.Exec(context.Background(), `DELETE FROM settings WHERE key = $1`, config.KeyGeneral); err != nil {
		t.Fatalf("cleanup corrupt general: %v", err)
	}
	p.DB.Close()
	if _, _, err := config.ReadGeneralRevision(p.DB); err == nil {
		t.Fatal("expected error reading general settings on closed DB")
	}
	if fallback := config.LoadGeneral(p.DB); !fallback.Whitelist {
		t.Fatalf("expected LoadGeneral on closed DB to fail closed with Whitelist=true, got %+v", fallback)
	}
	if err := p.rebuild(); err == nil {
		t.Fatal("expected rebuild to fail on closed DB")
	}
	afterClosedPol := p.DNS.Policy()
	if p.cfgVer.Load() != beforeVer || afterClosedPol == nil || !afterClosedPol.Whitelist {
		t.Fatalf("closed-DB rebuild mutated active policy: beforeVer=%d afterVer=%d pol=%+v", beforeVer, p.cfgVer.Load(), afterClosedPol)
	}
}

func TestH12SettingsRevisionConflictAndSingleFieldRetention(t *testing.T) {
	cfg, cleanup := store.TestDBConfig(t)
	defer cleanup()

	p, err := OpenWithConfig(t.TempDir(), cfg)
	if err != nil {
		t.Fatalf("OpenWithConfig: %v", err)
	}
	defer p.Close()

	w := &webServer{p: p}

	// GET settings to obtain initial general_revision.
	getRec := httptest.NewRecorder()
	w.getSettings(getRec, httptest.NewRequest(http.MethodGet, "/api/v1/settings", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("getSettings status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	var got struct {
		General         config.General `json:"general"`
		GeneralRevision string         `json:"general_revision"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode getSettings: %v", err)
	}
	if got.GeneralRevision == "" {
		t.Fatal("expected non-empty general_revision")
	}

	putGeneral := func(payload map[string]any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPut, "/api/v1/settings/general", bytes.NewReader(b))
		req.SetPathValue("section", config.KeyGeneral)
		rec := httptest.NewRecorder()
		w.putSettings(rec, req)
		return rec
	}

	// Multi-field update without general_revision must be rejected with 409.
	rec := putGeneral(map[string]any{"whitelist": true, "retention": false})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for multi-field without revision, got %d: %s", rec.Code, rec.Body.String())
	}

	// Tab A enables whitelist using the current revision.
	recA := putGeneral(map[string]any{
		"general_revision": got.GeneralRevision,
		"whitelist":        true,
	})
	if recA.Code != http.StatusOK {
		t.Fatalf("Tab A save failed: %d %s", recA.Code, recA.Body.String())
	}

	// Tab B submits a stale revision with an unrelated draft change: must fail with 409.
	recB := putGeneral(map[string]any{
		"general_revision": got.GeneralRevision,
		"whitelist":        false,
		"domain":           "stale.example.com",
	})
	if recB.Code != http.StatusConflict {
		t.Fatalf("expected 409 for stale revision, got %d: %s", recB.Code, recB.Body.String())
	}

	// Single-field retention toggle without general_revision succeeds without clobbering whitelist.
	recRet := putGeneral(map[string]any{"retention": false})
	if recRet.Code != http.StatusOK {
		t.Fatalf("single-field retention toggle failed: %d %s", recRet.Code, recRet.Body.String())
	}

	finalGen, err := config.ReadGeneral(p.DB)
	if err != nil {
		t.Fatalf("ReadGeneral: %v", err)
	}
	if !finalGen.Whitelist {
		t.Fatalf("expected whitelist=true to be preserved, got %+v", finalGen)
	}
	if finalGen.Retention {
		t.Fatalf("expected retention=false after toggle, got %+v", finalGen)
	}
	if finalGen.Domain == "stale.example.com" {
		t.Fatalf("stale draft domain should not have been saved: %+v", finalGen)
	}
}
