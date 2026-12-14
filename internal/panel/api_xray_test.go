package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/xray"
)

func newXrayTestPanel(t *testing.T, localXray bool) (*Panel, *webServer) {
	t.Helper()
	db := store.OpenTestDB(t)
	n := &store.Node{
		Name:    "This server",
		Local:   true,
		Enabled: true,
		Addr:    "127.0.0.1",
		L7:      true,
		L4:      true,
		Xray:    localXray,
		Joined:  true,
		Pool:    []string{},
	}
	if err := db.SaveNode(n); err != nil {
		t.Fatalf("SaveNode local: %v", err)
	}
	dir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := &Panel{
		Dir: dir,
		DB:  db,
		Log: logger,
	}
	p.Xray = xray.NewManager(dir, dir, logger, nil)
	p.Xray.SetOnSaveDelays(p.saveXrayDelays)
	p.Xray.SetOnSaveActiveTag(p.saveXrayFailoverActiveTag)
	t.Cleanup(func() { p.Xray.Stop() })

	w := &webServer{p: p}
	return p, w
}

func testVLESSURI(host, name string) string {
	return fmt.Sprintf("vless://11111111-2222-3333-4444-555555555555@%s:443?encryption=none&security=tls#%s", host, name)
}

func doJSONReq(t *testing.T, handler http.HandlerFunc, method, target string, pathVals map[string]string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode request: %v", err)
		}
	}
	req := httptest.NewRequest(method, target, &buf)
	for k, v := range pathVals {
		req.SetPathValue(k, v)
	}
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func TestXraySyncSubRejectsDeletedSubscriptionDuringFetch(t *testing.T) {
	for _, tc := range []struct {
		name       string
		statusCode int
		body       string
	}{
		{name: "fetch_success", statusCode: 200, body: testVLESSURI("sub.example.com", "SubNode")},
		{name: "fetch_failure", statusCode: 500, body: "upstream error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, w := newXrayTestPanel(t, false)

			fetchStarted := make(chan struct{})
			allowReturn := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				close(fetchStarted)
				<-allowReturn
				rw.WriteHeader(tc.statusCode)
				_, _ = rw.Write([]byte(tc.body))
			}))
			defer srv.Close()

			manual, err := xray.ParseURI(testVLESSURI("manual.example.com", "Manual"))
			if err != nil {
				t.Fatal(err)
			}
			initial := xray.DefaultSettings()
			initial.Outbounds = []xray.Outbound{*manual}
			initial.Subscriptions = []xray.Subscription{{
				ID:      "sub1",
				Name:    "Provider",
				URL:     srv.URL,
				Enabled: true,
			}}
			if _, err := p.DB.PutVersionedJSON(config.KeyXray, initial, "0"); err != nil {
				t.Fatalf("seed xray settings: %v", err)
			}

			syncErrCh := make(chan error, 1)
			go func() {
				_, err := p.syncXraySub(context.Background(), "sub1")
				syncErrCh <- err
			}()

			<-fetchStarted

			// Delete the subscription while the fetch is in flight.
			rec := doJSONReq(t, w.xrayDeleteSub, http.MethodDelete, "/api/v1/xray/subscriptions/sub1", map[string]string{"id": "sub1"}, nil)
			if rec.Code != 200 {
				t.Fatalf("expected delete 200, got %d: %s", rec.Code, rec.Body.String())
			}

			close(allowReturn)
			syncErr := <-syncErrCh
			if !errors.Is(syncErr, errXraySubStale) {
				t.Fatalf("expected errXraySubStale, got %v", syncErr)
			}

			// Verify deleted subscription did NOT reappear and manual outbound stayed intact.
			got, _, err := readXraySettingsRev(p.DB)
			if err != nil {
				t.Fatalf("read settings: %v", err)
			}
			if len(got.Subscriptions) != 0 {
				t.Fatalf("deleted subscription reappeared: %+v", got.Subscriptions)
			}
			if len(got.Outbounds) != 1 || got.Outbounds[0].ID != manual.ID {
				t.Fatalf("unexpected outbounds after rejected stale sync: %+v", got.Outbounds)
			}
		})
	}
}

func TestXraySyncSubRejectsURLChangeAndPreservesConcurrentEdits(t *testing.T) {
	t.Run("url_changed_during_fetch_rejected", func(t *testing.T) {
		p, w := newXrayTestPanel(t, false)
		fetchStarted := make(chan struct{})
		allowReturn := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			close(fetchStarted)
			<-allowReturn
			_, _ = rw.Write([]byte(testVLESSURI("old.example.com", "OldSubNode")))
		}))
		defer srv.Close()

		initial := xray.DefaultSettings()
		initial.Subscriptions = []xray.Subscription{{
			ID:      "sub1",
			Name:    "Provider",
			URL:     srv.URL + "/v1",
			Enabled: true,
		}}
		if _, err := p.DB.PutVersionedJSON(config.KeyXray, initial, "0"); err != nil {
			t.Fatal(err)
		}

		recCh := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			recCh <- doJSONReq(t, w.xraySyncSub, http.MethodPost, "/api/v1/xray/subscriptions/sub1/sync", map[string]string{"id": "sub1"}, nil)
		}()

		<-fetchStarted
		// Change subscription URL while sync is fetching the old URL.
		upd := doJSONReq(t, w.xrayUpdateSub, http.MethodPut, "/api/v1/xray/subscriptions/sub1", map[string]string{"id": "sub1"}, map[string]any{
			"url": srv.URL + "/v2",
		})
		if upd.Code != 200 {
			t.Fatalf("update sub failed: %d %s", upd.Code, upd.Body.String())
		}
		close(allowReturn)

		syncRec := <-recCh
		if syncRec.Code != 409 {
			t.Fatalf("expected 409 conflict for stale URL sync, got %d: %s", syncRec.Code, syncRec.Body.String())
		}
		got, _, err := readXraySettingsRev(p.DB)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Subscriptions) != 1 || got.Subscriptions[0].URL != srv.URL+"/v2" {
			t.Fatalf("expected updated URL preserved, got %+v", got.Subscriptions)
		}
		if len(got.Outbounds) != 0 {
			t.Fatalf("stale outbounds must not be merged, got %+v", got.Outbounds)
		}
	})

	t.Run("unrelated_edits_preserved_during_sync", func(t *testing.T) {
		p, w := newXrayTestPanel(t, false)
		fetchStarted := make(chan struct{})
		allowReturn := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			close(fetchStarted)
			<-allowReturn
			_, _ = rw.Write([]byte(testVLESSURI("sub.example.com", "SharedTag")))
		}))
		defer srv.Close()

		initial := xray.DefaultSettings()
		initial.Subscriptions = []xray.Subscription{{
			ID:      "sub1",
			Name:    "BeforeRename",
			URL:     srv.URL,
			Enabled: true,
		}}
		if _, err := p.DB.PutVersionedJSON(config.KeyXray, initial, "0"); err != nil {
			t.Fatal(err)
		}

		syncCh := make(chan error, 1)
		go func() {
			_, err := p.syncXraySub(context.Background(), "sub1")
			syncCh <- err
		}()
		<-fetchStarted

		// Concurrently add a manual outbound with the same base tag and rename the subscription.
		addRec := doJSONReq(t, w.xrayAddOutbound, http.MethodPost, "/api/v1/xray/outbounds", nil, map[string]any{
			"uri": testVLESSURI("manual.example.com", "SharedTag"),
		})
		if addRec.Code != 200 {
			t.Fatalf("add manual outbound: %d %s", addRec.Code, addRec.Body.String())
		}
		updRec := doJSONReq(t, w.xrayUpdateSub, http.MethodPut, "/api/v1/xray/subscriptions/sub1", map[string]string{"id": "sub1"}, map[string]any{
			"name": "AfterRename",
		})
		if updRec.Code != 200 {
			t.Fatalf("rename sub: %d %s", updRec.Code, updRec.Body.String())
		}

		close(allowReturn)
		if err := <-syncCh; err != nil {
			t.Fatalf("expected sync to merge cleanly with concurrent unrelated edits, got %v", err)
		}

		got, _, err := readXraySettingsRev(p.DB)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Subscriptions) != 1 || got.Subscriptions[0].Name != "AfterRename" || got.Subscriptions[0].LastCount != 1 {
			t.Fatalf("unexpected subscription state: %+v", got.Subscriptions)
		}
		if len(got.Outbounds) != 2 {
			t.Fatalf("expected 2 outbounds (manual + sub), got %d: %+v", len(got.Outbounds), got.Outbounds)
		}
		if got.Outbounds[0].Tag == got.Outbounds[1].Tag {
			t.Fatalf("expected unique tags after concurrent merge, got duplicate %q", got.Outbounds[0].Tag)
		}
	})
}

func TestXraySyncSubConcurrentDuplicateSyncRejectsOlderResult(t *testing.T) {
	p, _ := newXrayTestPanel(t, false)
	var reqNum atomic.Int32
	firstStarted := make(chan struct{})
	allowFirst := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		n := reqNum.Add(1)
		if n == 1 {
			close(firstStarted)
			<-allowFirst
			_, _ = rw.Write([]byte(testVLESSURI("older.example.com", "OlderNode")))
			return
		}
		_, _ = rw.Write([]byte(testVLESSURI("newer.example.com", "NewerNode")))
	}))
	defer srv.Close()

	initial := xray.DefaultSettings()
	initial.Subscriptions = []xray.Subscription{{
		ID:      "sub1",
		Name:    "Provider",
		URL:     srv.URL,
		Enabled: true,
	}}
	if _, err := p.DB.PutVersionedJSON(config.KeyXray, initial, "0"); err != nil {
		t.Fatal(err)
	}

	firstErrCh := make(chan error, 1)
	go func() {
		_, err := p.syncXraySub(context.Background(), "sub1")
		firstErrCh <- err
	}()
	<-firstStarted

	// Second sync runs and commits before the first finishes.
	if _, err := p.syncXraySub(context.Background(), "sub1"); err != nil {
		t.Fatalf("second sync failed: %v", err)
	}
	close(allowFirst)

	if err := <-firstErrCh; !errors.Is(err, errXraySubStale) {
		t.Fatalf("expected slower older sync to be rejected as stale, got %v", err)
	}
	got, _, err := readXraySettingsRev(p.DB)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Outbounds) != 1 || got.Outbounds[0].Address != "newer.example.com" {
		t.Fatalf("expected newer sync outbound retained, got %+v", got.Outbounds)
	}
}

func TestXraySyncSubAndAddSubSurfaceApplyFailuresSeparately(t *testing.T) {
	// localXray=true with no xray binary installed forces Apply to fail cleanly.
	p, w := newXrayTestPanel(t, true)
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte(testVLESSURI("sub.example.com", "SubNode")))
	}))
	defer srv.Close()

	initial := xray.DefaultSettings()
	initial.Enabled = true
	initial.Subscriptions = []xray.Subscription{{
		ID:      "sub1",
		Name:    "Provider",
		URL:     srv.URL,
		Enabled: true,
	}}
	if _, err := p.DB.PutVersionedJSON(config.KeyXray, initial, "0"); err != nil {
		t.Fatal(err)
	}

	rec := doJSONReq(t, w.xraySyncSub, http.MethodPost, "/api/v1/xray/subscriptions/sub1/sync", map[string]string{"id": "sub1"}, nil)
	if rec.Code != 500 {
		t.Fatalf("expected 500 when sync saves but local apply fails, got %d: %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body["saved"] != true || body["synced"] != true {
		t.Fatalf("expected saved=true synced=true, got %+v", body)
	}
	applyErr, _ := body["apply_error"].(string)
	if applyErr == "" {
		t.Fatalf("expected non-empty apply_error, got %+v", body)
	}

	// Verify DB still persisted the synced outbound despite local apply failure.
	got, _, err := readXraySettingsRev(p.DB)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Outbounds) != 1 || got.Outbounds[0].Address != "sub.example.com" {
		t.Fatalf("expected synced outbound persisted, got %+v", got.Outbounds)
	}

	// Test xrayAddSub with sync_now=true when fetch fails -> must NOT return 200 false success.
	badSrv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusBadGateway)
	}))
	defer badSrv.Close()
	addRec := doJSONReq(t, w.xrayAddSub, http.MethodPost, "/api/v1/xray/subscriptions", nil, map[string]any{
		"name":     "BrokenSub",
		"url":      badSrv.URL,
		"sync_now": true,
	})
	if addRec.Code != 502 {
		t.Fatalf("expected 502 when addSub sync_now fetch fails, got %d: %s", addRec.Code, addRec.Body.String())
	}
	var addBody map[string]any
	if err := json.Unmarshal(addRec.Body.Bytes(), &addBody); err != nil {
		t.Fatal(err)
	}
	if addBody["saved"] != true || addBody["synced"] != false || addBody["sync_error"] == "" {
		t.Fatalf("unexpected addSub sync error payload: %+v", addBody)
	}
}

func TestXrayPutSettingsVersionConflictAndApplyError(t *testing.T) {
	p, w := newXrayTestPanel(t, true)
	initial := xray.DefaultSettings()
	initial.LogLevel = "warning"
	if _, err := p.DB.PutVersionedJSON(config.KeyXray, initial, "0"); err != nil {
		t.Fatal(err)
	}

	stRec := doJSONReq(t, w.xrayState, http.MethodGet, "/api/v1/xray", nil, nil)
	if stRec.Code != 200 {
		t.Fatalf("xrayState failed: %d %s", stRec.Code, stRec.Body.String())
	}
	var stBody struct {
		Revision string `json:"revision"`
	}
	if err := json.Unmarshal(stRec.Body.Bytes(), &stBody); err != nil || stBody.Revision == "" {
		t.Fatalf("expected revision in xrayState, got %q err=%v", stRec.Body.String(), err)
	}

	// First edit succeeds with current revision.
	r1 := doJSONReq(t, w.xrayPutSettings, http.MethodPut, "/api/v1/xray/settings", nil, map[string]any{
		"revision":  stBody.Revision,
		"log_level": "info",
	})
	if r1.Code != 200 {
		t.Fatalf("first putSettings failed: %d %s", r1.Code, r1.Body.String())
	}

	// Stale revision edit must fail with 409 Conflict and not overwrite log_level.
	r2 := doJSONReq(t, w.xrayPutSettings, http.MethodPut, "/api/v1/xray/settings", nil, map[string]any{
		"revision":  stBody.Revision,
		"log_level": "debug",
	})
	if r2.Code != 409 {
		t.Fatalf("expected 409 conflict for stale revision, got %d: %s", r2.Code, r2.Body.String())
	}
	got, _, err := readXraySettingsRev(p.DB)
	if err != nil {
		t.Fatal(err)
	}
	if got.LogLevel != "info" {
		t.Fatalf("stale write overwrote log_level: got %q", got.LogLevel)
	}

	// Enabling Xray without binary installed saves to DB but surfaces local apply_error as 500 (no false success).
	r3 := doJSONReq(t, w.xrayPutSettings, http.MethodPut, "/api/v1/xray/settings", nil, map[string]any{
		"enabled": true,
	})
	if r3.Code != 500 {
		t.Fatalf("expected 500 when local apply fails, got %d: %s", r3.Code, r3.Body.String())
	}
	if !strings.Contains(r3.Body.String(), `"apply_error"`) || !strings.Contains(r3.Body.String(), `"saved":true`) {
		t.Fatalf("expected saved+apply_error in response, got %s", r3.Body.String())
	}
}

func TestXrayCallbacksPreventStaleWrites(t *testing.T) {
	p, _ := newXrayTestPanel(t, false)
	ob1, err := xray.ParseURI(testVLESSURI("one.example.com", "One"))
	if err != nil {
		t.Fatal(err)
	}
	ob2, err := xray.ParseURI(testVLESSURI("two.example.com", "Two"))
	if err != nil {
		t.Fatal(err)
	}
	initial := xray.DefaultSettings()
	initial.Enabled = true
	initial.Failover = true
	initial.ActiveTag = ob1.Tag
	initial.Outbounds = []xray.Outbound{*ob1, *ob2}
	if _, err := p.DB.PutVersionedJSON(config.KeyXray, initial, "0"); err != nil {
		t.Fatal(err)
	}

	// 1. saveXrayDelays must only update existing outbounds and never resurrect deleted ones.
	_, _, err = mutateXraySettings(p.DB, "", func(c *xray.Settings) error {
		c.Outbounds = []xray.Outbound{*ob1}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.saveXrayDelays([]xray.TestResult{
		{ID: ob1.ID, Tag: ob1.Tag, OK: true, DelayMS: 42},
		{ID: ob2.ID, Tag: ob2.Tag, OK: true, DelayMS: 99},
	}, 1700000000); err != nil {
		t.Fatalf("saveXrayDelays: %v", err)
	}
	got, _, err := readXraySettingsRev(p.DB)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Outbounds) != 1 || got.Outbounds[0].ID != ob1.ID || got.Outbounds[0].DelayMS != 42 {
		t.Fatalf("saveXrayDelays resurrected deleted outbound or missed delay update: %+v", got.Outbounds)
	}

	// 2. saveXrayFailoverActiveTag rejects missing target outbound.
	if err := p.saveXrayFailoverActiveTag(ob1.Tag, ob2.Tag); !errors.Is(err, errXrayFailoverStale) {
		t.Fatalf("expected stale error when target outbound was deleted, got %v", err)
	}

	// Restore ob2, then simulate user concurrently switching ActiveTag to "auto".
	_, _, err = mutateXraySettings(p.DB, "", func(c *xray.Settings) error {
		c.Outbounds = []xray.Outbound{*ob1, *ob2}
		c.ActiveTag = "auto"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.saveXrayFailoverActiveTag(ob1.Tag, ob2.Tag); !errors.Is(err, errXrayFailoverStale) {
		t.Fatalf("expected stale error when user changed active_tag, got %v", err)
	}
	got, _, _ = readXraySettingsRev(p.DB)
	if got.ActiveTag != "auto" {
		t.Fatalf("stale failover overwrote user active_tag: got %q", got.ActiveTag)
	}

	// 3. Matching pinned active_tag + existing enabled target updates cleanly and preserves concurrent fields.
	_, _, err = mutateXraySettings(p.DB, "", func(c *xray.Settings) error {
		c.ActiveTag = ob1.Tag
		c.LogLevel = "debug"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.saveXrayFailoverActiveTag(ob1.Tag, ob2.Tag); err != nil {
		t.Fatalf("expected matching failover save to succeed, got %v", err)
	}
	got, _, _ = readXraySettingsRev(p.DB)
	if got.ActiveTag != ob2.Tag || got.LogLevel != "debug" {
		t.Fatalf("unexpected settings after failover save: active=%q log=%q", got.ActiveTag, got.LogLevel)
	}
}
