package node

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/match"
)

func TestClientDeltaPreservesDNSAndRejectsStaleState(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := engine.New(engine.Options{Log: log})
	defer eng.Close()
	s := &Server{eng: eng, dns: dnssrv.New(log, nil, nil, nil, nil), dir: t.TempDir()}
	a, b := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2")
	if err := eng.Apply(engine.Config{Version: 30, Whitelist: true, Clients: []engine.ClientConf{{ID: 1, IPs: []string{a.String()}}}}); err != nil {
		t.Fatal(err)
	}
	pol := s.dns.Policy()
	pol.Whitelist = true
	pol.Matcher = match.BuildWithGlobalBypass(nil, []string{"direct.example"}, nil)
	pol.AddClient(&dnssrv.ClientRule{ID: 1, AuthKey: "before"}, []string{a.String()})
	resolver, matcher := s.dns.Resolver(), pol.Matcher

	send := func(d engine.ClientDelta, want bool) {
		t.Helper()
		body, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		s.clientDelta(rec, httptest.NewRequest(http.MethodPost, "/v1/clients/delta", bytes.NewReader(body)))
		var result struct{ OK bool }
		if err := json.Unmarshal(rec.Body.Bytes(), &result); rec.Code != http.StatusOK || err != nil || result.OK != want {
			t.Fatalf("POST clients/delta returned %d %q, want ok=%v", rec.Code, rec.Body, want)
		}
	}
	first := engine.ClientDelta{Version: 30, Revision: 1,
		Upsert: map[int64]engine.ClientConf{2: {ID: 2, AuthKey: "after", IPs: []string{b.String()}}},
		Remove: map[int64]bool{1: true}, Throttle: map[string]int64{b.String(): 5000}}
	send(first, true)
	if s.dns.Policy() != pol || pol.Matcher != matcher || s.dns.Resolver() != resolver {
		t.Fatal("delta replaced the policy, matcher, or cached resolver")
	}
	if _, ok := pol.Client(a); ok {
		t.Fatal("removed client still has access")
	}
	if c, ok := pol.ClientByToken("AFTER"); !ok || c.ID != 2 {
		t.Fatal("updated client token has no access")
	}
	if got := eng.Config().Throttle; len(got) != 1 || got[0].Bps != 5000 {
		t.Fatalf("throttle was not applied: %+v", got)
	}
	second := engine.ClientDelta{Version: 30, BaseRevision: 1, Revision: 2, Remove: map[int64]bool{2: true}, Throttle: map[string]int64{b.String(): 0}}
	send(second, true)
	send(first, true)
	send(engine.ClientDelta{Version: 30, BaseRevision: 3, Revision: 4}, false)
	send(engine.ClientDelta{Version: 29, Revision: 3}, false)
	if _, ok := pol.Client(b); ok {
		t.Fatal("replaying an old delta restored access")
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var disk engine.Config
	if err := json.Unmarshal(raw, &disk); err != nil || disk.ClientRevision != 2 || len(disk.Clients)+len(disk.Throttle) != 0 {
		t.Fatalf("stale config was persisted: %+v, %v", disk, err)
	}
}

func TestClientDeltaFallback(t *testing.T) {
	const delta = "POST /v1/clients/delta"
	const patch = "PATCH /v1/clients"
	const config = "PUT /v1/config"
	for _, tc := range []struct {
		name                  string
		deltaCode, patchCode  int
		drift, throttle, fail bool
		want                  []string
	}{
		{"current node", 200, 200, false, false, false, []string{delta}},
		{"v0.8 node", 404, 200, false, false, false, []string{delta, patch}},
		{"v0.8 throttle update", 404, 200, false, true, false, []string{delta, patch, config}},
		{"older node", 404, 404, false, false, false, []string{delta, patch, config}},
		{"missed revision", 200, 200, true, false, false, []string{delta, config}},
		{"network or server error is retried by the panel", 502, 200, false, false, true, []string{delta}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := make(chan string, 5)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				route := r.Method + " " + r.URL.Path
				requests <- route
				switch route {
				case delta:
					w.WriteHeader(tc.deltaCode)
					writeJSON(w, map[string]bool{"ok": !tc.drift})
				case patch:
					w.WriteHeader(tc.patchCode)
				case config:
					var received engine.Config
					if err := json.NewDecoder(r.Body).Decode(&received); err != nil || received.ClientRevision != 10 {
						t.Errorf("unexpected config revision %d: %v", received.ClientRevision, err)
					}
					writeJSON(w, map[string]bool{"ok": true})
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			c := &Client{Addr: strings.TrimPrefix(srv.URL, "https://"), hc: srv.Client()}
			change := engine.ClientDelta{Version: 1, BaseRevision: 9, Revision: 10}
			if tc.throttle {
				change.Throttle = map[string]int64{"198.51.100.1": 1000}
			}
			if err := c.SyncClientDelta(t.Context(), engine.Config{Version: 1, ClientRevision: 10}, change); (err != nil) != tc.fail {
				t.Errorf("SyncClientDelta: %v", err)
			}
			got := make([]string, 0, len(requests))
			for len(requests) > 0 {
				got = append(got, <-requests)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("request sequence %v, want %v", got, tc.want)
			}
		})
	}
}
