package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestClientPagination(t *testing.T) {
	w, alice, bob := newPortalTestWeb(t)
	bob.Enabled = false
	past := &store.Client{Name: "Expired account", Enabled: true, IPs: []string{"198.51.100.3"}, Expires: "2000-01-01"}
	limited := &store.Client{Name: "Limited value 50%", Enabled: true, IPs: []string{"198.51.100.4"}, LimitGB: 1, SpeedMbps: 2, UsedBytes: 1_000_000_000}
	for _, c := range []*store.Client{bob, past, limited} {
		if err := w.p.DB.SaveClient(c); err != nil {
			t.Fatal(err)
		}
	}
	list := func(query string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		w.listClients(rec, httptest.NewRequest(http.MethodGet, "/api/v1/clients"+query, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: unexpected status %d: %s", query, rec.Code, rec.Body)
		}
		return rec
	}
	var old []struct{ ID int64 }
	if err := json.Unmarshal(list("").Body.Bytes(), &old); err != nil || len(old) != 4 || old[0].ID != alice.ID {
		t.Fatalf("legacy clients: %v, %v", old, err)
	}
	for _, tc := range []struct {
		query string
		ids   []int64
		total int
	}{
		{"?page=2&limit=1&sort=name", []int64{bob.ID}, 4},
		{"?page=10&limit=1", nil, 4},
		{"?page=1&q=51.100.2", []int64{bob.ID}, 1},
		{"?page=1&q=%25", []int64{limited.ID}, 1},
		{"?page=1&status=disabled", []int64{bob.ID}, 1},
		{"?page=1&status=active", []int64{alice.ID}, 1},
		{"?page=1&status=expired", []int64{past.ID}, 1},
		{"?page=1&status=throttled", []int64{limited.ID}, 1},
		{"?limit=1&sort=usage", []int64{limited.ID}, 4},
	} {
		var got struct {
			Items []struct{ ID int64 }
			Total int
		}
		if err := json.Unmarshal(list(tc.query).Body.Bytes(), &got); err != nil || got.Total != tc.total || len(got.Items) != len(tc.ids) {
			t.Fatalf("%s: got %+v, %v", tc.query, got, err)
		}
		for i, id := range tc.ids {
			if got.Items[i].ID != id {
				t.Fatalf("%s: item %d is client %d, want %d", tc.query, i, got.Items[i].ID, id)
			}
		}
	}
}

func TestOverviewCacheSingleflight(t *testing.T) {
	var cache overviewCache
	var calls atomic.Int32
	entered, finish := make(chan struct{}), make(chan struct{})
	load := func() overviewRollups {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-finish
		return overviewRollups{traffic: map[int64]int64{2: 99}}
	}
	var group sync.WaitGroup
	for range 24 {
		group.Go(func() {
			if got := cache.get(load).traffic[2]; got != 99 {
				t.Errorf("traffic: got %d, want 99", got)
			}
		})
	}
	<-entered
	close(finish)
	group.Wait()
	if n := calls.Load(); n != 1 {
		t.Fatalf("concurrent polling ran %d queries", n)
	}
	if cache.get(load).traffic[2] != 99 || calls.Load() != 1 {
		t.Fatal("fresh overview was not cached")
	}
	cache.expires = time.Now().Add(-time.Second)
	if cache.get(load).traffic[2] != 99 || calls.Load() != 2 {
		t.Fatal("expired overview was not refreshed")
	}
}
