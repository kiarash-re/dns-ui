package panel

import (
	"encoding/json"
	"html"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestNavigationCache(t *testing.T) {
	w := webServer{static: fstest.MapFS{
		"assets/versioned/main-ABCDEFGH.js": {Data: []byte("export {}")},
		"assets/base.css":                   {Data: []byte("body{}")},
		"index.html":                        {Data: []byte("<head></head>")},
	}}
	for name, want := range map[string]string{
		"assets/versioned/main-ABCDEFGH.js": "public, max-age=31536000, immutable",
		"assets/base.css":                   "no-cache",
	} {
		rec := httptest.NewRecorder()
		w.asset(rec, httptest.NewRequest("GET", "/"+name, nil), name)
		if rec.Code != 200 || rec.Header().Get("Cache-Control") != want {
			t.Errorf("%s: %d %v", name, rec.Code, rec.Header())
		}
	}
	a := &store.Admin{Username: `user"><b>&`, Role: "reseller", Theme: `{"mode":"dark"}`, PassHash: "private-hash", TOTPSecret: "private-secret"}
	rec := httptest.NewRecorder()
	w.page(rec, a, "index.html")
	body := rec.Body.String()
	if rec.Header().Get("Cache-Control") != "no-store" || strings.Contains(body, "private-") || strings.Contains(body, "<b>") {
		t.Fatal("unexpected profile or cache policy")
	}
	_, tail, ok := strings.Cut(body, `name="dns-ui-profile" content="`)
	encoded, _, closed := strings.Cut(tail, `">`)
	var profile struct {
		Username, Role string
		Theme          struct{ Mode string }
	}
	if !ok || !closed || json.Unmarshal([]byte(html.UnescapeString(encoded)), &profile) != nil || profile.Username != a.Username || profile.Role != a.Role || profile.Theme.Mode != "dark" {
		t.Fatal("profile did not round-trip")
	}
	rec = httptest.NewRecorder()
	w.page(rec, nil, "index.html")
	if rec.Body.String() != "<head></head>" {
		t.Fatal("public page contains profile")
	}
}
