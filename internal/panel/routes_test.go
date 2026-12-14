package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestRoutesAreDocumented(t *testing.T) {
	w := &webServer{}
	seen := map[string]bool{}
	pathVar := regexp.MustCompile(`\{([a-z]+)\}`)
	for _, rt := range w.routes() {
		key := rt.Method + " " + rt.Path
		if seen[key] {
			t.Errorf("%s is listed twice", key)
		}
		seen[key] = true
		if rt.Group == "" || rt.Title == "" || rt.h == nil {
			t.Errorf("%s: group, title or handler missing", key)
		}
		if rt.Auth != "admin" && rt.Auth != "public" && rt.Auth != "node" {
			t.Errorf("%s: auth %q", key, rt.Auth)
		}
		for _, m := range pathVar.FindAllStringSubmatch(rt.Path, -1) {
			ok := false
			for _, p := range rt.Params {
				ok = ok || (p.In == "path" && p.Name == m[1])
			}
			if !ok {
				t.Errorf("%s: path parameter %s is not documented", key, m[1])
			}
		}
		if rt.Body != "" && !json.Valid([]byte(rt.Body)) {
			t.Errorf("%s: the example body is not valid JSON", key)
		}
		if rt.Method == "GET" && rt.Body != "" {
			t.Errorf("%s: a GET with a body", key)
		}
	}
}

// TestPanelCallsExist checks that every API call the web panel makes is a route (and not the
// "no such API call" catch-all).
func TestPanelCallsExist(t *testing.T) {
	mux := (&webServer{}).api().(*http.ServeMux)
	src, _ := filepath.Glob("../../web/src/**/*.ts")
	more, _ := filepath.Glob("../../web/src/*.ts")
	src = append(src, more...)
	if len(src) == 0 {
		t.Skip("web sources not found")
	}
	// get('path'), or a path built like 'nodes/' + n.id + '/restart'
	call := regexp.MustCompile(`\b(get|post|put|del|patch)(?:<[^>]*>)?\('([a-z/]+)'(\s*\+\s*[\w.!()']+(?:\s*\+\s*'([a-z/]+)')?)?`)
	method := map[string]string{"get": "GET", "post": "POST", "put": "PUT", "del": "DELETE", "patch": "PATCH"}
	n := 0
	for _, f := range src {
		b, _ := os.ReadFile(f)
		for _, m := range call.FindAllStringSubmatch(string(b), -1) {
			path := m[2]
			if m[3] != "" { // built from an id or a name: try a sample value
				switch {
				case path == "automation/":
					commands := []string{"preview", "approve", "reject", "dismiss", "restore", "retry", "rollback"}
					if m[1] == "get" {
						commands = []string{"recommendations", "active", "history"}
					}
					for _, command := range commands {
						r := httptest.NewRequest(method[m[1]], "/api/v1/"+path+command, nil)
						if _, pat := mux.Handler(r); pat == "/api/" || pat == "" {
							t.Errorf("%s %s%s has no route", method[m[1]], path, command)
						}
						n++
					}
					continue
				case path == "logs/" && m[1] == "get":
					path += "audit"
				case path == "logs/":
					path += "dns"
				case path == "dns/":
					path += "restart"
				default:
					path += "1"
				}
				path += m[4]
			}
			r := httptest.NewRequest(method[m[1]], "/api/v1/"+strings.TrimSuffix(path, "/"), nil)
			if _, pat := mux.Handler(r); pat == "/api/" || pat == "" {
				t.Errorf("%s: %s %s has no route", filepath.Base(f), method[m[1]], path)
			}
			n++
		}
	}
	if n < 40 {
		t.Errorf("only %d calls found in the web sources: the pattern no longer fits them", n)
	}
}
