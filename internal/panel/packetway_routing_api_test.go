package panel

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPacketwayRoutingUnavailable(t *testing.T) {
	p := &Panel{}
	for _, tc := range []struct {
		method, body string
		status       int
	}{
		{http.MethodGet, "", 200}, {http.MethodPut, `{"enabled":false}`, 200},
		{http.MethodPut, `{"enabled":true}`, 503}, {http.MethodPut, `{"unexpected":true}`, 400},
		{http.MethodPut, `{} {}`, 400}, {http.MethodPost, "", 405},
	} {
		w := httptest.NewRecorder()
		p.packetwayRouting(w, httptest.NewRequest(tc.method, "/api/v1/packetway/routing", strings.NewReader(tc.body)))
		if w.Code != tc.status {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.body, w.Code, tc.status)
		}
	}
}
