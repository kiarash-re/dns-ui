package panel

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

type releaseRoundTripper func(*http.Request) (*http.Response, error)

func (f releaseRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFetchRelease(t *testing.T) {
	for _, tc := range []struct {
		name      string
		apiStatus int
		location  string
		wantTag   string
		wantErr   bool
	}{
		{"API success", 200, "", "v1.2.3", false},
		{"forbidden fallback", 403, "https://github.com/kiarash-re/dns-ui/releases/tag/v2.3.4", "v2.3.4", false},
		{"rate limited fallback", 429, "https://github.com/kiarash-re/dns-ui/releases/tag/v2.3.4", "v2.3.4", false},
		{"wrong host", 403, "https://evil.example/kiarash-re/dns-ui/releases/tag/v2.3.4", "", true},
		{"wrong repository", 403, "https://github.com/other/dns-ui/releases/tag/v2.3.4", "", true},
		{"prerelease", 403, "https://github.com/kiarash-re/dns-ui/releases/tag/v2.3.4-rc1", "", true},
		{"query", 403, "https://github.com/kiarash-re/dns-ui/releases/tag/v2.3.4?x=1", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: releaseRoundTripper(func(req *http.Request) (*http.Response, error) {
				calls++
				status, body, location := tc.apiStatus, `{"tag_name":"v1.2.3","published_at":"2025-01-02","assets":[{"name":"example","browser_download_url":"https://example.com"}]}`, ""
				if req.URL.String() == releasesPage {
					status, body, location = 302, "", tc.location
				} else if req.URL.String() != releasesAPI {
					t.Fatalf("unexpected request: %s", req.URL)
				}
				return &http.Response{StatusCode: status, Status: fmt.Sprintf("%d %s", status, http.StatusText(status)), Header: http.Header{"Location": []string{location}}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
			})}
			got, err := fetchReleaseWithClient(context.Background(), client)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "GitHub API: 403") || !strings.Contains(err.Error(), "invalid latest release redirect") {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Tag != tc.wantTag {
				t.Fatalf("tag = %q", got.Tag)
			}
			if tc.apiStatus == 200 {
				if calls != 1 || got.Published != "2025-01-02" || len(got.Assets) != 1 {
					t.Fatalf("API response lost: %+v, calls %d", got, calls)
				}
				return
			}
			if calls != 2 || len(got.Assets) != 3 {
				t.Fatalf("fallback: %+v, calls %d", got, calls)
			}
			for _, asset := range got.Assets {
				want := "https://github.com/kiarash-re/dns-ui/releases/download/" + tc.wantTag + "/" + asset.Name
				if asset.URL != want {
					t.Fatalf("asset URL = %q", asset.URL)
				}
			}
		})
	}
}
