package match

import (
	"net/netip"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/geo"
)

func TestMatch(t *testing.T) {
	if geo.BundledVersion() == "" {
		t.Skip("no geo files in internal/geo/data: build.sh downloads them")
	}
	s, err := geo.Open("", true)
	if err != nil {
		t.Fatal(err)
	}
	f := s.Get()
	t.Logf("categories %d, version %s", len(f.Site.Categories()), f.Version)
	m := Build([]Group{
		{ID: 1, Domains: []string{"spotify.com", "*.scdn.co", "api*.example.org", "regexp:^x[0-9]+\\.test$"}},
		{ID: 2, Geosite: []string{"openai", "google@cn"}},
		{ID: 3, Domains: []string{"domain:example.org"}},
	}, f.Site)
	cases := map[string]int64{
		"spotify.com": 1, "www.spotify.com": 0, "a.scdn.co": 1, "scdn.co": 0,
		"api1.example.org": 1, "www.example.org": 3, "example.org.": 3, "x12.test": 1,
		"chatgpt.com": 2, "api.openai.com": 2, "nothing.ir": 0,
	}
	for n, want := range cases {
		if got := m.Match(n); got != want {
			t.Errorf("%s: got %d want %d", n, got, want)
		}
	}
	t.Logf("rules %d missing %v", m.Rules, m.Missing)
	for ip, cc := range map[string]string{"5.112.44.10": "IR", "8.8.8.8": "US", "203.0.113.10": "", "2001:db8::2": ""} {
		t.Logf("%s -> %q (expect about %q)", ip, f.IP.Country(netip.MustParseAddr(ip)), cc)
	}
}

func TestGlobalBypass(t *testing.T) {
	groups := []Group{
		{
			ID: 10,
			Domains: []string{
				"exact.example.com",
				"domain:steamcontent.com",
				"domain:bypassed.org",
				"keyword:mykey",
				`regexp:^cdn[0-9]+\.game\.net$`,
			},
		},
		{
			ID:      20,
			Domains: []string{"domain:example.com"},
		},
	}
	bypass := []string{
		"exact.example.com",
		"*.steamcontent.com",
		"domain:bypassed.org",
		"keyword:mykey",
		`regexp:^cdn[0-9]+\.game\.net$`,
	}
	m := BuildWithGlobalBypass(groups, bypass, nil)

	cases := map[string]int64{
		// Global bypass beats all rule types and resolves DIRECT (0).
		"exact.example.com":       0,
		"EXACT.EXAMPLE.COM.":      0,
		"cache1.steamcontent.com": 0,
		"a.b.steamcontent.com":    0,
		"steamcontent.com":        10, // *.steamcontent.com only bypasses subdomains
		"bypassed.org":            0,
		"sub.bypassed.org":        0,
		"foo-mykey-bar.test":      0,
		"cdn42.game.net":          0,
		// Non-bypassed domains still match their groups.
		"other.example.com": 20,
		"cdnx.game.net":     0,
	}
	for name, want := range cases {
		if got := m.Match(name); got != want {
			t.Errorf("Match(%q) = %d, want %d", name, got, want)
		}
	}

	// If bundled geo data is available, also verify global bypass beats geosite:.
	if geo.BundledVersion() != "" {
		s, err := geo.Open("", true)
		if err != nil {
			t.Fatal(err)
		}
		site := s.Get().Site
		mg := BuildWithGlobalBypass(
			[]Group{{ID: 1, Geosite: []string{"openai"}}},
			[]string{"api.openai.com"},
			site,
		)
		if got := mg.Match("api.openai.com"); got != 0 {
			t.Errorf("global bypass vs geosite: Match(api.openai.com) = %d, want 0", got)
		}
		if got := mg.Match("chatgpt.com"); got != 1 {
			t.Errorf("non-bypassed geosite: Match(chatgpt.com) = %d, want 1", got)
		}
	}
}

func TestGroupExcludeDomains(t *testing.T) {
	m := Build([]Group{
		{
			ID: 1,
			Domains: []string{
				"exact.test",
				"*.cdn.example.com",
				"domain:video.example.com",
				"keyword:stream",
				`regexp:^edge[0-9]+\.media\.org$`,
			},
			ExcludeDomains: []string{
				"exact.test",
				"dl.cdn.example.com",
				"*.ads.video.example.com",
				"domain:local.stream.net",
				`regexp:^edge99\.media\.org$`,
			},
		},
	}, nil)

	cases := map[string]int64{
		// Excluded entries resolve to 0 (DIRECT).
		"exact.test":                  0,
		"dl.cdn.example.com":          0,
		"track.ads.video.example.com": 0,
		"local.stream.net":            0,
		"a.local.stream.net":          0,
		"edge99.media.org":            0,
		// Non-excluded entries still match group 1.
		"img.cdn.example.com":   1,
		"video.example.com":     1,
		"ads.video.example.com": 1, // only *.ads.video.example.com is excluded
		"live.stream.net":       1,
		"edge1.media.org":       1,
	}
	for name, want := range cases {
		if got := m.Match(name); got != want {
			t.Errorf("Match(%q) = %d, want %d", name, got, want)
		}
	}
}

func TestGroupExcludeNoShadowing(t *testing.T) {
	m := Build([]Group{
		{
			ID: 1,
			Domains: []string{
				"exact.example.com",
				"domain:shared.com",
				"*.sub.org",
				"keyword:overlap",
				`regexp:^node[0-9]+\.net$`,
			},
			ExcludeDomains: []string{
				"exact.example.com",
				"dl.shared.com",
				"bypass.sub.org",
				"overlap-two.test",
				"node2.net",
			},
		},
		{
			ID: 2,
			Domains: []string{
				"exact.example.com",
				"domain:shared.com",
				"*.sub.org",
				"keyword:overlap",
				`regexp:^node[0-9]+\.net$`,
			},
			ExcludeDomains: []string{
				"dl.shared.com", // also excluded by group 2, should fall through to group 3
			},
		},
		{
			ID: 3,
			Domains: []string{
				"domain:shared.com",
			},
		},
	}, nil)

	cases := map[string]int64{
		// Excluded on group 1 -> falls through to group 2 (no shadowing).
		"exact.example.com": 2,
		"bypass.sub.org":    2,
		"overlap-two.test":  2,
		"node2.net":         2,
		// Excluded on group 1 and group 2 -> falls through to group 3.
		"dl.shared.com": 3,
		// Not excluded on group 1 -> group 1 still wins by priority.
		"api.shared.com":   1,
		"www.sub.org":      1,
		"overlap-one.test": 1,
		"node1.net":        1,
	}
	for name, want := range cases {
		if got := m.Match(name); got != want {
			t.Errorf("Match(%q) = %d, want %d", name, got, want)
		}
	}
}

func TestGlobWithTrailingDotStillMatches(t *testing.T) {
	m := Build([]Group{{ID: 1, Domains: []string{"cdn*.example.com."}}}, nil)
	if m.Match("cdn1.example.com") != 1 {
		t.Fatal("a trailing-dot glob must match the normalized name")
	}
}
