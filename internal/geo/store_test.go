package geo

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

func makeTestSite(category, domain string) []byte {
	var dom []byte
	dom = protowire.AppendTag(dom, 1, protowire.VarintType)
	dom = protowire.AppendVarint(dom, uint64(Domain))
	dom = protowire.AppendTag(dom, 2, protowire.BytesType)
	dom = protowire.AppendString(dom, domain)

	var entry []byte
	entry = protowire.AppendTag(entry, 1, protowire.BytesType)
	entry = protowire.AppendString(entry, category)
	entry = protowire.AppendTag(entry, 2, protowire.BytesType)
	entry = protowire.AppendBytes(entry, dom)

	var list []byte
	list = protowire.AppendTag(list, 1, protowire.BytesType)
	list = protowire.AppendBytes(list, entry)
	return list
}

func makeTestIP(cc string, ip4 [4]byte, prefix uint64) []byte {
	var cidr []byte
	cidr = protowire.AppendTag(cidr, 1, protowire.BytesType)
	cidr = protowire.AppendBytes(cidr, ip4[:])
	cidr = protowire.AppendTag(cidr, 2, protowire.VarintType)
	cidr = protowire.AppendVarint(cidr, prefix)

	var entry []byte
	entry = protowire.AppendTag(entry, 1, protowire.BytesType)
	entry = protowire.AppendString(entry, cc)
	entry = protowire.AppendTag(entry, 2, protowire.BytesType)
	entry = protowire.AppendBytes(entry, cidr)

	var list []byte
	list = protowire.AppendTag(list, 1, protowire.BytesType)
	list = protowire.AppendBytes(list, entry)
	return list
}

func sha256Line(b []byte, name string) []byte {
	sum := sha256.Sum256(b)
	return []byte(hex.EncodeToString(sum[:]) + "  " + name + "\n")
}

type mockGeoRepo struct {
	mu       sync.Mutex
	latest   string
	files    map[string][]byte // "<tag>/<file>" -> bytes
	statuses map[string]int    // optional HTTP status override
}

func (m *mockGeoRepo) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if r.URL.Path == "/latest" {
			w.Header().Set("Location", "/releases/tag/"+m.latest)
			w.WriteHeader(http.StatusFound)
			return
		}
		if rest, ok := strings.CutPrefix(r.URL.Path, "/download/"); ok {
			if st, has := m.statuses[rest]; has {
				w.WriteHeader(st)
				return
			}
			b, ok := m.files[rest]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
}

func TestStoreUpdateDigestVerificationAndAtomicManifest(t *testing.T) {
	dir := t.TempDir()
	// Use tags guaranteed newer than any bundled version.
	tag1 := "209901010001"
	tag2 := "209901020002"
	tag3 := "209901030003"

	site1 := makeTestSite("alpha", "alpha.example")
	ip1 := makeTestIP("US", [4]byte{1, 2, 3, 0}, 24)
	site2 := makeTestSite("beta", "beta.example")
	ip2 := makeTestIP("DE", [4]byte{1, 2, 3, 0}, 24)

	mr := &mockGeoRepo{
		latest: tag1,
		files: map[string][]byte{
			tag1 + "/geosite.dat":           site1,
			tag1 + "/geosite.dat.sha256sum": sha256Line(site1, "geosite.dat"),
			tag1 + "/geoip.dat":             ip1,
			tag1 + "/geoip.dat.sha256sum":   sha256Line(ip1, "geoip.dat"),
		},
		statuses: map[string]int{},
	}
	srv := httptest.NewServer(mr.handler())
	defer srv.Close()

	st, err := Open(dir, true)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	st.SetHTTPClient(srv.Client())
	st.repoURL = srv.URL

	// 1. Successful verified update to tag1.
	ver, changed, err := st.Update(t.Context(), false)
	if err != nil || !changed || ver != tag1 {
		t.Fatalf("Update(tag1): ver=%q changed=%v err=%v", ver, changed, err)
	}
	if !st.Get().Site.Has("alpha") || st.Get().IP.Country(netip.MustParseAddr("1.2.3.4")) != "US" {
		t.Fatalf("tag1 data not active in memory")
	}

	// Verify manifest.json and single generation directory exist.
	mb, err := os.ReadFile(filepath.Join(dir, manifestFile))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var m1 manifest
	if err := json.Unmarshal(mb, &m1); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if m1.Version != tag1 || m1.Generation == "" {
		t.Fatalf("unexpected manifest: %+v", m1)
	}

	// 2. Restart (Open) loads tag1 consistently from manifest.
	stRestart, err := Open(dir, true)
	if err != nil {
		t.Fatalf("Open after tag1: %v", err)
	}
	if got := stRestart.Get(); !got.FromDisk || got.Version != tag1 || !got.Site.Has("alpha") || got.IP.Country(netip.MustParseAddr("1.2.3.4")) != "US" {
		t.Fatalf("restart did not load tag1 consistently: ver=%q fromDisk=%v", got.Version, got.FromDisk)
	}

	// 3. Digest fetch failure MUST fail update (never skip verification).
	mr.mu.Lock()
	mr.latest = tag2
	mr.files[tag2+"/geosite.dat"] = site2
	mr.statuses[tag2+"/geosite.dat.sha256sum"] = http.StatusNotFound
	mr.files[tag2+"/geoip.dat"] = ip2
	mr.files[tag2+"/geoip.dat.sha256sum"] = sha256Line(ip2, "geoip.dat")
	mr.mu.Unlock()

	ver, changed, err = st.Update(t.Context(), false)
	if err == nil || changed || ver != tag1 {
		t.Fatalf("expected failure on missing digest, got ver=%q changed=%v err=%v", ver, changed, err)
	}

	// 4. Checksum mismatch on second file (geoip.dat) after first file succeeds MUST fail and preserve tag1.
	mr.mu.Lock()
	delete(mr.statuses, tag2+"/geosite.dat.sha256sum")
	mr.files[tag2+"/geosite.dat.sha256sum"] = sha256Line(site2, "geosite.dat")
	mr.files[tag2+"/geoip.dat.sha256sum"] = sha256Line([]byte("wrong-content"), "geoip.dat")
	mr.mu.Unlock()

	ver, changed, err = st.Update(t.Context(), false)
	if err == nil || changed || ver != tag1 {
		t.Fatalf("expected failure on checksum mismatch, got ver=%q changed=%v err=%v", ver, changed, err)
	}
	// Memory and disk must still be tag1, with no leaked staging dirs.
	if got := st.Get(); got.Version != tag1 || !got.Site.Has("alpha") || got.IP.Country(netip.MustParseAddr("1.2.3.4")) != "US" {
		t.Fatalf("memory state corrupted after failed update")
	}
	entries, err := os.ReadDir(filepath.Join(dir, generationsDir))
	if err != nil {
		t.Fatalf("readdir generations: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != m1.Generation {
		t.Fatalf("expected only generation %q on disk, got %d entries", m1.Generation, len(entries))
	}

	// 5. Valid update to tag3 switches manifest atomically and prunes old generation.
	mr.mu.Lock()
	mr.latest = tag3
	mr.files[tag3+"/geosite.dat"] = site2
	mr.files[tag3+"/geosite.dat.sha256sum"] = sha256Line(site2, "geosite.dat")
	mr.files[tag3+"/geoip.dat"] = ip2
	mr.files[tag3+"/geoip.dat.sha256sum"] = sha256Line(ip2, "geoip.dat")
	mr.mu.Unlock()

	ver, changed, err = st.Update(t.Context(), false)
	if err != nil || !changed || ver != tag3 {
		t.Fatalf("Update(tag3): ver=%q changed=%v err=%v", ver, changed, err)
	}
	stRestart2, err := Open(dir, true)
	if err != nil {
		t.Fatalf("Open after tag3: %v", err)
	}
	if got := stRestart2.Get(); !got.FromDisk || got.Version != tag3 || !got.Site.Has("beta") || got.IP.Country(netip.MustParseAddr("1.2.3.4")) != "DE" {
		t.Fatalf("restart after tag3 loaded wrong generation: ver=%q fromDisk=%v", got.Version, got.FromDisk)
	}
	entries, err = os.ReadDir(filepath.Join(dir, generationsDir))
	if err != nil {
		t.Fatalf("readdir generations after tag3: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected old generation to be pruned, got %d entries", len(entries))
	}
}

func TestStoreLegacyFlatLayoutBackwardCompatibility(t *testing.T) {
	dir := t.TempDir()
	tag := "209902020001"
	site := makeTestSite("legacycat", "legacy.example")
	ip := makeTestIP("JP", [4]byte{5, 6, 7, 0}, 24)

	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), site, 0o644); err != nil {
		t.Fatalf("write legacy geosite: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geoip.dat"), ip, 0o644); err != nil {
		t.Fatalf("write legacy geoip: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "version.txt"), []byte(tag+"\n"), 0o644); err != nil {
		t.Fatalf("write legacy version: %v", err)
	}

	st, err := Open(dir, true)
	if err != nil {
		t.Fatalf("Open legacy: %v", err)
	}
	got := st.Get()
	if !got.FromDisk || got.Version != tag || !got.Site.Has("legacycat") || got.IP.Country(netip.MustParseAddr("5.6.7.8")) != "JP" {
		t.Fatalf("legacy flat layout did not load cleanly: ver=%q fromDisk=%v", got.Version, got.FromDisk)
	}
}

func TestStoreCorruptManifestGenerationFallsBackToBundled(t *testing.T) {
	dir := t.TempDir()
	tag := "209903030001"
	site := makeTestSite("good", "good.example")
	ip := makeTestIP("FR", [4]byte{8, 8, 4, 0}, 24)

	mr := &mockGeoRepo{
		latest: tag,
		files: map[string][]byte{
			tag + "/geosite.dat":           site,
			tag + "/geosite.dat.sha256sum": sha256Line(site, "geosite.dat"),
			tag + "/geoip.dat":             ip,
			tag + "/geoip.dat.sha256sum":   sha256Line(ip, "geoip.dat"),
		},
	}
	srv := httptest.NewServer(mr.handler())
	defer srv.Close()

	st, err := Open(dir, true)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	st.SetHTTPClient(srv.Client())
	st.repoURL = srv.URL
	if _, changed, err := st.Update(t.Context(), false); err != nil || !changed {
		t.Fatalf("Update: changed=%v err=%v", changed, err)
	}

	// Tamper with geoip.dat on disk inside the active generation.
	mb, err := os.ReadFile(filepath.Join(dir, manifestFile))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var m manifest
	if err := json.Unmarshal(mb, &m); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	tampered := makeTestIP("GB", [4]byte{8, 8, 4, 0}, 24)
	if err := os.WriteFile(filepath.Join(dir, generationsDir, m.Generation, "geoip.dat"), tampered, 0o644); err != nil {
		t.Fatalf("tamper geoip: %v", err)
	}

	// Open must detect the checksum mismatch and fall back to bundled (FromDisk == false).
	st2, err := Open(dir, true)
	if err != nil {
		t.Fatalf("Open after tamper: %v", err)
	}
	if st2.Get().FromDisk {
		t.Fatalf("expected fallback to bundled copy after on-disk tamper, but loaded FromDisk=true")
	}
}
