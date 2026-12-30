package wattunnel

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func checkMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != want {
		t.Errorf("%s has mode %o", path, fi.Mode().Perm())
	}
}

func testBinary(version, run string) []byte {
	return []byte("#!/bin/sh\nif [ \"$1\" = -version ]; then echo wattun " + version + "; exit 0; fi\n[ \"$1\" = -config ] && [ -f \"$2\" ] || exit 2\n" + run + "\n")
}

func digestOf(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func TestAssetSelection(t *testing.T) {
	for _, arch := range []string{"arm64", "amd64"} {
		got, err := ExpectedAssetName("linux", arch)
		if err != nil || got != "wattun-linux-"+arch {
			t.Fatal(got, err)
		}
	}
	if _, err := ExpectedAssetName("darwin", "arm64"); err == nil {
		t.Fatal("darwin asset")
	}
	if _, err := ExpectedAssetName("linux", "386"); err == nil {
		t.Fatal("386 asset")
	}
	for _, s := range []string{"", strings.Repeat("a", 64), strings.Repeat("z", 64) + "  x", strings.Repeat("a", 64) + "  xy", strings.Repeat(strings.Repeat("a", 64)+"  x\n", 2)} {
		if _, err := assetDigest([]byte(s), "x", false); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

type releaseTransport func(*http.Request) (*http.Response, error)

func (rt releaseTransport) RoundTrip(r *http.Request) (*http.Response, error) { return rt(r) }

func TestListReleases(t *testing.T) {
	d := downloader{client: &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://api.github.com/repos/JohnWatsoon/WatTunnel/releases?per_page=25" {
			t.Error(r.URL)
		}
		body := `[
			{"tag_name":"v5.0.2","name":"release","published_at":"today","assets":[{"name":"SHA256SUMS","browser_download_url":"sums"},{"name":"wattun-linux-arm64","browser_download_url":"binary","size":100}]},
			{"tag_name":"v5.0.1","assets":[{"name":"wattun-linux-arm64","browser_download_url":"binary"}]},
			{"tag_name":"v5.0.0","assets":[{"name":"SHA256SUMS","browser_download_url":"sums"},{"name":"wattun-linux-amd64","browser_download_url":"wrong"}]}
		]`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	got, err := d.list(t.Context(), "", "wattun-linux-arm64")
	if err != nil || len(got) != 1 || got[0].Tag != "v5.0.2" || got[0].Size != 100 || got[0].ChecksumURL != "sums" || got[0].DownloadURL != "binary" {
		t.Fatal(got, err)
	}
}

func TestChecksumBeforeExecution(t *testing.T) {
	m := testManager(t)
	marker := filepath.Join(t.TempDir(), "executed")
	b := []byte("#!/bin/sh\ntouch '" + marker + "'\necho wattun 5.0.2\n")
	if _, err := m.InstallUploaded(b, ""); err == nil {
		t.Fatal("non-ELF upload")
	}
	m.allowTestScript = true
	wrong := strings.Repeat("0", 64)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if strings.HasSuffix(r.URL.Path, "/SHA256SUMS") {
			fmt.Fprintln(w, wrong, " wattun-linux-amd64")
			return
		}
		w.Write(b)
	}))
	defer srv.Close()
	if _, err := m.InstallFromURL(t.Context(), srv.URL, "", ""); err == nil || calls.Load() != 0 {
		t.Fatal("missing checksum did not abort before download")
	}
	if _, err := m.InstallFromURL(t.Context(), srv.URL, wrong, ""); err == nil {
		t.Fatal("wrong URL checksum")
	}
	if _, err := m.InstallUploaded(b, wrong); err == nil {
		t.Fatal("wrong upload checksum")
	}
	d, err := newDownloader(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.installRelease(t.Context(), d, "", "", "wattun-linux-amd64"); err == nil || calls.Load() != 3 {
		t.Fatal("release verification", err, calls.Load())
	}
	for _, path := range []string{marker, m.BinPath(), m.BinPath() + ".new"} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("unverified binary written or executed")
		}
	}
	if _, err := m.InstallFromURL(t.Context(), srv.URL, digestOf(b), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal(err)
	}
}

func TestVerifiedReleaseDownload(t *testing.T) {
	b := testBinary("5.0.2", "exec sleep 300")
	for _, single := range []bool{false, true} {
		m := testManager(t)
		m.allowTestScript = true
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch filepath.Base(r.URL.Path) {
			case "SHA256SUMS":
				if single {
					http.NotFound(w, r)
					return
				}
				fmt.Fprintf(w, "%s  other\n%s  wattun-linux-arm64\n", strings.Repeat("0", 64), digestOf(b))
			case "wattun-linux-arm64.sha256":
				fmt.Fprint(w, digestOf(b))
			case "wattun-linux-arm64":
				w.Write(b)
			default:
				t.Error(r.URL)
				http.NotFound(w, r)
			}
		}))
		d, err := newDownloader(srv.URL + "/")
		if err != nil {
			t.Fatal(err)
		}
		v, err := m.installRelease(t.Context(), d, "", "5.0.2", "wattun-linux-arm64")
		srv.Close()
		if err != nil || v != DefaultPinnedVersion {
			t.Fatal(v, err)
		}
	}
}

func TestInstallRestartRollbackAndUninstall(t *testing.T) {
	m := testManager(t)
	m.allowTestScript = true
	install := func(v string) {
		t.Helper()
		b := testBinary(v, "exec sleep 300")
		if got, err := m.InstallUploaded(b, digestOf(b)); err != nil || got != "v"+v {
			t.Fatal(got, err)
		}
	}
	install("5.0.1")
	checkMode(t, m.BinPath(), 0755)
	checkMode(t, m.metaPath(), 0600)
	cfg := tunnelFixture()
	first := mustEnsure(t, m, cfg)
	disabled := cfg
	disabled.Name = "disabled"
	disabled.MetricsAddr = "127.0.0.1:19988"
	mustEnsure(t, m, disabled)
	if err := m.StopTunnel(disabled.Name); err != nil {
		t.Fatal(err)
	}
	install("5.0.2")
	if st, _ := m.TunnelStatus(cfg.Name); !st.Running || st.PID == first.PID {
		t.Fatal("upgrade did not restart")
	}
	if st := m.CoreStatus(); st.Version != "v5.0.2" || st.RollbackVersion != "v5.0.1" || !st.HasRollback || st.RunningTunnels != 1 {
		t.Fatal(st)
	}
	if _, err := m.InstallUploaded(testBinary("5.0.3", "exit 1"), ""); err == nil {
		t.Fatal("bad startup accepted")
	}
	if st := m.CoreStatus(); st.Version != "v5.0.2" || st.RollbackVersion != "v5.0.1" || st.RunningTunnels != 1 {
		t.Fatal("failed activation lost working state", st)
	}
	if _, err := m.InstallUploaded(testBinary("bogus", "exit 1"), ""); err == nil {
		t.Fatal("bad version")
	}
	if got, err := m.RollbackBinary(); err != nil || got != "v5.0.1" {
		t.Fatal(got, err)
	}
	if st := m.CoreStatus(); st.RollbackVersion != "v5.0.2" || st.RunningTunnels != 1 {
		t.Fatal(st)
	}
	if st, _ := m.TunnelStatus(disabled.Name); st.Running {
		t.Fatal("manually stopped tunnel restarted")
	}
	if err := os.WriteFile(m.BinPath()+".prev", testBinary("5.0.2", "exit 1"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RollbackBinary(); err == nil {
		t.Fatal("tampered backup executed")
	}
	other := filepath.Join(m.Dir(), "bin", "foreign")
	if err := os.WriteFile(other, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.UninstallBinary(); err != nil {
		t.Fatal(err)
	}
	if st := m.CoreStatus(); st.Installed || st.HasRollback || st.RunningTunnels != 0 {
		t.Fatal(st)
	}
	checkMode(t, other, 0600)
	checkMode(t, m.configPath(cfg.Name), 0600)
}

func TestTamperedActiveBinary(t *testing.T) {
	m := testManager(t)
	m.allowTestScript = true
	b := testBinary("5.0.2", "exec sleep 300")
	if _, err := m.InstallUploaded(b, digestOf(b)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.BinPath(), testBinary("5.0.2", "exit 1"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := m.EnsureTunnel(t.Context(), tunnelFixture()); err == nil {
		t.Fatal("ran a modified binary")
	}
}
