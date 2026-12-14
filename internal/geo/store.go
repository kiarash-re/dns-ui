package geo

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// build.sh downloads the latest files into data/ before go build, so a fresh install works offline.
//
//go:embed all:data
var bundled embed.FS

const (
	repo           = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases"
	manifestFile   = "manifest.json"
	generationsDir = "generations"
)

// manifest points atomically to one verified generation directory on disk.
type manifest struct {
	Version    string            `json:"version"`
	Generation string            `json:"generation"`
	WithIP     bool              `json:"with_ip"`
	Checksums  map[string]string `json:"checksums,omitempty"`
}

// Files is one loaded pair of geo files.
type Files struct {
	Site     *Site
	IP       *IP
	Version  string // release tag, for example 202612042204
	SiteSize int
	IPSize   int
	FromDisk bool // false when the bundled copy is in use
}

// Store holds the current files and swaps them live after an update.
type Store struct {
	dir      string
	withIP   bool
	cur      atomic.Pointer[Files]
	mu       sync.Mutex
	updateMu sync.Mutex
	subs     []func(*Files)
	client   *http.Client
	repoURL  string // overrides repo in tests
}

// BundledVersion is the release tag of the copy built into the binary, or "".
func BundledVersion() string {
	b, err := bundled.ReadFile("data/version.txt")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Open loads the files from dir when they are valid and not older than the bundled copy,
// otherwise the bundled copy. withIP=false skips geoip.dat (nodes do not need it).
func Open(dir string, withIP bool) (*Store, error) {
	s := &Store{dir: dir, withIP: withIP, client: &http.Client{Timeout: 5 * time.Minute}}
	var f *Files
	if dir != "" {
		disk, err := s.loadDisk()
		if err == nil && disk.Version >= BundledVersion() {
			f = disk
		}
	}
	if f == nil {
		b, err := s.loadBundled()
		if err != nil {
			return nil, err
		}
		f = b
	}
	s.cur.Store(f)
	return s, nil
}

// SetHTTPClient replaces the client used for downloads (for example to go through a proxy).
func (s *Store) SetHTTPClient(c *http.Client) { s.client = c }

func (s *Store) baseURL() string {
	if s.repoURL != "" {
		return strings.TrimRight(s.repoURL, "/")
	}
	return repo
}

func (s *Store) loadDisk() (*Files, error) {
	mb, err := os.ReadFile(filepath.Join(s.dir, manifestFile))
	if err == nil {
		return s.loadManifest(mb)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return s.loadLegacyDisk()
}

func (s *Store) loadManifest(mb []byte) (*Files, error) {
	var m manifest
	if err := json.Unmarshal(mb, &m); err != nil {
		return nil, fmt.Errorf("geo: parse manifest: %w", err)
	}
	if m.Version == "" || m.Generation == "" || filepath.Base(m.Generation) != m.Generation || m.Generation == "." || m.Generation == ".." {
		return nil, errors.New("geo: invalid manifest")
	}
	genDir := filepath.Join(s.dir, generationsDir, m.Generation)
	site, err := os.ReadFile(filepath.Join(genDir, "geosite.dat"))
	if err != nil {
		return nil, err
	}
	if want := m.Checksums["geosite.dat"]; want != "" {
		if err := verifyDigest("geosite.dat", site, want); err != nil {
			return nil, err
		}
	}
	var ip []byte
	if s.withIP {
		if ip, err = os.ReadFile(filepath.Join(genDir, "geoip.dat")); err != nil {
			return nil, err
		}
		if want := m.Checksums["geoip.dat"]; want != "" {
			if err := verifyDigest("geoip.dat", ip, want); err != nil {
				return nil, err
			}
		}
	}
	f, err := build(site, ip, m.Version, s.withIP)
	if err != nil {
		return nil, err
	}
	f.FromDisk = true
	return f, nil
}

func (s *Store) loadLegacyDisk() (*Files, error) {
	site, err := os.ReadFile(filepath.Join(s.dir, "geosite.dat"))
	if err != nil {
		return nil, err
	}
	var ip []byte
	if s.withIP {
		if ip, err = os.ReadFile(filepath.Join(s.dir, "geoip.dat")); err != nil {
			return nil, err
		}
	}
	ver, _ := os.ReadFile(filepath.Join(s.dir, "version.txt"))
	f, err := build(site, ip, strings.TrimSpace(string(ver)), s.withIP)
	if err != nil {
		return nil, err
	}
	f.FromDisk = true
	return f, nil
}

func (s *Store) loadBundled() (*Files, error) {
	site, err := bundled.ReadFile("data/geosite.dat")
	if err != nil {
		return nil, errors.New("geo: no bundled geosite.dat (run build.sh)")
	}
	var ip []byte
	if s.withIP {
		if ip, err = bundled.ReadFile("data/geoip.dat"); err != nil {
			return nil, errors.New("geo: no bundled geoip.dat (run build.sh)")
		}
	}
	return build(site, ip, BundledVersion(), s.withIP)
}

func build(site, ip []byte, ver string, withIP bool) (*Files, error) {
	f := &Files{Version: ver, SiteSize: len(site), IPSize: len(ip)}
	var err error
	if f.Site, err = ParseSite(site); err != nil {
		return nil, err
	}
	if withIP {
		if f.IP, err = ParseIP(ip); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// Get returns the files in use.
func (s *Store) Get() *Files { return s.cur.Load() }

// OnChange registers a callback run after new files are loaded.
func (s *Store) OnChange(fn func(*Files)) {
	s.mu.Lock()
	s.subs = append(s.subs, fn)
	s.mu.Unlock()
}

// Latest asks GitHub for the newest release tag.
func (s *Store) Latest(ctx context.Context) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodHead, s.baseURL()+"/latest", nil)
	c := *s.client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	i := strings.LastIndex(loc, "/tag/")
	if i < 0 {
		return "", fmt.Errorf("geo: unexpected answer from GitHub (%s)", resp.Status)
	}
	return loc[i+5:], nil
}

// Update downloads the latest release when it is newer than the files in use, verifies the
// SHA-256 sums, stages them into a versioned generation directory, atomically switches the
// manifest pointer, and swaps them in memory. It returns the version in use.
func (s *Store) Update(ctx context.Context, force bool) (string, bool, error) {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()

	tag, err := s.Latest(ctx)
	if err != nil {
		return s.Get().Version, false, err
	}
	if !force && tag <= s.Get().Version {
		return s.Get().Version, false, nil
	}
	names := []string{"geosite.dat"}
	if s.withIP {
		names = append(names, "geoip.dat")
	}
	base := s.baseURL()
	data := make(map[string][]byte, len(names))
	checksums := make(map[string]string, len(names))
	for _, n := range names {
		b, err := s.fetch(ctx, base+"/download/"+tag+"/"+n)
		if err != nil {
			return s.Get().Version, false, err
		}
		sum, err := s.fetch(ctx, base+"/download/"+tag+"/"+n+".sha256sum")
		if err != nil {
			return s.Get().Version, false, fmt.Errorf("geo: fetch %s checksum: %w", n, err)
		}
		digest, err := parseAndVerifyDigest(n, b, sum)
		if err != nil {
			return s.Get().Version, false, err
		}
		data[n] = b
		checksums[n] = digest
	}
	f, err := build(data["geosite.dat"], data["geoip.dat"], tag, s.withIP)
	if err != nil {
		return s.Get().Version, false, err
	}
	if s.dir == "" {
		return s.Get().Version, false, errors.New("geo: storage directory not set")
	}
	genRoot := filepath.Join(s.dir, generationsDir)
	if err := os.MkdirAll(genRoot, 0o755); err != nil {
		return s.Get().Version, false, err
	}
	stageDir, err := os.MkdirTemp(genRoot, sanitizeTag(tag)+"-")
	if err != nil {
		return s.Get().Version, false, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(stageDir)
		}
	}()
	for _, n := range names {
		if err := writeFileSync(filepath.Join(stageDir, n), data[n]); err != nil {
			return s.Get().Version, false, err
		}
	}
	if err := writeFileSync(filepath.Join(stageDir, "version.txt"), []byte(tag+"\n")); err != nil {
		return s.Get().Version, false, err
	}
	if err := syncDir(stageDir); err != nil {
		return s.Get().Version, false, err
	}
	genName := filepath.Base(stageDir)
	mb, err := json.MarshalIndent(manifest{
		Version:    tag,
		Generation: genName,
		WithIP:     s.withIP,
		Checksums:  checksums,
	}, "", "  ")
	if err != nil {
		return s.Get().Version, false, err
	}
	if err := writeAtomic(filepath.Join(s.dir, manifestFile), append(mb, '\n')); err != nil {
		return s.Get().Version, false, err
	}
	committed = true
	pruneGenerations(genRoot, genName)

	f.FromDisk = true
	s.cur.Store(f)
	s.mu.Lock()
	subs := append([]func(*Files){}, s.subs...)
	s.mu.Unlock()
	for _, fn := range subs {
		fn(f)
	}
	return tag, true, nil
}

func parseAndVerifyDigest(name string, content, sumFile []byte) (string, error) {
	fields := strings.Fields(string(sumFile))
	if len(fields) == 0 {
		return "", fmt.Errorf("geo: %s checksum missing", name)
	}
	want := strings.ToLower(fields[0])
	if err := verifyDigest(name, content, want); err != nil {
		return "", err
	}
	return want, nil
}

func verifyDigest(name string, content []byte, wantHex string) error {
	want, err := hex.DecodeString(strings.TrimSpace(wantHex))
	if err != nil || len(want) != sha256.Size {
		return fmt.Errorf("geo: %s invalid checksum", name)
	}
	got := sha256.Sum256(content)
	if !strings.EqualFold(hex.EncodeToString(want), hex.EncodeToString(got[:])) {
		return fmt.Errorf("geo: %s checksum mismatch", name)
	}
	return nil
}

func sanitizeTag(tag string) string {
	var b strings.Builder
	for _, r := range tag {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	s := strings.TrimLeft(b.String(), ".")
	if s == "" {
		return "gen"
	}
	return s
}

func pruneGenerations(genRoot, keep string) {
	entries, err := os.ReadDir(genRoot)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.Name() != keep {
			_ = os.RemoveAll(filepath.Join(genRoot, e.Name()))
		}
	}
}

func (s *Store) fetch(ctx context.Context, url string) ([]byte, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("geo: %s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 256<<20))
}

func writeFileSync(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

func writeAtomic(path string, b []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return syncDir(dir)
}
