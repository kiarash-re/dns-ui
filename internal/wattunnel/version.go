package wattunnel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const maxBinarySize = 128 << 20

var (
	repoPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	tagPattern  = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9_.-]+)?$`)
	errNotFound = errors.New("release asset not found")
)

func ExpectedAssetName(goos, goarch string) (string, error) {
	if goos != "linux" || goarch != "amd64" && goarch != "arm64" {
		return "", fmt.Errorf("unsupported platform %s/%s", goos, goarch)
	}
	return "wattun-linux-" + goarch, nil
}

type downloader struct {
	client *http.Client
	prefix string
}

// Match Xray's proxy and GitHub prefix mirror conventions. Prefix mirrors
// apply only to release assets, never the API or arbitrary install URLs.
func newDownloader(mirror string) (*downloader, error) {
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true}
	d := &downloader{client: &http.Client{Transport: tr, Timeout: 5 * time.Minute}}
	mirror = strings.TrimSpace(mirror)
	if mirror == "" {
		return d, nil
	}
	u, err := url.Parse(mirror)
	if err != nil || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid mirror")
	}
	switch u.Scheme {
	case "socks5", "socks5h":
		tr.Proxy = http.ProxyURL(u)
	case "http", "https":
		if u.Port() != "" && u.Path == "" {
			tr.Proxy = http.ProxyURL(u)
		} else {
			if u.Scheme != "https" && u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost" {
				return nil, errors.New("release mirror requires HTTPS")
			}
			d.prefix = strings.TrimRight(mirror, "/") + "/"
		}
	default:
		return nil, errors.New("invalid mirror scheme")
	}
	return d, nil
}

func (d *downloader) get(ctx context.Context, raw string, limit int64) ([]byte, error) {
	if strings.HasPrefix(raw, "https://github.com/") {
		raw = d.prefix + raw
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil || req.URL.Hostname() == "" || req.URL.Scheme != "https" && req.URL.Scheme != "http" {
		return nil, errors.New("invalid download URL")
	}
	req.Header.Set("User-Agent", "dns-ui")
	if req.URL.Host == "api.github.com" {
		req.Header.Set("Accept", "application/vnd.github+json")
	}
	res, err := d.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("WatTunnel download failed")
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return nil, errNotFound
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download returned HTTP %d", res.StatusCode)
	}
	if res.ContentLength > limit {
		return nil, errors.New("download too large")
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("download too large")
	}
	return b, nil
}

func ListReleases(ctx context.Context, repo, mirror string) ([]Release, error) {
	asset, err := ExpectedAssetName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return nil, err
	}
	d, err := newDownloader(mirror)
	if err != nil {
		return nil, err
	}
	return d.list(ctx, repo, asset)
}

func (d *downloader) list(ctx context.Context, repo, asset string) ([]Release, error) {
	if repo == "" {
		repo = DefaultRepo
	}
	if !repoPattern.MatchString(repo) {
		return nil, errors.New("invalid WatTunnel repository")
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	b, err := d.get(ctx, "https://api.github.com/repos/"+repo+"/releases?per_page=25", 4<<20)
	if err != nil {
		return nil, fmt.Errorf("fetch WatTunnel releases: %w", err)
	}
	var raw []struct {
		Tag         string `json:"tag_name"`
		Name        string `json:"name"`
		PublishedAt string `json:"published_at"`
		Prerelease  bool   `json:"prerelease"`
		Draft       bool   `json:"draft"`
		Assets      []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
			Size int64  `json:"size"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	out := make([]Release, 0, len(raw))
	for _, r := range raw {
		if r.Draft {
			continue
		}
		item := Release{Tag: r.Tag, Name: r.Name, PublishedAt: r.PublishedAt, Prerelease: r.Prerelease, AssetName: asset}
		for _, a := range r.Assets {
			switch a.Name {
			case asset:
				item.DownloadURL, item.Size = a.URL, a.Size
			case "SHA256SUMS":
				item.ChecksumURL = a.URL
			}
		}
		if item.DownloadURL != "" && item.ChecksumURL != "" {
			out = append(out, item)
		}
	}
	return out, nil
}

func validDigest(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// A bare digest is acceptable only in an asset-specific .sha256 file.
func assetDigest(data []byte, asset string, single bool) (string, error) {
	txt := strings.TrimSpace(string(data))
	if single && validDigest(txt) {
		return txt, nil
	}
	var digest string
	for _, line := range strings.Split(txt, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || strings.TrimPrefix(f[1], "*") != asset {
			continue
		}
		if digest != "" || !validDigest(f[0]) {
			return "", errors.New("invalid or duplicate SHA-256 entry")
		}
		digest = f[0]
	}
	if digest == "" {
		return "", errors.New("missing WatTunnel asset checksum")
	}
	return digest, nil
}

func (m *Manager) InstallVersion(ctx context.Context, repo, version, mirror string) (string, error) {
	asset, err := ExpectedAssetName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return "", err
	}
	d, err := newDownloader(mirror)
	if err != nil {
		return "", err
	}
	return m.installRelease(ctx, d, repo, version, asset)
}

func (m *Manager) installRelease(ctx context.Context, d *downloader, repo, version, asset string) (string, error) {
	if repo == "" {
		repo = DefaultRepo
	}
	if !repoPattern.MatchString(repo) {
		return "", errors.New("invalid WatTunnel repository")
	}
	if version == "" {
		version = DefaultPinnedVersion
	}
	if version == "latest" {
		releases, err := d.list(ctx, repo, asset)
		if err != nil {
			return "", err
		}
		for _, r := range releases {
			if !r.Prerelease {
				version = r.Tag
				break
			}
		}
		if version == "latest" {
			return "", errors.New("no stable WatTunnel release for this architecture")
		}
	}
	if !strings.HasPrefix(version, "v") {
		version = "v" + version
	}
	if !tagPattern.MatchString(version) {
		return "", errors.New("invalid WatTunnel release tag")
	}
	base := "https://github.com/" + repo + "/releases/download/" + version + "/"
	sums, err := d.get(ctx, base+"SHA256SUMS", 1<<20)
	single := errors.Is(err, errNotFound)
	if single {
		sums, err = d.get(ctx, base+asset+".sha256", 1<<20)
	}
	if err != nil {
		return "", fmt.Errorf("download checksum: %w", err)
	}
	digest, err := assetDigest(sums, asset, single)
	if err != nil {
		return "", err
	}
	b, err := d.get(ctx, base+asset, maxBinarySize)
	if err != nil {
		return "", err
	}
	return m.install(ctx, b, digest, version)
}

func (m *Manager) InstallFromURL(ctx context.Context, rawURL, expectedSHA256, mirror string) (string, error) {
	expectedSHA256 = strings.TrimSpace(expectedSHA256)
	if !validDigest(expectedSHA256) {
		return "", errors.New("a valid SHA-256 digest is required")
	}
	d, err := newDownloader(mirror)
	if err != nil {
		return "", err
	}
	b, err := d.get(ctx, rawURL, maxBinarySize)
	if err != nil {
		return "", err
	}
	return m.install(ctx, b, expectedSHA256, "")
}

func (m *Manager) InstallUploaded(data []byte, expectedSHA256 string) (string, error) {
	return m.install(context.Background(), data, expectedSHA256, "")
}

type binaryMeta struct {
	Version         string `json:"version"`
	Digest          string `json:"sha256"`
	RollbackVersion string `json:"rollback_version,omitempty"`
	RollbackDigest  string `json:"rollback_sha256,omitempty"`
}

func (m *Manager) metaPath() string { return filepath.Join(m.dir, "bin", "meta.json") }
func (m *Manager) readMeta() binaryMeta {
	b, err := os.ReadFile(m.metaPath())
	var meta binaryMeta
	if err != nil || json.Unmarshal(b, &meta) != nil {
		return binaryMeta{}
	}
	return meta
}

func (m *Manager) install(ctx context.Context, data []byte, expected, tag string) (version string, err error) {
	if len(data) == 0 || len(data) > maxBinarySize {
		return "", errors.New("invalid WatTunnel binary size")
	}
	if !validDigest(expected) {
		return "", errors.New("WatTunnel SHA-256 digest is required")
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(data))
	if !strings.EqualFold(sum, expected) {
		return "", errors.New("WatTunnel SHA-256 mismatch")
	}
	if !bytes.HasPrefix(data, []byte("\x7fELF")) && !m.allowTestScript {
		return "", errors.New("expected a WatTunnel ELF executable")
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	defer func() { m.recordError(err) }()
	if err = ctx.Err(); err != nil {
		return "", err
	}
	if err = m.ensureDirs(); err != nil {
		return "", err
	}
	tmp := m.BinPath() + ".new"
	if err = writeFileAtomic(tmp, data, 0755); err != nil {
		return "", err
	}
	defer os.Remove(tmp)
	return m.activateLocked(ctx, tag, sum)
}

func (m *Manager) recordError(err error) {
	m.lastErr = ""
	if err != nil {
		m.lastErr = err.Error()
	}
}

func probeVersion(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-version")
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("wattun -version failed: %w", err)
	}
	fields := strings.Fields(string(out))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "wattun") {
		return "", errors.New("unexpected wattun version output")
	}
	version := "v" + strings.TrimPrefix(fields[1], "v")
	if !tagPattern.MatchString(version) {
		return "", errors.New("invalid wattun version")
	}
	return version, nil
}

func fileDigest(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxBinarySize {
		return "", errors.New("invalid managed file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Hard-link the old inode before atomically replacing wattun. The prior
// rollback slot remains intact until every previously active tunnel starts.
func (m *Manager) activateLocked(ctx context.Context, tag, sum string) (string, error) {
	bin := m.BinPath()
	version, err := probeVersion(ctx, bin+".new")
	if err != nil {
		return "", err
	}
	if tag != "" && version != tag {
		return "", errors.New("wattun version does not match release")
	}
	old := m.readMeta()
	digest, err := fileDigest(bin)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	keepOld := false
	if digest != "" {
		if old.Digest != "" && digest != old.Digest {
			return "", errors.New("installed wattun digest changed")
		}
		_ = os.Remove(bin + ".old")
		if err := os.Link(bin, bin+".old"); err != nil {
			return "", err
		}
		defer func() {
			// A failed restore must leave the last working inode recoverable.
			if !keepOld {
				_ = os.Remove(bin + ".old")
			}
		}()
	}
	next := binaryMeta{Version: version, Digest: sum, RollbackVersion: old.Version, RollbackDigest: digest}
	meta, err := json.Marshal(next)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	active, err := m.stopAllLocked()
	if err != nil {
		return "", errors.Join(err, m.resumeLocked(active))
	}
	if err := os.Rename(bin+".new", bin); err != nil {
		return "", errors.Join(err, m.resumeLocked(active))
	}
	m.pendingDigest = sum
	err = m.resumeLocked(active)
	m.pendingDigest = ""
	if err == nil {
		err = writeFileAtomic(m.metaPath(), meta, 0600)
	}
	if err == nil && digest != "" {
		if err = os.Rename(bin+".old", bin+".prev"); err != nil {
			prior, _ := json.Marshal(old)
			err = errors.Join(err, writeFileAtomic(m.metaPath(), prior, 0600))
		}
	}
	if err == nil {
		return version, nil
	}
	_, stopErr := m.stopAllLocked()
	var restoreErr error
	if digest != "" {
		restoreErr = os.Rename(bin+".old", bin)
	} else {
		restoreErr = os.Remove(bin)
	}
	if restoreErr != nil {
		keepOld = true
		return "", errors.Join(err, stopErr, fmt.Errorf("restore wattun: %w", restoreErr))
	}
	return "", errors.Join(fmt.Errorf("activation failed, restored previous binary: %w", err), stopErr, m.resumeLocked(active))
}

func (m *Manager) resumeLocked(active []*managedTunnel) error {
	if len(active) == 0 {
		return nil
	}
	var errs []error
	for _, t := range active {
		m.mu.Lock()
		stopped := t.cmd == nil
		m.mu.Unlock()
		if stopped {
			if err := m.startLocked(t); err != nil {
				errs = append(errs, err)
			}
		}
	}
	// The engine has no dry-run mode. Catch synchronous config failures
	// across all children before committing the new rollback slot.
	time.Sleep(250 * time.Millisecond)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range active {
		if t.cmd == nil {
			errs = append(errs, fmt.Errorf("tunnel %s exited during startup", t.name))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) RollbackBinary() (version string, err error) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	defer func() { m.recordError(err) }()
	if err = m.ensureDirs(); err != nil {
		return "", err
	}
	meta := m.readMeta()
	bin := m.BinPath()
	sum, err := fileDigest(bin + ".prev")
	if err != nil {
		return "", err
	}
	if sum != meta.RollbackDigest || meta.RollbackVersion == "" {
		return "", errors.New("unverified WatTunnel rollback binary")
	}
	if err = os.Link(bin+".prev", bin+".new"); err != nil {
		return "", err
	}
	defer os.Remove(bin + ".new")
	return m.activateLocked(context.Background(), meta.RollbackVersion, sum)
}

func (m *Manager) UninstallBinary() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if err := m.ensureDirs(); err != nil {
		return err
	}
	if _, err := m.stopAllLocked(); err != nil {
		return err
	}
	var errs []error
	for _, name := range []string{"wattun", "wattun.prev", "wattun.new", "wattun.old", "meta.json"} {
		path := filepath.Join(m.dir, "bin", name)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	err := errors.Join(errs...)
	m.recordError(err)
	return err
}
