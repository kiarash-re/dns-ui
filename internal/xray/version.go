package xray

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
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
	"runtime"
	"strings"
	"time"
)

const releasesAPI = "https://api.github.com/repos/XTLS/Xray-core/releases?per_page=25"

func expectedAssetName() (string, error) {
	switch runtime.GOOS {
	case "linux":
		switch runtime.GOARCH {
		case "amd64":
			return "Xray-linux-64.zip", nil
		case "arm64":
			return "Xray-linux-arm64-v8a.zip", nil
		}
	case "darwin":
		switch runtime.GOARCH {
		case "amd64":
			return "Xray-macos-64.zip", nil
		case "arm64":
			return "Xray-macos-arm64-v8a.zip", nil
		}
	}
	return "", fmt.Errorf("unsupported platform %s/%s", runtime.GOOS, runtime.GOARCH)
}

// httpClientForMirror returns an http.Client and URL transformer supporting either:
//   - a proxy URL (http://..., https://..., socks5://..., socks5h://...) applied to all requests, or
//   - a URL prefix mirror (e.g. https://ghfast.top/) prepended ONLY to github.com / raw.githubusercontent.com URLs
//     (never to api.github.com or non-GitHub URLs).
func httpClientForMirror(mirrorURL string, timeout time.Duration) (*http.Client, func(string) string) {
	m := strings.TrimSpace(mirrorURL)
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
	}
	rewrite := func(u string) string { return u }
	if m != "" {
		lower := strings.ToLower(m)
		if strings.HasPrefix(lower, "socks5://") || strings.HasPrefix(lower, "socks5h://") {
			if pu, err := url.Parse(m); err == nil && pu.Host != "" {
				tr.Proxy = http.ProxyURL(pu)
			}
		} else if pu, err := url.Parse(m); err == nil && (pu.Scheme == "http" || pu.Scheme == "https") && pu.Port() != "" && (pu.Path == "" || pu.Path == "/") && !strings.HasSuffix(m, "/") {
			// Looks like an HTTP/HTTPS proxy such as http://127.0.0.1:10809
			tr.Proxy = http.ProxyURL(pu)
		} else {
			// URL prefix mirror such as https://ghfast.top/
			prefix := strings.TrimRight(m, "/") + "/"
			rewrite = func(u string) string {
				lu := strings.ToLower(u)
				if strings.HasPrefix(lu, "https://github.com/") || strings.HasPrefix(lu, "https://raw.githubusercontent.com/") {
					return prefix + u
				}
				return u
			}
		}
	}
	return &http.Client{Transport: tr, Timeout: timeout}, rewrite
}

// ListReleases fetches available Xray-core versions from GitHub Releases.
func ListReleases(ctx context.Context, mirrorURL string) ([]Release, error) {
	wantAsset, err := expectedAssetName()
	if err != nil {
		return nil, err
	}
	client, rewrite := httpClientForMirror(mirrorURL, 25*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rewrite(releasesAPI), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "dns-ui")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch releases: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub API returned HTTP %d", resp.StatusCode)
	}
	var raw []struct {
		TagName     string `json:"tag_name"`
		Name        string `json:"name"`
		PublishedAt string `json:"published_at"`
		Prerelease  bool   `json:"prerelease"`
		Assets      []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
			Size               int64  `json:"size"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&raw); err != nil {
		return nil, err
	}
	out := make([]Release, 0, len(raw))
	for _, r := range raw {
		for _, a := range r.Assets {
			if a.Name == wantAsset {
				out = append(out, Release{
					Tag:         r.TagName,
					Name:        r.Name,
					PublishedAt: r.PublishedAt,
					Prerelease:  r.Prerelease,
					AssetName:   a.Name,
					AssetURL:    a.BrowserDownloadURL,
					Size:        a.Size,
				})
				break
			}
		}
	}
	return out, nil
}

// InstalledVersion runs `xray version` on the managed binary and caches the result.
func (m *Manager) InstalledVersion() (string, bool) {
	m.mu.Lock()
	if m.installedChecked && m.installedOK {
		ver := m.installedVer
		m.mu.Unlock()
		return ver, true
	}
	m.mu.Unlock()

	bin := m.BinPath()
	if _, err := os.Stat(bin); err != nil {
		return "", false
	}
	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		return "", false
	}
	ver := parseXrayVersionOutput(string(out))
	m.mu.Lock()
	m.installedVer = ver
	m.installedOK = true
	m.installedChecked = true
	m.mu.Unlock()
	return ver, true
}

func parseXrayVersionOutput(s string) string {
	line := strings.SplitN(strings.TrimSpace(s), "\n", 2)[0]
	fields := strings.Fields(line)
	if len(fields) >= 2 && strings.EqualFold(fields[0], "Xray") {
		v := fields[1]
		if !strings.HasPrefix(v, "v") {
			v = "v" + v
		}
		return v
	}
	return strings.TrimSpace(line)
}

// InstallVersion downloads and installs a specific Xray-core release tag (or "latest").
func (m *Manager) InstallVersion(ctx context.Context, tag, mirrorURL string) (string, error) {
	wantAsset, err := expectedAssetName()
	if err != nil {
		return "", err
	}
	tag = strings.TrimSpace(tag)
	var dlURL string
	if tag == "" || tag == "latest" {
		rels, err := ListReleases(ctx, mirrorURL)
		if err != nil {
			return "", err
		}
		if len(rels) == 0 {
			return "", errors.New("no matching Xray-core release found for this architecture")
		}
		// Pick first non-prerelease if available.
		chosen := rels[0]
		for _, r := range rels {
			if !r.Prerelease {
				chosen = r
				break
			}
		}
		dlURL = chosen.AssetURL
	} else {
		if !strings.HasPrefix(tag, "v") {
			tag = "v" + tag
		}
		dlURL = fmt.Sprintf("https://github.com/XTLS/Xray-core/releases/download/%s/%s", tag, wantAsset)
	}

	client, rewrite := httpClientForMirror(mirrorURL, 5*time.Minute)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rewrite(dlURL), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "dns-ui")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download Xray: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("download returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 128<<20))
	if err != nil {
		return "", fmt.Errorf("read archive: %w", err)
	}
	return m.installBytes(data, wantAsset)
}

// InstallFromURL downloads an Xray-core binary or .zip archive from rawURL, optionally verifies
// its SHA-256 hex digest, and installs it.
func (m *Manager) InstallFromURL(ctx context.Context, rawURL, expectedSHA256 string) (string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "", errors.New("install URL is empty")
	}
	expectedSHA256 = strings.TrimSpace(expectedSHA256)
	var want []byte
	if expectedSHA256 != "" {
		var err error
		want, err = hex.DecodeString(expectedSHA256)
		if err != nil || len(want) != sha256.Size {
			return "", errors.New("invalid expected SHA-256")
		}
	}
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		// When a SHA-256 digest is supplied (e.g. panel-hosted binary), the digest proves integrity
		// even if the panel uses a self-signed TLS certificate.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: len(want) > 0},
	}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Minute}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "dns-ui")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download Xray: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("download returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 128<<20))
	if err != nil {
		return "", fmt.Errorf("read binary: %w", err)
	}
	if len(data) < 1024 {
		return "", errors.New("downloaded file is too small to be Xray-core")
	}
	if len(want) > 0 {
		sum := sha256.Sum256(data)
		if !hmac.Equal(sum[:], want) {
			return "", errors.New("downloaded Xray binary SHA-256 mismatch")
		}
	}
	filename := "xray"
	if u, err := url.Parse(rawURL); err == nil && u.Path != "" {
		filename = filepath.Base(u.Path)
	}
	return m.installBytes(data, filename)
}

// InstallUploaded installs Xray-core from a user-uploaded .zip archive or raw xray binary.
func (m *Manager) InstallUploaded(r io.Reader, filename string) (string, error) {
	data, err := io.ReadAll(io.LimitReader(r, 128<<20))
	if err != nil {
		return "", err
	}
	if len(data) < 1024 {
		return "", errors.New("uploaded file is too small to be Xray-core")
	}
	return m.installBytes(data, filename)
}

func (m *Manager) installBytes(data []byte, filename string) (string, error) {
	if err := os.MkdirAll(m.Dir(), 0o700); err != nil {
		return "", err
	}
	var binBytes []byte
	// Check ZIP magic bytes (PK\x03\x04) or .zip extension.
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) || strings.HasSuffix(strings.ToLower(filename), ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return "", fmt.Errorf("invalid zip archive: %w", err)
		}
		for _, f := range zr.File {
			base := filepath.Base(f.Name)
			if base == "xray" {
				rc, err := f.Open()
				if err != nil {
					return "", err
				}
				binBytes, err = io.ReadAll(io.LimitReader(rc, 128<<20))
				rc.Close()
				if err != nil {
					return "", err
				}
				break
			}
		}
		if len(binBytes) == 0 {
			return "", errors.New("zip archive does not contain an \"xray\" binary")
		}
	} else {
		binBytes = data
	}

	tmp := filepath.Join(m.Dir(), "xray.new")
	if err := os.WriteFile(tmp, binBytes, 0o755); err != nil {
		return "", err
	}
	// Verify the binary executes cleanly before replacing the active binary.
	out, err := exec.Command(tmp, "version").CombinedOutput()
	if err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("xray binary verification failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	ver := parseXrayVersionOutput(string(out))

	wasRunning := m.Status().Running
	if wasRunning {
		m.Stop()
	}
	var prevBin string
	if _, err := os.Stat(m.BinPath()); err == nil {
		prevBin = filepath.Join(m.Dir(), "xray.prev")
		_ = os.Remove(prevBin)
		if err := os.Rename(m.BinPath(), prevBin); err != nil {
			prevBin = ""
		}
	}
	if err := os.Rename(tmp, m.BinPath()); err != nil {
		os.Remove(tmp)
		if prevBin != "" {
			_ = os.Rename(prevBin, m.BinPath())
		}
		if wasRunning {
			_ = m.Start()
		}
		return "", err
	}
	m.mu.Lock()
	m.installedVer = ver
	m.installedOK = true
	m.installedChecked = true
	enabled := m.cfg.Enabled
	m.mu.Unlock()
	if wasRunning || enabled {
		if err := m.Start(); err != nil {
			if wasRunning && prevBin != "" {
				// Restore the previous working binary and bring Xray back up.
				if rErr := os.Rename(prevBin, m.BinPath()); rErr == nil {
					m.mu.Lock()
					m.installedChecked = false
					m.installedOK = false
					m.installedVer = ""
					m.mu.Unlock()
					_, _ = m.InstalledVersion()
					if rbErr := m.Start(); rbErr != nil {
						return "", fmt.Errorf("new xray %s failed to start (%w); rollback failed: %v", ver, err, rbErr)
					}
					return "", fmt.Errorf("new xray %s failed to start (restored previous binary): %w", ver, err)
				}
			}
			if prevBin != "" {
				_ = os.Remove(prevBin)
			}
			return ver, fmt.Errorf("installed xray %s, but failed to start: %w", ver, err)
		}
	}
	if prevBin != "" {
		_ = os.Remove(prevBin)
	}
	return ver, nil
}
