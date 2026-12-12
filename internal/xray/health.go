package xray

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// TestOutbound measures HTTP round-trip latency through a specific Xray outbound tag.
func (m *Manager) TestOutbound(ctx context.Context, tag string) TestResult {
	cfg := m.Settings()
	testURL := cfg.FailoverTestURL
	if testURL == "" {
		testURL = "https://www.gstatic.com/generate_204"
	}
	res := TestResult{Tag: tag}
	for _, o := range cfg.Outbounds {
		if o.Tag == tag {
			res.ID = o.ID
			break
		}
	}
	tr := &http.Transport{
		DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
			return m.Dial(c, tag, addr)
		},
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 8 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL, nil)
	if err != nil {
		res.DelayMS = -1
		res.Error = err.Error()
		return res
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		res.DelayMS = -1
		res.Error = err.Error()
		return res
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	if resp.StatusCode >= 400 {
		res.DelayMS = -1
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	}
	res.OK = true
	res.DelayMS = ms
	return res
}

// TestAll probes every enabled outbound in parallel and updates cached delay results.
func (m *Manager) TestAll(ctx context.Context) []TestResult {
	cfg := m.Settings()
	var targets []Outbound
	for _, o := range cfg.Outbounds {
		if o.Enabled {
			targets = append(targets, o)
		}
	}
	results := make([]TestResult, len(targets))
	var wg sync.WaitGroup
	for i, o := range targets {
		wg.Add(1)
		go func(idx int, ob Outbound) {
			defer wg.Done()
			r := m.TestOutbound(ctx, ob.Tag)
			r.ID = ob.ID
			results[idx] = r
		}(i, o)
	}
	wg.Wait()

	if len(results) == 0 {
		return results
	}
	byID := map[string]TestResult{}
	for _, r := range results {
		byID[r.ID] = r
	}
	now := time.Now().Unix()
	m.mu.Lock()
	for i := range m.cfg.Outbounds {
		if r, ok := byID[m.cfg.Outbounds[i].ID]; ok {
			m.cfg.Outbounds[i].DelayMS = r.DelayMS
			m.cfg.Outbounds[i].LastCheck = now
			m.cfg.Outbounds[i].LastError = r.Error
		}
	}
	updated := m.cfg
	updated.Outbounds = append([]Outbound(nil), m.cfg.Outbounds...)
	updated.Subscriptions = append([]Subscription(nil), m.cfg.Subscriptions...)
	m.mu.Unlock()
	if m.onSave != nil {
		m.onSave(updated)
	}
	return results
}

// RunFailoverLoop periodically checks the active outbound when Failover is enabled,
// switching automatically to the highest-priority healthy backup outbound on failure.
func (m *Manager) RunFailoverLoop(ctx context.Context) {
	fails := 0
	for {
		cfg := m.Settings()
		interval := time.Duration(cfg.FailoverIntervalSec) * time.Second
		if interval < 15*time.Second {
			interval = 60 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
		cfg = m.Settings()
		if !cfg.Enabled || !cfg.Failover || !m.Status().Running {
			fails = 0
			continue
		}
		active := m.Status().ActiveTag
		if active == "" {
			continue
		}
		tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		res := m.TestOutbound(tctx, active)
		cancel()
		now := time.Now().Unix()
		m.mu.Lock()
		for i := range m.cfg.Outbounds {
			if m.cfg.Outbounds[i].Tag == active {
				m.cfg.Outbounds[i].DelayMS = res.DelayMS
				m.cfg.Outbounds[i].LastCheck = now
				m.cfg.Outbounds[i].LastError = res.Error
			}
		}
		m.mu.Unlock()
		if res.OK {
			fails = 0
			continue
		}
		fails++
		m.appendLog(fmt.Sprintf("[dns-ui] failover check failed for %s (%d/2): %s", active, fails, res.Error))
		if fails < 2 {
			continue
		}
		// Find first healthy backup outbound by priority.
		var backups []Outbound
		for _, o := range cfg.Outbounds {
			if o.Enabled && o.Tag != active {
				backups = append(backups, o)
			}
		}
		sort.SliceStable(backups, func(i, j int) bool { return backups[i].Priority < backups[j].Priority })
		for _, b := range backups {
			bctx, bcancel := context.WithTimeout(ctx, 10*time.Second)
			br := m.TestOutbound(bctx, b.Tag)
			bcancel()
			if br.OK {
				m.appendLog(fmt.Sprintf("[dns-ui] failover switching active outbound %s -> %s (%dms)", active, b.Tag, br.DelayMS))
				if m.log != nil {
					m.log.Warn("xray failover switched outbound", "comp", "xray", "from", active, "to", b.Tag, "delay_ms", br.DelayMS)
				}
				m.mu.Lock()
				var shouldSave bool
				if m.cfg.ActiveTag == "" || m.cfg.ActiveTag == "auto" {
					m.failoverTag = b.Tag
					m.activeTag = b.Tag
				} else {
					m.cfg.ActiveTag = b.Tag
					m.activeTag = b.Tag
					shouldSave = true
				}
				updated := m.cfg
				updated.Outbounds = append([]Outbound(nil), m.cfg.Outbounds...)
				updated.Subscriptions = append([]Subscription(nil), m.cfg.Subscriptions...)
				onFailover := m.onFailover
				m.mu.Unlock()
				if shouldSave && m.onSave != nil {
					m.onSave(updated)
				}
				_ = m.Restart()
				if onFailover != nil {
					go onFailover(active, b.Tag, br.DelayMS)
				}
				fails = 0
				break
			}
		}
	}
}

// FetchSubscription downloads a subscription URL (base64 or plain-text share links)
// and returns parsed outbounds tagged with source "sub:<sub.ID>".
func FetchSubscription(ctx context.Context, sub Subscription, mirrorURL string, existing []Outbound) ([]Outbound, error) {
	if strings.TrimSpace(sub.URL) == "" {
		return nil, errors.New("subscription URL is empty")
	}
	client, rewrite := httpClientForMirror(mirrorURL, 30*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rewrite(sub.URL), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "dns-ui")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("subscription returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(body))
	// Try base64 decode if it does not already contain a known URI scheme.
	if !strings.Contains(text, "://") {
		if dec, err := decodeBase64Flexible(text); err == nil {
			text = string(dec)
		}
	}
	source := "sub:" + sub.ID
	var out []Outbound
	pool := make([]Outbound, 0, len(existing)+32)
	for _, o := range existing {
		if o.Source != source {
			pool = append(pool, o)
		}
	}
	sc := bufio.NewScanner(strings.NewReader(text))
	prio := 100
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ob, err := ParseURI(line)
		if err != nil {
			continue
		}
		ob.Source = source
		ob.Priority = prio
		prio++
		ob.Tag = UniqueTag(ob.Tag, pool, "")
		// Keep JSON tag aligned with unique tag.
		var raw map[string]any
		if json.Unmarshal(ob.RawJSON, &raw) == nil {
			raw["tag"] = ob.Tag
			if b, err := json.Marshal(raw); err == nil {
				ob.RawJSON = b
			}
		}
		pool = append(pool, *ob)
		out = append(out, *ob)
	}
	if len(out) == 0 {
		return nil, errors.New("no valid share links found in subscription")
	}
	return out, nil
}
