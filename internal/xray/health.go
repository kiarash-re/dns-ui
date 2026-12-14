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
	"os"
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
	updated := cloneSettings(m.cfg)
	onSaveDelays := m.onSaveDelays
	onSave := m.onSave
	m.mu.Unlock()
	if onSaveDelays != nil {
		if err := onSaveDelays(results, now); err != nil && m.log != nil {
			m.log.Warn("save xray outbound delays failed", "comp", "xray", "err", err)
		}
	} else if onSave != nil {
		onSave(updated)
	}
	return results
}

func (m *Manager) failoverInterval() time.Duration {
	m.mu.Lock()
	override := m.failoverIntervalOverride
	sec := m.cfg.FailoverIntervalSec
	m.mu.Unlock()
	if override > 0 {
		return override
	}
	interval := time.Duration(sec) * time.Second
	if interval < 15*time.Second {
		interval = 60 * time.Second
	}
	return interval
}

// RunFailoverLoop periodically checks the active outbound when Failover is enabled,
// switching automatically to the highest-priority healthy backup outbound on failure,
// and actively recovers a stopped process when Xray is enabled.
func (m *Manager) RunFailoverLoop(ctx context.Context) {
	fails := 0
	for {
		interval := m.failoverInterval()
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
		m.runFailoverTick(ctx, &fails)
	}
}

func (m *Manager) runFailoverTick(ctx context.Context, fails *int) {
	cfg := m.Settings()
	if !cfg.Enabled {
		*fails = 0
		return
	}
	st := m.Status()
	if !st.Running {
		*fails = 0
		if !m.isStopping() {
			if err := m.recoverFromStopped(ctx); err != nil {
				m.appendLog(fmt.Sprintf("[dns-ui] xray recovery attempt failed: %v", err))
				if m.log != nil {
					m.log.Warn("xray recovery failed", "comp", "xray", "err", err)
				}
			}
		}
		return
	}
	if !cfg.Failover {
		*fails = 0
		return
	}
	active := st.ActiveTag
	if active == "" {
		return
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
		*fails = 0
		return
	}
	*fails++
	m.appendLog(fmt.Sprintf("[dns-ui] failover check failed for %s (%d/2): %s", active, *fails, res.Error))
	if *fails < 2 {
		return
	}

	// Re-read current settings so backup candidates reflect any recent edits.
	cfg = m.Settings()
	if !cfg.Enabled || !cfg.Failover {
		*fails = 0
		return
	}
	var backups []Outbound
	for _, o := range cfg.Outbounds {
		if o.Enabled && o.Tag != active && len(o.RawJSON) > 0 {
			backups = append(backups, o)
		}
	}
	sort.SliceStable(backups, func(i, j int) bool { return backups[i].Priority < backups[j].Priority })
	for _, b := range backups {
		if ctx.Err() != nil {
			return
		}
		bctx, bcancel := context.WithTimeout(ctx, 10*time.Second)
		br := m.TestOutbound(bctx, b.Tag)
		bcancel()
		if !br.OK {
			continue
		}
		switched, err := m.failoverSwitch(ctx, active, b.Tag, br.DelayMS)
		if err != nil {
			m.appendLog(fmt.Sprintf("[dns-ui] failover switch %s -> %s failed: %v", active, b.Tag, err))
			if m.log != nil {
				m.log.Warn("xray failover switch failed", "comp", "xray", "from", active, "to", b.Tag, "err", err)
			}
			// If rollback left Xray stopped (explicit recovery), stop probing backups now;
			// the next tick will execute recoverFromStopped.
			if !m.Status().Running {
				*fails = 0
				return
			}
			continue
		}
		if switched {
			*fails = 0
			return
		}
		// State changed concurrently (e.g. user applied a new config); stop this failover cycle.
		*fails = 0
		return
	}
}

// failoverSwitch validates the target outbound config, switches the running Xray process,
// verifies readiness, persists the active tag (when pinned), and invokes onFailover ONLY
// after readiness is confirmed. On failure, it restores the previous working config or
// enters explicit recovery mode.
func (m *Manager) failoverSwitch(ctx context.Context, fromTag, toTag string, delayMS int) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}

	m.lifecycleMu.Lock()
	m.mu.Lock()
	if !m.cfg.Enabled || !m.cfg.Failover || !m.running || m.stopping {
		m.mu.Unlock()
		m.lifecycleMu.Unlock()
		return false, nil
	}
	if m.activeTag != fromTag {
		m.mu.Unlock()
		m.lifecycleMu.Unlock()
		return false, nil
	}
	var targetExists bool
	for _, o := range m.cfg.Outbounds {
		if o.Enabled && o.Tag == toTag && len(o.RawJSON) > 0 {
			targetExists = true
			break
		}
	}
	if !targetExists {
		m.mu.Unlock()
		m.lifecycleMu.Unlock()
		return false, nil
	}

	candCfg := cloneSettings(m.cfg)
	var candFailoverTag string
	var shouldSave bool
	if candCfg.ActiveTag == "" || candCfg.ActiveTag == "auto" {
		candFailoverTag = toTag
	} else {
		candCfg.ActiveTag = toTag
		candFailoverTag = ""
		shouldSave = true
	}

	prevWorkingValid := m.workingValid
	prevWorkingCfg := cloneSettings(m.workingCfg)
	prevWorkingFailoverTag := m.workingFailoverTag
	prevWorkingActiveTag := m.workingActiveTag
	prevWorkingBytes := append([]byte(nil), m.workingConfigBytes...)
	if !prevWorkingValid {
		prevWorkingCfg = cloneSettings(m.cfg)
		prevWorkingFailoverTag = m.failoverTag
		prevWorkingActiveTag = m.activeTag
		prevWorkingBytes, _ = os.ReadFile(m.ConfigPath())
		prevWorkingValid = true
	}

	onSaveActiveTag := m.onSaveActiveTag
	onSave := m.onSave
	onFailover := m.onFailover
	m.mu.Unlock()

	// 1. Validate candidate config BEFORE touching the running process or mutating state.
	data, activeTag, err := m.buildAndValidateCandidate(candCfg, candFailoverTag)
	if err != nil {
		m.setErr(fmt.Sprintf("failover candidate %s invalid: %v", toTag, err))
		m.lifecycleMu.Unlock()
		return false, err
	}

	// 2. Stop old process, start candidate, and verify SOCKS5 readiness.
	m.stopLocked()
	if err := m.startCandidateLocked(candCfg, candFailoverTag, data, activeTag); err != nil {
		rbErr := m.rollbackToWorkingLocked(prevWorkingCfg, prevWorkingFailoverTag, prevWorkingActiveTag, prevWorkingBytes, fmt.Errorf("failover to %s failed: %w", toTag, err))
		m.lifecycleMu.Unlock()
		return false, rbErr
	}

	updated := cloneSettings(candCfg)
	m.lifecycleMu.Unlock()

	// 3. Process is confirmed running and ready on toTag: persist (if pinned) and notify.
	m.appendLog(fmt.Sprintf("[dns-ui] failover switched active outbound %s -> %s (%dms)", fromTag, toTag, delayMS))
	if m.log != nil {
		m.log.Warn("xray failover switched outbound", "comp", "xray", "from", fromTag, "to", toTag, "delay_ms", delayMS)
	}
	if shouldSave {
		if onSaveActiveTag != nil {
			if err := onSaveActiveTag(fromTag, toTag); err != nil {
				m.appendLog(fmt.Sprintf("[dns-ui] failover active_tag persistence failed: %v", err))
				if m.log != nil {
					m.log.Warn("xray failover active_tag save failed", "comp", "xray", "from", fromTag, "to", toTag, "err", err)
				}
				m.setErr("failover active_tag save failed: " + err.Error())
			}
		} else if onSave != nil {
			onSave(updated)
		}
	}
	if onFailover != nil {
		go onFailover(fromTag, toTag, delayMS)
	}
	return true, nil
}

// recoverFromStopped attempts to restore Xray when enabled but not running (e.g., after a
// failed start/rollback entered explicit recovery mode or after an unexpected exit).
func (m *Manager) recoverFromStopped(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}

	m.lifecycleMu.Lock()
	m.mu.Lock()
	if !m.cfg.Enabled || m.stopping || m.running {
		m.mu.Unlock()
		m.lifecycleMu.Unlock()
		return nil
	}
	cfg := cloneSettings(m.cfg)
	failoverTag := m.failoverTag
	prevActive := m.activeTag
	workingValid := m.workingValid
	workingCfg := cloneSettings(m.workingCfg)
	workingFailoverTag := m.workingFailoverTag
	workingActiveTag := m.workingActiveTag
	workingBytes := append([]byte(nil), m.workingConfigBytes...)
	onSaveActiveTag := m.onSaveActiveTag
	onSave := m.onSave
	onFailover := m.onFailover
	m.mu.Unlock()

	type candidate struct {
		cfg         Settings
		failoverTag string
		preBuilt    []byte
		preActive   string
		shouldSave  bool
		switched    bool
	}
	var attempts []candidate
	triedTags := map[string]bool{}

	if workingValid && workingCfg.Enabled {
		attempts = append(attempts, candidate{
			cfg:         workingCfg,
			failoverTag: workingFailoverTag,
			preBuilt:    workingBytes,
			preActive:   workingActiveTag,
		})
		if workingActiveTag != "" {
			triedTags[workingActiveTag] = true
		}
	}

	if !workingValid || EffectiveConfigHash(cfg) != EffectiveConfigHash(workingCfg) || failoverTag != workingFailoverTag {
		attempts = append(attempts, candidate{
			cfg:         cfg,
			failoverTag: failoverTag,
		})
		if curActive := ResolveActiveTag(cfg); curActive != "" && failoverTag == "" {
			triedTags[curActive] = true
		}
	}

	if cfg.Failover {
		var backups []Outbound
		for _, o := range cfg.Outbounds {
			if o.Enabled && len(o.RawJSON) > 0 && !triedTags[o.Tag] {
				backups = append(backups, o)
			}
		}
		sort.SliceStable(backups, func(i, j int) bool { return backups[i].Priority < backups[j].Priority })
		for _, b := range backups {
			c := cloneSettings(cfg)
			var fTag string
			var save bool
			if c.ActiveTag == "" || c.ActiveTag == "auto" {
				fTag = b.Tag
			} else {
				c.ActiveTag = b.Tag
				save = true
			}
			attempts = append(attempts, candidate{
				cfg:         c,
				failoverTag: fTag,
				shouldSave:  save,
				switched:    true,
			})
		}
	}

	var lastErr error
	for _, a := range attempts {
		if ctx.Err() != nil {
			m.lifecycleMu.Unlock()
			return ctx.Err()
		}
		var data []byte
		var activeTag string
		var err error
		if len(a.preBuilt) > 0 {
			if err = m.validateConfigBytes(a.preBuilt); err == nil {
				data = a.preBuilt
				activeTag = a.preActive
			}
		} else {
			data, activeTag, err = m.buildAndValidateCandidate(a.cfg, a.failoverTag)
		}
		if err != nil {
			lastErr = err
			continue
		}
		if err = m.startCandidateLocked(a.cfg, a.failoverTag, data, activeTag); err != nil {
			lastErr = err
			continue
		}
		updated := cloneSettings(a.cfg)
		m.lifecycleMu.Unlock()

		m.appendLog(fmt.Sprintf("[dns-ui] xray recovered (active: %s)", activeTag))
		if m.log != nil {
			m.log.Info("xray recovered", "comp", "xray", "active_tag", activeTag)
		}
		if a.switched {
			if a.shouldSave {
				if onSaveActiveTag != nil {
					if err := onSaveActiveTag(prevActive, activeTag); err != nil {
						m.appendLog(fmt.Sprintf("[dns-ui] recovery active_tag persistence failed: %v", err))
						if m.log != nil {
							m.log.Warn("xray recovery active_tag save failed", "comp", "xray", "from", prevActive, "to", activeTag, "err", err)
						}
						m.setErr("recovery active_tag save failed: " + err.Error())
					}
				} else if onSave != nil {
					onSave(updated)
				}
			}
			if onFailover != nil && prevActive != "" && prevActive != activeTag {
				go onFailover(prevActive, activeTag, 0)
			}
		}
		return nil
	}

	if lastErr == nil {
		lastErr = errors.New("no valid xray outbound available for recovery")
	}
	m.mu.Lock()
	m.running = false
	m.stopping = false
	m.recovering = true
	m.lastErr = "xray recovery failed: " + lastErr.Error()
	m.mu.Unlock()
	m.lifecycleMu.Unlock()
	return lastErr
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
