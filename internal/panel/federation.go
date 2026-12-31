package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

type FederationShardHealth struct {
	store.FederationShard
	CircuitOpen bool `json:"circuit_open"`
	Stale       bool `json:"stale"`
}

// SelectBestShard prefers the requested region, falling back only when it has
// no eligible shard. An explicit assignment never falls back to another shard.
func SelectBestShard(shards []FederationShardHealth, region string, explicitShardID int64) (FederationShardHealth, error) {
	var best FederationShardHealth
	var bestScore float64
	preferred := false
	for _, s := range shards {
		if explicitShardID != 0 && s.ID != explicitShardID || !s.Enabled || s.Stale || s.CircuitOpen || s.LastStatus != "ok" || s.LastClients < 0 || s.LastClients >= s.MaxClients || s.Weight <= 0 {
			continue
		}
		local := region != "" && strings.EqualFold(s.Region, region)
		score := float64(s.MaxClients-s.LastClients) / float64(s.MaxClients) * float64(s.Weight)
		if local && !preferred || local == preferred && score > bestScore {
			best, bestScore, preferred = s, score, local
		}
	}
	if bestScore == 0 {
		return best, errors.New("no healthy shard with available capacity")
	}
	return best, nil
}

type federationHub struct {
	*webServer
	client                  *http.Client
	allowLoopback           bool
	healthTimeout, cooldown time.Duration
	mu                      sync.Mutex
	circuits                map[int64]shardCircuit
	subscriptions           map[string]*subscriptionLock
	renewals                map[string]federationRenewalReceipt
}

type subscriptionLock struct {
	sync.Mutex
	users int
}

// Release idle locks. Unrelated customers never queue behind a slow peer.
func (h *federationHub) lockSubscription(external string) func() {
	h.mu.Lock()
	lock := h.subscriptions[external]
	if lock == nil {
		lock = &subscriptionLock{}
		h.subscriptions[external] = lock
	}
	lock.users++
	h.mu.Unlock()
	lock.Lock()
	return func() {
		lock.Unlock()
		h.mu.Lock()
		defer h.mu.Unlock()
		lock.users--
		if lock.users == 0 {
			delete(h.subscriptions, external)
		}
	}
}

type shardCircuit struct {
	failures int
	failedAt time.Time
	trial    bool
}

func newFederationHub(w *webServer, allowLoopback bool) *federationHub {
	return &federationHub{webServer: w, allowLoopback: allowLoopback, healthTimeout: 5 * time.Second, cooldown: 30 * time.Second,
		circuits: make(map[int64]shardCircuit), subscriptions: make(map[string]*subscriptionLock),
		renewals: make(map[string]federationRenewalReceipt),
		client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{DialContext: probe.PublicDialContext(allowLoopback), IdleConnTimeout: 30 * time.Second, MaxIdleConns: 32, MaxResponseHeaderBytes: 64 << 10}}}
}

func federationURL(raw string, allowLoopback bool) (string, error) {
	u, err := probe.ValidateWebhookURL(raw, allowLoopback)
	invalid := errors.New("use a public HTTPS panel URL without credentials, query or fragment")
	if err != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") || strings.HasSuffix(u.Host, ":") {
		return "", invalid
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", invalid
		}
	}
	if u.Scheme != "https" {
		ip, err := netip.ParseAddr(u.Hostname())
		if !allowLoopback || err != nil || !ip.IsLoopback() {
			return "", invalid
		}
	}
	return strings.TrimRight(u.String(), "/"), nil
}

var (
	errShardUnavailable = errors.New("shard unavailable")
	errShardTransport   = errors.New("shard transport failure")
)

// Keep only the status. Peer bodies and transport details may contain secrets.
type shardHTTPError int

func (e shardHTTPError) Error() string { return http.StatusText(int(e)) }

func (e shardHTTPError) definitive() bool {
	switch e {
	case 400, 401, 403, 404, 409, 422:
		return true
	}
	return false
}

func shardOutage(err error) bool {
	status, _ := errors.AsType[shardHTTPError](err)
	return errors.Is(err, errShardTransport) || errors.Is(err, context.DeadlineExceeded) ||
		status == http.StatusRequestTimeout || (status >= 500 && status < 600)
}

// Only one trial is admitted after the cooldown. Caller cancellation (including
// the placement deadline) and rejected customer inputs are not peer outages.
func (h *federationHub) guarded(ctx context.Context, id int64, fn func() error) (bool, error) {
	h.mu.Lock()
	c := h.circuits[id]
	if c.failures >= 3 {
		if c.trial || time.Since(c.failedAt) < h.cooldown {
			h.mu.Unlock()
			return true, errShardUnavailable
		}
		c.trial = true
		h.circuits[id] = c
	}
	h.mu.Unlock()
	err := fn()
	h.mu.Lock()
	defer h.mu.Unlock()
	c = h.circuits[id]
	c.trial = false
	switch {
	case !shardOutage(err):
		delete(h.circuits, id)
		return false, err
	case ctx.Err() == nil:
		c.failures++
		c.failedAt = time.Now()
	}
	h.circuits[id] = c
	return c.failures >= 3, err
}

// Never forward peer error bodies, headers, transport errors or arbitrary JSON.
// Only explicitly typed response fields are decoded, then checked for echoes.
func (h *federationHub) request(ctx context.Context, s store.FederationShard, method, path, key string, body, out any) error {
	base, err := federationURL(s.BaseURL, h.allowLoopback)
	if err != nil || s.APIToken == "" {
		return errShardUnavailable
	}
	var payload []byte
	if body != nil {
		payload, err = json.Marshal(body)
		if err != nil {
			return errShardUnavailable
		}
	}
	r, err := http.NewRequestWithContext(ctx, method, base+"/api/v1"+path, bytes.NewReader(payload))
	if err != nil {
		return errShardUnavailable
	}
	r.Header.Set("Authorization", "Bearer "+s.APIToken)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	resp, err := h.client.Do(r)
	if err != nil {
		return errShardTransport
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return shardHTTPError(resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	const maxBody = 256 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return errShardTransport
	}
	if len(data) > maxBody || json.Unmarshal(data, out) != nil {
		return errShardUnavailable
	}
	normalized, err := json.Marshal(out)
	token, _ := json.Marshal(s.APIToken)
	if err != nil || bytes.Contains(normalized, token[1:len(token)-1]) {
		return errShardUnavailable
	}
	return nil
}

func (h *federationHub) probeShard(ctx context.Context, s store.FederationShard) FederationShardHealth {
	start := time.Now()
	result := FederationShardHealth{FederationShard: s}
	result.LastCheckedAt = &start
	result.APIToken = ""
	open, err := h.guarded(ctx, s.ID, func() error {
		ctx, cancel := context.WithTimeout(ctx, h.healthTimeout)
		defer cancel()
		var status struct {
			Version string `json:"version"`
			Clients *int   `json:"clients"`
			Active  *int   `json:"active_clients"`
		}
		if err := h.request(ctx, s, "GET", "/status", "", nil, &status); err != nil {
			return err
		}
		if status.Version == "" || len(status.Version) > 128 {
			return errShardUnavailable
		}
		// Current DNS-UI /status reports version but not counts. Read just one
		// entry per page to obtain the totals, including effective active status.
		for _, q := range []struct {
			count  **int
			filter string
		}{{&status.Clients, ""}, {&status.Active, "&status=active"}} {
			if *q.count != nil {
				continue
			}
			var page struct {
				Total *int `json:"total"`
			}
			if err := h.request(ctx, s, "GET", "/clients?page=1&limit=1"+q.filter, "", nil, &page); err != nil {
				return err
			}
			if page.Total == nil {
				return errShardUnavailable
			}
			*q.count = page.Total
		}
		if *status.Active < 0 || *status.Active > *status.Clients || *status.Clients > 1<<31-1 {
			return errShardUnavailable
		}
		result.LastClients, result.LastActiveClients, result.LastVersion = *status.Clients, *status.Active, status.Version
		return nil
	})
	result.LastLatencyMS = float64(time.Since(start).Microseconds()) / 1000
	result.LastStatus, result.LastError = "ok", ""
	if err != nil {
		result.Stale, result.CircuitOpen = true, open
		result.LastStatus, result.LastError = "down", errShardUnavailable.Error()
	}
	return result
}

func (h *federationHub) refreshShard(ctx context.Context, s store.FederationShard) (FederationShardHealth, error) {
	peer, err := h.p.DB.GetFederationShard(ctx, s.ID, h.p.relaySecret())
	if err != nil {
		return FederationShardHealth{FederationShard: s, Stale: true}, err
	}
	result := h.probeShard(ctx, *peer)
	err = h.p.DB.UpdateFederationShardHealth(ctx, &result.FederationShard)
	return result, err
}

// Fleet refreshes are bounded both by worker count and by a single overall
// deadline. Placement gives other peers a short grace period after the first
// eligible response, so a hanging shard does not hold up an order.
func (h *federationHub) fleet(ctx context.Context, placement bool, explicit int64) ([]FederationShardHealth, error) {
	shards, err := h.p.DB.ListFederationShards(ctx)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, h.healthTimeout+time.Second)
	defer cancel()
	out := make([]FederationShardHealth, len(shards))
	jobs := make(chan int, len(shards))
	for i, s := range shards {
		out[i].FederationShard = s
		if s.Enabled && (explicit == 0 || s.ID == explicit) {
			jobs <- i
		}
	}
	close(jobs)
	var wg sync.WaitGroup
	var first sync.Once
	var timer *time.Timer
	for range min(8, len(jobs)) {
		wg.Go(func() {
			for i := range jobs {
				result, err := h.refreshShard(ctx, shards[i])
				if err != nil {
					result.Stale = true
					result.LastStatus, result.LastError = "down", errShardUnavailable.Error()
				}
				out[i] = result
				if placement {
					if _, err := SelectBestShard(out[i:i+1], "", explicit); err == nil {
						first.Do(func() { timer = time.AfterFunc(350*time.Millisecond, cancel) })
					}
				}
			}
		})
	}
	wg.Wait()
	if timer != nil {
		timer.Stop()
	}
	return out, nil
}

func (h *federationHub) peerError(rw http.ResponseWriter, err error) {
	if status, ok := errors.AsType[shardHTTPError](err); ok && status.definitive() {
		writeErr(rw, int(status), "shard rejected request")
		return
	}
	writeErr(rw, 502, errShardUnavailable.Error())
}

func (h *federationHub) auditFederation(r *http.Request, event string, shardID, clientID int64) {
	h.audit(r, "change", "federation."+event, fmt.Sprintf("shard_id=%d client_id=%d admin_id=%d", shardID, clientID, adminID(r)), "ok")
}
