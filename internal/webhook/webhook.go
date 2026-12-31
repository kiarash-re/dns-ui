// Package webhook dispatches HMAC-SHA256 signed outbound webhook events with bounded queues,
// exponential backoff retries, and SSRF protection.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

const (
	EventQuotaWarning          = "quota_warning"
	EventQuotaReached          = "quota_reached"
	EventExpired               = "expired"
	EventActivatedFromHold     = "activated_from_hold"
	EventPlanRenewed           = "plan_renewed"
	EventNodeDown              = "node_down"
	EventNodeBackOnline        = "node_back_online"
	EventXrayFailover          = "xray_failover"
	EventTest                  = "test"
	EventCommercialProvisioned = "commercial.client_provisioned"
	EventCommercialRenewed     = "commercial.client_renewed"
	EventCommercialIPUpdated   = "commercial.client_ip_updated"
)

// AllEvents lists all subscribable webhook event names.
var AllEvents = []string{
	EventQuotaWarning,
	EventQuotaReached,
	EventExpired,
	EventActivatedFromHold,
	EventPlanRenewed,
	EventNodeDown,
	EventNodeBackOnline,
	EventXrayFailover,
	EventCommercialProvisioned,
	EventCommercialRenewed,
	EventCommercialIPUpdated,
}

// ValidEvent reports whether ev is a known webhook event (or "*").
func ValidEvent(ev string) bool {
	if ev == "*" {
		return true
	}
	for _, e := range AllEvents {
		if e == ev {
			return true
		}
	}
	return false
}

// Sign computes the X-DNS-UI-Signature header value: sha256=<hex(HMAC-SHA256(secret, timestamp+"."+body))>.
func Sign(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte{'.'})
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// Verify checks an X-DNS-UI-Signature header in constant time.
func Verify(secret, timestamp string, body []byte, signature string) bool {
	if secret == "" || signature == "" {
		return false
	}
	expected := Sign(secret, timestamp, body)
	return hmac.Equal([]byte(expected), []byte(signature))
}

// VerifyTimestamped authenticates the body and requires a Unix timestamp within
// maxSkew of now. Receivers can deduplicate delivery IDs within that window.
func VerifyTimestamped(body []byte, secret, sigHeader, tsHeader string, now time.Time, maxSkew time.Duration) bool {
	sec, err := strconv.ParseInt(tsHeader, 10, 64)
	if err != nil || strings.TrimSpace(secret) == "" || now.Sub(time.Unix(sec, 0)).Abs() > maxSkew {
		return false
	}
	return Verify(secret, tsHeader, body, sigHeader)
}

type job struct {
	event string
	data  map[string]any
}

// Dispatcher delivers webhook events asynchronously with bounded queues and retries.
type Dispatcher struct {
	db            *store.DB
	log           *slog.Logger
	queue         chan job
	workers       int
	backoffs      []time.Duration
	allowLoopback bool
	client        *http.Client

	mu      sync.Mutex
	started bool
	closed  bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// Option customizes a Dispatcher (primarily for tests).
type Option func(*Dispatcher)

// WithAllowLoopback is for local httptest servers only. Production callers must keep the default.
func WithAllowLoopback(allow bool) Option {
	return func(d *Dispatcher) { d.allowLoopback = allow }
}

// WithBackoffs overrides retry delays (default: 2s, 10s, 30s).
func WithBackoffs(delays []time.Duration) Option {
	return func(d *Dispatcher) { d.backoffs = delays }
}

// New constructs a webhook Dispatcher. Call Start(ctx) to launch workers.
func New(db *store.DB, log *slog.Logger, opts ...Option) *Dispatcher {
	if log == nil {
		log = slog.Default()
	}
	d := &Dispatcher{
		db:       db,
		log:      log,
		queue:    make(chan job, 4096),
		workers:  4,
		backoffs: []time.Duration{2 * time.Second, 10 * time.Second, 30 * time.Second},
	}
	for _, o := range opts {
		o(d)
	}
	d.client = newHTTPClient(d.allowLoopback)
	return d
}

func newHTTPClient(allowLoopback bool) *http.Client {
	tr := &http.Transport{
		DialContext:            probe.PublicDialContext(allowLoopback),
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  8 * time.Second,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 32 << 10,
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: tr,
		// A 307/308 can forward the entire event body to another origin.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Start launches the background worker pool.
func (d *Dispatcher) Start(ctx context.Context) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.started || d.closed {
		return
	}
	wctx, cancel := context.WithCancel(ctx)
	d.cancel = cancel
	d.started = true
	for i := 0; i < d.workers; i++ {
		d.wg.Add(1)
		go d.worker(wctx)
	}
}

// Close stops accepting new events and waits briefly for workers to drain.
func (d *Dispatcher) Close() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	cancel := d.cancel
	close(d.queue)
	d.mu.Unlock()

	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		if cancel != nil {
			cancel()
		}
		<-done
	}
}

// Emit enqueues an event for asynchronous delivery to all matching enabled webhooks.
func (d *Dispatcher) Emit(event string, data map[string]any) {
	if d == nil || d.db == nil || event == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	cp := make(map[string]any, len(data))
	for k, v := range data {
		cp[k] = v
	}
	// the send is non-blocking, so holding the lock keeps it from racing with Close
	select {
	case d.queue <- job{event: event, data: cp}:
	default:
		d.log.Warn("webhook queue full, dropping event", "comp", "webhook", "event", event)
	}
}

func (d *Dispatcher) worker(ctx context.Context) {
	defer d.wg.Done()
	for j := range d.queue {
		hooks, err := d.db.EnabledWebhooksForEvent(j.event)
		if err != nil {
			d.log.Warn("webhook lookup failed", "comp", "webhook", "event", j.event, "err", err)
			continue
		}
		for _, h := range hooks {
			d.deliverWithRetry(ctx, h, j.event, j.data)
		}
	}
}

func (d *Dispatcher) deliverWithRetry(ctx context.Context, h *store.Webhook, event string, data map[string]any) {
	if strings.HasPrefix(event, "commercial.") && strings.TrimSpace(h.Secret) == "" {
		return
	}
	body, deliveryID, err := buildPayload(event, data)
	if err != nil {
		return
	}
	maxAttempts := len(d.backoffs) + 1
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			delay := d.backoffs[attempt-1]
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		status, err := d.sendOnce(ctx, h, event, deliveryID, body)
		if err == nil && status >= 200 && status < 300 {
			return
		}
		if attempt == maxAttempts-1 {
			d.log.Warn("webhook delivery failed", "comp", "webhook", "id", h.ID, "event", event, "status", status, "err", err)
		}
	}
}

// SendTest synchronously sends a signed test event to a single webhook without retries.
func (d *Dispatcher) SendTest(ctx context.Context, h *store.Webhook) (int, error) {
	body, deliveryID, err := buildPayload(EventTest, map[string]any{
		"webhook_id":   h.ID,
		"webhook_name": h.Name,
		"message":      "DNS-UI webhook test event",
	})
	if err != nil {
		return 0, err
	}
	return d.sendOnce(ctx, h, EventTest, deliveryID, body)
}

func buildPayload(event string, data map[string]any) ([]byte, string, error) {
	var rb [16]byte
	_, _ = rand.Read(rb[:])
	deliveryID := hex.EncodeToString(rb[:])
	payload := map[string]any{
		"id":        deliveryID,
		"event":     event,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"data":      data,
	}
	body, err := json.Marshal(payload)
	return body, deliveryID, err
}

func (d *Dispatcher) sendOnce(ctx context.Context, h *store.Webhook, event, deliveryID string, body []byte) (int, error) {
	if _, err := probe.ValidateWebhookURL(h.URL, d.allowLoopback); err != nil {
		return 0, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		return 0, errors.New("invalid webhook request")
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "dns-ui-webhook/1.0")
	req.Header.Set("X-DNS-UI-Event", event)
	req.Header.Set("X-DNS-UI-Delivery", deliveryID)
	req.Header.Set("X-DNS-UI-Timestamp", ts)
	req.Header.Set("X-DNSUI-Timestamp", ts)
	if h.Secret != "" {
		sig := Sign(h.Secret, ts, body)
		req.Header.Set("X-DNS-UI-Signature", sig)
		req.Header.Set("X-DNSUI-Signature", sig)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		// url.Error includes the URL, which often embeds bot credentials.
		if reqCtx.Err() != nil {
			return 0, reqCtx.Err()
		}
		return 0, errors.New("webhook transport failed")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 32<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}
