package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
)

const (
	// ActiveL7MaxAge is the maximum age of a remote active-L7 snapshot relative
	// to the client clock when validated. Samples older than this are rejected
	// as stale rather than treated as empty.
	ActiveL7MaxAge = 30 * time.Second

	// ActiveL7MaxFutureSkew is the maximum amount a remote active-L7 snapshot
	// timestamp may lead the client clock before it is rejected as future-skewed.
	ActiveL7MaxFutureSkew = 5 * time.Second
)

var (
	// ErrActiveL7Legacy indicates a remote node returned an un-timestamped or
	// legacy active-L7 payload without explicit availability metadata.
	ErrActiveL7Legacy = errors.New("active L7 snapshot missing availability or timestamp metadata")

	// ErrActiveL7Unavailable indicates the remote node reported that active-L7
	// tracking is unavailable.
	ErrActiveL7Unavailable = errors.New("active L7 snapshot unavailable")

	// ErrActiveL7Incomplete indicates the remote active-L7 snapshot is marked
	// incomplete/truncated or omitted required snapshot data.
	ErrActiveL7Incomplete = errors.New("active L7 snapshot incomplete")

	// ErrActiveL7Stale indicates the remote active-L7 snapshot timestamp is older
	// than ActiveL7MaxAge.
	ErrActiveL7Stale = errors.New("active L7 snapshot is stale")

	// ErrActiveL7FutureSkew indicates the remote active-L7 snapshot timestamp is
	// ahead of the local clock by more than ActiveL7MaxFutureSkew.
	ErrActiveL7FutureSkew = errors.New("active L7 snapshot timestamp is future-skewed")

	// ErrActiveL7Malformed indicates the remote active-L7 payload or one of its
	// connection entries is malformed.
	ErrActiveL7Malformed = errors.New("active L7 snapshot malformed")
)

// ActiveL7Response lists currently open Layer 7 connections on a node along with
// explicit snapshot timestamp and availability metadata.
// All fields beyond Connections are additive wire fields.
type ActiveL7Response struct {
	Connections []engine.ActiveL7Conn `json:"connections"`
	SampledAt   int64                 `json:"sampled_at,omitempty"` // unix ms when the node captured the snapshot
	Available   *bool                 `json:"available,omitempty"`  // explicit snapshot availability
	Complete    *bool                 `json:"complete,omitempty"`   // optional explicit completeness flag
	Truncated   bool                  `json:"truncated,omitempty"`  // true if snapshot was truncated/incomplete
	Error       string                `json:"error,omitempty"`      // optional reason when unavailable or incomplete
}

func (s *Server) currentTime() time.Time {
	if s != nil && s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (c *Client) currentTime() time.Time {
	if c != nil && c.now != nil {
		return c.now()
	}
	return time.Now()
}

func boolPtr(v bool) *bool { return &v }

func writeActiveL7JSON(w http.ResponseWriter, status int, resp ActiveL7Response) {
	w.Header().Set("Content-Type", "application/json")
	if status != 0 && status != http.StatusOK {
		w.WriteHeader(status)
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) activeL7(w http.ResponseWriter, r *http.Request) {
	client := strings.TrimSpace(r.URL.Query().Get("client"))
	if client != "" {
		addr, err := netip.ParseAddr(client)
		if err != nil {
			http.Error(w, "invalid client ip", http.StatusBadRequest)
			return
		}
		client = addr.Unmap().String()
	}

	s.mu.Lock()
	degraded := s.degraded
	applyErr := s.applyErr
	s.mu.Unlock()

	if s.eng == nil {
		writeActiveL7JSON(w, http.StatusServiceUnavailable, ActiveL7Response{
			Connections: []engine.ActiveL7Conn{},
			SampledAt:   s.currentTime().UnixMilli(),
			Available:   boolPtr(false),
			Complete:    boolPtr(false),
			Error:       "l7 engine unavailable",
		})
		return
	}
	if degraded {
		reason := "node configuration degraded"
		if applyErr != "" {
			reason = "node configuration degraded: " + applyErr
		}
		writeActiveL7JSON(w, http.StatusServiceUnavailable, ActiveL7Response{
			Connections: []engine.ActiveL7Conn{},
			SampledAt:   s.currentTime().UnixMilli(),
			Available:   boolPtr(false),
			Complete:    boolPtr(false),
			Error:       reason,
		})
		return
	}

	conns := s.eng.ActiveL7Snapshot(client)
	if conns == nil {
		conns = []engine.ActiveL7Conn{}
	}
	writeActiveL7JSON(w, http.StatusOK, ActiveL7Response{
		Connections: conns,
		SampledAt:   s.currentTime().UnixMilli(),
		Available:   boolPtr(true),
		Complete:    boolPtr(true),
	})
}

func decodeAndValidateActiveL7(raw []byte, clientFilter string, now time.Time) (ActiveL7Response, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ActiveL7Response{}, fmt.Errorf("%w: empty response body", ErrActiveL7Malformed)
	}
	if trimmed[0] != '{' {
		return ActiveL7Response{}, fmt.Errorf("%w: expected JSON object", ErrActiveL7Malformed)
	}

	var resp ActiveL7Response
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&resp); err != nil {
		return ActiveL7Response{}, fmt.Errorf("%w: %v", ErrActiveL7Malformed, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return ActiveL7Response{}, fmt.Errorf("%w: unexpected trailing data", ErrActiveL7Malformed)
	}

	if resp.Available == nil {
		return ActiveL7Response{}, fmt.Errorf("%w: missing available flag", ErrActiveL7Legacy)
	}
	if !*resp.Available {
		if reason := strings.TrimSpace(resp.Error); reason != "" {
			return ActiveL7Response{}, fmt.Errorf("%w: %s", ErrActiveL7Unavailable, reason)
		}
		return ActiveL7Response{}, ErrActiveL7Unavailable
	}
	if resp.Complete != nil && !*resp.Complete {
		if reason := strings.TrimSpace(resp.Error); reason != "" {
			return ActiveL7Response{}, fmt.Errorf("%w: %s", ErrActiveL7Incomplete, reason)
		}
		return ActiveL7Response{}, ErrActiveL7Incomplete
	}
	if resp.Truncated {
		if reason := strings.TrimSpace(resp.Error); reason != "" {
			return ActiveL7Response{}, fmt.Errorf("%w: %s", ErrActiveL7Incomplete, reason)
		}
		return ActiveL7Response{}, fmt.Errorf("%w: snapshot truncated", ErrActiveL7Incomplete)
	}
	if reason := strings.TrimSpace(resp.Error); reason != "" {
		return ActiveL7Response{}, fmt.Errorf("%w: %s", ErrActiveL7Incomplete, reason)
	}

	if resp.SampledAt == 0 {
		return ActiveL7Response{}, fmt.Errorf("%w: missing sampled_at timestamp", ErrActiveL7Legacy)
	}
	if resp.SampledAt < 0 {
		return ActiveL7Response{}, fmt.Errorf("%w: negative sampled_at %d", ErrActiveL7Malformed, resp.SampledAt)
	}
	if now.IsZero() {
		now = time.Now()
	}
	nowMS := now.UnixMilli()
	maxAgeMS := ActiveL7MaxAge.Milliseconds()
	maxFutureMS := ActiveL7MaxFutureSkew.Milliseconds()
	if resp.SampledAt < nowMS && nowMS-resp.SampledAt > maxAgeMS {
		return ActiveL7Response{}, fmt.Errorf("%w: age %dms exceeds %dms", ErrActiveL7Stale, nowMS-resp.SampledAt, maxAgeMS)
	}
	if resp.SampledAt > nowMS && resp.SampledAt-nowMS > maxFutureMS {
		return ActiveL7Response{}, fmt.Errorf("%w: skew +%dms exceeds %dms", ErrActiveL7FutureSkew, resp.SampledAt-nowMS, maxFutureMS)
	}

	if resp.Connections == nil {
		return ActiveL7Response{}, fmt.Errorf("%w: missing connections array", ErrActiveL7Incomplete)
	}

	normalizedFilter := strings.TrimSpace(clientFilter)
	if normalizedFilter != "" {
		if fip, err := netip.ParseAddr(normalizedFilter); err == nil {
			normalizedFilter = fip.Unmap().String()
		}
	}

	for i, conn := range resp.Connections {
		ip, err := netip.ParseAddr(strings.TrimSpace(conn.Client))
		if err != nil {
			return ActiveL7Response{}, fmt.Errorf("%w: connection %d has invalid client %q", ErrActiveL7Malformed, i, conn.Client)
		}
		if normalizedFilter != "" && ip.Unmap().String() != normalizedFilter {
			return ActiveL7Response{}, fmt.Errorf("%w: connection %d client %q does not match requested filter %q", ErrActiveL7Malformed, i, conn.Client, normalizedFilter)
		}
		if strings.TrimSpace(conn.Host) == "" {
			return ActiveL7Response{}, fmt.Errorf("%w: connection %d has empty host", ErrActiveL7Malformed, i)
		}
		if conn.Port <= 0 || conn.Port > 65535 {
			return ActiveL7Response{}, fmt.Errorf("%w: connection %d has invalid port %d", ErrActiveL7Malformed, i, conn.Port)
		}
		if conn.GroupID < 0 {
			return ActiveL7Response{}, fmt.Errorf("%w: connection %d has negative group_id %d", ErrActiveL7Malformed, i, conn.GroupID)
		}
		if conn.Count <= 0 {
			return ActiveL7Response{}, fmt.Errorf("%w: connection %d has non-positive count %d", ErrActiveL7Malformed, i, conn.Count)
		}
		// Preserve long-lived streams independent of start time; only reject
		// non-positive (missing or negative) start timestamps.
		if conn.Started <= 0 {
			return ActiveL7Response{}, fmt.Errorf("%w: connection %d has non-positive started timestamp %d", ErrActiveL7Malformed, i, conn.Started)
		}
	}

	return resp, nil
}

// ActiveL7Snapshot fetches and validates a timestamped Layer 7 active-connection
// snapshot from the remote node over the existing mTLS transport.
func (c *Client) ActiveL7Snapshot(ctx context.Context, clientIP string) (ActiveL7Response, error) {
	path := "/v1/l7/active"
	filter := strings.TrimSpace(clientIP)
	if filter != "" {
		if addr, err := netip.ParseAddr(filter); err == nil {
			filter = addr.Unmap().String()
		}
		q := url.Values{}
		q.Set("client", filter)
		path += "?" + q.Encode()
	}
	var out ActiveL7Response
	err := c.do(ctx, http.MethodGet, path, nil, func(_ http.Header, body []byte) error {
		resp, err := decodeAndValidateActiveL7(body, filter, c.currentTime())
		if err != nil {
			return err
		}
		out = resp
		return nil
	})
	if err != nil {
		if strings.HasPrefix(err.Error(), "HTTP 503:") {
			return ActiveL7Response{}, fmt.Errorf("%w: %w", ErrActiveL7Unavailable, err)
		}
		return ActiveL7Response{}, err
	}
	return out, nil
}

// ActiveL7 fetches currently open Layer 7 connections from the remote node.
func (c *Client) ActiveL7(ctx context.Context, clientIP string) ([]engine.ActiveL7Conn, error) {
	snap, err := c.ActiveL7Snapshot(ctx, clientIP)
	if err != nil {
		return nil, err
	}
	return snap.Connections, nil
}
