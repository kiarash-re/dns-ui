package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"time"
)

const requestIDHeader = "X-DNS-UI-Req-ID"
const timingHeader = "X-DNS-UI-Timing"

type ClientOptions struct {
	ModeLabel         string // Diagnostic mode override. Empty uses the dialer default.
	Protocol          string
	ConnectTimeout    time.Duration
	RequestTimeout    time.Duration
	ConfigSyncTimeout time.Duration
	KeepAlive         time.Duration
	IdleConnTimeout   time.Duration
}

func (o *ClientOptions) defaults() {
	if o.Protocol == "" {
		o.Protocol = "auto"
	}
	if o.ConnectTimeout <= 0 {
		o.ConnectTimeout = 5 * time.Second
	}
	if o.RequestTimeout <= 0 {
		o.RequestTimeout = 15 * time.Second
	}
	if o.ConfigSyncTimeout <= 0 {
		o.ConfigSyncTimeout = 30 * time.Second
	}
	if o.KeepAlive <= 0 {
		o.KeepAlive = 30 * time.Second
	}
	if o.IdleConnTimeout <= 0 {
		o.IdleConnTimeout = 90 * time.Second
	}
}

type RequestTrace struct {
	CorrelationID  string         `json:"correlation_id"`
	Timestamp      time.Time      `json:"timestamp"`
	Method         string         `json:"method"`
	Path           string         `json:"path"`
	Mode           string         `json:"mode"`
	ProtocolPref   string         `json:"protocol_pref"`
	DNSMS          float64        `json:"dns_ms"`
	ConnectMS      *float64       `json:"connect_ms"`
	ProxyDialMS    float64        `json:"proxy_dial_ms"`
	TLSMS          *float64       `json:"tls_ms"`
	TLSVersion     string         `json:"tls_version"`
	Protocol       string         `json:"protocol"`
	ConnReused     bool           `json:"conn_reused"`
	ConnWasIdle    bool           `json:"conn_was_idle"`
	ConnIdleMS     float64        `json:"conn_idle_ms"`
	SerializeMS    float64        `json:"serialize_ms"`
	ReqBytes       int            `json:"req_bytes"`
	ReqWireBytes   int            `json:"req_wire_bytes"`
	CompressedReq  bool           `json:"compressed_req"`
	WroteRequestMS float64        `json:"wrote_request_ms"`
	TTFBMS         *float64       `json:"ttfb_ms"`
	RespReadMS     float64        `json:"resp_read_ms"`
	DecodeMS       float64        `json:"decode_ms"`
	TotalMS        float64        `json:"total_ms"`
	RespBytes      int            `json:"resp_bytes"`
	RespWireBytes  int64          `json:"resp_wire_bytes"`
	StatusCode     int            `json:"status_code"`
	OK             bool           `json:"ok"`
	FailureStage   string         `json:"failure_stage"`
	Error          string         `json:"error"`
	ServerTimings  *ServerTimings `json:"server_timings,omitempty"`
}

type traceHistory struct {
	sync.Mutex
	entries    [30]RequestTrace
	next, size int
}

func (c *Client) RecentTraces() []RequestTrace {
	h := &c.traces
	h.Lock()
	defer h.Unlock()
	out := make([]RequestTrace, h.size)
	for i := range out {
		out[i] = h.entries[(h.next-h.size+i+len(h.entries))%len(h.entries)]
	}
	return out
}

func (c *Client) LastTrace() *RequestTrace {
	h := &c.traces
	h.Lock()
	defer h.Unlock()
	if h.size == 0 {
		return nil
	}
	t := h.entries[(h.next+len(h.entries)-1)%len(h.entries)]
	return &t
}

func (c *Client) record(t RequestTrace) {
	h := &c.traces
	h.Lock()
	defer h.Unlock()
	h.entries[h.next] = t
	h.next = (h.next + 1) % len(h.entries)
	h.size = min(h.size+1, len(h.entries))
}

func (c *Client) ResetConnections() { c.CloseIdleConnections() }

func IsConnErr(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	return err != nil && (strings.Contains(err.Error(), "connection reset") || strings.Contains(err.Error(), "broken pipe"))
}

func elapsed(start time.Time) float64 { return float64(time.Since(start)) / float64(time.Millisecond) }

func durationMS(start time.Time) *float64 { v := elapsed(start); return &v }

// Callbacks can outlive Do when a dial is cancelled. Only the snapshot escapes.
type milestones struct {
	sync.Mutex
	t                    RequestTrace
	dns, dial, handshake time.Time
	connections          int
}

func (m *milestones) hooks() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { m.Lock(); defer m.Unlock(); m.dns = time.Now(); m.t.FailureStage = "dns" },
		DNSDone: func(i httptrace.DNSDoneInfo) {
			m.Lock()
			defer m.Unlock()
			m.t.DNSMS = elapsed(m.dns)
			if i.Err == nil {
				m.t.FailureStage = "connect"
			}
		},
		GetConn: func(string) { m.Lock(); defer m.Unlock(); m.dial = time.Now(); m.t.FailureStage = "connect" },
		TLSHandshakeStart: func() {
			m.Lock()
			defer m.Unlock()
			m.t.ConnectMS = durationMS(m.dial)
			if m.t.Mode == "xray" {
				m.t.ProxyDialMS = *m.t.ConnectMS
			}
			m.handshake = time.Now()
			m.t.FailureStage = "tls"
		},
		TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
			m.Lock()
			defer m.Unlock()
			m.t.TLSMS = durationMS(m.handshake)
			if err == nil {
				m.t.TLSVersion = tls.VersionName(cs.Version)
				m.t.Protocol = cs.NegotiatedProtocol
				m.t.FailureStage = "write"
			}
		},
		GotConn: func(i httptrace.GotConnInfo) {
			m.Lock()
			defer m.Unlock()
			m.connections++
			m.t.ConnReused = i.Reused
			m.t.ConnWasIdle = i.WasIdle
			m.t.ConnIdleMS = float64(i.IdleTime) / 1e6
			m.t.FailureStage = "write"
		},
		WroteRequest: func(i httptrace.WroteRequestInfo) {
			m.Lock()
			defer m.Unlock()
			m.t.WroteRequestMS = elapsed(m.t.Timestamp)
			if i.Err == nil && m.t.TTFBMS == nil {
				m.t.FailureStage = "wait"
			}
		},
		GotFirstResponseByte: func() {
			m.Lock()
			defer m.Unlock()
			m.t.TTFBMS = durationMS(m.t.Timestamp)
			m.t.FailureStage = "response"
		},
	}
}

type rawBody struct {
	data []byte
	gzip bool
}
type countReader struct {
	io.Reader
	n int64
}

func (r *countReader) Read(b []byte) (int, error) {
	n, e := r.Reader.Read(b)
	r.n += int64(n)
	return n, e
}

func (c *Client) doWith(hc *http.Client, ctx context.Context, method, path string, in, out any) error {
	opts := c.opts
	opts.defaults()
	timeout := opts.RequestTimeout
	if path == "/v1/config" || strings.HasPrefix(path, "/v1/clients") {
		timeout = opts.ConfigSyncTimeout
	}
	if hc.Timeout > 0 {
		timeout = hc.Timeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if c.lifetime != nil {
		stop := context.AfterFunc(c.lifetime, cancel)
		defer stop()
		if c.lifetime.Err() != nil {
			cancel()
		}
	}
	for attempt := 0; ; attempt++ {
		t, retry, err := c.exchange(hc, ctx, method, path, in, out)
		t.TotalMS = elapsed(t.Timestamp)
		t.OK = err == nil
		if err == nil {
			t.FailureStage = ""
		} else {
			// Transport errors and response bodies can contain credentials. Retain categories only.
			t.Error = t.FailureStage + " failed"
			if t.StatusCode >= 300 {
				t.Error = fmt.Sprintf("HTTP %d", t.StatusCode)
			}
			if errors.Is(err, context.DeadlineExceeded) {
				t.Error = "timeout"
			}
			if IsConnErr(err) {
				c.ResetConnections()
			}
		}
		c.record(t)
		if attempt != 0 || !retry || method != "GET" || path != "/v1/hello" || ctx.Err() != nil || c.tr == nil {
			return err
		}
		// A busy HTTP/2 session can survive idle eviction. Isolate the one retry.
		fresh := *hc
		fresh.Transport = c.tr.Clone()
		defer fresh.CloseIdleConnections()
		hc = &fresh
	}
}

func (c *Client) exchange(hc *http.Client, ctx context.Context, method, path string, in, out any) (RequestTrace, bool, error) {
	endpoint, _, _ := strings.Cut(path, "?")
	var id [8]byte
	rand.Read(id[:])
	t := RequestTrace{Timestamp: time.Now(), CorrelationID: hex.EncodeToString(id[:]), Mode: c.mode, ProtocolPref: c.opts.Protocol, Path: endpoint, Method: method, FailureStage: "serialize"}
	var b []byte
	var err error
	raw, binary := in.(rawBody)
	if binary {
		b = raw.data
	} else if in != nil {
		b, err = json.Marshal(in)
		if err != nil {
			return t, false, err
		}
	}
	t.ReqBytes = len(b)
	if raw.gzip || (!binary && len(b) >= gzipMinBytes && c.peerGzip.Load() && path != "/v1/map") {
		gz, e := compressGzip(b)
		if e != nil {
			return t, false, e
		}
		if raw.gzip || len(gz) < len(b) {
			b = gz
			t.CompressedReq = true
		}
	}
	t.SerializeMS = elapsed(t.Timestamp)
	t.ReqWireBytes = len(b)
	m := &milestones{t: t}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, m.hooks()), method, "https://"+c.Addr+path, bytes.NewReader(b))
	if err != nil {
		return t, false, err
	}
	if method != http.MethodGet {
		req.GetBody = nil
	}
	req.Header.Set(requestIDHeader, t.CorrelationID)
	req.Header.Set("Content-Type", "application/json")
	if binary && endpoint != "/v1/diag/config-dryrun" {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	if path != "/v1/map" && req.URL.Query().Get("compress") != "0" {
		req.Header.Set("Accept-Encoding", "gzip")
	}
	if t.CompressedReq {
		req.Header.Set("Content-Encoding", "gzip")
	}
	resp, err := hc.Do(req)
	m.Lock()
	t = m.t
	connections := m.connections
	m.Unlock()
	if err != nil {
		if t.Mode == "xray" && t.FailureStage == "connect" {
			t.ProxyDialMS = elapsed(t.Timestamp)
		}
		if t.FailureStage == "tls" && t.TLSMS == nil && t.ConnectMS != nil {
			ms := max(0, elapsed(t.Timestamp)-*t.ConnectMS-t.SerializeMS)
			t.TLSMS = &ms
		}
		return t, connections == 1 && t.ConnReused && t.TTFBMS == nil && IsConnErr(err), err
	}
	defer resp.Body.Close()
	t.StatusCode = resp.StatusCode
	t.Protocol = resp.Proto
	t.FailureStage = "response"
	if resp.TLS != nil {
		t.TLSVersion = tls.VersionName(resp.TLS.Version)
	}
	if v := resp.Header.Get(timingHeader); v != "" {
		var st ServerTimings
		if json.Unmarshal([]byte(v), &st) == nil {
			t.ServerTimings = &st
		}
	}
	if resp.Header.Get(gzipCapHeader) == "1" || isGzipEncoded(resp.Header) {
		c.peerGzip.Store(true)
	}
	start := time.Now()
	counter := &countReader{Reader: resp.Body}
	var reader io.Reader = counter
	if isGzipEncoded(resp.Header) {
		gr, e := newPooledGzipReader(io.NopCloser(counter))
		if e != nil {
			return t, false, e
		}
		defer gr.Close()
		reader = gr
	}
	rb, err := io.ReadAll(io.LimitReader(reader, (64<<20)+1))
	t.RespReadMS = elapsed(start)
	t.RespBytes = len(rb)
	t.RespWireBytes = counter.n
	if err != nil {
		return t, false, err
	}
	if len(rb) > 64<<20 {
		return t, false, errors.New("response too large")
	}
	if resp.StatusCode == 404 {
		return t, false, ErrUnsupported
	}
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(rb, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(rb))
		}
		return t, false, fmt.Errorf("HTTP %d: %s", resp.StatusCode, e.Error)
	}
	if out != nil {
		start = time.Now()
		t.FailureStage = "decode"
		if check, ok := out.(func(http.Header, []byte) error); ok {
			err = check(resp.Header, rb)
		} else {
			err = json.Unmarshal(rb, out)
		}
		t.DecodeMS = elapsed(start)
		if result, ok := out.(*configResult); ok && err == nil && !result.OK {
			t.FailureStage = "apply"
			err = errors.New(result.Error)
		}
	}
	return t, false, err
}

type configResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}
