package node

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync"
	"time"
)

// ConnectionDiagnostics reports the last stage reached by a fresh GET /v1/hello.
// Missing timings mean the corresponding milestone was never reached.
type ConnectionDiagnostics struct {
	OK         bool     `json:"ok"`
	Address    string   `json:"address"`
	Stage      string   `json:"stage"`
	Error      string   `json:"error,omitempty"`
	ConnectMS  *float64 `json:"connect_ms,omitempty"`
	TLSMS      *float64 `json:"tls_ms,omitempty"`
	TTFBMS     *float64 `json:"ttfb_ms,omitempty"`
	TotalMS    float64  `json:"total_ms"`
	TLSVersion string   `json:"tls_version,omitempty"`
	Protocol   string   `json:"protocol,omitempty"`
	MTLS       bool     `json:"mtls"`
	StatusCode int      `json:"status_code,omitempty"`
}

// Diagnose must be called on a dedicated client, never the polling client.
func (c *Client) Diagnose(ctx context.Context) ConnectionDiagnostics {
	defer c.CloseIdleConnections()
	result := ConnectionDiagnostics{Address: c.Addr, Stage: "connect"}
	// Trace callbacks can race with a timeout or run after Do returns.
	var mu sync.Mutex
	var tlsStart time.Time
	var clientCert bool
	getCert := c.tr.TLSClientConfig.GetClientCertificate
	c.tr.TLSClientConfig.GetClientCertificate = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		cert, err := getCert(info)
		mu.Lock()
		clientCert = err == nil && cert != nil && len(cert.Certificate) > 0
		mu.Unlock()
		return cert, err
	}
	start := time.Now()
	ms := func(d time.Duration) *float64 {
		v := float64(d) / float64(time.Millisecond)
		return &v
	}
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() {
			mu.Lock()
			defer mu.Unlock()
			tlsStart = time.Now()
			// Includes resolving and dialing the configured proxy, if any.
			result.ConnectMS = ms(tlsStart.Sub(start))
			result.Stage = "tls"
		},
		TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
			mu.Lock()
			defer mu.Unlock()
			result.TLSMS = ms(time.Since(tlsStart))
			if err == nil {
				result.TLSVersion = tls.VersionName(cs.Version)
				result.Protocol = cs.NegotiatedProtocol
				result.Stage = "write"
			}
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			mu.Lock()
			defer mu.Unlock()
			if info.Err == nil && result.Stage == "write" {
				result.Stage = "wait"
			}
		},
		GotFirstResponseByte: func() {
			mu.Lock()
			defer mu.Unlock()
			result.TTFBMS = ms(time.Since(start))
			result.Stage = "response"
		},
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, "https://"+c.Addr+"/v1/hello", nil)
	var resp *http.Response
	if err == nil {
		hc := *c.hc
		hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp, err = hc.Do(req)
	}
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			err = fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
		} else {
			var hello Hello
			err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&hello)
			if err == nil && hello.Version == "" {
				err = fmt.Errorf("missing version in node hello")
			}
		}
	}
	mu.Lock()
	defer mu.Unlock()
	result.TotalMS = *ms(time.Since(start))
	if resp != nil {
		result.StatusCode = resp.StatusCode
		result.Protocol = resp.Proto
		result.Stage = "response"
	}
	if err == nil && !clientCert {
		err = fmt.Errorf("node did not request a client certificate")
		result.Stage = "tls"
	}
	if err != nil {
		result.Error = err.Error()
	} else {
		result.OK, result.MTLS, result.Stage = true, true, "done"
	}
	return result
}
