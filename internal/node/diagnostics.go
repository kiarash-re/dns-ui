package node

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/Sir-MmD/dns-ui/internal/engine"
)

type ConnectionDiagnostics struct {
	RequestTrace
	Address string `json:"address"`
	Stage   string `json:"stage"`
	MTLS    bool   `json:"mtls"`
}

// Diagnose retains the original error for local callers. Reports expose categories only.
func (c *Client) Diagnose(ctx context.Context) ConnectionDiagnostics {
	defer c.ResetConnections()
	return c.probe(ctx, true)
}

func (c *Client) probe(ctx context.Context, detail bool) ConnectionDiagnostics {
	h, err := c.Hello(ctx)
	d := ConnectionDiagnostics{RequestTrace: *c.LastTrace(), Address: c.Addr}
	d.Stage = d.FailureStage
	if err != nil {
		if detail {
			d.Error = err.Error()
		}
	} else if h.Version == "" {
		d.OK = false
		d.Stage = "response"
		d.FailureStage = d.Stage
		d.Error = "missing node version"
	} else if !c.certSent.Load() {
		d.OK = false
		d.Stage = "tls"
		d.FailureStage = d.Stage
		d.Error = "client certificate not requested"
	} else {
		d.MTLS = true
		d.Stage = "done"
	}
	return d
}

func (c *Client) DiagnoseSingle(ctx context.Context) ConnectionDiagnostics {
	client := c.fresh(c.opts.Protocol)
	defer client.Close()
	return client.probe(ctx, false)
}

type DiagnosticSeries struct {
	Attempts     []ConnectionDiagnostics `json:"attempts"`
	SuccessCount int                     `json:"success_count"`
	FailureCount int                     `json:"failure_count"`
	SuccessRate  float64                 `json:"success_rate"`
	ReusedCount  int                     `json:"reused_count"`
	MinMS        float64                 `json:"min_ms"`
	AvgMS        float64                 `json:"avg_ms"`
	MaxMS        float64                 `json:"max_ms"`
}

func (c *Client) series(ctx context.Context, n int, persistent bool) DiagnosticSeries {
	var s DiagnosticSeries
	if n == 0 {
		n = 5
	}
	client := c.fresh(c.opts.Protocol)
	defer func() { client.Close() }()
	for i := 0; i < min(10, max(2, n)) && ctx.Err() == nil; i++ {
		if i > 0 && !persistent {
			client.Close()
			client = c.fresh(c.opts.Protocol)
		}
		d := client.probe(ctx, false)
		s.Attempts = append(s.Attempts, d)
		if d.ConnReused {
			s.ReusedCount++
		}
		if !d.OK {
			s.FailureCount++
			continue
		}
		if s.SuccessCount == 0 || d.TotalMS < s.MinMS {
			s.MinMS = d.TotalMS
		}
		s.SuccessCount++
		s.MaxMS = max(s.MaxMS, d.TotalMS)
		s.AvgMS += d.TotalMS
	}
	s.SuccessRate = 100 * float64(s.SuccessCount) / float64(max(1, len(s.Attempts)))
	s.AvgMS /= float64(max(1, s.SuccessCount))
	return s
}

func (c *Client) DiagnoseRepeated(ctx context.Context, n int) DiagnosticSeries {
	return c.series(ctx, n, false)
}

func (c *Client) DiagnosePersistent(ctx context.Context, n int) DiagnosticSeries {
	return c.series(ctx, n, true)
}

func (c *Client) DiagnoseProtocolCompare(ctx context.Context, n int) map[string]map[string]DiagnosticSeries {
	out := map[string]map[string]DiagnosticSeries{}
	for _, p := range []string{"http1", "h2"} {
		cl := c.fresh(p)
		out[p] = map[string]DiagnosticSeries{"repeated": cl.DiagnoseRepeated(ctx, n), "persistent": cl.DiagnosePersistent(ctx, n)}
		cl.Close()
	}
	return out
}

type Transfer struct {
	RequestTrace
	Direction  string `json:"direction"`
	Size       int    `json:"size"`
	Compressed bool   `json:"compressed"`
}
type Transfers struct {
	Unsupported bool       `json:"unsupported"`
	Attempts    []Transfer `json:"attempts"`
}

func (c *Client) DiagnosePayloads(ctx context.Context) Transfers {
	var result Transfers
	for _, size := range []int{1024, 10240, 102400, 1048576} {
		for _, direction := range []string{"upload", "download"} {
			for compress := range 2 {
				if ctx.Err() != nil {
					return result
				}
				var data []byte
				download := 0
				if direction == "upload" {
					data = bytes.Repeat([]byte("dns-ui!!"), size/8)
				} else {
					download = size
				}
				path := fmt.Sprintf("/v1/diag/echo?resp_bytes=%d&compress=%d", download, compress)
				check := func(h http.Header, b []byte) error {
					if len(b) != download || h.Get("X-DNS-UI-Diag-Bytes") != strconv.Itoa(len(data)) || h.Get("X-DNS-UI-Diag-SHA256") != fmt.Sprintf("%x", sha256.Sum256(data)) || (download > 0 && isGzipEncoded(h) != (compress == 1)) {
						return errors.New("payload mismatch")
					}
					return nil
				}
				err := c.do(ctx, "POST", path, rawBody{data, compress == 1 && download == 0}, check)
				if errors.Is(err, ErrUnsupported) {
					result.Unsupported = true
					return result
				}
				result.Attempts = append(result.Attempts, Transfer{*c.LastTrace(), direction, size, compress == 1})
			}
		}
	}
	return result
}

// The API accepts counts only, so no production configuration can be serialized.
func (c *Client) DiagnoseConfigDryRun(ctx context.Context, groups, clients int) Transfers {
	var result Transfers
	cfg := engine.Config{Version: 1, NodeID: c.ID}
	for i := range min(groups, 50000) {
		cfg.Groups = append(cfg.Groups, engine.GroupConf{ID: int64(i + 1), Name: "diagnostic", Layer: "L7", Domains: []string{"example.invalid"}})
	}
	for i := range min(clients, 100000) {
		cfg.Clients = append(cfg.Clients, engine.ClientConf{ID: int64(i + 1), Name: "diagnostic", IPs: []string{"192.0.2.1"}})
	}
	b, _ := json.Marshal(cfg)
	for _, compressed := range []bool{false, true} {
		if ctx.Err() != nil {
			return result
		}
		check := func(_ http.Header, data []byte) error {
			var reply struct {
				OK                     bool
				Bytes, Groups, Clients int
			}
			if json.Unmarshal(data, &reply) != nil || !reply.OK || reply.Bytes != len(b) || reply.Groups != len(cfg.Groups) || reply.Clients != len(cfg.Clients) {
				return errors.New("dry run response mismatch")
			}
			return nil
		}
		err := c.do(ctx, "POST", "/v1/diag/config-dryrun", rawBody{b, compressed}, check)
		if errors.Is(err, ErrUnsupported) {
			result.Unsupported = true
			return result
		}
		result.Attempts = append(result.Attempts, Transfer{*c.LastTrace(), "config_dryrun", len(b), compressed})
	}
	return result
}
