package node

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
)

func safeRequestID(r *http.Request) string {
	id := r.Header.Get(requestIDHeader)
	if len(id) == 16 {
		if _, err := hex.DecodeString(id); err == nil {
			return id
		}
	}
	return ""
}

type ServerTimings struct {
	ReadMS     float64 `json:"read_ms"`
	DecodeMS   float64 `json:"decode_ms"`
	LockWaitMS float64 `json:"lock_wait_ms"`
	ValidateMS float64 `json:"validate_ms"`
	XrayMS     float64 `json:"xray_ms"`
	EngineMS   float64 `json:"engine_ms"`
	DNSMS      float64 `json:"dns_ms"`
	GeoMS      float64 `json:"geo_ms"`
	SaveMS     float64 `json:"save_ms"`
	ResponseMS float64 `json:"response_ms"`
}

func (t ServerTimings) headers(w http.ResponseWriter, r *http.Request) {
	b, _ := json.Marshal(t)
	w.Header().Set(timingHeader, string(b))
	if id := safeRequestID(r); id != "" {
		w.Header().Set(requestIDHeader, id)
	}
}

func (t *ServerTimings) respond(w http.ResponseWriter, r *http.Request, status int, v any) {
	start := time.Now()
	b, _ := json.Marshal(v)
	t.ResponseMS = elapsed(start)
	t.headers(w, r)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func readConfig(r *http.Request, t *ServerTimings) (engine.Config, int, error) {
	var cfg engine.Config
	start := time.Now()
	b, err := io.ReadAll(io.LimitReader(r.Body, (32<<20)+1))
	t.ReadMS = elapsed(start)
	if err != nil || len(b) > 32<<20 {
		return cfg, 0, fmt.Errorf("invalid config body")
	}
	start = time.Now()
	err = json.Unmarshal(b, &cfg)
	t.DecodeMS = elapsed(start)
	return cfg, len(b), err
}

func validConfig(cfg engine.Config) bool {
	if cfg.Version <= 0 || cfg.ClientRevision < 0 || cfg.NodeID < 0 {
		return false
	}
	for _, g := range cfg.Groups {
		if g.ID <= 0 {
			return false
		}
	}
	for _, c := range cfg.Clients {
		if c.ID <= 0 {
			return false
		}
	}
	return true
}

func diagConfig(w http.ResponseWriter, r *http.Request) {
	var t ServerTimings
	cfg, n, err := readConfig(r, &t)
	start := time.Now()
	ok := err == nil && validConfig(cfg)
	t.ValidateMS = elapsed(start)
	status := 200
	if !ok {
		status = 400
	}
	t.respond(w, r, status, map[string]any{"ok": ok, "bytes": n, "version": cfg.Version, "groups": len(cfg.Groups), "clients": len(cfg.Clients), "timings": t})
}

func diagEcho(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	size, err := strconv.Atoi(q.Get("resp_bytes"))
	if (q.Has("resp_bytes") && err != nil) || size < 0 || (q.Has("compress") && q.Get("compress") != "0" && q.Get("compress") != "1") {
		http.Error(w, "invalid parameters", 400)
		return
	}
	var t ServerTimings
	start := time.Now()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r.Body, (2<<20)+1))
	t.ReadMS = elapsed(start)
	if err != nil || n > 2<<20 {
		http.Error(w, "invalid payload", 413)
		return
	}
	w.Header().Set("X-DNS-UI-Diag-Bytes", strconv.FormatInt(n, 10))
	w.Header().Set("X-DNS-UI-Diag-SHA256", fmt.Sprintf("%x", h.Sum(nil)))
	t.headers(w, r)
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(make([]byte, min(size, 2<<20)))
}
