package panel

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/probe"
)

const routingSetting = "packetway_routing"

type routingConfig struct {
	Enabled  bool                        `json:"enabled"`
	Mode     string                      `json:"mode"`
	Hosts    map[int64]map[string]string `json:"hosts"`
	Affinity bool                        `json:"affinity"`
	Strict   bool                        `json:"strict"`
	Endpoint string                      `json:"endpoint"`
}

func (p *Panel) packetwayRouting(w http.ResponseWriter, r *http.Request) {
	cfg := routingConfig{Mode: "shadow"}
	rev := "0"
	if p.DB != nil {
		var err error
		rev, err = p.DB.GetVersionedJSON(routingSetting, &cfg)
		if err != nil {
			writeErr(w, 503, "routing settings unavailable")
			return
		}
	}
	healthyEvidence := false
	for _, o := range p.packetwayHealth() {
		if (o.Stage == "application" || o.Stage == "http" || o.Stage == "https") && o.Outcome != "unknown" {
			healthyEvidence = true
			break
		}
	}
	if r.Method == http.MethodPut {
		oldHosts := cfg.Hosts
		cfg.Hosts = nil
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
		dec.DisallowUnknownFields()
		if dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF || (cfg.Mode != "shadow" && cfg.Mode != "active") {
			writeErr(w, 400, "invalid routing settings")
			return
		}
		if cfg.Hosts == nil {
			cfg.Hosts = oldHosts
		}
		for group, hosts := range cfg.Hosts {
			for host, id := range hosts {
				normalized, ok := probe.Domain(host)
				if group <= 0 || !ok || normalized != host || id == "" || len(id) > 64 || strings.TrimSpace(id) != id || strings.ContainsAny(id, "/\r\n\t") {
					writeErr(w, 400, "invalid service mapping")
					return
				}
			}
		}
		if cfg.Affinity || cfg.Endpoint != "" {
			if _, err := probe.HTTPSURL(cfg.Endpoint); err != nil {
				writeErr(w, 400, "invalid country endpoint")
				return
			}
		}
		if cfg.Enabled && !cfg.Affinity && !healthyEvidence {
			writeErr(w, 503, "health_unavailable")
			return
		}
		if p.DB != nil {
			var candidate *routingSnapshot
			if cfg.Enabled && cfg.Mode == "active" && cfg.Affinity && cfg.Strict {
				s, err := p.snapshot()
				if err != nil || len(p.relaySecret()) == 0 {
					writeErr(w, 503, "affinity unavailable")
					return
				}
				s.routing = cfg
				candidate = p.buildPacketwaySnapshot(r.Context(), s, time.Now().UTC(), p.pwSnapshot.Load())
				for _, exits := range candidate.exits {
					if len(exits) == 0 {
						writeErr(w, 503, "no verified exit for a strict routing group")
						return
					}
				}
			}
			if _, err := p.DB.PutVersionedJSON(routingSetting, cfg, rev); err != nil {
				writeErr(w, 409, "reload routing settings")
				return
			}
			p.pwSnapshot.Store(candidate)
			if err := p.rebuild(); err != nil {
				writeErr(w, 503, "routing settings saved but reconciliation failed")
				return
			}
		}
	} else if r.Method != http.MethodGet {
		writeErr(w, 405, "method not allowed")
		return
	}
	available, reason := "unavailable", "health_unavailable"
	if healthyEvidence {
		available, reason = "available", ""
	}
	choices := []routingChoice{}
	if snapshot := p.pwSnapshot.Load(); snapshot != nil && time.Since(snapshot.at) < 5*time.Minute {
		choices = snapshot.choices
	}
	writeJSON(w, map[string]any{"enabled": cfg.Enabled, "mode": cfg.Mode, "hosts": cfg.Hosts, "affinity": cfg.Affinity, "strict": cfg.Strict, "endpoint": cfg.Endpoint, "availability": available, "reason": reason, "choices": choices})
}
