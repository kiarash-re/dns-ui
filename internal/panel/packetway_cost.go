package panel

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

const packetwayCostsSetting = "packetway_costs"

type packetwayCostSettings struct {
	Enabled bool                    `json:"enabled"`
	Tariffs []store.PacketwayTariff `json:"tariffs"`
}
type billablePath struct {
	edge int64
	tag  string
}

func (p *Panel) packetwayCosts(w http.ResponseWriter, r *http.Request) {
	var cfg packetwayCostSettings
	if err := p.DB.GetJSON(packetwayCostsSetting, &cfg); err != nil {
		writeErr(w, 500, "cost settings unavailable")
		return
	}
	if r.Method == http.MethodPut {
		var req struct {
			Enabled *bool                    `json:"enabled"`
			Tariffs *[]store.PacketwayTariff `json:"tariffs"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || req.Enabled == nil || dec.Decode(new(any)) != io.EOF {
			writeErr(w, 400, "invalid cost settings")
			return
		}
		cfg.Enabled = *req.Enabled
		if req.Tariffs != nil {
			cfg.Tariffs = *req.Tariffs
		}
		if len(cfg.Tariffs) > 128 {
			writeErr(w, 400, "too many tariffs")
			return
		}
		seen := map[billablePath]map[string]bool{}
		for _, t := range cfg.Tariffs {
			k := billablePath{t.Edge, t.Path}
			if !t.Valid() || seen[k][t.Effective] {
				writeErr(w, 400, "invalid or overlapping tariffs")
				return
			}
			if seen[k] == nil {
				seen[k] = map[string]bool{}
			}
			seen[k][t.Effective] = true
		}
		if p.DB.PutJSON(packetwayCostsSetting, cfg) != nil {
			writeErr(w, 500, "cost settings not saved")
			return
		}
		writeJSON(w, cfg)
		return
	}
	now := time.Now()
	active := map[billablePath]store.PacketwayTariff{}
	for _, t := range cfg.Tariffs {
		if !t.Valid() {
			writeErr(w, 500, "invalid stored tariff")
			return
		}
		zone, _ := time.LoadLocation(t.Zone)
		k := billablePath{t.Edge, t.Path}
		if t.Effective <= now.In(zone).Format(time.DateOnly) && t.Effective > active[k].Effective {
			active[k] = t
		}
	}
	forecasts := []store.PacketwayForecast{}
	daily := []map[string]any{}
	reason := "missing_tariff"
	available := false
	for _, t := range active {
		f, _, err := p.DB.PacketwayMeter(r.Context(), t, now, cfg.Enabled)
		if err != nil {
			writeErr(w, 503, "meter unavailable")
			return
		}
		forecasts = append(forecasts, f)
		zone, _ := time.LoadLocation(t.Zone)
		today := now.In(zone).Format(time.DateOnly)
		for day, b := range f.Daily {
			daily = append(daily, map[string]any{"day": day, "bytes": b, "path": t.Path, "provider": t.Provider, "currency": t.Currency, "partial": day == today})
		}
		if f.Reason == "" {
			available = true
		} else {
			reason = f.Reason
		}
	}
	if !cfg.Enabled {
		reason = "forecast_disabled"
	} else if available {
		reason = ""
	}
	writeJSON(w, map[string]any{"enabled": cfg.Enabled, "tariffs": cfg.Tariffs, "available": available, "reason": reason, "daily": daily, "forecasts": forecasts})
}
