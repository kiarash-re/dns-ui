package panel

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/abuse"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/probe"
)

type packetSettings struct {
	Revision  int64                  `json:"revision"`
	Admission dnssrv.AdmissionConfig `json:"admission"`
	Abuse     abuse.Config           `json:"abuse"`
	Path      probe.PathConfig       `json:"path"`
}

func (p *Panel) packetSettings() (packetSettings, error) {
	c := packetSettings{Admission: dnssrv.AdmissionConfig{Mode: "off"}, Abuse: abuse.Config{Mode: "report"}, Path: probe.DefaultPathConfig()}
	err := p.DB.GetJSON("packetway_a", &c)
	return c, err
}

func (p *Panel) activeActions() ([]abuse.Action, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return (abuse.Store{Pool: p.DB.Pool}).Active(ctx)
}

type packetStat struct {
	Resolver int64 `json:"resolver_id"`
	dnssrv.AdmissionStat
}

func (p *Panel) packetTelemetry(now time.Time) ([]packetStat, []abuse.Decision) {
	var stats []packetStat
	var incidents []abuse.Decision
	add := func(id int64, rows []dnssrv.AdmissionStat, events []abuse.Decision) {
		for _, r := range rows {
			stats = append(stats, packetStat{id, r})
		}
		incidents = append(incidents, events...)
	}
	if p.DNS != nil {
		add(p.localNodeID.Load(), p.DNS.AdmissionStats(), p.DNS.Incidents(now))
	}
	if p.nodes != nil {
		p.nodes.mu.Lock()
		defer p.nodes.mu.Unlock()
		for id, n := range p.nodes.remote {
			n.mu.Lock()
			if n.err == "" && n.hello.Config == n.cfg.Version {
				add(id, n.hello.Admission, n.hello.Incidents)
			}
			n.mu.Unlock()
		}
	}
	return stats, incidents
}

func (w *webServer) packetWayGet(rw http.ResponseWriter, r *http.Request) {
	p := w.p
	cfg, err := p.packetSettings()
	if err != nil {
		http.Error(rw, "settings unavailable", 503)
		return
	}
	actions, err := (abuse.Store{Pool: p.DB.Pool}).List(r.Context(), 500)
	if err != nil {
		http.Error(rw, "review unavailable", 503)
		return
	}
	now := time.Now()
	stats, _ := p.packetTelemetry(now)
	rw.Header().Set("Cache-Control", "no-store")
	writeJSON(rw, map[string]any{"settings": cfg, "stats": stats, "actions": actions, "health": p.PathHealthObservations(now), "coverage": p.PathBetaReady(now)})
}

func packetDecode(rw http.ResponseWriter, r *http.Request, dst any) bool {
	d := json.NewDecoder(http.MaxBytesReader(rw, r.Body, 65536))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		http.Error(rw, "invalid request", 400)
		return false
	}
	return true
}

func (w *webServer) packetWayPut(rw http.ResponseWriter, r *http.Request) {
	var c packetSettings
	if !packetDecode(rw, r, &c) {
		return
	}
	c.Path.Normalize()
	if c.Admission.Mode == "" || c.Admission.Validate() != nil || c.Abuse.Validate() != nil || c.Path.Validate() != nil || len(c.Admission.Exceptions) > 256 || len(c.Abuse.Exclusions) > 256 || c.Admission.QPS > 1000000 || c.Admission.Burst > 1000000 || c.Admission.Ceiling > 10000000 {
		http.Error(rw, "invalid PacketWay settings", 400)
		return
	}
	p := w.p
	p.packetMu.Lock()
	defer p.packetMu.Unlock()
	if c.Path.Enabled {
		ns, e := p.DB.Nodes()
		gs, g := p.DB.Groups()
		if e != nil || g != nil {
			http.Error(rw, "inventory unavailable", 503)
			return
		}
		if err := p.validatePathConfigAgainstStore(c.Path, ns, gs); err != nil {
			http.Error(rw, err.Error(), 400)
			return
		}
	}
	old, err := p.packetSettings()
	if err != nil {
		http.Error(rw, "settings unavailable", 503)
		return
	}
	if old.Revision != c.Revision {
		http.Error(rw, "revision conflict", 409)
		return
	}
	c.Revision++
	ctx := r.Context()
	tx, err := p.DB.Pool.Begin(ctx)
	if err != nil {
		http.Error(rw, "storage unavailable", 503)
		return
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `INSERT INTO settings(key,value) VALUES ('packetway_a',$1) ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE (settings.value->>'revision')::bigint=$2`, c, old.Revision)
	if err != nil {
		http.Error(rw, "settings save failed", 503)
		return
	}
	if tag.RowsAffected() != 1 {
		http.Error(rw, "revision conflict", 409)
		return
	}
	if c.Abuse.Mode == "report" || c.Abuse.Mode == "off" {
		_, err = tx.Exec(ctx, `UPDATE abuse_actions SET released_at=now() WHERE released_at IS NULL AND expires_at>now() AND action!='report'`)
	}
	if err != nil || tx.Commit(ctx) != nil {
		http.Error(rw, "settings save failed", 503)
		return
	}
	st := p.pathState()
	st.mu.Lock()
	st.hasReport = false
	st.records = nil
	st.mu.Unlock()
	p.cachePathConfig(c.Path)
	if err := p.rebuild(); err != nil {
		http.Error(rw, "saved, reconciliation failed", 503)
		return
	}
	writeJSON(rw, c)
}

func (w *webServer) packetWayRelease(rw http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if !packetDecode(rw, r, &req) {
		return
	}
	if req.ID == "" || len(req.ID) > 128 {
		http.Error(rw, "invalid action", 400)
		return
	}
	p := w.p
	p.packetMu.Lock()
	defer p.packetMu.Unlock()
	ok, err := (abuse.Store{Pool: p.DB.Pool}).Release(r.Context(), req.ID, time.Now().UTC())
	if err != nil {
		http.Error(rw, "release failed", 503)
		return
	}
	if !ok {
		http.Error(rw, "unknown or released action", 404)
		return
	}
	if err := p.rebuild(); err != nil {
		http.Error(rw, "released, reconciliation failed", 503)
		return
	}
	writeJSON(rw, map[string]bool{"released": true})
}

func (p *Panel) runIncidents(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			_, events := p.packetTelemetry(now)
			if len(events) > 0 {
				if err := p.recordIncidents(ctx, events, now.UTC()); err != nil && p.Log != nil {
					p.Log.Warn("PacketWay evidence unavailable", "err", err)
				}
			}
		}
	}
}

func (p *Panel) recordIncidents(ctx context.Context, events []abuse.Decision, now time.Time) error {
	p.packetMu.Lock()
	defer p.packetMu.Unlock()
	cfg, err := p.packetSettings()
	if err != nil || cfg.Abuse.Mode == "off" || cfg.Admission.Mode == "off" {
		return err
	}
	changed := false
	defer func() {
		if changed {
			p.Rebuild()
		}
	}()
	for _, d := range events {
		if !d.Address.IsValid() || d.End.After(now) || now.Sub(d.End) >= abuse.Window ||
			!d.Start.Equal(d.Start.UTC().Truncate(abuse.Window)) || d.End.Sub(d.Start) != 2*abuse.Window ||
			cfg.Abuse.Excluded(d.Address) {
			continue
		}
		subject := "ip:" + d.Address.String()
		identified := false
		if p.DNS != nil {
			if c, ok := p.DNS.ClientForIP(d.Address); ok && c != nil {
				identified = true
				subject = fmt.Sprintf("client:%d", c.ID)
			}
		}
		if d.Subject != subject || d.IncidentID != fmt.Sprintf("%s:%d", subject, d.Start.Unix()) {
			continue
		}
		kind := "report"
		ttl := 2 * time.Minute
		if cfg.Abuse.Mode == "throttle" || cfg.Abuse.Mode == "block" {
			kind = "throttle"
		}
		if identified && cfg.Abuse.Mode == "block" {
			var prior bool
			err = p.DB.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM abuse_actions WHERE subject=$1 AND identified AND action='throttle' AND released_at IS NULL AND window_end<=$2 AND window_end>$3)`, subject, d.Start, now.Add(-24*time.Hour)).Scan(&prior)
			if err != nil {
				return err
			}
			if prior {
				kind = "block"
				ttl = 5 * time.Minute
			}
		}
		x := abuse.Action{ID: rand.Text(), IncidentID: d.IncidentID, Subject: subject, Address: d.Address, Identified: identified, Reason: "sustained volume spike and admission saturation", WindowStart: d.Start, WindowEnd: d.End, Action: kind, Issuer: "packetway", IssuedAt: now, ExpiresAt: now.Add(ttl)}
		inserted, err := (abuse.Store{Pool: p.DB.Pool}).Insert(ctx, x)
		if err != nil {
			return err
		}
		changed = changed || inserted && kind != "report"
	}
	return nil
}
