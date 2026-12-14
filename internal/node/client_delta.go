package node

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"

	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
)

func (s *Server) runApplyClientDelta(delta engine.ClientDelta) (engine.Config, error) {
	if s.applyDeltaFn != nil {
		return s.applyDeltaFn(delta)
	}
	if s.eng == nil {
		return engine.Config{}, engine.ErrClientGeneration
	}
	return s.eng.ApplyClientDelta(delta)
}

func (s *Server) clientDelta(w http.ResponseWriter, r *http.Request) {
	var delta engine.ClientDelta
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&delta); err != nil {
		http.Error(w, "invalid client delta", http.StatusBadRequest)
		return
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	s.mu.Lock()
	degraded := s.degraded
	s.mu.Unlock()
	if degraded {
		writeJSON(w, map[string]bool{"ok": false})
		return
	}
	var before engine.Config
	if s.eng != nil {
		before = s.eng.Config()
	}
	applied := s.effectiveAppliedRev()
	if applied.Version != before.Version || applied.ClientRevision != before.ClientRevision {
		writeJSON(w, map[string]bool{"ok": false})
		return
	}
	cfg, err := s.runApplyClientDelta(delta)
	if errors.Is(err, engine.ErrClientGeneration) {
		writeJSON(w, map[string]bool{"ok": false})
		return
	}
	if err != nil {
		s.mu.Lock()
		if delta.Version > 0 && delta.Version == before.Version && delta.Revision > before.ClientRevision {
			if delta.Version > s.desiredRev.Version || (delta.Version == s.desiredRev.Version && delta.Revision > s.desiredRev.ClientRevision) {
				s.desiredRev = ConfigRevision{Version: delta.Version, ClientRevision: delta.Revision}
			}
		}
		s.applyErr = err.Error()
		s.mu.Unlock()
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if s.dns != nil && cfg.ClientRevision != before.ClientRevision {
		if p := s.dns.Policy(); p != nil {
			clients := make([]dnssrv.ClientUpdate, 0, len(delta.Upsert))
			for _, c := range delta.Upsert {
				rule := &dnssrv.ClientRule{ID: c.ID, Name: c.Name, AuthKey: c.AuthKey, MaxDevices: c.MaxDevices, All: c.All,
					Blocked: c.Blocked, Groups: make(map[int64]bool, len(c.Groups))}
				rule.OnHold.Store(c.OnHold)
				for _, g := range c.Groups {
					rule.Groups[g] = true
				}
				clients = append(clients, dnssrv.ClientUpdate{Rule: rule, IPs: c.IPs})
			}
			removed := make([]int64, 0, len(delta.Remove))
			for id := range delta.Remove {
				removed = append(removed, id)
			}
			s.dns.UpdateClients(clients, removed)
		}
	}
	afterRev := ConfigRevision{Version: cfg.Version, ClientRevision: cfg.ClientRevision}
	s.mu.Lock()
	if cfg.ClientRevision != before.ClientRevision || !s.hasAppliedCfg {
		s.appliedRev = afterRev
		s.appliedCfg = cloneConfig(cfg)
		s.hasAppliedCfg = true
	}
	if afterRev.Version > s.desiredRev.Version || (afterRev.Version == s.desiredRev.Version && afterRev.ClientRevision >= s.desiredRev.ClientRevision) {
		s.desiredRev = afterRev
		s.applyErr = ""
	}
	needSave := cfg.ClientRevision != before.ClientRevision || s.durableRev != afterRev || s.saveErr != ""
	s.mu.Unlock()
	if needSave {
		if err := s.runSaveConfig(cfg, nil); err != nil {
			s.mu.Lock()
			s.saveErr = "save config: " + err.Error()
			s.mu.Unlock()
			http.Error(w, "could not save client configuration", http.StatusBadGateway)
			return
		}
		s.mu.Lock()
		s.durableRev = afterRev
		s.saveErr = ""
		s.mu.Unlock()
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) saveConfig(cfg engine.Config) error {
	if s.dir == "" {
		return nil
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.saveConfigBytes(data)
}

func (s *Server) saveConfigBytes(data []byte) error {
	if s.dir == "" {
		return nil
	}
	tmp, err := os.CreateTemp(s.dir, ".config-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(s.dir, "config.json")); err != nil {
		return err
	}
	if d, err := os.Open(s.dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (c *Client) ApplyClientDelta(ctx context.Context, delta engine.ClientDelta) error {
	var res struct {
		OK bool `json:"ok"`
	}
	if err := c.do(ctx, http.MethodPost, "/v1/clients/delta", delta, &res); err != nil {
		return err
	}
	if !res.OK {
		return engine.ErrClientGeneration
	}
	return nil
}

// SyncClientDelta uses the newest supported client API and falls back to full
// configuration for rate changes that the old PATCH cannot apply.
func (c *Client) SyncClientDelta(ctx context.Context, cfg engine.Config, delta engine.ClientDelta) error {
	opts := c.opts
	opts.defaults()
	ctx, cancel := context.WithTimeout(ctx, opts.ConfigSyncTimeout)
	defer cancel()
	err := c.ApplyClientDelta(ctx, delta)
	if errors.Is(err, ErrUnsupported) {
		err = c.PatchClients(ctx, cfg.Clients)
		if errors.Is(err, ErrUnsupported) || (err == nil && len(delta.Throttle) != 0) {
			return c.PutConfig(ctx, cfg)
		}
	}
	if errors.Is(err, engine.ErrClientGeneration) {
		return c.PutConfig(ctx, cfg)
	}
	return err
}
