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

func (s *Server) clientDelta(w http.ResponseWriter, r *http.Request) {
	var delta engine.ClientDelta
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&delta); err != nil {
		http.Error(w, "invalid client delta", http.StatusBadRequest)
		return
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	before := s.eng.Config()
	cfg, err := s.eng.ApplyClientDelta(delta)
	if errors.Is(err, engine.ErrClientGeneration) {
		writeJSON(w, map[string]bool{"ok": false})
		return
	}
	if err != nil {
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
	if err := s.saveConfig(cfg); err != nil {
		http.Error(w, "could not save client configuration", http.StatusBadGateway)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) saveConfig(cfg engine.Config) error {
	if s.dir == "" {
		return nil
	}
	tmp, err := os.CreateTemp(s.dir, ".config-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := json.NewEncoder(tmp).Encode(cfg); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(s.dir, "config.json"))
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
