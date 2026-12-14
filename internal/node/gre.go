package node

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/gre"
)

const (
	defaultGRECommitTimeoutSec = 45
	minGRECommitTimeoutSec     = 15
	maxGRECommitTimeoutSec     = 180
)

// GREApplyRequest configures a node-side management GRE4/GRE6 interface.
// When Staged is true, the node arms a dead-man's-switch timer that automatically
// rolls back the interface if Commit is not received before CommitTimeoutSec.
type GREApplyRequest struct {
	Spec             gre.Spec `json:"spec"`
	Staged           bool     `json:"staged"`
	CommitTimeoutSec int      `json:"commit_timeout_sec,omitempty"`
}

// GREStatusResponse reports the node's current GRE management tunnel state.
type GREStatusResponse struct {
	Configured      bool                `json:"configured"`
	Committed       *gre.Spec           `json:"committed,omitempty"`
	Staged          *gre.Spec           `json:"staged,omitempty"`
	StagedExpiresAt int64               `json:"staged_expires_at,omitempty"`
	Interface       gre.InterfaceStatus `json:"interface"`
	Preflight       gre.PreflightResult `json:"preflight"`
	Error           string              `json:"error,omitempty"`
}

type greController struct {
	mu                sync.Mutex
	mgr               *gre.Manager
	log               *slog.Logger
	filePath          string
	committed         *gre.Spec
	staged            *gre.Spec
	stagedPrev        *gre.Spec
	stagedTimer       *time.Timer
	stagedExpiresAt   time.Time
	stagedGen         uint64
	testCommitTimeout time.Duration // optional override for fast unit tests
}

func newGREController(filePath string, mgr *gre.Manager, log *slog.Logger) *greController {
	if mgr == nil {
		mgr = gre.NewManager(nil)
	}
	if log == nil {
		log = slog.Default()
	}
	return &greController{
		mgr:      mgr,
		log:      log,
		filePath: filePath,
	}
}

func cloneGRESpec(s *gre.Spec) *gre.Spec {
	if s == nil {
		return nil
	}
	cp := *s
	return &cp
}

func (c *greController) commitTimeout(sec int) time.Duration {
	if c.testCommitTimeout > 0 {
		return c.testCommitTimeout
	}
	if sec <= 0 {
		sec = defaultGRECommitTimeoutSec
	}
	if sec < minGRECommitTimeoutSec {
		sec = minGRECommitTimeoutSec
	}
	if sec > maxGRECommitTimeoutSec {
		sec = maxGRECommitTimeoutSec
	}
	return time.Duration(sec) * time.Second
}

func (c *greController) persistSpec(spec gre.Spec) error {
	if c.filePath == "" {
		return nil
	}
	b, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return err
	}
	tmp := c.filePath + ".tmp"
	if err := writeFileSync(tmp, b); err != nil {
		return err
	}
	if err := os.Rename(tmp, c.filePath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// LoadAndEnsure loads the persisted gre.json (if any) and ensures the interface is up.
func (c *greController) LoadAndEnsure(ctx context.Context) error {
	if c.filePath == "" {
		return nil
	}
	b, err := os.ReadFile(c.filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var spec gre.Spec
	if err := json.Unmarshal(b, &spec); err != nil {
		return fmt.Errorf("parse %s: %w", c.filePath, err)
	}
	if err := spec.Validate(); err != nil {
		return fmt.Errorf("invalid saved GRE spec: %w", err)
	}
	c.mu.Lock()
	c.committed = cloneGRESpec(&spec)
	c.mu.Unlock()

	ensureCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, err = c.mgr.Ensure(ensureCtx, spec)
	return err
}

// Watchdog periodically ensures the committed GRE interface remains up and configured.
func (c *greController) Watchdog(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.mu.Lock()
			if c.staged != nil || c.committed == nil {
				c.mu.Unlock()
				continue
			}
			spec := *c.committed
			ensureCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			recreated, err := c.mgr.Ensure(ensureCtx, spec)
			cancel()
			c.mu.Unlock()
			if err != nil {
				c.log.Warn("GRE watchdog ensure failed", "iface", spec.Interface, "err", err)
			} else if recreated {
				c.log.Info("GRE watchdog recreated interface", "iface", spec.Interface)
			}
		}
	}
}

func (c *greController) stopTimerLocked() {
	if c.stagedTimer != nil {
		c.stagedTimer.Stop()
		c.stagedTimer = nil
	}
	c.stagedGen++
}

func (c *greController) Apply(ctx context.Context, req GREApplyRequest) (GREStatusResponse, error) {
	if err := req.Spec.Validate(); err != nil {
		return GREStatusResponse{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if req.Staged {
		c.stopTimerLocked()
		// Clean up any prior un-committed staged interface if its name differs from both
		// the new staged interface and the committed interface.
		if c.staged != nil && c.staged.Interface != req.Spec.Interface &&
			(c.committed == nil || c.staged.Interface != c.committed.Interface) {
			_ = c.mgr.Delete(ctx, c.staged.Interface)
		}
		prev := cloneGRESpec(c.committed)
		if err := c.mgr.Apply(ctx, req.Spec); err != nil {
			if prev != nil && prev.Interface == req.Spec.Interface {
				_ = c.mgr.Apply(ctx, *prev)
			}
			return GREStatusResponse{}, err
		}
		timeout := c.commitTimeout(req.CommitTimeoutSec)
		c.stagedPrev = prev
		c.staged = cloneGRESpec(&req.Spec)
		c.stagedExpiresAt = time.Now().Add(timeout)
		gen := c.stagedGen
		c.stagedTimer = time.AfterFunc(timeout, func() {
			c.autoRollback(gen)
		})
		return c.statusLocked(ctx, req.Spec.Mode), nil
	}

	// Non-staged immediate apply.
	c.stopTimerLocked()
	var prevIface string
	if c.committed != nil {
		prevIface = c.committed.Interface
	}
	if c.staged != nil && c.staged.Interface != req.Spec.Interface && c.staged.Interface != prevIface {
		_ = c.mgr.Delete(ctx, c.staged.Interface)
	}
	c.staged = nil
	c.stagedPrev = nil
	c.stagedExpiresAt = time.Time{}

	if err := c.mgr.Apply(ctx, req.Spec); err != nil {
		return GREStatusResponse{}, err
	}
	if err := c.persistSpec(req.Spec); err != nil {
		return GREStatusResponse{}, fmt.Errorf("persist GRE config: %w", err)
	}
	if prevIface != "" && prevIface != req.Spec.Interface {
		_ = c.mgr.Delete(ctx, prevIface)
	}
	c.committed = cloneGRESpec(&req.Spec)
	return c.statusLocked(ctx, req.Spec.Mode), nil
}

func (c *greController) autoRollback(gen uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.staged == nil || c.stagedGen != gen {
		return
	}
	iface := c.staged.Interface
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := c.rollbackLocked(ctx)
	if err != nil {
		c.log.Warn("staged GRE dead-man's-switch rollback had error", "iface", iface, "err", err)
	} else {
		c.log.Warn("staged GRE timed out without commit; rolled back", "iface", iface)
	}
}

var errNoStagedGRE = errors.New("no staged GRE configuration to commit")

func (c *greController) Commit(ctx context.Context) (GREStatusResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.staged == nil {
		return GREStatusResponse{}, errNoStagedGRE
	}
	next := *c.staged
	prev := c.stagedPrev

	// Persist gre.json BEFORE disarming the dead-man's-switch timer so an I/O failure
	// leaves automatic rollback protection intact.
	if err := c.persistSpec(next); err != nil {
		return GREStatusResponse{}, fmt.Errorf("persist GRE config: %w", err)
	}
	c.stopTimerLocked()
	if prev != nil && prev.Interface != "" && prev.Interface != next.Interface {
		_ = c.mgr.Delete(ctx, prev.Interface)
	}
	c.committed = cloneGRESpec(&next)
	c.staged = nil
	c.stagedPrev = nil
	c.stagedExpiresAt = time.Time{}
	return c.statusLocked(ctx, next.Mode), nil
}

func (c *greController) Rollback(ctx context.Context) (GREStatusResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	err := c.rollbackLocked(ctx)
	mode := ""
	if c.committed != nil {
		mode = c.committed.Mode
	}
	st := c.statusLocked(ctx, mode)
	if err != nil {
		st.Error = err.Error()
	}
	return st, err
}

func (c *greController) rollbackLocked(ctx context.Context) error {
	c.stopTimerLocked()
	var firstErr error
	if c.staged != nil {
		if err := c.mgr.Delete(ctx, c.staged.Interface); err != nil {
			firstErr = err
		}
		if c.stagedPrev != nil {
			if err := c.mgr.Apply(ctx, *c.stagedPrev); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	c.staged = nil
	c.stagedPrev = nil
	c.stagedExpiresAt = time.Time{}
	return firstErr
}

func (c *greController) Delete(ctx context.Context) (GREStatusResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.stopTimerLocked()
	var firstErr error
	deleted := map[string]bool{}
	for _, sp := range []*gre.Spec{c.staged, c.committed} {
		if sp != nil && sp.Interface != "" && !deleted[sp.Interface] {
			deleted[sp.Interface] = true
			if err := c.mgr.Delete(ctx, sp.Interface); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	if c.filePath != "" {
		if err := os.Remove(c.filePath); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	c.staged = nil
	c.stagedPrev = nil
	c.stagedExpiresAt = time.Time{}
	c.committed = nil
	st := c.statusLocked(ctx, gre.ModeGRE4)
	if firstErr != nil {
		st.Error = firstErr.Error()
	}
	return st, firstErr
}

func (c *greController) Status(ctx context.Context, mode string) GREStatusResponse {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.statusLocked(ctx, mode)
}

func (c *greController) statusLocked(ctx context.Context, mode string) GREStatusResponse {
	resp := GREStatusResponse{
		Configured: c.committed != nil || c.staged != nil,
		Committed:  cloneGRESpec(c.committed),
		Staged:     cloneGRESpec(c.staged),
	}
	if c.staged != nil && !c.stagedExpiresAt.IsZero() {
		resp.StagedExpiresAt = c.stagedExpiresAt.Unix()
	}
	active := c.staged
	if active == nil {
		active = c.committed
	}
	if active != nil {
		resp.Interface = c.mgr.Status(ctx, active.Interface)
		if mode == "" {
			mode = active.Mode
		}
	}
	if strings.TrimSpace(mode) == "" {
		mode = gre.ModeGRE4
	}
	resp.Preflight = c.mgr.Preflight(ctx, mode)
	return resp
}

// ---- Node HTTP Handlers ----

func (s *Server) getMgmtGRE(w http.ResponseWriter, r *http.Request) {
	if s.gre == nil {
		http.Error(w, "GRE controller not available", http.StatusServiceUnavailable)
		return
	}
	mode := strings.TrimSpace(r.URL.Query().Get("mode"))
	writeJSON(w, s.gre.Status(r.Context(), mode))
}

func (s *Server) putMgmtGRE(w http.ResponseWriter, r *http.Request) {
	if s.gre == nil {
		http.Error(w, "GRE controller not available", http.StatusServiceUnavailable)
		return
	}
	var req GREApplyRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid request body: " + err.Error()})
		return
	}
	if err := req.Spec.Validate(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	st, err := s.gre.Apply(r.Context(), req)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, st)
}

func (s *Server) commitMgmtGRE(w http.ResponseWriter, r *http.Request) {
	if s.gre == nil {
		http.Error(w, "GRE controller not available", http.StatusServiceUnavailable)
		return
	}
	st, err := s.gre.Commit(r.Context())
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, errNoStagedGRE) {
			code = http.StatusConflict
		}
		w.WriteHeader(code)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, st)
}

func (s *Server) rollbackMgmtGRE(w http.ResponseWriter, r *http.Request) {
	if s.gre == nil {
		http.Error(w, "GRE controller not available", http.StatusServiceUnavailable)
		return
	}
	st, err := s.gre.Rollback(r.Context())
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, st)
}

func (s *Server) deleteMgmtGRE(w http.ResponseWriter, r *http.Request) {
	if s.gre == nil {
		http.Error(w, "GRE controller not available", http.StatusServiceUnavailable)
		return
	}
	st, err := s.gre.Delete(r.Context())
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, st)
}

// ---- Node Client Methods ----

// GetMgmtGRE fetches the node's current GRE management tunnel status and preflight check.
func (c *Client) GetMgmtGRE(ctx context.Context) (GREStatusResponse, error) {
	var out GREStatusResponse
	err := c.do(ctx, http.MethodGet, "/v1/mgmt/gre", nil, &out)
	return out, err
}

// PutMgmtGRE applies a GRE4/GRE6 tunnel specification on the remote node (staged or immediate).
func (c *Client) PutMgmtGRE(ctx context.Context, req GREApplyRequest) (GREStatusResponse, error) {
	var out GREStatusResponse
	err := c.do(ctx, http.MethodPut, "/v1/mgmt/gre", req, &out)
	return out, err
}

// CommitMgmtGRE commits a staged GRE tunnel on the remote node, cancelling its dead-man's-switch.
func (c *Client) CommitMgmtGRE(ctx context.Context) (GREStatusResponse, error) {
	var out GREStatusResponse
	err := c.do(ctx, http.MethodPost, "/v1/mgmt/gre/commit", nil, &out)
	return out, err
}

// RollbackMgmtGRE explicitly rolls back a staged GRE tunnel on the remote node.
func (c *Client) RollbackMgmtGRE(ctx context.Context) (GREStatusResponse, error) {
	var out GREStatusResponse
	err := c.do(ctx, http.MethodPost, "/v1/mgmt/gre/rollback", nil, &out)
	return out, err
}

// DeleteMgmtGRE removes any configured GRE management tunnel and its persisted config on the remote node.
func (c *Client) DeleteMgmtGRE(ctx context.Context) (GREStatusResponse, error) {
	var out GREStatusResponse
	err := c.do(ctx, http.MethodDelete, "/v1/mgmt/gre", nil, &out)
	return out, err
}

// DiagEcho sends an uncompressed payload of size bytes to /v1/diag/echo and verifies the echoed size and SHA-256.
// Used to validate MTU and fragmentation health across a GRE tunnel.
func (c *Client) DiagEcho(ctx context.Context, size int) error {
	if size <= 0 {
		size = 4096
	}
	data := bytes.Repeat([]byte("dns-ui!!"), (size+7)/8)[:size]
	wantSHA := fmt.Sprintf("%x", sha256.Sum256(data))
	wantLen := strconv.Itoa(len(data))
	path := fmt.Sprintf("/v1/diag/echo?resp_bytes=%d&compress=0", size)
	check := func(h http.Header, b []byte) error {
		if len(b) != size || h.Get("X-DNS-UI-Diag-Bytes") != wantLen || h.Get("X-DNS-UI-Diag-SHA256") != wantSHA {
			return errors.New("diag echo payload mismatch")
		}
		return nil
	}
	return c.do(ctx, http.MethodPost, path, rawBody{data: data, gzip: false}, check)
}
