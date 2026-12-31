package panel

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/webhook"
	"github.com/jackc/pgx/v5/pgconn"
)

func (w *webServer) federationRoutes() []route { return newFederationHub(w, false).routes() }

func (h *federationHub) routes() []route {
	external := []param{p("external_id", "path", "string", true, "Billing subscription identifier")}
	const shardBody = `{"name":"West","base_url":"https://west.example.org/panel","api_token":"","region":"eu","enabled":true,"max_clients":10000,"weight":100}`
	rs := []route{
		{Method: "GET", Path: "/overview", Title: "Live shard health and capacity", h: h.overviewFleet},
		{Method: "GET", Path: "/shards", Title: "List shards", h: h.listShards},
		{Method: "POST", Path: "/shards", Title: "Register a shard", Body: shardBody, h: h.saveShard},
		{Method: "PUT", Path: "/shards/{id}", Title: "Edit a shard", Desc: "Changing base_url requires a new api_token. Otherwise a blank token keeps the current credential.", Params: []param{idParam}, Body: shardBody, h: h.saveShard},
		{Method: "DELETE", Path: "/shards/{id}", Title: "Remove a shard and its local mappings", Params: []param{idParam}, h: h.deleteShard},
		{Method: "POST", Path: "/shards/{id}/test", Title: "Probe a shard", Params: []param{idParam}, h: h.testShard},
		{Method: "GET", Path: "/clients", Title: "Search federated clients", Params: []param{p("q", "query", "string", false, "External ID, username or plan"), p("shard_id", "query", "integer", false, "Owning shard"), p("status", "query", "string", false, "Client status"), p("page", "query", "integer", false, "Page starting at 1"), p("limit", "query", "integer", false, "1 to 200")}, h: h.searchClients},
		{Method: "POST", Path: "/clients/provision", Title: "Provision a federated client", Desc: "Supply Idempotency-Key or order_id. Returns the local mapping. Omit shard_id for automatic placement.", Body: `{"external_id":"sub1","order_id":"order1","username":"Alice","plan_name":"Gold","region":"eu","days":30,"limit_gb":100,"max_devices":3}`, h: h.provision},
		{Method: "POST", Path: "/clients/{external_id}/renew", Title: "Renew a subscription", Desc: "Use Idempotency-Key or order_id for safe retries. The hub caches successful responses in memory for 24 hours.", Params: external, Body: `{"add_days":30,"add_gb":50,"reset_usage":false}`, h: h.clientAction("renew")},
		{Method: "POST", Path: "/clients/{external_id}/suspend", Title: "Suspend a subscription", Params: external, h: h.clientAction("suspend")},
		{Method: "POST", Path: "/clients/{external_id}/unsuspend", Title: "Reactivate a subscription", Params: external, h: h.clientAction("unsuspend")},
		{Method: "DELETE", Path: "/clients/{external_id}", Title: "Delete a federated client", Params: external, h: h.clientAction("delete")},
		{Method: "GET", Path: "/clients/{external_id}/usage", Title: "Read live subscription usage", Params: external, h: h.clientAction("usage")},
	}
	for i := range rs {
		rs[i].Auth = "admin"
		rs[i].Group = "Federation"
		rs[i].Path = "/federation" + rs[i].Path
	}
	return rs
}

func federationDBError(rw http.ResponseWriter, err error) {
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, store.ErrFederationTokenRequired):
		writeErr(rw, 400, store.ErrFederationTokenRequired.Error())
	case errors.Is(err, store.ErrNotFound):
		writeErr(rw, 404, "federation record not found")
	case errors.As(err, &pgErr) && pgErr.Code == "23505":
		writeErr(rw, 409, "federation record already exists")
	default:
		writeErr(rw, 500, "federation storage error")
	}
}

func (h *federationHub) overviewFleet(rw http.ResponseWriter, r *http.Request) {
	shards, err := h.fleet(r.Context(), false, 0)
	if err != nil {
		federationDBError(rw, err)
		return
	}
	var total, active, capacity, headroom, healthy, enabled int
	for _, s := range shards {
		if !s.Enabled {
			continue
		}
		enabled++
		capacity += s.MaxClients
		total += s.LastClients
		active += s.LastActiveClients
		if s.LastStatus == "ok" && !s.Stale {
			healthy++
			headroom += max(0, s.MaxClients-s.LastClients)
		}
	}
	writeJSON(rw, map[string]any{"shards": shards, "total_shards": len(shards), "enabled_shards": enabled, "healthy_shards": healthy,
		"total_clients": total, "active_clients": active, "capacity": capacity, "headroom": headroom})
}

func (h *federationHub) listShards(rw http.ResponseWriter, r *http.Request) {
	shards, err := h.p.DB.ListFederationShards(r.Context())
	if err != nil {
		federationDBError(rw, err)
		return
	}
	writeJSON(rw, shards)
}

func (h *federationHub) saveShard(rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	db := h.p.DB
	secret := h.p.relaySecret()
	s := &store.FederationShard{Enabled: true, Weight: 100, MaxClients: 10000}
	event := "shard.create"
	if r.Method == "PUT" {
		var err error
		s, err = db.GetFederationShard(ctx, pathID(r), secret)
		if err != nil {
			federationDBError(rw, err)
			return
		}
		event = "shard.update"
	}
	in := struct {
		Name       string `json:"name"`
		BaseURL    string `json:"base_url"`
		APIToken   string `json:"api_token"`
		Region     string `json:"region"`
		Enabled    bool   `json:"enabled"`
		MaxClients int    `json:"max_clients"`
		Weight     int    `json:"weight"`
	}{s.Name, s.BaseURL, "", s.Region, s.Enabled, s.MaxClients, s.Weight}
	if !commercialInput(rw, r, &in) {
		return
	}
	base, err := federationURL(in.BaseURL, h.allowLoopback)
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	in.APIToken = strings.TrimSpace(in.APIToken)
	if in.APIToken != "" {
		s.APIToken = in.APIToken
	} else if r.Method == "PUT" {
		oldBase, err := federationURL(s.BaseURL, h.allowLoopback)
		if err != nil || oldBase != base {
			writeErr(rw, 400, store.ErrFederationTokenRequired.Error())
			return
		}
	}
	s.Name, s.BaseURL, s.Region = strings.TrimSpace(in.Name), base, strings.TrimSpace(in.Region)
	s.Enabled, s.MaxClients, s.Weight = in.Enabled, in.MaxClients, in.Weight
	if s.Name == "" || len(s.Name) > 256 || len(s.Region) > 128 || s.MaxClients < 1 || s.MaxClients > 1<<31-1 || s.Weight < 1 || s.Weight > 1<<31-1 ||
		s.APIToken == "" || len(s.APIToken) > 4096 || strings.ContainsAny(s.APIToken, " \t\r\n") || strings.Contains(s.Name, s.APIToken) || strings.Contains(base, s.APIToken) || strings.Contains(s.Region, s.APIToken) {
		writeErr(rw, 400, "invalid shard settings")
		return
	}
	if r.Method == "POST" {
		err = db.CreateFederationShard(ctx, s, secret)
	} else {
		s.APIToken = in.APIToken
		err = db.UpdateFederationShard(ctx, s, secret)
	}
	if err != nil {
		federationDBError(rw, err)
		return
	}
	h.resetCircuit(s.ID)
	h.auditFederation(r, event, s.ID, 0)
	writeJSON(rw, s)
}

func (h *federationHub) resetCircuit(id int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.circuits, id)
}

func (h *federationHub) deleteShard(rw http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	if err := h.p.DB.DeleteFederationShard(r.Context(), id); err != nil {
		federationDBError(rw, err)
		return
	}
	h.resetCircuit(id)
	h.auditFederation(r, "shard.delete", id, 0)
	writeJSON(rw, map[string]bool{"ok": true})
}

func (h *federationHub) testShard(rw http.ResponseWriter, r *http.Request) {
	s, err := h.refreshShard(r.Context(), store.FederationShard{ID: pathID(r)})
	if err != nil {
		federationDBError(rw, err)
		return
	}
	h.auditFederation(r, "shard.test", s.ID, 0)
	writeJSON(rw, s)
}

func (h *federationHub) searchClients(rw http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	in := store.FederationClientSearch{Query: q.Get("q"), Status: q.Get("status"), Page: 1, Limit: 50}
	var err error
	if q.Get("shard_id") != "" {
		in.ShardID, err = strconv.ParseInt(q.Get("shard_id"), 10, 64)
	}
	if err == nil && q.Get("page") != "" {
		in.Page, err = strconv.Atoi(q.Get("page"))
	}
	if err == nil && q.Get("limit") != "" {
		in.Limit, err = strconv.Atoi(q.Get("limit"))
	}
	if err != nil {
		writeErr(rw, 400, "invalid search parameters")
		return
	}
	items, total, err := h.p.DB.SearchFederationClients(r.Context(), in)
	if errors.Is(err, store.ErrClientSearch) {
		writeErr(rw, 400, "invalid search parameters")
		return
	}
	if err != nil {
		federationDBError(rw, err)
		return
	}
	writeJSON(rw, map[string]any{"items": items, "total": total, "page": in.Page, "limit": in.Limit})
}

type peerProvision struct {
	Name       string  `json:"name"`
	Days       int     `json:"days"`
	LimitGB    float64 `json:"limit_gb"`
	MaxDevices int     `json:"max_devices"`
	IP         string  `json:"ip"`
	Groups     []int64 `json:"groups"`
	Note       string  `json:"note"`
}

type federationOrder struct {
	peerProvision
	ExternalID string `json:"external_id"`
	OrderID    string `json:"order_id"`
	Username   string `json:"username"`
	PlanName   string `json:"plan_name"`
	ShardID    int64  `json:"shard_id"`
	Region     string `json:"region"`
}

func (h *federationHub) provision(rw http.ResponseWriter, r *http.Request) {
	var in federationOrder
	if !commercialInput(rw, r, &in) {
		return
	}
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	in.OrderID = strings.TrimSpace(in.OrderID)
	if key == "" {
		key = in.OrderID
	}
	in.ExternalID = strings.TrimSpace(in.ExternalID)
	in.Name = strings.TrimSpace(in.Name)
	in.Username = strings.TrimSpace(in.Username)
	if in.Name == "" {
		in.Name = in.Username
	}
	if in.Username == "" {
		in.Username = in.Name
	}
	if key == "" || len(in.OrderID) > 256 || strings.ContainsAny(key, "\r\n") || in.ExternalID == "" || len(in.ExternalID) > 256 || strings.Contains(in.ExternalID, "/") || in.ExternalID == "." || in.ExternalID == ".." || in.ShardID < 0 {
		writeErr(rw, 400, "provide a valid external_id and order_id or Idempotency-Key")
		return
	}
	digest := commercialFingerprint(in)
	hash := hex.EncodeToString(digest[:])
	ctx, db := r.Context(), h.p.DB
	defer h.lockSubscription(in.ExternalID)()
	var s *store.FederationShard
	c, err := db.GetFederationClientByIdempotencyKey(ctx, key)
	if err == nil {
		if c.RequestHash != hash || c.ExternalID != in.ExternalID {
			writeErr(rw, 409, "order parameters differ")
			return
		}
		if c.RemoteClientID != 0 {
			writeJSON(rw, c)
			return
		}
		s, err = db.GetFederationShard(ctx, c.ShardID, h.p.relaySecret())
		if err != nil {
			federationDBError(rw, err)
			return
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		federationDBError(rw, err)
		return
	} else {
		if _, err := db.GetFederationClientByExternalID(ctx, in.ExternalID); err == nil {
			writeErr(rw, 409, "external_id already assigned")
			return
		} else if !errors.Is(err, store.ErrNotFound) {
			federationDBError(rw, err)
			return
		}
		if in.Name == "" || len(in.Name) > 256 || len(in.Username) > 256 || in.Days < 1 || in.Days > 3650 || in.LimitGB < 0 || in.MaxDevices < 0 || in.MaxDevices > 100 {
			writeErr(rw, 400, "invalid subscription details")
			return
		}
		shards, err := h.fleet(ctx, true, in.ShardID)
		if err != nil {
			federationDBError(rw, err)
			return
		}
		c = &store.FederationClient{ExternalID: in.ExternalID, Username: in.Username, PlanName: in.PlanName, Status: "pending", IdempotencyKey: key, RequestHash: hash}
		for {
			best, err := SelectBestShard(shards, in.Region, in.ShardID)
			if err != nil {
				writeErr(rw, 503, err.Error())
				return
			}
			c.ShardID = best.ID
			s, err = db.GetFederationShard(ctx, c.ShardID, h.p.relaySecret())
			if err != nil {
				federationDBError(rw, err)
				return
			}
			for _, value := range []string{in.ExternalID, in.Name, in.Username, in.PlanName, in.Note, key} {
				if strings.Contains(value, s.APIToken) {
					writeErr(rw, 400, "invalid subscription details")
					return
				}
			}
			err = db.ReserveFederationClient(ctx, c, best.UpdatedAt)
			if errors.Is(err, store.ErrFederationFull) {
				// Another order may have reserved the last slot during the probe.
				for i := range shards {
					if shards[i].ID == best.ID {
						shards[i].Stale = true
						break
					}
				}
				continue
			}
			if err != nil {
				federationDBError(rw, err)
				return
			}
			break
		}
	}
	if !s.Enabled {
		writeErr(rw, 503, "shard disabled")
		return
	}
	var out struct {
		ID int64 `json:"id"`
	}
	_, err = h.guarded(ctx, s.ID, func() error {
		if err := h.request(ctx, *s, "POST", "/commercial/clients/provision", key, in.peerProvision, &out); err != nil {
			return err
		}
		if out.ID <= 0 {
			return errShardUnavailable
		}
		return nil
	})
	if err != nil {
		// Keep uncertain outcomes pinned to the same peer for safe retries.
		if status, ok := errors.AsType[shardHTTPError](err); ok && status.definitive() {
			if dbErr := db.DeleteFederationClient(ctx, c.ID); dbErr != nil {
				federationDBError(rw, dbErr)
				return
			}
		}
		h.peerError(rw, err)
		return
	}
	c.RemoteClientID, c.Status = out.ID, "active"
	if err := db.UpsertFederationClient(ctx, c); err != nil {
		federationDBError(rw, err)
		return
	}
	h.auditFederation(r, "client.provision", s.ID, c.ID)
	h.commercialEvent(r, webhook.EventCommercialProvisioned, c)
	writeJSON(rw, c)
}

func (h *federationHub) commercialEvent(r *http.Request, event string, c *store.FederationClient) {
	h.p.emitWebhook(event, map[string]any{"client_id": c.RemoteClientID, "owner_id": adminID(r), "shard_id": c.ShardID, "external_id": c.ExternalID})
}

type federationUsage struct {
	ID             *int64   `json:"id,omitempty"`
	ClientID       *int64   `json:"client_id,omitempty"`
	Name           string   `json:"name"`
	Enabled        bool     `json:"enabled"`
	Status         string   `json:"status"`
	UsedBytes      int64    `json:"used_bytes"`
	LimitGB        float64  `json:"limit_gb"`
	RemainingBytes int64    `json:"remaining_bytes"`
	Expires        string   `json:"expires"`
	IPs            []string `json:"ips"`
	PortalURL      string   `json:"portal_url"`
}

type federationRenewal struct {
	OrderID string  `json:"order_id,omitempty"`
	Days    int     `json:"add_days"`
	GB      float64 `json:"add_gb"`
	Reset   bool    `json:"reset_usage"`
}

type federationRenewalReceipt struct {
	fingerprint [sha256.Size]byte
	response    store.FederationClient
	until       time.Time // zero while the peer call is in progress
}

// Same-subscription retries already hold lockSubscription. Reserve the key
// before peer I/O so a different subscription cannot claim it concurrently.
func (h *federationHub) beginRenewal(rw http.ResponseWriter, key string, clientID int64, in federationRenewal) bool {
	fingerprint := commercialFingerprint(struct {
		ClientID int64
		federationRenewal
	}{clientID, in})
	h.mu.Lock()
	now := time.Now()
	if rec, ok := h.renewals[key]; ok && (rec.until.IsZero() || now.Before(rec.until)) {
		h.mu.Unlock()
		if rec.fingerprint != fingerprint || rec.until.IsZero() {
			writeErr(rw, 409, "renewal parameters differ from previous request")
		} else {
			writeJSON(rw, rec.response)
		}
		return false
	}
	if len(h.renewals) >= commercialTotalLimit {
		for k, rec := range h.renewals {
			if !rec.until.IsZero() && !now.Before(rec.until) {
				delete(h.renewals, k)
			}
		}
		if len(h.renewals) >= commercialTotalLimit {
			h.mu.Unlock()
			writeErr(rw, 503, "renewal cache full")
			return false
		}
	}
	h.renewals[key] = federationRenewalReceipt{fingerprint: fingerprint}
	h.mu.Unlock()
	return true
}

func (h *federationHub) finishRenewal(key string, response *store.FederationClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if response == nil {
		delete(h.renewals, key)
		return
	}
	rec := h.renewals[key]
	rec.response = *response
	rec.until = time.Now().Add(24 * time.Hour)
	h.renewals[key] = rec
}

func (h *federationHub) clientAction(action string) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		ctx, db := r.Context(), h.p.DB
		external := r.PathValue("external_id")
		defer h.lockSubscription(external)()
		c, err := db.GetFederationClientByExternalID(ctx, external)
		if err != nil {
			federationDBError(rw, err)
			return
		}
		if c.RemoteClientID <= 0 {
			writeErr(rw, 409, "provisioning pending")
			return
		}
		method, path := r.Method, fmt.Sprintf("/clients/%d", c.RemoteClientID)
		var usage federationUsage
		var body, out any
		var key string
		var renewed *store.FederationClient
		switch action {
		case "usage":
			path, out = "/commercial"+path+"/usage", &usage
		case "renew":
			var renewal federationRenewal
			if !commercialInput(rw, r, &renewal) {
				return
			}
			key = strings.TrimSpace(r.Header.Get("Idempotency-Key"))
			renewal.OrderID = strings.TrimSpace(renewal.OrderID)
			if key == "" {
				key = renewal.OrderID
			}
			if len(renewal.OrderID) > 256 || strings.ContainsAny(key, "\r\n") {
				writeErr(rw, 400, "invalid renewal key")
				return
			}
			if key != "" {
				if !h.beginRenewal(rw, key, c.ID, renewal) {
					return
				}
				defer func() { h.finishRenewal(key, renewed) }()
			}
			renewal.OrderID = "" // The commercial peer accepts only the header.
			path, body, out = "/commercial"+path+"/renew", renewal, &usage
		case "suspend", "unsuspend":
			method, body = "PATCH", map[string]bool{"enabled": action == "unsuspend"}
		}
		s, err := db.GetFederationShard(ctx, c.ShardID, h.p.relaySecret())
		if err != nil {
			federationDBError(rw, err)
			return
		}
		if !s.Enabled {
			writeErr(rw, 503, "shard disabled")
			return
		}
		_, err = h.guarded(ctx, s.ID, func() error { return h.request(ctx, *s, method, path, key, body, out) })
		if action == "delete" && errors.Is(err, shardHTTPError(http.StatusNotFound)) {
			err = nil
		}
		if err != nil {
			h.peerError(rw, err)
			return
		}
		if (usage.ID != nil && *usage.ID != c.RemoteClientID) || (usage.ClientID != nil && *usage.ClientID != c.RemoteClientID) {
			h.peerError(rw, errShardUnavailable)
			return
		}
		switch action {
		case "usage":
			h.auditFederation(r, "client.usage", s.ID, c.ID)
			writeJSON(rw, usage)
			return
		case "delete":
			err = db.DeleteFederationClient(ctx, c.ID)
		default:
			switch action {
			case "suspend":
				c.Status = "suspended"
			case "unsuspend":
				c.Status = "active"
			case "renew":
				switch usage.Status {
				case "active", "on_hold", "expired", "limited":
					c.Status = usage.Status
				case "disabled":
					c.Status = "suspended"
				}
			}
			err = db.UpdateFederationClientStatus(ctx, c.ID, c.Status)
		}
		if err != nil {
			federationDBError(rw, err)
			return
		}
		h.auditFederation(r, "client."+action, s.ID, c.ID)
		if action == "renew" {
			renewed = c
			h.commercialEvent(r, webhook.EventCommercialRenewed, c)
		}
		if action == "delete" {
			writeJSON(rw, map[string]bool{"ok": true})
			return
		}
		writeJSON(rw, c)
	}
}
