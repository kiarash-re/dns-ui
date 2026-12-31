package panel

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/webhook"
	"github.com/jackc/pgx/v5"
)

func (w *webServer) commercialRoutes() []route {
	shop := &commercialAPI{webServer: w}
	return []route{
		{Method: "POST", Path: "/commercial/clients/provision", Group: "Commercial", Title: "Provision a client", Auth: "admin", AllowReseller: true,
			Desc: "Supply external_order_id or Idempotency-Key. Retries are scoped to this admin for up to 24 hours in memory. The optional note is not stored. Returns auth_key and portal_url.",
			Body: `{"external_order_id":"order-1","name":"Customer","days":30,"limit_gb":100,"max_devices":2,"ip":"1.2.3.4","groups":[1],"note":""}`, h: shop.provision},
		{Method: "POST", Path: "/commercial/clients/{id}/renew", Group: "Commercial", Title: "Renew a client", Auth: "admin", AllowReseller: true, Params: []param{idParam},
			Desc: "Use Idempotency-Key for safe retries of the same renewal.", Body: `{"add_days":30,"add_gb":50,"reset_usage":false}`, h: shop.renew},
		{Method: "POST", Path: "/commercial/clients/{id}/ip", Group: "Commercial", Title: "Bind or unbind a client IP", Auth: "admin", AllowReseller: true, Params: []param{idParam},
			Body: `{"action":"bind","ip":"1.2.3.4"}`, h: shop.updateIP},
		{Method: "GET", Path: "/commercial/clients/{id}/usage", Group: "Commercial", Title: "Client usage and portal URL", Auth: "admin", AllowReseller: true, Params: []param{idParam}, h: shop.usage},
	}
}

// A mux owns its bounded retry cache. A receipt never contains credentials.
// Mutations hold lockOwner across lookup, commit and receipt insertion.
type commercialAPI struct {
	*webServer
	mu     sync.Mutex
	orders map[int64]commercialBucket
	used   int // includes slots reserved for writes in progress
}

const (
	commercialTenantLimit = 512
	commercialTotalLimit  = 8192
)

type commercialBucket map[commercialKey]commercialReceipt

type commercialKey struct {
	renewal       bool // Provision and renewal have independent HTTP key namespaces.
	externalOrder bool // Order IDs and HTTP keys are independent namespaces.
	key           string
}

type commercialReceipt struct {
	id          int64
	until       time.Time
	fingerprint [sha256.Size]byte
}

// The inputs are decoded JSON structs containing only finite numbers,
// booleans, strings and group IDs. Encoding them canonicalizes JSON syntax.
func commercialFingerprint(in any) [sha256.Size]byte {
	body, _ := json.Marshal(in)
	return sha256.Sum256(body)
}

func (s *commercialAPI) lookup(adminID int64, key commercialKey) commercialReceipt {
	s.mu.Lock()
	defer s.mu.Unlock()
	bucket := s.orders[adminID]
	rec, ok := bucket[key]
	if ok && !time.Now().Before(rec.until) {
		delete(bucket, key)
		s.used--
		if len(bucket) == 0 {
			delete(s.orders, adminID)
		}
		return commercialReceipt{}
	}
	return rec
}

// reserve claims space for all identifiers of one new order before the DB
// write. The caller holds lockOwner until it calls finish with the receipt
// (or an empty receipt on failure). No cache lock is held during database I/O.
func (s *commercialAPI) reserve(adminID int64, keys ...commercialKey) (finish func(commercialReceipt)) {
	keys = slices.DeleteFunc(keys, func(k commercialKey) bool { return k.key == "" })
	if len(keys) == 0 {
		return func(commercialReceipt) {}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.orders == nil {
		s.orders = make(map[int64]commercialBucket)
	}
	if s.used+len(keys) > commercialTotalLimit {
		now := time.Now()
		for tenant, bucket := range s.orders {
			for k, rec := range bucket {
				if !now.Before(rec.until) {
					delete(bucket, k)
					s.used--
				}
			}
			if len(bucket) == 0 {
				delete(s.orders, tenant)
			}
		}
	}

	bucket := s.orders[adminID]
	// Under either limit we can only replace this tenant's own entries.
	replace := max(len(bucket)+len(keys)-commercialTenantLimit, s.used+len(keys)-commercialTotalLimit)
	if replace > len(bucket) {
		return nil
	}
	var displaced commercialBucket
	if replace > 0 {
		displaced = make(commercialBucket, replace)
		for range replace {
			var oldest commercialKey
			for k, rec := range bucket {
				if oldest.key == "" || rec.until.Before(bucket[oldest].until) {
					oldest = k
				}
			}
			displaced[oldest] = bucket[oldest]
			delete(bucket, oldest)
		}
	}
	s.used += len(keys) - len(displaced)
	return func(rec commercialReceipt) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if rec.id == 0 {
			s.used -= len(keys) - len(displaced)
			for k, rec := range displaced {
				bucket[k] = rec
			}
		} else {
			if bucket == nil {
				bucket = make(commercialBucket)
			}
			if rec.until.IsZero() {
				rec.until = time.Now().Add(24 * time.Hour)
			}
			for _, k := range keys {
				bucket[k] = rec
			}
		}
		if len(bucket) > 0 {
			s.orders[adminID] = bucket
		}
	}
}

func commercialInput(rw http.ResponseWriter, r *http.Request, in any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(rw, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(in) != nil || dec.Decode(&struct{}{}) != io.EOF || len(r.Header.Get("Idempotency-Key")) > 256 {
		writeErr(rw, 400, "invalid commercial request")
		return false
	}
	return true
}

func commercialIP(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	return addr, addr.IsGlobalUnicast() && !addr.IsPrivate() && isUsableClientIP(addr)
}

func (s *commercialAPI) client(rw http.ResponseWriter, r *http.Request, id int64) *store.Client {
	c, err := s.p.DB.Client(id)
	if err != nil || !canAccessClient(reqAdmin(r), c) {
		writeErr(rw, 404, "no such client")
		return nil
	}
	return c
}

func (s *commercialAPI) respond(rw http.ResponseWriter, r *http.Request, c *store.Client, provision bool) {
	out := map[string]any{
		"id": c.ID, "name": c.Name, "enabled": c.Enabled, "status": c.EffectiveStatus(time.Now()),
		"used_bytes": c.UsedBytes, "limit_gb": c.LimitGB, "remaining_bytes": portalRemainingBytes(c),
		"expires": c.Expires, "ips": c.IPs, "portal_url": s.portalURL(r, c.AuthKey),
	}
	if provision {
		out["auth_key"] = c.AuthKey
	}
	writeJSON(rw, out)
}

func (s *commercialAPI) changed(r *http.Request, c *store.Client, event string) {
	s.p.syncClients(c.ID)
	s.audit(r, "change", event, fmt.Sprintf("client_id=%d admin_id=%d", c.ID, reqAdmin(r).ID), "saved")
	s.p.emitWebhook(event, map[string]any{"client_id": c.ID, "owner_id": c.OwnerID})
}

func (s *commercialAPI) provision(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Order      string  `json:"external_order_id"`
		Name       string  `json:"name"`
		Days       int     `json:"days"`
		LimitGB    float64 `json:"limit_gb"`
		MaxDevices int     `json:"max_devices"`
		IP         string  `json:"ip"`
		Groups     []int64 `json:"groups"`
		Note       string  `json:"note"`
	}
	if !commercialInput(rw, r, &in) {
		return
	}
	a := reqAdmin(r)
	header := commercialKey{key: strings.TrimSpace(r.Header.Get("Idempotency-Key"))}
	order := commercialKey{externalOrder: true, key: strings.TrimSpace(in.Order)}
	if len(order.key) > 256 || (header.key == "" && order.key == "") {
		writeErr(rw, 400, "provide external_order_id or Idempotency-Key")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	in.Order = order.key
	in.Note = strings.TrimSpace(in.Note)
	in.IP = strings.TrimSpace(in.IP)
	ip, validIP := commercialIP(in.IP)
	if validIP {
		in.IP = ip.String()
	}
	if in.MaxDevices == 0 {
		in.MaxDevices = 3
	}
	if len(in.Groups) == 0 {
		in.Groups = nil
	}
	slices.Sort(in.Groups)
	fingerprint := commercialFingerprint(in)

	defer s.p.lockOwner(a.ID)()
	h, o := s.lookup(a.ID, header), s.lookup(a.ID, order)
	if h.id != 0 && o.id != 0 && h.id != o.id {
		writeErr(rw, 409, "conflicting order identifiers")
		return
	}
	if id := max(h.id, o.id); id != 0 {
		c := s.client(rw, r, id)
		if c == nil {
			return
		}
		if (h.id != 0 && h.fingerprint != fingerprint) || (o.id != 0 && o.fingerprint != fingerprint) {
			writeErr(rw, 409, "order parameters differ from previous request")
			return
		}
		// A retry by external order may introduce a new HTTP key. Bind
		// it to the same receipt without extending the original expiry.
		if h.id == 0 && header.key != "" {
			finish := s.reserve(a.ID, header)
			if finish == nil {
				writeErr(rw, http.StatusServiceUnavailable, "order cache full")
				return
			}
			finish(o)
		}
		s.respond(rw, r, c, true)
		return
	}
	if in.Name == "" || len(in.Name) > 256 || in.Days < 1 || in.Days > 3650 || !finiteNonNeg(in.LimitGB) || in.LimitGB*1e9 >= math.MaxInt64 || in.MaxDevices < 0 || in.MaxDevices > 100 {
		writeErr(rw, 400, "invalid client name, duration or limits")
		return
	}
	c := &store.Client{Name: in.Name, OwnerID: &a.ID, Enabled: true, Status: "active", Reset: "never",
		LimitGB: in.LimitGB, MaxDevices: in.MaxDevices, Expires: time.Now().UTC().AddDate(0, 0, in.Days).Format(time.DateOnly),
		Groups: filterValidGroups(s.p.DB, in.Groups), AllGroups: isSuperadmin(a) && len(in.Groups) == 0, AuthKey: store.RandomAlnum(24)}
	if len(c.Groups) != len(in.Groups) {
		writeErr(rw, 400, "invalid DNS groups")
		return
	}
	if in.IP != "" {
		if !validIP {
			writeErr(rw, 400, "invalid client IP")
			return
		}
		c.IPs = []string{ip.String()}
	}
	if err := validateResellerClient(r.Context(), s.p.DB, a, c.AllGroups, c.Groups, c.LimitGB, nil, nil, 0, 0); err != nil {
		writeErr(rw, 403, "client exceeds reseller permissions or quota")
		return
	}
	finish := s.reserve(a.ID, header, order)
	if finish == nil {
		writeErr(rw, http.StatusServiceUnavailable, "order cache full")
		return
	}
	if err := s.p.DB.SaveClient(c); err != nil {
		finish(commercialReceipt{})
		writeErr(rw, 409, "could not provision client")
		return
	}
	finish(commercialReceipt{id: c.ID, fingerprint: fingerprint})
	s.changed(r, c, webhook.EventCommercialProvisioned)
	s.respond(rw, r, c, true)
}

func (s *commercialAPI) usage(rw http.ResponseWriter, r *http.Request) {
	if c := s.client(rw, r, pathID(r)); c != nil {
		s.respond(rw, r, c, false)
	}
}

func (s *commercialAPI) renew(rw http.ResponseWriter, r *http.Request) {
	a := reqAdmin(r)
	defer s.p.lockOwner(a.ID)()
	c := s.client(rw, r, pathID(r))
	if c == nil {
		return
	}
	var in struct {
		Days  int     `json:"add_days"`
		GB    float64 `json:"add_gb"`
		Reset bool    `json:"reset_usage"`
	}
	if !commercialInput(rw, r, &in) {
		return
	}
	key := commercialKey{renewal: true, key: strings.TrimSpace(r.Header.Get("Idempotency-Key"))}
	fingerprint := commercialFingerprint(in)
	if rec := s.lookup(a.ID, key); rec.id != 0 {
		if rec.id != c.ID || rec.fingerprint != fingerprint {
			writeErr(rw, 409, "renewal parameters differ from previous request")
			return
		}
		s.respond(rw, r, c, false)
		return
	}
	if in.Days < 0 || in.Days > 3650 || !finiteNonNeg(in.GB) || (c.LimitGB+in.GB)*1e9 >= math.MaxInt64 || (in.Days == 0 && in.GB == 0 && !in.Reset) {
		writeErr(rw, 400, "invalid renewal")
		return
	}
	now := time.Now().UTC()
	expires := c.Expires
	if in.Days > 0 {
		base, err := time.Parse(time.DateOnly, c.Expires)
		if err != nil || base.Before(now) {
			base = now
		}
		expires = base.AddDate(0, 0, in.Days).Format(time.DateOnly)
	}
	if err := validateResellerClient(r.Context(), s.p.DB, a, c.AllGroups, c.Groups, c.LimitGB+in.GB, c.NextPlan, c, 0, 0); err != nil {
		writeErr(rw, 403, "renewal exceeds reseller permissions or quota")
		return
	}
	finish := s.reserve(a.ID, key)
	if finish == nil {
		writeErr(rw, http.StatusServiceUnavailable, "order cache full")
		return
	}
	// The quota change and optional reset must commit together. Compare the
	// previous owner and plan to avoid overwriting a concurrent admin edit.
	db := s.p.DB
	err := db.WithWritePermit(r.Context(), func(ctx context.Context) error {
		return store.RetryTx(ctx, db.Pool, 3, func(tx pgx.Tx) error {
			if c.OwnerID != nil && in.GB > 0 {
				// Serialize allocation with the store's other quota writers.
				var quota float64
				if err := tx.QueryRow(ctx, `SELECT CASE WHEN role='reseller' THEN max_traffic_gb ELSE 0 END
					FROM admins WHERE id=$1 FOR NO KEY UPDATE`, c.OwnerID).Scan(&quota); err != nil {
					return err
				}
				if quota > 0 {
					var total float64
					if err := tx.QueryRow(ctx, `SELECT SUM(GREATEST(limit_gb + CASE WHEN id=$2 THEN $3::float8 ELSE 0 END,
						COALESCE((next_plan->>'limit_gb')::float8,0))) FROM clients WHERE owner_id=$1`, c.OwnerID, c.ID, in.GB).Scan(&total); err != nil {
						return err
					}
					if total > quota+1e-9 {
						return store.ErrOwnerQuota
					}
				}
			}
			return tx.QueryRow(ctx, `UPDATE clients SET expires=$1,limit_gb=limit_gb+$2,
				used_bytes=CASE WHEN $3 THEN 0 ELSE used_bytes END,
				period_start=CASE WHEN $3 THEN $4 ELSE period_start END,
				status=CASE WHEN enabled AND status IN ('expired','limited') THEN 'active' ELSE status END
				WHERE id=$5 AND owner_id IS NOT DISTINCT FROM $6 AND expires=$7 AND limit_gb=$8
				RETURNING used_bytes`, expires, in.GB, in.Reset, now, c.ID, c.OwnerID, c.Expires, c.LimitGB).Scan(&c.UsedBytes)
		})
	})
	if err != nil {
		finish(commercialReceipt{})
		if errors.Is(err, store.ErrOwnerQuota) {
			writeErr(rw, 403, "reseller quota exceeded")
			return
		}
		writeErr(rw, 409, "could not renew client")
		return
	}
	c.Expires = expires
	c.LimitGB += in.GB
	finish(commercialReceipt{id: c.ID, fingerprint: fingerprint})
	s.changed(r, c, webhook.EventCommercialRenewed)
	s.respond(rw, r, c, false)
}

func (s *commercialAPI) updateIP(rw http.ResponseWriter, r *http.Request) {
	defer s.p.lockOwner(reqAdmin(r).ID)()
	c := s.client(rw, r, pathID(r))
	if c == nil {
		return
	}
	var in struct {
		Action string `json:"action"`
		IP     string `json:"ip"`
	}
	if !commercialInput(rw, r, &in) {
		return
	}
	addr, ok := commercialIP(in.IP)
	if !ok || (in.Action != "bind" && in.Action != "unbind") {
		writeErr(rw, 400, "invalid IP action or address")
		return
	}
	ip := addr.String()
	oldIPs := slices.Clone(c.IPs)
	oldAuth := c.AuthIP
	if in.Action == "bind" {
		if ipOverlapsList(addr, c.IPs) {
			s.respond(rw, r, c, false)
			return
		}
		if len(c.IPs) >= c.EffectiveMaxDevices() {
			writeErr(rw, 409, "device limit reached")
			return
		}
		c.IPs = append(c.IPs, ip)
	} else {
		// A /32 or /128 is one device. Never remove an entire subnet.
		hostPrefix := netip.PrefixFrom(addr, addr.BitLen()).String()
		c.IPs = slices.DeleteFunc(c.IPs, func(v string) bool { return v == ip || v == hostPrefix })
		if c.AuthIP == ip {
			c.AuthIP = ""
		}
		if len(c.IPs) == len(oldIPs) && c.AuthIP == oldAuth {
			s.respond(rw, r, c, false)
			return
		}
	}
	// Keep the database exclusion constraint authoritative, and never replace
	// another tenant's IPs or a concurrent portal registration.
	result, err := s.p.DB.Pool.Exec(r.Context(), `UPDATE clients SET ips=$1::jsonb,auth_ip=$2
		WHERE id=$3 AND owner_id IS NOT DISTINCT FROM $4 AND ips=$5::jsonb AND max_devices=$6 AND auth_ip=$7`,
		c.IPs, c.AuthIP, c.ID, c.OwnerID, oldIPs, c.MaxDevices, oldAuth)
	if err != nil || result.RowsAffected() != 1 {
		writeErr(rw, 409, "could not update client IP")
		return
	}
	s.changed(r, c, webhook.EventCommercialIPUpdated)
	s.respond(rw, r, c, false)
}
