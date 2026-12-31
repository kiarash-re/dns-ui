package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func (w *webServer) mcpClientsForAdmin(ctx context.Context, admin *store.Admin) ([]*store.Client, error) {
	if isSuperadmin(admin) {
		return w.p.DB.Clients()
	}
	cs, _, err := w.p.DB.SearchClients(ctx, store.ClientSearch{OwnerID: &admin.ID})
	return cs, err
}

func (w *webServer) registerClientMCP(s *mcp.Server, admin *store.Admin) {
	ro := mcpAnnotReadOnly
	wr := mcpAnnotWrite
	ds := mcpAnnotDestructive
	super := isSuperadmin(admin)

	s.RegisterTool(mcp.Tool{
		Name: "list_clients", Description: "List whitelisted clients, their IP ranges, allowed groups, limits, usage and expiry.",
		ReadOnly: true, Annotations: ro,
		Handler: func(ctx context.Context, _ json.RawMessage) (any, error) { return w.mcpClientsForAdmin(ctx, admin) },
	})

	s.RegisterTool(mcp.Tool{
		Name: "save_client", Description: "Create (id=0) or update (id>0) a whitelisted client.",
		ReadOnly: false, Annotations: wr,
		InputSchema: schema(map[string]any{
			"id":           map[string]any{"type": "integer"},
			"name":         map[string]any{"type": "string"},
			"enabled":      map[string]any{"type": "boolean"},
			"status":       map[string]any{"type": "string", "enum": []string{"active", "on_hold", "disabled"}},
			"on_hold_days": map[string]any{"type": "integer"},
			"template_id":  map[string]any{"type": "integer"},
			"next_plan":    map[string]any{"type": "object"},
			"ips":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"all_groups":   map[string]any{"type": "boolean"},
			"groups":       map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"limit_gb":     map[string]any{"type": "number"},
			"speed_mbps":   map[string]any{"type": "number"},
			"reset":        map[string]any{"type": "string", "enum": []string{"never", "month", "week", "day"}},
			"expires":      map[string]any{"type": "string", "description": "YYYY-MM-DD or empty"},
			"max_devices":  map[string]any{"type": "integer", "description": "Max auto-learned DoH/DoT device IPs (1-100, default 3)"},
		}, "name"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				ID         int64           `json:"id"`
				Name       string          `json:"name"`
				Enabled    *bool           `json:"enabled"`
				Status     string          `json:"status"`
				OnHoldDays *int            `json:"on_hold_days"`
				TemplateID int64           `json:"template_id"`
				NextPlan   *store.NextPlan `json:"next_plan"`
				IPs        []string        `json:"ips"`
				AllGroups  *bool           `json:"all_groups"`
				Groups     []int64         `json:"groups"`
				LimitGB    *float64        `json:"limit_gb"`
				SpeedMbps  *float64        `json:"speed_mbps"`
				Reset      string          `json:"reset"`
				Expires    *string         `json:"expires"`
				MaxDevices *int            `json:"max_devices"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			var c *store.Client
			if !super {
				defer w.p.lockOwner(admin.ID)()
			}
			var existing *store.Client
			if in.ID > 0 {
				var err error
				c, err = w.p.DB.Client(in.ID)
				if err != nil {
					return nil, errors.New("client not found")
				}
				if !canAccessClient(admin, c) {
					return nil, errors.New("forbidden")
				}
				cp := *c
				existing = &cp
			} else {
				c = &store.Client{
					Enabled:   true,
					Status:    "active",
					AllGroups: super,
					Reset:     "month",
				}
			}
			if in.TemplateID > 0 {
				tpl, err := w.p.DB.Template(in.TemplateID)
				if err != nil {
					return nil, errors.New("template not found")
				}
				if !templateAllowedForAdmin(admin, tpl) {
					return nil, errors.New("template is not allowed for this reseller")
				}
				applyTemplateToClient(c, tpl, time.Now())
			}

			if in.ID > 0 && in.IPs == nil {
				in.IPs = append([]string(nil), c.IPs...)
			}
			c.Name = strings.TrimSpace(in.Name)
			allowEmptyIPs := config.LoadGeneral(w.p.DB).ClientPortal
			if !allowEmptyIPs {
				for _, l := range config.LoadDNS(w.p.DB).Listeners {
					if l.Enabled && (l.Proto == "doh" || l.Proto == "dot") {
						allowEmptyIPs = true
						break
					}
				}
			}
			if c.Name == "" || (len(in.IPs) == 0 && !allowEmptyIPs) {
				return nil, errors.New("name and at least one IP or CIDR are required")
			}
			var clean []string
			seen := map[string]bool{}
			for _, ip := range in.IPs {
				norm, ok := validIPOrPrefix(ip)
				if !ok {
					return nil, fmt.Errorf("invalid IP or CIDR: %s", ip)
				}
				if !seen[norm] {
					seen[norm] = true
					clean = append(clean, norm)
				}
			}
			c.IPs = clean
			if in.Enabled != nil {
				c.Enabled = *in.Enabled
			}
			if in.Status != "" {
				c.Status = in.Status
			}
			if in.OnHoldDays != nil {
				c.OnHoldDays = *in.OnHoldDays
			}
			if in.NextPlan != nil {
				np, err := normalizeNextPlan(w.p.DB, ctx, admin, in.NextPlan, existing)
				if err != nil {
					return nil, fmt.Errorf("next_plan: %w", err)
				}
				c.NextPlan = np
			}
			if in.AllGroups != nil {
				c.AllGroups = *in.AllGroups
			} else if len(in.Groups) > 0 {
				c.AllGroups = false
			}
			if in.Groups != nil {
				c.Groups = in.Groups
			}
			if c.Groups == nil {
				c.Groups = []int64{}
			}
			if in.LimitGB != nil {
				if !finiteNonNeg(*in.LimitGB) {
					return nil, errors.New("limits cannot be negative")
				}
				c.LimitGB = *in.LimitGB
			}
			if in.SpeedMbps != nil {
				if !finiteNonNeg(*in.SpeedMbps) {
					return nil, errors.New("limits cannot be negative")
				}
				c.SpeedMbps = *in.SpeedMbps
			}
			if in.Reset != "" {
				switch in.Reset {
				case "never", "month", "week", "day":
					c.Reset = in.Reset
				default:
					return nil, errors.New("reset must be never, month, week, or day")
				}
			}
			if in.Expires != nil {
				exp := strings.TrimSpace(*in.Expires)
				if exp != "" {
					if _, err := time.Parse("2006-01-02", exp); err != nil {
						return nil, errors.New("expires must be YYYY-MM-DD or empty")
					}
				}
				c.Expires = exp
			}
			if in.MaxDevices != nil {
				if *in.MaxDevices < 0 || *in.MaxDevices > 100 {
					return nil, errors.New("max_devices must be between 1 and 100")
				}
				if *in.MaxDevices == 0 {
					c.MaxDevices = 3
				} else {
					c.MaxDevices = *in.MaxDevices
				}
			}
			if !super {
				ownerID := admin.ID
				c.OwnerID = &ownerID
				if err := validateResellerClient(ctx, w.p.DB, admin, c.AllGroups, c.Groups, c.LimitGB, c.NextPlan, existing, 0, 0); err != nil {
					return nil, err
				}
			}
			if err := w.p.DB.SaveClient(c); err != nil {
				return nil, err
			}
			w.p.syncClients(c.ID)
			return c, nil
		},
	})

	s.RegisterTool(mcp.Tool{
		Name: "apply_template", Description: "Apply a commercial plan template to an existing client by ID.",
		ReadOnly: false, Annotations: wr,
		InputSchema: schema(map[string]any{
			"client_id":   map[string]any{"type": "integer"},
			"template_id": map[string]any{"type": "integer"},
		}, "client_id", "template_id"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				ClientID   int64 `json:"client_id"`
				TemplateID int64 `json:"template_id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			if !super {
				defer w.p.lockOwner(admin.ID)()
			}
			c, err := w.p.DB.Client(in.ClientID)
			if err != nil {
				return nil, errors.New("client not found")
			}
			if !canAccessClient(admin, c) {
				return nil, errors.New("forbidden")
			}
			tpl, err := w.p.DB.Template(in.TemplateID)
			if err != nil {
				return nil, errors.New("template not found")
			}
			if !templateAllowedForAdmin(admin, tpl) {
				return nil, errors.New("template is not allowed for this reseller")
			}
			existing := *c
			applyTemplateToClient(c, tpl, time.Now())
			if !super {
				if err := validateResellerClient(ctx, w.p.DB, admin, c.AllGroups, c.Groups, c.LimitGB, c.NextPlan, &existing, 0, 0); err != nil {
					return nil, err
				}
			}
			if err := w.p.DB.SaveClient(c); err != nil {
				return nil, err
			}
			w.p.syncClients(c.ID)
			return c, nil
		},
	})

	s.RegisterTool(mcp.Tool{
		Name: "delete_client", Description: "Delete a whitelisted client by ID.",
		ReadOnly: false, Annotations: ds,
		InputSchema: schema(map[string]any{"id": map[string]any{"type": "integer"}}, "id"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			c, err := w.p.DB.Client(in.ID)
			if err != nil {
				return nil, errors.New("client not found")
			}
			if !canAccessClient(admin, c) {
				return nil, errors.New("forbidden")
			}
			if err := w.p.DB.DeleteClient(in.ID); err != nil {
				return nil, err
			}
			w.p.syncClients(in.ID)
			return map[string]bool{"ok": true}, nil
		},
	})

	s.RegisterTool(mcp.Tool{
		Name: "reset_client_usage", Description: "Zero a client's data usage counter and start a new billing period.",
		ReadOnly: false, Annotations: wr,
		InputSchema: schema(map[string]any{"id": map[string]any{"type": "integer"}}, "id"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			c, err := w.p.DB.Client(in.ID)
			if err != nil {
				return nil, errors.New("client not found")
			}
			if !canAccessClient(admin, c) {
				return nil, errors.New("forbidden")
			}
			if err := w.p.DB.ResetClientUsage(in.ID); err != nil {
				return nil, err
			}
			w.p.syncClients(in.ID)
			return w.p.DB.Client(in.ID)
		},
	})
}
