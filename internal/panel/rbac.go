package panel

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

const adminObjKey ctxKey = 2

func reqAdmin(r *http.Request) *store.Admin {
	if a, ok := r.Context().Value(adminObjKey).(*store.Admin); ok && a != nil {
		return a
	}
	return nil
}

func isSuperadmin(a *store.Admin) bool {
	return a != nil && a.IsSuperadmin()
}

func (w *webServer) requireSuperadmin(h http.HandlerFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		a := reqAdmin(r)
		if !isSuperadmin(a) {
			writeErr(rw, http.StatusForbidden, "superadmin access required")
			return
		}
		h(rw, r)
	}
}

func canAccessClient(a *store.Admin, c *store.Client) bool {
	if isSuperadmin(a) {
		return true
	}
	return a != nil && c != nil && c.OwnerID != nil && *c.OwnerID == a.ID
}

func allowedGroupSet(a *store.Admin) map[int64]bool {
	set := make(map[int64]bool, len(a.AllowedGroupIDs))
	for _, gid := range a.AllowedGroupIDs {
		set[gid] = true
	}
	return set
}

// validateResellerClient enforces a reseller's allowed_group_ids, max_clients, and max_traffic_gb quotas.
func validateResellerClient(ctx context.Context, db *store.DB, a *store.Admin, allGroups bool, groups []int64, newLimitGB float64, existing *store.Client, extraClients int, extraLimitGB float64) error {
	if isSuperadmin(a) {
		return nil
	}
	if a == nil {
		return errors.New("unauthorized")
	}
	allowed := allowedGroupSet(a)
	if len(allowed) == 0 {
		return errors.New("reseller has no allowed DNS groups")
	}
	if allGroups {
		return errors.New("resellers cannot assign all DNS groups")
	}
	if len(groups) == 0 {
		return errors.New("select at least one allowed DNS group")
	}
	for _, gid := range groups {
		if !allowed[gid] {
			return fmt.Errorf("DNS group %d is not allowed for this reseller", gid)
		}
	}
	if a.MaxTrafficGB > 0 && newLimitGB <= 0 {
		return errors.New("resellers with a traffic quota must set a positive GB limit on clients")
	}
	if a.MaxClients > 0 || a.MaxTrafficGB > 0 {
		curCount, curAllocGB, _, err := db.OwnerQuotaUsage(ctx, a.ID)
		if err != nil {
			return err
		}
		deltaCount := extraClients
		if existing == nil {
			deltaCount++
		}
		if a.MaxClients > 0 && curCount+deltaCount > a.MaxClients {
			return fmt.Errorf("reseller client limit reached (%d / %d)", curCount, a.MaxClients)
		}
		prevGB := 0.0
		if existing != nil {
			prevGB = existing.LimitGB
		}
		nextAllocGB := curAllocGB - prevGB + newLimitGB + extraLimitGB
		if a.MaxTrafficGB > 0 && nextAllocGB > a.MaxTrafficGB+1e-9 {
			return fmt.Errorf("reseller traffic quota exceeded (%.1f / %.1f GB)", nextAllocGB, a.MaxTrafficGB)
		}
	}
	return nil
}

func templateAllowedForAdmin(a *store.Admin, t *store.Template) bool {
	if isSuperadmin(a) {
		return true
	}
	if a == nil || t == nil || t.AllGroups || len(t.Groups) == 0 {
		return false
	}
	allowed := allowedGroupSet(a)
	if len(allowed) == 0 {
		return false
	}
	for _, gid := range t.Groups {
		if !allowed[gid] {
			return false
		}
	}
	if a.MaxTrafficGB > 0 && t.LimitGB <= 0 {
		return false
	}
	return true
}
