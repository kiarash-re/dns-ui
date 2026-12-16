package panel

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Sir-MmD/dns-ui/internal/geo"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"golang.org/x/net/publicsuffix"
)

// EffectiveRoute describes which group (or DIRECT/global_bypass) wins for a domain
// under the runtime matcher eligibility rules.
type EffectiveRoute struct {
	GroupID   int64    `json:"group_id"`
	GroupName string   `json:"group_name"`
	Layer     string   `json:"layer"`
	Rules     []string `json:"rules"`
}

// ListPolicyReviews returns persisted policy review operations in reverse chronological order.
func (p *Panel) ListPolicyReviews(ctx context.Context, domain string, limit, offset int) ([]store.ReviewOperation, error) {
	if p == nil || p.DB == nil {
		return []store.ReviewOperation{}, nil
	}
	return p.DB.ReviewHistory(ctx, domain, limit, offset)
}

// ReviewHistory is an alias for ListPolicyReviews.
func (p *Panel) ReviewHistory(ctx context.Context, domain string, limit, offset int) ([]store.ReviewOperation, error) {
	return p.ListPolicyReviews(ctx, domain, limit, offset)
}

func newPolicyOperationID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "rev_" + hex.EncodeToString(b[:])
	}
	return "rev_" + store.RandomString(12)
}

func computeReviewFingerprint(domain, action string, groupID, targetGroupID int64, pattern, rollbackOf string) string {
	payload := fmt.Sprintf("v1|%s|%s|%d|%d|%s|%s",
		strings.ToLower(strings.TrimSpace(domain)),
		strings.ToLower(strings.TrimSpace(action)),
		groupID,
		targetGroupID,
		strings.ToLower(strings.TrimSpace(pattern)),
		strings.TrimSpace(rollbackOf),
	)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

func nonNilStringSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func isPublicSuffixHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return true
	}
	etld1, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil || etld1 == "" {
		return true
	}
	suf, _ := publicsuffix.PublicSuffix(host)
	return host == suf
}

func validatePolicyReviewPattern(domain, rawPattern string) (pattern string, isWildcard bool, err error) {
	raw := strings.TrimSpace(rawPattern)
	if raw == "" {
		return domain, false, nil
	}
	lower := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(lower, "regexp:"):
		return "", false, errors.New("regexp patterns are not allowed in policy review")
	case strings.HasPrefix(lower, "geosite:"):
		return "", false, errors.New("geosite patterns are not allowed in policy review")
	case strings.HasPrefix(lower, "keyword:"):
		return "", false, errors.New("keyword patterns are not allowed in policy review")
	}
	if valid, why := match.Valid(lower); !valid {
		return "", false, fmt.Errorf("invalid pattern: %s", why)
	}

	switch {
	case strings.HasPrefix(lower, "full:"):
		host := strings.TrimSuffix(strings.TrimPrefix(lower, "full:"), ".")
		if strings.Contains(host, "*") {
			return "", false, errors.New("wildcard not allowed in full: pattern")
		}
		norm, ok := probe.Domain(host)
		if !ok {
			return "", false, errors.New("invalid domain in full: pattern")
		}
		pattern = "full:" + norm
		isWildcard = false

	case strings.HasPrefix(lower, "domain:"):
		base := strings.TrimSuffix(strings.TrimPrefix(lower, "domain:"), ".")
		if strings.Contains(base, "*") {
			return "", false, errors.New("wildcard not allowed in domain: pattern")
		}
		norm, ok := probe.Domain(base)
		if !ok {
			return "", false, errors.New("invalid domain in domain: pattern")
		}
		if isPublicSuffixHost(norm) {
			return "", false, fmt.Errorf("wildcard pattern %q cannot target a public suffix", raw)
		}
		pattern = "domain:" + norm
		isWildcard = true

	case strings.HasPrefix(lower, "*."):
		base := strings.TrimSuffix(strings.TrimPrefix(lower, "*."), ".")
		if strings.Contains(base, "*") {
			return "", false, errors.New("multi-wildcard patterns are not allowed in policy review")
		}
		norm, ok := probe.Domain(base)
		if !ok {
			return "", false, errors.New("invalid wildcard domain pattern")
		}
		if isPublicSuffixHost(norm) {
			return "", false, fmt.Errorf("wildcard pattern %q cannot target a public suffix", raw)
		}
		pattern = "*." + norm
		isWildcard = true

	case strings.Contains(lower, "*"):
		return "", false, errors.New("unsupported wildcard pattern; use exact domain, *.domain, or domain:name")

	default:
		norm, ok := probe.Domain(lower)
		if !ok {
			return "", false, errors.New("invalid domain pattern")
		}
		pattern = norm
		isWildcard = false
	}

	pm := match.Build([]match.Group{{ID: 1, Domains: []string{pattern}}}, nil)
	if pm.Match(domain) == 0 {
		return "", false, fmt.Errorf("pattern %q does not match target domain %q", pattern, domain)
	}
	return pattern, isWildcard, nil
}

func matchingRulesForDomain(domains, geosites []string, domain string, site *geo.Site) []string {
	rules := make([]string, 0, 2)
	for _, r := range domains {
		trimmed := strings.TrimSpace(r)
		if trimmed == "" {
			continue
		}
		if match.Build([]match.Group{{ID: 1, Domains: []string{trimmed}}}, site).Match(domain) != 0 {
			rules = append(rules, trimmed)
		}
	}
	for _, cat := range geosites {
		trimmed := strings.TrimSpace(cat)
		if trimmed == "" {
			continue
		}
		if match.Build([]match.Group{{ID: 1, Geosite: []string{trimmed}}}, site).Match(domain) != 0 {
			rules = append(rules, "geosite:"+trimmed)
		}
	}
	return rules
}

// evaluateEffectiveRoute evaluates which group (or global_bypass / DIRECT) wins for domain
// using the exact same runtime group/node eligibility rules as build.go.
func evaluateEffectiveRoute(groups []*store.Group, nodes []*store.Node, bypass []string, site *geo.Site, domain string) EffectiveRoute {
	nodeByID := make(map[int64]*store.Node, len(nodes))
	var allL7 []int64
	for _, n := range nodes {
		nodeByID[n.ID] = n
		if !n.Enabled {
			continue
		}
		if n.L7 {
			allL7 = append(allL7, n.ID)
		}
	}

	var mg []match.Group
	eligibleByID := make(map[int64]*store.Group, len(groups))
	for _, g := range groups {
		if len(eligiblePolicyTargets(g, allL7, nodeByID)) == 0 {
			continue
		}
		eligibleByID[g.ID] = g
		mg = append(mg, match.Group{
			ID:             g.ID,
			Domains:        g.Domains,
			ExcludeDomains: g.ExcludeDomains,
			Geosite:        g.Geosite,
		})
	}

	m := match.BuildWithGlobalBypass(mg, bypass, site)
	if len(bypass) > 0 {
		bm := match.Build([]match.Group{{ID: 1, Domains: bypass}}, site)
		if bm.Match(domain) != 0 {
			return EffectiveRoute{
				GroupID:   0,
				GroupName: "global_bypass",
				Layer:     "DIRECT",
				Rules:     matchingRulesForDomain(bypass, nil, domain, site),
			}
		}
	}

	gid := m.Match(domain)
	if gid == 0 {
		return EffectiveRoute{
			GroupID:   0,
			GroupName: "DIRECT",
			Layer:     "DIRECT",
			Rules:     []string{},
		}
	}
	g := eligibleByID[gid]
	if g == nil {
		return EffectiveRoute{
			GroupID:   0,
			GroupName: "DIRECT",
			Layer:     "DIRECT",
			Rules:     []string{},
		}
	}
	return EffectiveRoute{
		GroupID:   g.ID,
		GroupName: g.Name,
		Layer:     g.Layer,
		Rules:     matchingRulesForDomain(g.Domains, g.Geosite, domain, site),
	}
}

func cloneGroupsWithPatch(groups []*store.Group, patch store.ReviewPatch) []*store.Group {
	byID := make(map[int64]store.ReviewRules, len(patch.Groups))
	for _, gr := range patch.Groups {
		byID[gr.GroupID] = gr
	}
	out := make([]*store.Group, len(groups))
	for i, g := range groups {
		cp := *g
		if gr, ok := byID[g.ID]; ok {
			cp.Domains = slices.Clone(nonNilStringSlice(gr.Domains))
			cp.ExcludeDomains = slices.Clone(nonNilStringSlice(gr.ExcludeDomains))
		} else {
			cp.Domains = slices.Clone(nonNilStringSlice(g.Domains))
			cp.ExcludeDomains = slices.Clone(nonNilStringSlice(g.ExcludeDomains))
		}
		out[i] = &cp
	}
	return out
}

func cloneBypassWithPatch(bypass []string, patch store.ReviewPatch) []string {
	if patch.Bypass != nil {
		return slices.Clone(nonNilStringSlice(*patch.Bypass))
	}
	return slices.Clone(nonNilStringSlice(bypass))
}

func (p *Panel) applyReconcileToResult(res *DiscoveryReviewResult, routingChanged bool) {
	if !routingChanged {
		res.Applied = true
		res.Partial = false
		res.ReconcileError = ""
		res.OK = true
		return
	}
	report, err := p.rebuildWithReport()
	if err != nil {
		res.Applied = false
		res.Partial = report.Partial
		res.Nodes = report.Nodes
		res.ReconcileError = "policy rebuild failed"
		if p.Log != nil {
			p.Log.Error("policy rebuild failed", "err", err)
		}
		res.OK = false
		return
	}
	res.Applied = report.Applied
	res.Partial = report.Partial
	res.Nodes = report.Nodes
	res.ReconcileError = report.Error
	res.OK = res.Applied && !res.Partial && res.ReconcileError == ""
}

func (p *Panel) persistReviewResult(ctx context.Context, opID string, res DiscoveryReviewResult) {
	if p == nil || p.DB == nil || opID == "" {
		return
	}
	b, err := json.Marshal(res)
	if err != nil {
		return
	}
	if err := p.DB.SetReviewResult(ctx, opID, b); err != nil && p.Log != nil {
		p.Log.Warn("persist policy review result failed", "comp", "policy", "op_id", opID, "err", err)
	}
}

// reviewDiscoveredDomain is the shared M5 policy mutation, preview, retry, and rollback service.
func (p *Panel) reviewDiscoveredDomain(ctx context.Context, actor string, req DiscoveryReviewRequest) (DiscoveryReviewResult, error) {
	if p == nil || p.DB == nil {
		return DiscoveryReviewResult{}, errors.New("panel database unavailable")
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "admin"
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "apply"
	}
	switch mode {
	case "preview", "validate", "apply", "retry", "rollback":
	default:
		return DiscoveryReviewResult{}, fmt.Errorf("unsupported mode %q", req.Mode)
	}

	if mode == "retry" {
		if strings.TrimSpace(req.OperationID) == "" {
			return DiscoveryReviewResult{}, errors.New("operation_id is required for retry mode")
		}
		op, err := p.DB.ReviewOperation(ctx, req.OperationID)
		if err != nil {
			return DiscoveryReviewResult{}, err
		}
		if actor != op.Actor {
			return DiscoveryReviewResult{}, store.ErrSettingConflict
		}
		return p.reconcileReview(ctx, op, "retry")
	}

	if mode == "rollback" || ((mode == "preview" || mode == "validate") && strings.TrimSpace(req.RollbackOf) != "") {
		return p.rollbackPolicyReview(ctx, actor, mode, req)
	}

	if strings.TrimSpace(req.RollbackOf) != "" {
		return DiscoveryReviewResult{}, errors.New("rollback_of requires rollback mode")
	}
	domain, ok := probe.Domain(req.Domain)
	if !ok {
		return DiscoveryReviewResult{}, errors.New("invalid domain")
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "add_to_group", "exclude_from_group", "move_to_l4", "global_bypass", "ignore", "restore":
	default:
		return DiscoveryReviewResult{}, errors.New("action must be add_to_group, exclude_from_group, move_to_l4, global_bypass, ignore, or restore")
	}

	snap, err := p.DB.ReviewSnapshot(ctx, domain)
	if err != nil {
		return DiscoveryReviewResult{}, fmt.Errorf("read policy snapshot: %w", err)
	}

	groupByID := make(map[int64]*store.Group, len(snap.Groups))
	for _, g := range snap.Groups {
		groupByID[g.ID] = g
	}

	res := DiscoveryReviewResult{
		OK:       true,
		Domain:   domain,
		Action:   action,
		Mode:     mode,
		Revision: snap.Revision,
	}

	var (
		pattern                 string
		isWildcard              bool
		beforePatch, afterPatch store.ReviewPatch
		changed                 bool
		routingAction           bool
		warnings                []string
	)

	switch action {
	case "add_to_group":
		if req.GroupID <= 0 {
			return DiscoveryReviewResult{}, errors.New("group_id is required")
		}
		g := groupByID[req.GroupID]
		if g == nil {
			return DiscoveryReviewResult{}, fmt.Errorf("DNS group %d not found: %w", req.GroupID, store.ErrNotFound)
		}
		pattern, isWildcard, err = validatePolicyReviewPattern(domain, req.Pattern)
		if err != nil {
			return DiscoveryReviewResult{}, err
		}
		res.Pattern = pattern
		res.GroupID = g.ID
		res.GroupName = g.Name
		res.State = "approved"
		res.RollbackHint = fmt.Sprintf("remove %q from group %d (%s) domains", pattern, g.ID, g.Name)
		routingAction = true

		beforeDomains := slices.Clone(nonNilStringSlice(g.Domains))
		beforeExcl := slices.Clone(nonNilStringSlice(g.ExcludeDomains))
		afterDomains := slices.Clone(beforeDomains)
		if !containsRuleFold(afterDomains, pattern) {
			afterDomains = append(afterDomains, pattern)
			changed = true
		}
		beforePatch = store.ReviewPatch{
			Groups: []store.ReviewRules{{GroupID: g.ID, Domains: beforeDomains, ExcludeDomains: beforeExcl}},
			State:  snap.State,
		}
		afterPatch = store.ReviewPatch{
			Groups: []store.ReviewRules{{GroupID: g.ID, Domains: afterDomains, ExcludeDomains: slices.Clone(beforeExcl)}},
			State:  "approved",
		}

	case "exclude_from_group":
		if req.GroupID <= 0 {
			return DiscoveryReviewResult{}, errors.New("group_id is required")
		}
		g := groupByID[req.GroupID]
		if g == nil {
			return DiscoveryReviewResult{}, fmt.Errorf("DNS group %d not found: %w", req.GroupID, store.ErrNotFound)
		}
		pattern, isWildcard, err = validatePolicyReviewPattern(domain, req.Pattern)
		if err != nil {
			return DiscoveryReviewResult{}, err
		}
		res.Pattern = pattern
		res.GroupID = g.ID
		res.GroupName = g.Name
		res.State = "approved"
		res.RollbackHint = fmt.Sprintf("remove %q from group %d (%s) exclude_domains", pattern, g.ID, g.Name)
		routingAction = true

		beforeDomains := slices.Clone(nonNilStringSlice(g.Domains))
		beforeExcl := slices.Clone(nonNilStringSlice(g.ExcludeDomains))
		afterExcl := slices.Clone(beforeExcl)
		if !containsRuleFold(afterExcl, pattern) {
			afterExcl = append(afterExcl, pattern)
			changed = true
		}
		beforePatch = store.ReviewPatch{
			Groups: []store.ReviewRules{{GroupID: g.ID, Domains: beforeDomains, ExcludeDomains: beforeExcl}},
			State:  snap.State,
		}
		afterPatch = store.ReviewPatch{
			Groups: []store.ReviewRules{{GroupID: g.ID, Domains: slices.Clone(beforeDomains), ExcludeDomains: afterExcl}},
			State:  "approved",
		}

	case "move_to_l4":
		if req.GroupID <= 0 {
			return DiscoveryReviewResult{}, errors.New("group_id is required for move_to_l4")
		}
		if req.TargetGroupID <= 0 {
			return DiscoveryReviewResult{}, errors.New("target_group_id is required for move_to_l4")
		}
		if req.GroupID == req.TargetGroupID {
			return DiscoveryReviewResult{}, errors.New("group_id and target_group_id must be different")
		}
		srcG := groupByID[req.GroupID]
		if srcG == nil {
			return DiscoveryReviewResult{}, fmt.Errorf("source DNS group %d not found: %w", req.GroupID, store.ErrNotFound)
		}
		dstG := groupByID[req.TargetGroupID]
		if dstG == nil {
			return DiscoveryReviewResult{}, fmt.Errorf("target L4 group %d not found: %w", req.TargetGroupID, store.ErrNotFound)
		}
		if dstG.Layer != "L4" {
			return DiscoveryReviewResult{}, fmt.Errorf("target_group_id %d (%s) must be an L4 group", dstG.ID, dstG.Name)
		}
		pattern, isWildcard, err = validatePolicyReviewPattern(domain, req.Pattern)
		if err != nil {
			return DiscoveryReviewResult{}, err
		}
		res.Pattern = pattern
		res.GroupID = srcG.ID
		res.GroupName = srcG.Name
		res.TargetGroupID = dstG.ID
		res.TargetGroupName = dstG.Name
		res.State = "approved"
		res.RollbackHint = fmt.Sprintf("restore the prior exclusion rules for group %d (%s) and domain rules for group %d (%s)", srcG.ID, srcG.Name, dstG.ID, dstG.Name)
		routingAction = true

		srcBeforeDomains := slices.Clone(nonNilStringSlice(srcG.Domains))
		srcBeforeExcl := slices.Clone(nonNilStringSlice(srcG.ExcludeDomains))
		srcAfterExcl := slices.Clone(srcBeforeExcl)
		if !containsRuleFold(srcAfterExcl, pattern) {
			srcAfterExcl = append(srcAfterExcl, pattern)
			changed = true
		}

		dstBeforeDomains := slices.Clone(nonNilStringSlice(dstG.Domains))
		dstBeforeExcl := slices.Clone(nonNilStringSlice(dstG.ExcludeDomains))
		dstAfterDomains := slices.Clone(dstBeforeDomains)
		if !containsRuleFold(dstAfterDomains, pattern) {
			dstAfterDomains = append(dstAfterDomains, pattern)
			changed = true
		}

		beforePatch = store.ReviewPatch{
			Groups: []store.ReviewRules{
				{GroupID: srcG.ID, Domains: srcBeforeDomains, ExcludeDomains: srcBeforeExcl},
				{GroupID: dstG.ID, Domains: dstBeforeDomains, ExcludeDomains: dstBeforeExcl},
			},
			State: snap.State,
		}
		afterPatch = store.ReviewPatch{
			Groups: []store.ReviewRules{
				{GroupID: srcG.ID, Domains: slices.Clone(srcBeforeDomains), ExcludeDomains: srcAfterExcl},
				{GroupID: dstG.ID, Domains: dstAfterDomains, ExcludeDomains: slices.Clone(dstBeforeExcl)},
			},
			State: "approved",
		}

	case "global_bypass":
		pattern, isWildcard, err = validatePolicyReviewPattern(domain, req.Pattern)
		if err != nil {
			return DiscoveryReviewResult{}, err
		}
		res.Pattern = pattern
		res.State = "approved"
		res.RollbackHint = fmt.Sprintf("remove %q from global_bypass_domains", pattern)
		routingAction = true

		beforeBypass := slices.Clone(nonNilStringSlice(snap.Bypass))
		afterBypass := slices.Clone(beforeBypass)
		if !containsRuleFold(afterBypass, pattern) {
			afterBypass = append(afterBypass, pattern)
			changed = true
		}
		beforePatch = store.ReviewPatch{
			Bypass: &beforeBypass,
			State:  snap.State,
		}
		afterPatch = store.ReviewPatch{
			Bypass: &afterBypass,
			State:  "approved",
		}

	case "ignore":
		res.State = "ignored"
		res.RollbackHint = fmt.Sprintf("restore domain %q state back to %s", domain, cmp.Or(snap.State, "pending"))
		changed = snap.State != "ignored"
		beforePatch = store.ReviewPatch{State: snap.State}
		afterPatch = store.ReviewPatch{State: "ignored"}

	case "restore":
		res.State = "pending"
		res.RollbackHint = fmt.Sprintf("set domain %q state back to %s", domain, cmp.Or(snap.State, "pending"))
		changed = snap.State != "pending"
		beforePatch = store.ReviewPatch{State: snap.State}
		afterPatch = store.ReviewPatch{State: "pending"}
	}

	// Determine scope and confirmation requirements.
	switch {
	case action == "ignore" || action == "restore":
		res.Scope = "state_only"
	case action == "global_bypass":
		res.Scope = "global"
	case isWildcard:
		res.Scope = "wildcard"
	default:
		res.Scope = "exact"
	}

	requiresConfirmGlobal := action == "global_bypass"
	requiresConfirmWildcard := isWildcard
	res.RequiresConfirmGlobal = requiresConfirmGlobal
	res.RequiresConfirmWildcard = requiresConfirmWildcard
	res.Changed = changed
	if routingAction && !changed {
		res.RollbackHint = "restore the previous review state and retain existing rules"
	}

	// Evaluate effective routing before and after using runtime matcher eligibility.
	site := p.geoSite()
	res.Before = evaluateEffectiveRoute(snap.Groups, snap.Nodes, snap.Bypass, site, domain)
	afterGroups := cloneGroupsWithPatch(snap.Groups, afterPatch)
	afterBypass := cloneBypassWithPatch(snap.Bypass, afterPatch)
	res.After = evaluateEffectiveRoute(afterGroups, snap.Nodes, afterBypass, site, domain)

	// Add explicit matcher warnings so operators are never misled about effective routing.
	switch action {
	case "exclude_from_group":
		if res.After.GroupID != 0 {
			warnings = append(warnings, fmt.Sprintf(
				"excluding %q from group %d (%s) falls through to group %d (%s); traffic will not route DIRECT",
				pattern, res.GroupID, res.GroupName, res.After.GroupID, res.After.GroupName,
			))
		}
	case "move_to_l4":
		if res.Before.GroupID != res.GroupID {
			res.OK = false
			warnings = append(warnings, "the source group no longer matches the domain")
		}
		if res.After.GroupID != res.TargetGroupID {
			res.OK = false
			switch {
			case res.After.GroupID == 0 && res.After.GroupName == "global_bypass":
				warnings = append(warnings, fmt.Sprintf(
					"target L4 group %d (%s) is shadowed by global_bypass_domains; domain will still route DIRECT",
					res.TargetGroupID, res.TargetGroupName,
				))
			case res.After.GroupID != 0:
				warnings = append(warnings, fmt.Sprintf(
					"target L4 group %d (%s) is shadowed by higher-priority group %d (%s); domain will not route to target L4 group",
					res.TargetGroupID, res.TargetGroupName, res.After.GroupID, res.After.GroupName,
				))
			default:
				warnings = append(warnings, fmt.Sprintf(
					"target L4 group %d (%s) is not runtime-eligible (disabled, missing L4 node, or invalid pool IP); domain will route DIRECT",
					res.TargetGroupID, res.TargetGroupName,
				))
			}
		}
	case "add_to_group":
		if res.After.GroupID != res.GroupID {
			switch {
			case res.After.GroupID == 0 && res.After.GroupName == "global_bypass":
				warnings = append(warnings, fmt.Sprintf(
					"group %d (%s) is shadowed by global_bypass_domains; domain will still route DIRECT",
					res.GroupID, res.GroupName,
				))
			case res.After.GroupID != 0:
				warnings = append(warnings, fmt.Sprintf(
					"group %d (%s) is shadowed by higher-priority group %d (%s)",
					res.GroupID, res.GroupName, res.After.GroupID, res.After.GroupName,
				))
			default:
				warnings = append(warnings, fmt.Sprintf(
					"group %d (%s) is not runtime-eligible or excludes %q; domain will route DIRECT",
					res.GroupID, res.GroupName, domain,
				))
			}
		}
	}
	res.Warnings = warnings
	if err := p.guardBypassReview(ctx, snap, afterPatch, req, &res); err != nil {
		return DiscoveryReviewResult{}, err
	}

	// Preview / validate never persist or rebuild.
	if mode == "preview" || mode == "validate" {
		return res, nil
	}

	return p.commitReview(ctx, actor, req, res, beforePatch, afterPatch)
}

// commitReview binds the planned patch to the snapshot it was built from. A
// repeated operation must use the original plan, even when the new snapshot
// would produce different routing or a rollback conflict.
func (p *Panel) commitReview(ctx context.Context, actor string, req DiscoveryReviewRequest, res DiscoveryReviewResult, before, after store.ReviewPatch) (DiscoveryReviewResult, error) {
	if res.RequiresConfirmBypassRisk && (!req.ConfirmBypassRisk || req.automationID != "") {
		return DiscoveryReviewResult{}, errors.New("confirm_bypass_risk=true is required to override bypass warnings")
	}
	if res.RequiresConfirmGlobal && !req.ConfirmGlobal {
		return DiscoveryReviewResult{}, errors.New("confirm_global=true is required to change global bypass")
	}
	if res.RequiresConfirmWildcard && !req.ConfirmWildcard {
		return DiscoveryReviewResult{}, errors.New("confirm_wildcard=true is required to change wildcard pattern")
	}
	id := strings.TrimSpace(req.OperationID)
	groupID, targetID := req.GroupID, req.TargetGroupID
	if res.Action == "rollback" {
		groupID, targetID = res.GroupID, res.TargetGroupID
	}
	fingerprint := computeReviewFingerprint(res.Domain, res.Action, groupID, targetID, res.Pattern, req.RollbackOf)
	if id == "" {
		id = newPolicyOperationID()
	} else if op, err := p.DB.ReviewOperation(ctx, id); err == nil {
		if actor != op.Actor || fingerprint != op.Fingerprint {
			return DiscoveryReviewResult{}, store.ErrSettingConflict
		}
		return p.reconcileReview(ctx, op, res.Mode)
	} else if !errors.Is(err, store.ErrNotFound) {
		return DiscoveryReviewResult{}, err
	}
	if expected := strings.TrimSpace(req.ExpectedRevision); expected != "" && expected != res.Revision {
		return DiscoveryReviewResult{}, store.ErrSettingConflict
	}
	if !res.OK {
		if res.Action == "rollback" {
			return DiscoveryReviewResult{}, fmt.Errorf("%s: %w", strings.Join(res.Warnings, "; "), store.ErrSettingConflict)
		}
		return DiscoveryReviewResult{}, errors.New(strings.Join(res.Warnings, "; "))
	}
	// Preserve the exact preview through a crash between commit and rebuild.
	res.OperationID, res.Persisted, res.OK = id, true, false
	beforeRevision := res.Revision
	res.Revision = ""
	res.ReconcileError = "reconciliation pending"
	plan, err := json.Marshal(res)
	if err != nil {
		return DiscoveryReviewResult{}, err
	}
	op, err := p.DB.CommitReview(ctx, store.ReviewOperation{
		BypassRiskOverride: res.RequiresConfirmBypassRisk && req.ConfirmBypassRisk,
		AutomationID:       req.automationID,
		ID:                 id, Actor: actor, Domain: res.Domain, Action: res.Action, Pattern: res.Pattern,
		Fingerprint: fingerprint, BeforeRevision: beforeRevision, Before: before, After: after, Result: plan,
	})
	if err != nil {
		return DiscoveryReviewResult{}, err
	}
	return p.reconcileReview(ctx, op, res.Mode)
}

// confirmedReview checks acknowledgements for the previous rebuild before a
// retry issues a fresh version. Otherwise every retry invalidates the very
// acknowledgement it is trying to observe.
func (p *Panel) confirmedReview(snap store.ReviewSnapshot, res *DiscoveryReviewResult) bool {
	if len(res.Nodes) == 0 {
		return false
	}
	p.buildMu.Lock()
	defer p.buildMu.Unlock()
	ver := p.cfgVer.Load()
	if ver <= 0 {
		return false
	}
	v := strconv.FormatInt(ver, 10)
	nodes := make(map[int64]*store.Node, len(snap.Nodes))
	for _, n := range snap.Nodes {
		if n.Enabled {
			nodes[n.ID] = n
		}
	}
	if len(nodes) != len(res.Nodes) {
		return false
	}
	statuses := slices.Clone(res.Nodes)
	for i, status := range statuses {
		n := nodes[status.NodeID]
		if n == nil {
			return false
		}
		if !n.Local {
			// A remote may still be serving an unchanged, earlier generation.
			requested, err := strconv.ParseInt(status.RequestedVersion, 10, 64)
			if err != nil || requested <= 0 {
				return false
			}
			statuses[i] = p.remoteNodeReconcileStatus(n, requested, status.RequestedVersion)
		} else if status.RequestedVersion != v || p.Engine == nil || p.Engine.Config().Version != ver {
			return false
		}
		if statuses[i].Status != "applied" || statuses[i].AppliedVersion != status.RequestedVersion {
			return false
		}
	}
	res.Nodes = statuses
	res.Applied, res.OK, res.Partial, res.ReconcileError = true, true, false, ""
	return true
}

func (p *Panel) reconcileReview(ctx context.Context, op store.ReviewOperation, mode string) (DiscoveryReviewResult, error) {
	var res DiscoveryReviewResult
	if len(op.Result) > 0 {
		if err := json.Unmarshal(op.Result, &res); err != nil {
			return DiscoveryReviewResult{}, err
		}
	}
	res.Mode, res.OperationID, res.Domain = mode, op.ID, op.Domain
	res.Action, res.Pattern, res.Revision, res.Persisted = op.Action, op.Pattern, op.AfterRevision, true
	routing := len(op.After.Groups) > 0 || op.After.Bypass != nil
	if res.Scope == "" {
		res.State = op.After.State
		switch {
		case op.After.Bypass != nil:
			res.Scope = "global"
		case !routing:
			res.Scope = "state_only"
		case wildcardReview(op.Pattern):
			res.Scope = "wildcard"
		default:
			res.Scope = "exact"
		}
	}
	snap, err := p.DB.ReconciliationSnapshot(ctx, op.Domain)
	if err != nil {
		res.OK, res.Applied, res.ReconcileError = false, false, "could not verify persisted policy"
		return res, nil
	}
	// A later writer may have committed between persistence and rebuild.
	// Keep the receipt and never attribute another version to this operation.
	if snap.Revision != op.AfterRevision {
		if mode == "retry" {
			return DiscoveryReviewResult{}, store.ErrSettingConflict
		}
		res.Nodes = nil
		res.OK, res.Applied, res.Partial, res.ReconcileError = false, false, false, "policy revision superseded"
		return res, nil
	}
	if !routing || !p.confirmedReview(snap, &res) {
		p.applyReconcileToResult(&res, routing)
	}
	if routing {
		current, err := p.DB.ReconciliationSnapshot(ctx, op.Domain)
		if err != nil || current.Revision != op.AfterRevision {
			res.Nodes = nil
			res.OK, res.Applied, res.Partial, res.ReconcileError = false, false, false, "unable to confirm current policy revision after rebuild"
		}
	}
	p.persistReviewResult(ctx, op.ID, res)
	return res, nil
}

func wildcardReview(pattern string) bool {
	return strings.HasPrefix(pattern, "*.") || strings.HasPrefix(pattern, "domain:")
}

func (p *Panel) rollbackPolicyReview(ctx context.Context, actor, mode string, req DiscoveryReviewRequest) (DiscoveryReviewResult, error) {
	rollbackOf := strings.TrimSpace(req.RollbackOf)
	if rollbackOf == "" {
		return DiscoveryReviewResult{}, errors.New("rollback_of is required for rollback mode")
	}
	orig, err := p.DB.ReviewOperation(ctx, rollbackOf)
	if err != nil {
		return DiscoveryReviewResult{}, err
	}

	snap, err := p.DB.ReviewSnapshot(ctx, orig.Domain)
	if err != nil {
		return DiscoveryReviewResult{}, fmt.Errorf("read policy snapshot: %w", err)
	}

	curGroupByID := make(map[int64]*store.Group, len(snap.Groups))
	for _, g := range snap.Groups {
		curGroupByID[g.ID] = g
	}
	origBeforeByID := make(map[int64]store.ReviewRules, len(orig.Before.Groups))
	for _, gr := range orig.Before.Groups {
		origBeforeByID[gr.GroupID] = gr
	}

	var (
		rollbackBefore store.ReviewPatch
		rollbackAfter  store.ReviewPatch
		conflicts      []string
	)

	// A restore followed by another dismissal can leave the same state
	// while belonging to a different operator decision (ABA).
	latest, err := p.DB.ReviewHistory(ctx, orig.Domain, 1, 0)
	if err != nil {
		return DiscoveryReviewResult{}, err
	}
	if len(latest) == 0 || latest[0].ID != orig.ID {
		conflicts = append(conflicts, "a newer decision exists for this domain")
	}

	for _, afterG := range orig.After.Groups {
		beforeG, hasBefore := origBeforeByID[afterG.GroupID]
		curG := curGroupByID[afterG.GroupID]
		if !hasBefore || curG == nil {
			conflicts = append(conflicts, fmt.Sprintf("group %d no longer exists", afterG.GroupID))
			continue
		}
		if !slices.Equal(nonNilStringSlice(curG.Domains), nonNilStringSlice(afterG.Domains)) ||
			!slices.Equal(nonNilStringSlice(curG.ExcludeDomains), nonNilStringSlice(afterG.ExcludeDomains)) {
			conflicts = append(conflicts, fmt.Sprintf("group %d (%s) was modified after operation %s", curG.ID, curG.Name, orig.ID))
		}
		rollbackBefore.Groups = append(rollbackBefore.Groups, store.ReviewRules{
			GroupID:        curG.ID,
			Domains:        slices.Clone(nonNilStringSlice(curG.Domains)),
			ExcludeDomains: slices.Clone(nonNilStringSlice(curG.ExcludeDomains)),
		})
		rollbackAfter.Groups = append(rollbackAfter.Groups, store.ReviewRules{
			GroupID:        curG.ID,
			Domains:        slices.Clone(nonNilStringSlice(beforeG.Domains)),
			ExcludeDomains: slices.Clone(nonNilStringSlice(beforeG.ExcludeDomains)),
		})
	}

	if orig.After.Bypass != nil {
		curBypass := nonNilStringSlice(snap.Bypass)
		if !slices.Equal(curBypass, nonNilStringSlice(*orig.After.Bypass)) {
			conflicts = append(conflicts, fmt.Sprintf("global_bypass_domains was modified after operation %s", orig.ID))
		}
		beforeCopy := slices.Clone(curBypass)
		var afterCopy []string
		if orig.Before.Bypass != nil {
			afterCopy = slices.Clone(nonNilStringSlice(*orig.Before.Bypass))
		} else {
			afterCopy = []string{}
		}
		rollbackBefore.Bypass = &beforeCopy
		rollbackAfter.Bypass = &afterCopy
	}

	if orig.After.State != "" {
		if snap.State != orig.After.State {
			conflicts = append(conflicts, fmt.Sprintf("domain probe state changed from %q to %q after operation %s", orig.After.State, snap.State, orig.ID))
		}
		rollbackBefore.State = snap.State
		rollbackAfter.State = cmp.Or(orig.Before.State, "pending")
	}

	scope := "state_only"
	if rollbackAfter.Bypass != nil {
		scope = "global"
	} else if len(rollbackAfter.Groups) > 0 {
		scope = "exact"
		if wildcardReview(orig.Pattern) {
			scope = "wildcard"
		}
	}

	site := p.geoSite()
	beforeRoute := evaluateEffectiveRoute(snap.Groups, snap.Nodes, snap.Bypass, site, orig.Domain)
	afterGroups := cloneGroupsWithPatch(snap.Groups, rollbackAfter)
	afterBypass := cloneBypassWithPatch(snap.Bypass, rollbackAfter)
	afterRoute := evaluateEffectiveRoute(afterGroups, snap.Nodes, afterBypass, site, orig.Domain)

	res := DiscoveryReviewResult{
		OK:                      len(conflicts) == 0,
		RequiresConfirmGlobal:   rollbackAfter.Bypass != nil,
		RequiresConfirmWildcard: wildcardReview(orig.Pattern),
		Domain:                  orig.Domain,
		Action:                  "rollback",
		Pattern:                 orig.Pattern,
		Mode:                    mode,
		Revision:                snap.Revision,
		Scope:                   scope,
		Before:                  beforeRoute,
		After:                   afterRoute,
		State:                   rollbackAfter.State,
		Changed:                 true,
		RollbackHint:            fmt.Sprintf("re-apply operation %s (%s)", orig.ID, orig.Action),
	}
	if len(orig.After.Groups) > 0 {
		gid := orig.After.Groups[0].GroupID
		res.GroupID = gid
		if g := curGroupByID[gid]; g != nil {
			res.GroupName = g.Name
		}
	}
	if len(orig.After.Groups) > 1 {
		tid := orig.After.Groups[1].GroupID
		res.TargetGroupID = tid
		if g := curGroupByID[tid]; g != nil {
			res.TargetGroupName = g.Name
		}
	}
	if err := p.guardBypassReview(ctx, snap, rollbackAfter, req, &res); err != nil {
		return DiscoveryReviewResult{}, err
	}
	for _, c := range conflicts {
		res.Warnings = append(res.Warnings, "rollback conflict: "+c)
	}

	if mode == "preview" || mode == "validate" {
		return res, nil
	}

	return p.commitReview(ctx, actor, req, res, rollbackBefore, rollbackAfter)
}
