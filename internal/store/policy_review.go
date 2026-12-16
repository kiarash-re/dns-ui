package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const policyReviewDNSKey = "dns"

type ReviewSnapshot struct {
	BypassGuardEnabled bool
	Groups             []*Group
	Nodes              []*Node
	Bypass             []string
	State              string
	Revision           string
}

type ReviewRules struct {
	GroupID        int64    `json:"group_id"`
	Domains        []string `json:"domains"`
	ExcludeDomains []string `json:"exclude_domains"`
}

type ReviewPatch struct {
	Groups []ReviewRules `json:"groups,omitempty"`
	Bypass *[]string     `json:"bypass,omitempty"`
	State  string        `json:"state,omitempty"`
}

type ReviewOperation struct {
	BypassRiskOverride bool            `json:"-"` // carried into the transactional audit entry only
	AutomationID       string          `json:"-"`
	ID                 string          `json:"id"`
	Actor              string          `json:"actor"`
	Domain             string          `json:"domain"`
	Action             string          `json:"action"`
	Pattern            string          `json:"pattern,omitempty"`
	Fingerprint        string          `json:"fingerprint"`
	BeforeRevision     string          `json:"before_revision"`
	AfterRevision      string          `json:"after_revision,omitempty"`
	Before             ReviewPatch     `json:"before"`
	After              ReviewPatch     `json:"after"`
	Result             json.RawMessage `json:"result,omitempty"`
	CreatedAt          int64           `json:"created_at"`
}

type reviewRevisionGroup struct {
	StandbyNodeID int64  `json:"standby_node_id,omitempty"`
	StandbyPoolIP string `json:"standby_pool_ip,omitempty"`
	StandbyPorts  []Port `json:"standby_ports,omitempty"`

	ID             int64    `json:"id"`
	Position       int      `json:"position"`
	Enabled        bool     `json:"enabled"`
	Layer          string   `json:"layer"`
	NodeID         int64    `json:"node_id"`
	NodeIDs        []int64  `json:"node_ids"`
	AllNodes       bool     `json:"all_nodes"`
	PoolIP         string   `json:"pool_ip"`
	PoolAuto       bool     `json:"pool_auto"`
	Ports          []Port   `json:"ports"`
	Domains        []string `json:"domains"`
	ExcludeDomains []string `json:"exclude_domains"`
	Geosite        []string `json:"geosite"`
	XrayOutbound   string   `json:"xray_outbound"`
}

type reviewRevisionNode struct {
	ID      int64    `json:"id"`
	Local   bool     `json:"local"`
	Enabled bool     `json:"enabled"`
	Addr    string   `json:"addr"`
	Addr6   string   `json:"addr6"`
	L7      bool     `json:"l7"`
	L4      bool     `json:"l4"`
	DNS     bool     `json:"dns"`
	Xray    bool     `json:"xray"`
	Drain   bool     `json:"drain"`
	Pool    []string `json:"pool"`
	Joined  bool     `json:"joined"`
}

type reviewRevisionPayload struct {
	BypassGuardEnabled bool                  `json:"bypass_guard_enabled,omitempty"`
	Groups             []reviewRevisionGroup `json:"groups"`
	Nodes              []reviewRevisionNode  `json:"nodes"`
	Bypass             []string              `json:"bypass"`
	Domain             string                `json:"domain"`
	State              string                `json:"state"`
	LatestSeq          int64                 `json:"latest_seq"`
}

func computeReviewRevision(groups []*Group, nodes []*Node, bypass []string, normDomain, state string, latestSeq int64, guard bool) (string, error) {
	rg := make([]reviewRevisionGroup, 0, len(groups))
	for _, g := range groups {
		nodeIDs := g.NodeIDs
		if nodeIDs == nil {
			nodeIDs = []int64{}
		}
		ports := g.Ports
		if ports == nil {
			ports = []Port{}
		}
		rg = append(rg, reviewRevisionGroup{
			ID:            g.ID,
			Position:      g.Position,
			Enabled:       g.Enabled,
			Layer:         g.Layer,
			NodeID:        g.NodeID,
			NodeIDs:       nodeIDs,
			AllNodes:      g.AllNodes,
			PoolIP:        g.PoolIP,
			PoolAuto:      g.PoolAuto,
			StandbyNodeID: g.StandbyNodeID, StandbyPoolIP: g.StandbyPoolIP, StandbyPorts: g.StandbyPorts,
			Ports:          ports,
			Domains:        nonNilStrings(g.Domains),
			ExcludeDomains: nonNilStrings(g.ExcludeDomains),
			Geosite:        nonNilStrings(g.Geosite),
			XrayOutbound:   g.XrayOutbound,
		})
	}

	rn := make([]reviewRevisionNode, 0, len(nodes))
	for _, n := range nodes {
		rn = append(rn, reviewRevisionNode{
			ID:      n.ID,
			Local:   n.Local,
			Enabled: n.Enabled,
			Addr:    n.Addr,
			Addr6:   n.Addr6,
			L7:      n.L7,
			L4:      n.L4,
			DNS:     n.DNS,
			Xray:    n.Xray,
			Drain:   n.Drain,
			Pool:    nonNilStrings(n.Pool),
			Joined:  n.Joined,
		})
	}

	payload := reviewRevisionPayload{
		BypassGuardEnabled: guard,
		Groups:             rg,
		Nodes:              rn,
		Bypass:             nonNilStrings(bypass),
		Domain:             normDomain,
		State:              state,
		LatestSeq:          latestSeq,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal review revision: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func readDNSBypassTx(ctx context.Context, tx pgx.Tx) ([]string, bool, error) {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT value FROM settings WHERE key = $1`, policyReviewDNSKey).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return []string{}, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var partial struct {
		BypassGuardEnabled  bool     `json:"bypass_guard_enabled"`
		GlobalBypassDomains []string `json:"global_bypass_domains"`
	}
	if err := decodeSection(policyReviewDNSKey, raw, &partial); err != nil {
		return nil, false, err
	}
	return nonNilStrings(partial.GlobalBypassDomains), partial.BypassGuardEnabled, nil
}

func readReviewSnapshotTx(ctx context.Context, tx pgx.Tx, domain string, reconcile bool) (ReviewSnapshot, error) {
	normDomain := normalizeProbeDomain(domain)

	groups, err := policyRows(ctx, tx, "SELECT "+groupCols+" FROM groups ORDER BY position, id", scanGroup)
	if err != nil {
		return ReviewSnapshot{}, err
	}
	if groups == nil {
		groups = []*Group{}
	}

	nodes, err := policyRows(ctx, tx, "SELECT "+nodeCols+" FROM nodes ORDER BY local DESC, id", scanNode)
	if err != nil {
		return ReviewSnapshot{}, err
	}
	if nodes == nil {
		nodes = []*Node{}
	}

	bypass, guard, err := readDNSBypassTx(ctx, tx)
	if err != nil {
		return ReviewSnapshot{}, err
	}

	state := "pending"
	if normDomain != "" {
		var dbState string
		err := tx.QueryRow(ctx, `SELECT state FROM domain_probes WHERE domain = $1`, normDomain).Scan(&dbState)
		if err == nil {
			if s := strings.TrimSpace(dbState); s != "" {
				state = s
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return ReviewSnapshot{}, err
		}
	}

	var latestSeq int64
	seqQuery := "SELECT COALESCE(MAX(seq), 0) FROM policy_reviews"
	var args []any
	if reconcile {
		// At commit the global sequence is also this domain's latest sequence.
		// Reconciliation checks all routing inputs but ignores other domains' dismissals.
		seqQuery += " WHERE domain = $1"
		args = []any{normDomain}
	}
	if err := tx.QueryRow(ctx, seqQuery, args...).Scan(&latestSeq); err != nil {
		return ReviewSnapshot{}, err
	}

	rev, err := computeReviewRevision(groups, nodes, bypass, normDomain, state, latestSeq, guard)
	if err != nil {
		return ReviewSnapshot{}, err
	}

	return ReviewSnapshot{
		BypassGuardEnabled: guard,
		Groups:             groups,
		Nodes:              nodes,
		Bypass:             bypass,
		State:              state,
		Revision:           rev,
	}, nil
}

// ReviewSnapshot returns a consistent MVCC snapshot of routing policy state and
// its deterministic CAS revision for the given domain.
func (d *DB) ReviewSnapshot(ctx context.Context, domain string) (ReviewSnapshot, error) {
	return d.reviewSnapshot(ctx, domain, false)
}

// ReconciliationSnapshot checks an existing operation. Never use its revision for a new write.
func (d *DB) ReconciliationSnapshot(ctx context.Context, domain string) (ReviewSnapshot, error) {
	return d.reviewSnapshot(ctx, domain, true)
}

func (d *DB) reviewSnapshot(ctx context.Context, domain string, reconcile bool) (ReviewSnapshot, error) {
	var snap ReviewSnapshot
	err := pgx.BeginTxFunc(ctx, d.Pool, pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	}, func(tx pgx.Tx) error {
		var err error
		snap, err = readReviewSnapshotTx(ctx, tx, domain, reconcile)
		return err
	})
	return snap, err
}

const policyReviewCols = `id, actor, domain, action, pattern, fingerprint, before_revision, after_revision, before_patch, after_patch, result, created_at`

func scanReviewOperation(sc interface{ Scan(...any) error }) (ReviewOperation, error) {
	var (
		op        ReviewOperation
		beforeRaw []byte
		afterRaw  []byte
		resultRaw []byte
		createdAt time.Time
	)
	if err := sc.Scan(
		&op.ID,
		&op.Actor,
		&op.Domain,
		&op.Action,
		&op.Pattern,
		&op.Fingerprint,
		&op.BeforeRevision,
		&op.AfterRevision,
		&beforeRaw,
		&afterRaw,
		&resultRaw,
		&createdAt,
	); err != nil {
		return ReviewOperation{}, err
	}
	if len(beforeRaw) > 0 {
		if err := json.Unmarshal(beforeRaw, &op.Before); err != nil {
			return ReviewOperation{}, fmt.Errorf("decode before_patch: %w", err)
		}
	}
	if len(afterRaw) > 0 {
		if err := json.Unmarshal(afterRaw, &op.After); err != nil {
			return ReviewOperation{}, fmt.Errorf("decode after_patch: %w", err)
		}
	}
	if trimmed := bytes.TrimSpace(resultRaw); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		op.Result = append(json.RawMessage(nil), trimmed...)
	}
	op.CreatedAt = createdAt.UTC().Unix()
	return op, nil
}

// ReviewOperation returns a persisted policy review operation by ID, or ErrNotFound.
func (d *DB) ReviewOperation(ctx context.Context, id string) (ReviewOperation, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return ReviewOperation{}, ErrNotFound
	}
	op, err := scanReviewOperation(d.Pool.QueryRow(ctx, `SELECT `+policyReviewCols+` FROM policy_reviews WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ReviewOperation{}, ErrNotFound
	}
	return op, err
}

func normalizeReviewPatch(p ReviewPatch) ReviewPatch {
	if len(p.Groups) > 0 {
		groups := make([]ReviewRules, len(p.Groups))
		for i, g := range p.Groups {
			groups[i] = ReviewRules{
				GroupID:        g.GroupID,
				Domains:        nonNilStrings(g.Domains),
				ExcludeDomains: nonNilStrings(g.ExcludeDomains),
			}
		}
		p.Groups = groups
	}
	if p.Bypass != nil {
		// An explicit [] clears bypass rules. A nil pointer leaves them alone.
		cp := append([]string{}, (*p.Bypass)...)
		p.Bypass = &cp
	}
	p.State = strings.TrimSpace(p.State)
	return p
}

// CommitReview atomically validates revision/idempotency, applies the policy review patch
// to groups, DNS global_bypass_domains, and domain_probes.state, records the policy_reviews
// operation, and writes an audit entry in a single transaction.
func (d *DB) CommitReview(ctx context.Context, op ReviewOperation) (ReviewOperation, error) {
	op.ID = strings.TrimSpace(op.ID)
	if op.ID == "" {
		return ReviewOperation{}, fmt.Errorf("policy review id is required")
	}
	op.Domain = normalizeProbeDomain(op.Domain)
	if op.Domain == "" {
		return ReviewOperation{}, fmt.Errorf("policy review domain is required")
	}
	op.Action = strings.TrimSpace(op.Action)
	if op.Action == "" {
		return ReviewOperation{}, fmt.Errorf("policy review action is required")
	}
	op.Fingerprint = strings.TrimSpace(op.Fingerprint)
	if op.Fingerprint == "" {
		return ReviewOperation{}, fmt.Errorf("policy review fingerprint is required")
	}
	op.Before = normalizeReviewPatch(op.Before)
	op.After = normalizeReviewPatch(op.After)
	if op.After.State != "" && !validDomainProbeState(op.After.State) {
		return ReviewOperation{}, fmt.Errorf("invalid domain probe state %q", op.After.State)
	}

	var resultArg any
	if trimmed := bytes.TrimSpace(op.Result); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if !json.Valid(trimmed) {
			return ReviewOperation{}, fmt.Errorf("invalid policy review result json")
		}
		op.Result = append(json.RawMessage(nil), trimmed...)
		resultArg = string(trimmed)
	} else {
		op.Result = nil
	}

	var committed ReviewOperation
	err := RetryTx(ctx, d.Pool, 3, func(tx pgx.Tx) error {
		if op.AutomationID != "" {
			if err := automationLock(ctx, tx); err != nil {
				return err
			}
		}
		// Legacy writers do not take review advisory locks. Stabilize all revision
		// inputs (including absent rows and group inserts) before the first read.
		// Ordinary readers continue and reconciliation runs only after commit.
		if _, err := tx.Exec(ctx, `LOCK TABLE settings, nodes, groups, domain_probes IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("lock review inputs: %w", err)
		}

		// Idempotency check first (even if revision has moved since initial commit).
		existing, err := scanReviewOperation(tx.QueryRow(ctx, `SELECT `+policyReviewCols+` FROM policy_reviews WHERE id = $1`, op.ID))
		if err == nil {
			if existing.Actor == op.Actor && existing.Fingerprint == op.Fingerprint {
				committed = existing
				return nil
			}
			return ErrSettingConflict
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}

		if op.AutomationID != "" {
			var raw []byte
			var generation, targetGeneration int64
			err := tx.QueryRow(ctx, `SELECT data,group_generation,target_generation FROM automation_records WHERE id=$1 FOR UPDATE`, op.AutomationID).Scan(&raw, &generation, &targetGeneration)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrSettingConflict
			}
			if err != nil {
				return err
			}
			var intent AutomationRecord
			if err := json.Unmarshal(raw, &intent); err != nil {
				return err
			}
			cfg, err := readAutomationConfig(ctx, tx)
			if err != nil {
				return err
			}
			rollback := intent.State == "rollback_pending" && intent.RollbackID == op.ID
			if rollback && op.Actor != intent.Actor {
				return ErrSettingConflict
			}
			if rollback && op.Actor == "automation" {
				mode := cfg.Effective(intent.GroupID).Mode
				if cfg.Emergency || (mode != "manual" && mode != "auto") || intent.Action != "exclude_from_group" || intent.ExpiresAt <= 0 || intent.ExpiresAt > time.Now().UnixMilli() {
					return ErrSettingConflict
				}
			}
			if !rollback && (intent.ValidUntil <= time.Now().UnixMilli() || intent.State != "applying" || intent.OperationID != op.ID || intent.ConfigVersion != cfg.Version || cfg.Emergency || (cfg.Effective(intent.GroupID).Mode != "manual" && cfg.Effective(intent.GroupID).Mode != "auto")) {
				return ErrSettingConflict
			}
			if intent.Domain != op.Domain || op.After.Bypass != nil || len(op.After.Groups) == 0 || (!rollback && (op.Action != intent.Action || op.Actor != intent.Actor)) || (rollback && (!intent.Owned || op.Action != "rollback")) {
				return ErrSettingConflict
			}
			for _, group := range op.After.Groups {
				if group.GroupID != intent.GroupID && (intent.Action != "move_to_l4" || group.GroupID != intent.TargetGroupID) {
					return ErrSettingConflict
				}
			}
			if intent.TargetGroupID > 0 && intent.Action == "move_to_l4" {
				var target int64
				if err := tx.QueryRow(ctx, `SELECT generation FROM automation_group_generations WHERE group_id=$1`, intent.TargetGroupID).Scan(&target); err != nil {
					return ErrSettingConflict
				}
				if target != targetGeneration {
					return ErrSettingConflict
				}
			}
			var currentGeneration int64
			if err := tx.QueryRow(ctx, `SELECT generation FROM automation_group_generations WHERE group_id=$1`, intent.GroupID).Scan(&currentGeneration); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrSettingConflict
				}
				return err
			}
			if currentGeneration != generation {
				return ErrSettingConflict
			}
		}

		current, err := readReviewSnapshotTx(ctx, tx, op.Domain, false)
		if err != nil {
			return err
		}
		if op.BeforeRevision != current.Revision {
			return ErrSettingConflict
		}

		beforeRev := current.Revision

		nowTS := time.Now().UTC()
		createdAt := nowTS
		if op.CreatedAt > 0 {
			createdAt = time.Unix(op.CreatedAt, 0).UTC()
		}

		// 1. Apply group domain/exclude updates.
		for _, gr := range op.After.Groups {
			tag, err := tx.Exec(ctx,
				`UPDATE groups SET domains = $1::jsonb, exclude_domains = $2::jsonb, updated = $3 WHERE id = $4`,
				marshalJSON(nonNilStrings(gr.Domains)),
				marshalJSON(nonNilStrings(gr.ExcludeDomains)),
				nowTS,
				gr.GroupID,
			)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return ErrNotFound
			}
		}

		if op.AutomationID != "" {
			if _, err := tx.Exec(ctx, `UPDATE automation_records SET group_generation=(SELECT generation FROM automation_group_generations WHERE group_id=(data->>'group_id')::bigint), target_generation=COALESCE((SELECT generation FROM automation_group_generations WHERE group_id=(data->>'target_group_id')::bigint),0) WHERE id=$1`, op.AutomationID); err != nil {
				return err
			}
		}

		// 2. Apply DNS global_bypass_domains update preserving all other DNS settings fields.
		if op.After.Bypass != nil {
			// Merge in PostgreSQL so unknown settings retain their exact numeric values.
			if _, err := tx.Exec(ctx,
				`INSERT INTO settings(key, value) VALUES($1, jsonb_build_object('global_bypass_domains', $2::jsonb))
				 ON CONFLICT (key) DO UPDATE SET value = settings.value || EXCLUDED.value`,
				policyReviewDNSKey, marshalJSON(*op.After.Bypass),
			); err != nil {
				return err
			}
		}

		// 3. Apply domain_probes.state update preserving raw probe evidence.
		if op.After.State != "" {
			if _, err := tx.Exec(ctx, `INSERT INTO domain_probes (
					domain, root_domain, status, ir_result, foreign_result,
					hits_24h, bytes_24h, source, checked_at, next_check_at, state
				) VALUES (
					$1, '', 'inconclusive', '{}'::jsonb, '{}'::jsonb,
					0, 0, 'manual', $2, $2, $3
				)
				ON CONFLICT (domain) DO UPDATE SET
					state = EXCLUDED.state`,
				op.Domain, nowTS, op.After.State,
			); err != nil {
				return err
			}
		}

		beforeJSON, err := json.Marshal(op.Before)
		if err != nil {
			return fmt.Errorf("marshal before_patch: %w", err)
		}
		afterJSON, err := json.Marshal(op.After)
		if err != nil {
			return fmt.Errorf("marshal after_patch: %w", err)
		}

		// 4. Insert policy_reviews row to obtain the new monotonic seq.
		var persistedCreated time.Time
		if err := tx.QueryRow(ctx, `INSERT INTO policy_reviews (
				id, actor, domain, action, pattern, fingerprint,
				before_revision, after_revision, before_patch, after_patch, result, created_at
			) VALUES (
				$1, $2, $3, $4, $5, $6,
				$7, '', $8::jsonb, $9::jsonb, $10::jsonb, $11
			) RETURNING created_at`,
			op.ID, op.Actor, op.Domain, op.Action, op.Pattern, op.Fingerprint,
			beforeRev, string(beforeJSON), string(afterJSON), resultArg, createdAt,
		).Scan(&persistedCreated); err != nil {
			return err
		}

		// 5. Compute post-commit revision including the newly committed state and seq.
		afterSnap, err := readReviewSnapshotTx(ctx, tx, op.Domain, false)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE policy_reviews SET after_revision = $1 WHERE id = $2`, afterSnap.Revision, op.ID); err != nil {
			return err
		}

		// 6. Persist audit log entry in the same transaction.
		auditDetail, err := json.Marshal(struct {
			BypassRiskOverride bool   `json:"bypass_risk_override,omitempty"`
			OpID               string `json:"op_id"`
			Actor              string `json:"actor"`
			Domain             string `json:"domain"`
			Action             string `json:"action"`
			Pattern            string `json:"pattern,omitempty"`
			BeforeRevision     string `json:"before_revision"`
			AfterRevision      string `json:"after_revision"`
		}{
			BypassRiskOverride: op.BypassRiskOverride,
			OpID:               op.ID,
			Actor:              op.Actor,
			Domain:             op.Domain,
			Action:             op.Action,
			Pattern:            op.Pattern,
			BeforeRevision:     beforeRev,
			AfterRevision:      afterSnap.Revision,
		})
		if err != nil {
			return fmt.Errorf("marshal policy review audit detail: %w", err)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO audit(ts, kind, event, details, ip, cc, result) VALUES($1, $2, $3, $4, '', '', 'ok')`,
			persistedCreated.UTC(), "policy_review", op.Action, string(auditDetail),
		); err != nil {
			return err
		}

		committed = op
		committed.BeforeRevision = beforeRev
		committed.AfterRevision = afterSnap.Revision
		committed.CreatedAt = persistedCreated.UTC().Unix()
		return nil
	})
	if err != nil {
		return ReviewOperation{}, err
	}
	return committed, nil
}

// SetReviewResult updates the post-apply result payload for a policy review operation.
func (d *DB) SetReviewResult(ctx context.Context, id string, result json.RawMessage) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return ErrNotFound
	}
	var resultArg any
	if trimmed := bytes.TrimSpace(result); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if !json.Valid(trimmed) {
			return fmt.Errorf("invalid policy review result json")
		}
		resultArg = string(trimmed)
	}
	return d.WithWritePermit(ctx, func(ctx context.Context) error {
		tag, err := d.Pool.Exec(ctx, `UPDATE policy_reviews SET result = $2::jsonb WHERE id = $1`, id, resultArg)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func normalizeReviewHistoryPagination(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

// ReviewHistory returns policy review operations ordered by created_at DESC, seq DESC.
// When domain is non-empty, results are filtered to that normalized domain.
func (d *DB) ReviewHistory(ctx context.Context, domain string, limit, offset int) ([]ReviewOperation, error) {
	limit, offset = normalizeReviewHistoryPagination(limit, offset)
	normDomain := normalizeProbeDomain(domain)

	var (
		rows pgx.Rows
		err  error
	)
	if normDomain != "" {
		rows, err = d.Pool.Query(ctx,
			`SELECT `+policyReviewCols+` FROM policy_reviews WHERE domain = $1 ORDER BY created_at DESC, seq DESC LIMIT $2 OFFSET $3`,
			normDomain, limit, offset,
		)
	} else {
		rows, err = d.Pool.Query(ctx,
			`SELECT `+policyReviewCols+` FROM policy_reviews ORDER BY created_at DESC, seq DESC LIMIT $1 OFFSET $2`,
			limit, offset,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ReviewOperation, 0)
	for rows.Next() {
		op, err := scanReviewOperation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, op)
	}
	return out, rows.Err()
}
