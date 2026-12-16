package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const discoveryAnalyticsMinBytes int64 = 50 * 1024 * 1024 // 50 MiB

type DomainProbe struct {
	QualityStatus string          `json:"quality_status,omitempty"` // current assessment if stricter than the saved status
	Domain        string          `json:"domain"`
	RootDomain    string          `json:"root_domain"`
	Status        string          `json:"status"` // open | degraded_direct | filtered | sanctioned | non_http | inconclusive
	IRResult      json.RawMessage `json:"ir_result"`
	ForeignResult json.RawMessage `json:"foreign_result"`
	Hits24h       int64           `json:"hits_24h"`
	Bytes24h      int64           `json:"bytes_24h"`
	Source        string          `json:"source"`        // direct_dns | l7_no_conn | analytics | manual
	CheckedAt     int64           `json:"checked_at"`    // unix ms
	NextCheckAt   int64           `json:"next_check_at"` // unix ms
	State         string          `json:"state"`         // pending | approved | ignored
}

type DomainProbeFilter struct {
	Status string
	State  string
	Source string
	Search string
	Limit  int
	Offset int
}

type DiscoveryCandidate struct {
	Domain   string  `json:"domain"`
	Hits24h  int64   `json:"hits_24h"`
	Bytes24h int64   `json:"bytes_24h"`
	Source   string  `json:"source"`
	GroupID  int64   `json:"group_id,omitempty"`
	GroupIDs []int64 `json:"-"` // all contributing groups, for scoped exclusions
}

func normalizeProbeDomain(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	return strings.TrimRight(d, ".")
}

func validDomainProbeState(state string) bool {
	switch state {
	case "pending", "approved", "ignored":
		return true
	default:
		return false
	}
}

func defaultProbeJSON(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return json.RawMessage(`{}`)
	}
	return trimmed
}

func escapeLikePattern(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func normalizeDomainProbePagination(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

func scanDomainProbe(scanner interface{ Scan(dest ...any) error }) (DomainProbe, error) {
	var (
		p           DomainProbe
		irRaw       []byte
		foreignRaw  []byte
		checkedAt   time.Time
		nextCheckAt time.Time
	)
	err := scanner.Scan(
		&p.Domain,
		&p.RootDomain,
		&p.Status,
		&irRaw,
		&foreignRaw,
		&p.Hits24h,
		&p.Bytes24h,
		&p.Source,
		&checkedAt,
		&nextCheckAt,
		&p.State,
	)
	if err != nil {
		return p, err
	}
	p.IRResult = defaultProbeJSON(irRaw)
	p.ForeignResult = defaultProbeJSON(foreignRaw)
	p.CheckedAt = checkedAt.UTC().UnixMilli()
	p.NextCheckAt = nextCheckAt.UTC().UnixMilli()
	return p, nil
}

type normalizedDomainProbe struct {
	domain        string
	rootDomain    string
	status        string
	irJSON        string
	foreignJSON   string
	hits24h       int64
	bytes24h      int64
	source        string
	checkedAt     time.Time
	nextCheckAt   time.Time
	insertState   string
	explicitState string
}

func normalizeUpsertDomainProbe(p DomainProbe) (normalizedDomainProbe, error) {
	domain := normalizeProbeDomain(p.Domain)
	if domain == "" {
		return normalizedDomainProbe{}, fmt.Errorf("domain is required")
	}
	rootDomain := normalizeProbeDomain(p.RootDomain)
	status := strings.TrimSpace(p.Status)
	if status == "" {
		status = "inconclusive"
	}
	source := strings.TrimSpace(p.Source)
	if source == "" {
		source = "direct_dns"
	}
	explicitState := strings.TrimSpace(p.State)
	if explicitState != "" && !validDomainProbeState(explicitState) {
		return normalizedDomainProbe{}, fmt.Errorf("invalid domain probe state %q", explicitState)
	}
	insertState := explicitState
	if insertState == "" {
		insertState = "pending"
	}

	irJSON := defaultProbeJSON(p.IRResult)
	foreignJSON := defaultProbeJSON(p.ForeignResult)

	checkedAt := time.Now().UTC()
	if p.CheckedAt > 0 {
		checkedAt = time.UnixMilli(p.CheckedAt).UTC()
	}
	nextCheckAt := checkedAt
	if p.NextCheckAt > 0 {
		nextCheckAt = time.UnixMilli(p.NextCheckAt).UTC()
	}

	return normalizedDomainProbe{
		domain:        domain,
		rootDomain:    rootDomain,
		status:        status,
		irJSON:        string(irJSON),
		foreignJSON:   string(foreignJSON),
		hits24h:       p.Hits24h,
		bytes24h:      p.Bytes24h,
		source:        source,
		checkedAt:     checkedAt,
		nextCheckAt:   nextCheckAt,
		insertState:   insertState,
		explicitState: explicitState,
	}, nil
}

// UpsertDomainProbe inserts or updates a domain probe result, preserving state='ignored'
// unless explicitly overridden.
func (d *DB) UpsertDomainProbe(ctx context.Context, p DomainProbe) error {
	_, err := d.upsertDomainProbe(ctx, p, false)
	return err
}

// UpsertDomainProbeIfNotIgnored atomically inserts or updates a domain probe result only when
// the existing row is not in state='ignored'. It returns true when the row was written and
// false when persistence was skipped to avoid undoing or overwriting an ignored domain.
func (d *DB) UpsertDomainProbeIfNotIgnored(ctx context.Context, p DomainProbe) (bool, error) {
	return d.upsertDomainProbe(ctx, p, true)
}

func (d *DB) upsertDomainProbe(ctx context.Context, p DomainProbe, skipIgnored bool) (bool, error) {
	np, err := normalizeUpsertDomainProbe(p)
	if err != nil {
		return false, err
	}

	var persisted bool
	err = d.WithWritePermit(ctx, func(ctx context.Context) error {
		tx, err := d.Pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(ctx)
		tag, execErr := tx.Exec(ctx, `INSERT INTO domain_probes (
				domain, root_domain, status, ir_result, foreign_result,
				hits_24h, bytes_24h, source, checked_at, next_check_at, state
			) VALUES (
				$1, $2, $3, $4::jsonb, $5::jsonb,
				$6, $7, $8, $9, $10, $11
			)
			ON CONFLICT (domain) DO UPDATE SET
				root_domain = EXCLUDED.root_domain,
				status = EXCLUDED.status,
				ir_result = EXCLUDED.ir_result,
				foreign_result = EXCLUDED.foreign_result,
				hits_24h = EXCLUDED.hits_24h,
				bytes_24h = EXCLUDED.bytes_24h,
				source = EXCLUDED.source,
				checked_at = EXCLUDED.checked_at,
				next_check_at = EXCLUDED.next_check_at,
				state = CASE
					WHEN domain_probes.state = 'ignored' AND $12 IN ('', 'pending') THEN 'ignored'
					WHEN $12 = '' THEN domain_probes.state
					ELSE $12
				END
			WHERE NOT $13::boolean OR domain_probes.state <> 'ignored'`,
			np.domain, np.rootDomain, np.status, np.irJSON, np.foreignJSON,
			np.hits24h, np.bytes24h, np.source, np.checkedAt, np.nextCheckAt, np.insertState, np.explicitState, skipIgnored,
		)
		if execErr != nil {
			return execErr
		}
		persisted = tag.RowsAffected() > 0
		if persisted {
			// Only probe upserts represent measurements. Ignore/state and policy writes do not.
			if _, err := tx.Exec(ctx, `INSERT INTO domain_probe_history(domain, checked_at, status, ir_result, foreign_result)
				VALUES ($1,$2,$3,$4::jsonb,$5::jsonb)`, np.domain, np.checkedAt, np.status, np.irJSON, np.foreignJSON); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM domain_probe_history WHERE domain=$1 AND id IN
				(SELECT id FROM domain_probe_history WHERE domain=$1 ORDER BY checked_at DESC, id DESC OFFSET 100)`, np.domain); err != nil {
				return err
			}
		}
		return tx.Commit(ctx)
	})
	return persisted, err
}

// IgnoreDomainProbe atomically marks domain as ignored without clobbering existing probe
// observations if a record already exists (or is inserted concurrently).
func (d *DB) IgnoreDomainProbe(ctx context.Context, domain, rootDomain string) error {
	norm := normalizeProbeDomain(domain)
	if norm == "" {
		return fmt.Errorf("domain is required")
	}
	rootNorm := normalizeProbeDomain(rootDomain)
	now := time.Now().UTC()
	return d.WithWritePermit(ctx, func(ctx context.Context) error {
		_, err := d.Pool.Exec(ctx, `INSERT INTO domain_probes (
				domain, root_domain, status, ir_result, foreign_result,
				hits_24h, bytes_24h, source, checked_at, next_check_at, state
			) VALUES (
				$1, $2, 'inconclusive', '{}'::jsonb, '{}'::jsonb,
				0, 0, 'manual', $3, $3, 'ignored'
			)
			ON CONFLICT (domain) DO UPDATE SET
				state = 'ignored'`,
			norm, rootNorm, now,
		)
		return err
	})
}

// GetDomainProbe returns the probe record for domain, or (nil, nil) if not found.
func (d *DB) GetDomainProbe(ctx context.Context, domain string) (*DomainProbe, error) {
	norm := normalizeProbeDomain(domain)
	if norm == "" {
		return nil, nil
	}
	row := d.Pool.QueryRow(ctx, `SELECT
			domain, root_domain, status, ir_result, foreign_result,
			hits_24h, bytes_24h, source, checked_at, next_check_at, state
		FROM domain_probes
		WHERE domain = $1`, norm)
	p, err := scanDomainProbe(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &p, nil
}

// GetDomainProbesMap batch-fetches domain probe records for the given domains.
func (d *DB) GetDomainProbesMap(ctx context.Context, domains []string) (map[string]DomainProbe, error) {
	out := make(map[string]DomainProbe)
	if len(domains) == 0 {
		return out, nil
	}
	seen := make(map[string]struct{}, len(domains))
	norm := make([]string, 0, len(domains))
	for _, raw := range domains {
		nd := normalizeProbeDomain(raw)
		if nd == "" {
			continue
		}
		if _, ok := seen[nd]; ok {
			continue
		}
		seen[nd] = struct{}{}
		norm = append(norm, nd)
	}
	if len(norm) == 0 {
		return out, nil
	}

	rows, err := d.Pool.Query(ctx, `SELECT
			domain, root_domain, status, ir_result, foreign_result,
			hits_24h, bytes_24h, source, checked_at, next_check_at, state
		FROM domain_probes
		WHERE domain = ANY($1::text[])`, norm)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		p, err := scanDomainProbe(rows)
		if err != nil {
			return nil, err
		}
		out[p.Domain] = p
	}
	return out, rows.Err()
}

// ListDomainProbes returns filtered, paginated domain probes and the total matching count.
func (d *DB) ListDomainProbes(ctx context.Context, f DomainProbeFilter) ([]DomainProbe, int, error) {
	limit, offset := normalizeDomainProbePagination(f.Limit, f.Offset)

	var (
		conds []string
		args  []any
	)
	bind := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}

	if s := strings.TrimSpace(f.Status); s != "" {
		conds = append(conds, "status = "+bind(s))
	}
	if s := strings.TrimSpace(f.State); s != "" {
		conds = append(conds, "state = "+bind(s))
	}
	if s := strings.TrimSpace(f.Source); s != "" {
		conds = append(conds, "source = "+bind(s))
	}
	if s := strings.TrimSpace(f.Search); s != "" {
		pattern := "%" + escapeLikePattern(s) + "%"
		ph := bind(pattern)
		conds = append(conds, fmt.Sprintf(`(domain ILIKE %s ESCAPE '\' OR root_domain ILIKE %s ESCAPE '\')`, ph, ph))
	}

	whereSQL := ""
	if len(conds) > 0 {
		whereSQL = " WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := d.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM domain_probes"+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	limitPH := bind(limit)
	offsetPH := bind(offset)
	query := `SELECT
			domain, root_domain, status, ir_result, foreign_result,
			hits_24h, bytes_24h, source, checked_at, next_check_at, state
		FROM domain_probes` + whereSQL + `
		ORDER BY hits_24h DESC, bytes_24h DESC, checked_at DESC, domain ASC
		LIMIT ` + limitPH + ` OFFSET ` + offsetPH

	rows, err := d.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	items := make([]DomainProbe, 0)
	for rows.Next() {
		p, err := scanDomainProbe(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, p)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

// SetDomainProbeState updates the workflow state of a domain probe.
func (d *DB) SetDomainProbeState(ctx context.Context, domain, state string) error {
	norm := normalizeProbeDomain(domain)
	if norm == "" {
		return fmt.Errorf("domain is required")
	}
	st := strings.TrimSpace(state)
	if !validDomainProbeState(st) {
		return fmt.Errorf("invalid domain probe state %q", state)
	}
	return d.WithWritePermit(ctx, func(ctx context.Context) error {
		tag, err := d.Pool.Exec(ctx, `UPDATE domain_probes SET state = $2 WHERE domain = $1`, norm, st)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// UsableDNSAnswerSQL is shared by client diagnostics, monitoring and discovery.
// PostgreSQL 16+ validates inet input before the guarded cast. Reject prefixes,
// unspecified addresses, mismatched families and empty/error-only replies.
const UsableDNSAnswerSQL = `(rcode = 0 AND qtype IN (1, 28) AND answer <> ''
    AND position('/' IN answer) = 0
    AND CASE WHEN pg_input_is_valid(trim(answer), 'inet') THEN
        CASE qtype
            WHEN 1 THEN family(trim(answer)::inet) = 4 AND trim(answer)::inet <> '0.0.0.0'::inet
            WHEN 28 THEN family(trim(answer)::inet) = 6 AND trim(answer)::inet <> '::'::inet
            ELSE false
        END
    ELSE false END)`

// ListDiscoveryCandidates returns up to limit deduplicated candidate domains from the last 24h
// combining direct DNS hits, L7-resolved domains with zero connections, and high-volume traffic
// domains, excluding domains already ignored or not yet due for re-check.
func (d *DB) ListDiscoveryCandidates(ctx context.Context, minHits int, limit int) ([]DiscoveryCandidate, error) {
	if minHits <= 0 {
		minHits = 5
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}

	// Establish a negative observation per route and client before aggregating
	// domains. A close after the first DNS answer counts even for streams that
	// began before the window. A probe is shared, a connection is not.
	const query = `WITH dns_scopes AS (
			SELECT lower(rtrim(trim(domain), '.')) AS domain, client, group_id, node_id, layer,
			       min(ts) AS first_dns, count(*) AS hits
			FROM dns_logs
			WHERE ts BETWEEN now() - interval '24 hours' AND now()
			  AND layer IN (0, 1) AND domain <> '' AND client <> ''
			  AND ` + UsableDNSAnswerSQL + `
			GROUP BY 1, client, group_id, node_id, layer
			HAVING count(*) >= CASE WHEN layer = 1 THEN 2 ELSE $1::int END
		),
		candidates AS (
			SELECT d.domain, d.group_id, d.hits, 0::bigint AS bytes,
			       CASE WHEN d.layer = 1 THEN 1 ELSE 3 END AS priority
			FROM dns_scopes d
			WHERE d.layer = 0 OR (d.group_id > 0 AND d.node_id > 0
			  AND d.first_dns <= now() - interval '15 seconds'
			  AND NOT EXISTS (
				SELECT 1 FROM conn_logs c
				WHERE c.layer = d.layer AND c.client = d.client
				  AND c.group_id = d.group_id AND c.node_id = d.node_id
				  AND lower(rtrim(trim(c.dest), '.')) = d.domain
				  AND c.ts <= now() AND coalesce(c.end_ts, c.ts) >= d.first_dns
				  AND coalesce(c.end_ts, c.ts) >= now() - interval '24 hours'
			  ))
			UNION ALL
			SELECT lower(rtrim(trim(dest), '.')), group_id, 0::bigint,
			       sum(greatest(up, 0) + greatest(down, 0))::bigint, 2
			FROM roll_domain_traffic
			WHERE bucket BETWEEN now() - interval '24 hours' AND now() AND dest <> ''
			GROUP BY 1, group_id
		),
		dedup AS (
			SELECT domain, sum(hits)::bigint AS hits_24h, sum(bytes)::bigint AS bytes_24h,
			       array_agg(DISTINCT group_id ORDER BY group_id) AS group_ids,
			       CASE WHEN min(priority) = 1 THEN 1
			            WHEN sum(bytes) >= $2::bigint THEN 2 ELSE 3 END AS priority
			FROM candidates
			WHERE domain <> ''
			GROUP BY domain
			HAVING sum(hits) > 0 OR sum(bytes) >= $2::bigint
		)
		SELECT c.domain, c.hits_24h, c.bytes_24h,
		       CASE c.priority WHEN 1 THEN 'l7_no_conn' WHEN 2 THEN 'analytics' ELSE 'direct_dns' END,
		       c.group_ids
		FROM dedup c
		LEFT JOIN domain_probes dp ON dp.domain = c.domain
		WHERE dp.domain IS NULL
		   OR (dp.state <> 'ignored' AND dp.next_check_at <= now())
		ORDER BY c.priority, c.bytes_24h DESC, c.hits_24h DESC, c.domain
		LIMIT $3`

	rows, err := d.Pool.Query(ctx, query, minHits, discoveryAnalyticsMinBytes, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]DiscoveryCandidate, 0)
	for rows.Next() {
		var c DiscoveryCandidate
		if err := rows.Scan(&c.Domain, &c.Hits24h, &c.Bytes24h, &c.Source, &c.GroupIDs); err != nil {
			return nil, err
		}
		if len(c.GroupIDs) == 1 {
			c.GroupID = c.GroupIDs[0]
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
