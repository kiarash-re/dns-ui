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
	Domain        string          `json:"domain"`
	RootDomain    string          `json:"root_domain"`
	Status        string          `json:"status"` // open | filtered | sanctioned | non_http | inconclusive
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
	Domain   string `json:"domain"`
	Hits24h  int64  `json:"hits_24h"`
	Bytes24h int64  `json:"bytes_24h"`
	Source   string `json:"source"`
	GroupID  int64  `json:"group_id,omitempty"`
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

// UpsertDomainProbe inserts or updates a domain probe result, preserving state='ignored'
// unless explicitly overridden.
func (d *DB) UpsertDomainProbe(ctx context.Context, p DomainProbe) error {
	domain := normalizeProbeDomain(p.Domain)
	if domain == "" {
		return fmt.Errorf("domain is required")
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
		return fmt.Errorf("invalid domain probe state %q", explicitState)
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

	return d.WithWritePermit(ctx, func(ctx context.Context) error {
		_, err := d.Pool.Exec(ctx, `INSERT INTO domain_probes (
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
				END`,
			domain, rootDomain, status, string(irJSON), string(foreignJSON),
			p.Hits24h, p.Bytes24h, source, checkedAt, nextCheckAt, insertState, explicitState,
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

	const query = `WITH recent_conns AS (
			SELECT DISTINCT LOWER(RTRIM(TRIM(dest), '.')) AS domain
			FROM conn_logs
			WHERE ts >= NOW() - INTERVAL '24 hours'
			  AND dest <> ''
		),
		direct_dns AS (
			SELECT
				LOWER(RTRIM(TRIM(domain), '.')) AS domain,
				COUNT(*)::bigint AS hits_24h,
				0::bigint AS bytes_24h,
				'direct_dns'::text AS source,
				0::bigint AS group_id,
				3 AS priority
			FROM dns_logs
			WHERE ts >= NOW() - INTERVAL '24 hours'
			  AND layer = 0
			  AND rcode = 0
			  AND domain <> ''
			GROUP BY 1
			HAVING COUNT(*) >= $1
		),
		l7_no_conn AS (
			SELECT
				LOWER(RTRIM(TRIM(dl.domain), '.')) AS domain,
				COUNT(*)::bigint AS hits_24h,
				0::bigint AS bytes_24h,
				'l7_no_conn'::text AS source,
				COALESCE(MAX(dl.group_id), 0)::bigint AS group_id,
				1 AS priority
			FROM dns_logs dl
			WHERE dl.ts >= NOW() - INTERVAL '24 hours'
			  AND dl.layer = 1
			  AND dl.rcode = 0
			  AND dl.domain <> ''
			  AND NOT EXISTS (
				  SELECT 1 FROM recent_conns rc
				  WHERE rc.domain = LOWER(RTRIM(TRIM(dl.domain), '.'))
			  )
			GROUP BY 1
			HAVING COUNT(*) >= 2
		),
		analytics_high AS (
			SELECT
				LOWER(RTRIM(TRIM(dest), '.')) AS domain,
				0::bigint AS hits_24h,
				SUM(GREATEST(up, 0) + GREATEST(down, 0))::bigint AS bytes_24h,
				'analytics'::text AS source,
				COALESCE(MAX(group_id), 0)::bigint AS group_id,
				2 AS priority
			FROM roll_domain_traffic
			WHERE bucket >= NOW() - INTERVAL '24 hours'
			  AND dest <> ''
			GROUP BY 1
			HAVING SUM(GREATEST(up, 0) + GREATEST(down, 0)) >= $2
		),
		combined AS (
			SELECT * FROM l7_no_conn
			UNION ALL
			SELECT * FROM analytics_high
			UNION ALL
			SELECT * FROM direct_dns
		),
		dedup AS (
			SELECT
				domain,
				MAX(hits_24h)::bigint AS hits_24h,
				MAX(bytes_24h)::bigint AS bytes_24h,
				(ARRAY_AGG(source ORDER BY priority ASC))[1] AS source,
				COALESCE(MAX(group_id), 0)::bigint AS group_id,
				MIN(priority) AS priority
			FROM combined
			WHERE domain <> ''
			GROUP BY domain
		)
		SELECT c.domain, c.hits_24h, c.bytes_24h, c.source, c.group_id
		FROM dedup c
		LEFT JOIN domain_probes dp ON dp.domain = c.domain
		WHERE dp.domain IS NULL
		   OR (dp.state <> 'ignored' AND dp.next_check_at <= NOW())
		ORDER BY c.priority ASC, c.bytes_24h DESC, c.hits_24h DESC, c.domain ASC
		LIMIT $3`

	rows, err := d.Pool.Query(ctx, query, minHits, discoveryAnalyticsMinBytes, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]DiscoveryCandidate, 0)
	for rows.Next() {
		var c DiscoveryCandidate
		if err := rows.Scan(&c.Domain, &c.Hits24h, &c.Bytes24h, &c.Source, &c.GroupID); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
