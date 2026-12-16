package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	downloadEvidenceKeyPrefix = "c1_download_evidence:"
	bypassRecheckKeyPrefix    = "c1_bypass_recheck:"

	// LargeDownloadConnBytes is the per-connection downstream threshold (5 MiB)
	// used to identify repeated large transfers in conn_logs.
	LargeDownloadConnBytes int64 = 5 * 1024 * 1024
	// LargeDownloadBucketBytes is the per-bucket downstream threshold (10 MiB)
	// used to identify repeated large transfers in roll_domain_traffic.
	LargeDownloadBucketBytes int64 = 10 * 1024 * 1024
)

// DownloadTransferStat summarizes observed transfer repetition, downstream share,
// failure counts, and impacted groups for an exact destination host.
type DownloadTransferStat struct {
	Domain          string  `json:"domain"`
	ActiveBuckets   int64   `json:"active_buckets"`
	LargeBuckets    int64   `json:"large_buckets"`
	ClosedDown      int64   `json:"closed_down"`
	ClosedUp        int64   `json:"closed_up"`
	ClosedConns     int64   `json:"closed_conns"`
	LargeConns      int64   `json:"large_conns"`
	FailedConns     int64   `json:"failed_conns"`
	DistinctClients int64   `json:"distinct_clients"`
	ImpactedGroups  []int64 `json:"impacted_groups"`
	Up              int64   `json:"up"`
	Down            int64   `json:"down"`
	Total           int64   `json:"total"`
	ExpensiveBytes  int64   `json:"expensive_bytes"`
}

// DomainMeasuredTrafficDelta captures measured pre- vs post-change traffic and
// failure telemetry for a domain, distinct from ex-ante forecast savings.
type DomainMeasuredTrafficDelta struct {
	Domain                      string  `json:"domain"`
	BaselineStart               int64   `json:"baseline_start"`
	BaselineEnd                 int64   `json:"baseline_end"`
	PostStart                   int64   `json:"post_start"`
	PostEnd                     int64   `json:"post_end"`
	PreExpensiveBytes           int64   `json:"pre_expensive_bytes"`
	PostExpensiveBytes          int64   `json:"post_expensive_bytes"`
	MeasuredExpensiveDeltaBytes int64   `json:"measured_expensive_delta_bytes"`
	PreTotalBytes               int64   `json:"pre_total_bytes"`
	PostTotalBytes              int64   `json:"post_total_bytes"`
	MeasuredTotalDeltaBytes     int64   `json:"measured_total_delta_bytes"`
	PostClosedConns             int64   `json:"post_closed_conns"`
	PostFailedConns             int64   `json:"post_failed_conns"`
	PostFailureRatePct          float64 `json:"post_failure_rate_pct"`
	SufficientSample            bool    `json:"sufficient_sample"`
}

// DownloadEvidenceRecord persists the latest bounded download comparison evidence for an exact host.
type DownloadEvidenceRecord struct {
	Domain       string          `json:"domain"`
	TargetPath   string          `json:"target_path"`
	Status       string          `json:"status"` // verified_direct | blocked_direct | auth_mixed | content_mismatch | tls_failed | homepage_insufficient | edge_failed | stale | unavailable
	Confidence   string          `json:"confidence"`
	Summary      string          `json:"summary"`
	MixedAuth    bool            `json:"mixed_auth,omitempty"`
	DirectOK     bool            `json:"direct_ok"`
	EdgeOK       bool            `json:"edge_ok"`
	ContentMatch bool            `json:"content_match"`
	TLSMatch     bool            `json:"tls_match"`
	DirectNodeID int64           `json:"direct_node_id,omitempty"`
	EdgeNodeID   int64           `json:"edge_node_id,omitempty"`
	DirectResult json.RawMessage `json:"direct_result,omitempty"`
	EdgeResult   json.RawMessage `json:"edge_result,omitempty"`
	ObservedAt   int64           `json:"observed_at"` // unix ms
	ExpiresAt    int64           `json:"expires_at"`  // unix ms
	PolicyRev    string          `json:"policy_revision,omitempty"`
}

// BypassRecheckRecord persists the latest post-application recheck state for a bypassed host.
type BypassRecheckRecord struct {
	Domain              string                      `json:"domain"`
	OperationID         string                      `json:"operation_id,omitempty"`
	TargetPath          string                      `json:"target_path,omitempty"`
	Status              string                      `json:"status"` // healthy | degraded | pending | unavailable
	Degraded            bool                        `json:"degraded"`
	RollbackRecommended bool                        `json:"rollback_recommended"`
	Reason              string                      `json:"reason,omitempty"`
	PolicyRevision      string                      `json:"policy_revision,omitempty"`
	CheckedAt           int64                       `json:"checked_at"` // unix ms
	MeasuredTraffic     *DomainMeasuredTrafficDelta `json:"measured_traffic,omitempty"`
}

func normalizeDownloadDomainList(domains []string) []string {
	if len(domains) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(domains))
	out := make([]string, 0, len(domains))
	for _, raw := range domains {
		d := normalizeProbeDomain(raw)
		if d == "" {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out
}

// DownloadTransferStats reads real roll_domain_traffic and conn_logs telemetry for the requested
// exact hosts in [f.From, f.To) to score repeated large transfers and collect impacted groups.
func (d *DB) DownloadTransferStats(ctx context.Context, f AnalyticsFilter, domains []string) (map[string]DownloadTransferStat, error) {
	out := make(map[string]DownloadTransferStat)
	norm := normalizeDownloadDomainList(domains)
	if len(norm) == 0 {
		return out, nil
	}

	to := f.To.UTC()
	if to.IsZero() {
		to = time.Now().UTC()
	}
	from := f.From.UTC()
	if from.IsZero() || !from.Before(to) {
		from = to.Add(-24 * time.Hour)
	}
	iranIDs := f.IranNodeIDs
	if iranIDs == nil {
		iranIDs = []int64{}
	}

	var batch pgx.Batch
	batch.Queue(`WITH per_bucket AS (
			SELECT
				lower(rtrim(trim(dest), '.')) AS domain,
				bucket,
				SUM(up)::bigint AS up,
				SUM(down)::bigint AS down,
				SUM(CASE WHEN via_xray OR node_id = ANY($5::bigint[]) THEN up + down ELSE 0 END)::bigint AS expensive_bytes
			FROM roll_domain_traffic
			WHERE bucket >= $1 AND bucket < $2
				AND ($3::bigint = 0 OR node_id = $3)
				AND lower(rtrim(trim(dest), '.')) = ANY($4::text[])
			GROUP BY 1, 2
		),
		groups_seen AS (
			SELECT
				lower(rtrim(trim(dest), '.')) AS domain,
				ARRAY_AGG(DISTINCT group_id ORDER BY group_id) FILTER (WHERE group_id > 0) AS group_ids
			FROM roll_domain_traffic
			WHERE bucket >= $1 AND bucket < $2
				AND ($3::bigint = 0 OR node_id = $3)
				AND lower(rtrim(trim(dest), '.')) = ANY($4::text[])
			GROUP BY 1
		)
		SELECT
			b.domain,
			COUNT(*)::bigint AS active_buckets,
			COUNT(*) FILTER (WHERE b.down >= $6)::bigint AS large_buckets,
			COALESCE(SUM(b.up), 0)::bigint,
			COALESCE(SUM(b.down), 0)::bigint,
			COALESCE(SUM(b.expensive_bytes), 0)::bigint,
			COALESCE(g.group_ids, ARRAY[]::bigint[])
		FROM per_bucket b
		LEFT JOIN groups_seen g ON g.domain = b.domain
		GROUP BY b.domain, g.group_ids`,
		from.Truncate(time.Minute), to, f.NodeID, norm, iranIDs, LargeDownloadBucketBytes,
	)

	batch.Queue(`SELECT
			lower(rtrim(trim(dest), '.')) AS domain,
			COUNT(*) FILTER (WHERE result = 'closed')::bigint AS closed_conns,
            COALESCE(SUM(down) FILTER (WHERE result = 'closed'), 0)::bigint,
            COALESCE(SUM(up) FILTER (WHERE result = 'closed'), 0)::bigint,
			COUNT(*) FILTER (WHERE result = 'closed' AND down >= $5)::bigint AS large_conns,
			COUNT(*) FILTER (WHERE result IN ('failed','refused') OR result ILIKE '%reset%' OR result ILIKE '%timeout%' OR result ILIKE '%tls%')::bigint AS failed_conns,
			COUNT(DISTINCT CASE WHEN client_id > 0 THEN 'id:' || client_id::text WHEN client <> '' THEN 'ip:' || client END)::bigint AS distinct_clients,
			COALESCE(ARRAY_AGG(DISTINCT group_id ORDER BY group_id) FILTER (WHERE group_id > 0), ARRAY[]::bigint[]) AS group_ids
		FROM conn_logs
		WHERE ts < $2 AND COALESCE(end_ts, ts) >= $1 AND COALESCE(end_ts, ts) < $2
			AND ($3::bigint = 0 OR node_id = $3)
			AND lower(rtrim(trim(dest), '.')) = ANY($4::text[])
		GROUP BY 1`,
		from, to, f.NodeID, norm, LargeDownloadConnBytes,
	)

	br := d.Pool.SendBatch(ctx, &batch)
	defer br.Close()

	rows, err := br.Query()
	if err != nil {
		return nil, fmt.Errorf("download transfer rollups: %w", err)
	}
	for rows.Next() {
		var (
			s        DownloadTransferStat
			groupIDs []int64
		)
		if err := rows.Scan(&s.Domain, &s.ActiveBuckets, &s.LargeBuckets, &s.Up, &s.Down, &s.ExpensiveBytes, &groupIDs); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan download transfer rollups: %w", err)
		}
		s.Total = s.Up + s.Down
		s.ImpactedGroups = mergeSortedGroupIDs(nil, groupIDs)
		out[s.Domain] = s
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	connRows, err := br.Query()
	if err != nil {
		return nil, fmt.Errorf("download transfer conns: %w", err)
	}
	for connRows.Next() {
		var (
			domain                            string
			closedConns, closedDown, closedUp int64
			largeConns                        int64
			failedConns                       int64
			distinctClients                   int64
			groupIDs                          []int64
		)
		if err := connRows.Scan(&domain, &closedConns, &closedDown, &closedUp, &largeConns, &failedConns, &distinctClients, &groupIDs); err != nil {
			connRows.Close()
			return nil, fmt.Errorf("scan download transfer conns: %w", err)
		}
		s := out[domain]
		s.Domain = domain
		s.ClosedConns, s.ClosedDown, s.ClosedUp = closedConns, closedDown, closedUp
		s.LargeConns = largeConns
		s.FailedConns = failedConns
		s.DistinctClients = distinctClients
		s.ImpactedGroups = mergeSortedGroupIDs(s.ImpactedGroups, groupIDs)
		out[domain] = s
	}
	if err := connRows.Err(); err != nil {
		connRows.Close()
		return nil, err
	}
	connRows.Close()

	return out, br.Close()
}

// MeasureDomainTrafficDelta compares real measured domain traffic and failures in [changedAt, now)
// against an equal baseline window [changedAt-(now-changedAt), changedAt).
func (d *DB) MeasureDomainTrafficDelta(ctx context.Context, domain string, changedAt, now time.Time, iranNodeIDs []int64) (DomainMeasuredTrafficDelta, error) {
	norm := normalizeProbeDomain(domain)
	changedAt = changedAt.UTC()
	now = now.UTC()
	out := DomainMeasuredTrafficDelta{
		Domain:    norm,
		PostStart: changedAt.UnixMilli(),
		PostEnd:   now.UnixMilli(),
	}
	if norm == "" || !changedAt.Before(now) {
		return out, nil
	}
	span := now.Sub(changedAt)
	if span > 7*24*time.Hour {
		span = 7 * 24 * time.Hour
		now = changedAt.Add(span)
		out.PostEnd = now.UnixMilli()
	}
	baseStart := changedAt.Add(-span)
	out.BaselineStart = baseStart.UnixMilli()
	out.BaselineEnd = changedAt.UnixMilli()

	if iranNodeIDs == nil {
		iranNodeIDs = []int64{}
	}

	var batch pgx.Batch
	batch.Queue(`SELECT
			COALESCE(SUM(up + down) FILTER (WHERE bucket >= $1 AND bucket < $2), 0)::bigint,
			COALESCE(SUM(up + down) FILTER (WHERE bucket >= $2 AND bucket < $3), 0)::bigint,
			COALESCE(SUM(CASE WHEN via_xray OR node_id = ANY($5::bigint[]) THEN up + down ELSE 0 END) FILTER (WHERE bucket >= $1 AND bucket < $2), 0)::bigint,
			COALESCE(SUM(CASE WHEN via_xray OR node_id = ANY($5::bigint[]) THEN up + down ELSE 0 END) FILTER (WHERE bucket >= $2 AND bucket < $3), 0)::bigint
		FROM roll_domain_traffic
		WHERE bucket >= $1 AND bucket < $3
			AND lower(rtrim(trim(dest), '.')) = $4`,
		baseStart.Truncate(time.Minute), changedAt.Truncate(time.Minute), now, norm, iranNodeIDs,
	)
	batch.Queue(`SELECT
			COUNT(*) FILTER (WHERE result = 'closed')::bigint,
			COUNT(*) FILTER (WHERE result IN ('failed','refused') OR result ILIKE '%reset%' OR result ILIKE '%timeout%' OR result ILIKE '%tls%')::bigint
		FROM conn_logs
		WHERE ts < $2 AND COALESCE(end_ts, ts) >= $1 AND COALESCE(end_ts, ts) < $2
			AND lower(rtrim(trim(dest), '.')) = $3`,
		changedAt, now, norm,
	)

	br := d.Pool.SendBatch(ctx, &batch)
	defer br.Close()

	if err := br.QueryRow().Scan(&out.PreTotalBytes, &out.PostTotalBytes, &out.PreExpensiveBytes, &out.PostExpensiveBytes); err != nil {
		return out, fmt.Errorf("measure domain traffic rollups: %w", err)
	}
	if err := br.QueryRow().Scan(&out.PostClosedConns, &out.PostFailedConns); err != nil {
		return out, fmt.Errorf("measure domain traffic conns: %w", err)
	}
	if err := br.Close(); err != nil {
		return out, err
	}

	out.MeasuredTotalDeltaBytes = out.PostTotalBytes - out.PreTotalBytes
	out.MeasuredExpensiveDeltaBytes = out.PostExpensiveBytes - out.PreExpensiveBytes
	totalPostConns := out.PostClosedConns + out.PostFailedConns
	if totalPostConns > 0 {
		out.PostFailureRatePct = min(100, 100*float64(out.PostFailedConns)/float64(totalPostConns))
	}
	out.SufficientSample = out.PostTotalBytes > 0 || totalPostConns > 0
	return out, nil
}

// SaveDownloadEvidence persists the latest bounded download evidence record for an exact domain.
func (d *DB) SaveDownloadEvidence(ctx context.Context, rec DownloadEvidenceRecord) error {
	domain := normalizeProbeDomain(rec.Domain)
	if domain == "" {
		return errors.New("domain is required")
	}
	rec.Domain = domain
	if len(rec.DirectResult) > 0 {
		rec.DirectResult = defaultProbeJSON(rec.DirectResult)
	}
	if len(rec.EdgeResult) > 0 {
		rec.EdgeResult = defaultProbeJSON(rec.EdgeResult)
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return d.WithWritePermit(ctx, func(ctx context.Context) error {
		_, err := d.Pool.Exec(ctx,
			`INSERT INTO settings (key, value) VALUES ($1, $2::jsonb)
			 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
			downloadEvidenceKeyPrefix+domain, string(b),
		)
		return err
	})
}

// GetDownloadEvidence reads a persisted bounded download evidence record for an exact domain.
func (d *DB) GetDownloadEvidence(ctx context.Context, domain string) (*DownloadEvidenceRecord, error) {
	norm := normalizeProbeDomain(domain)
	if norm == "" {
		return nil, nil
	}
	var raw []byte
	err := d.Pool.QueryRow(ctx, `SELECT value FROM settings WHERE key = $1`, downloadEvidenceKeyPrefix+norm).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec DownloadEvidenceRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// GetDownloadEvidenceMap loads persisted download evidence records for the given domains.
func (d *DB) GetDownloadEvidenceMap(ctx context.Context, domains []string) (map[string]DownloadEvidenceRecord, error) {
	out := make(map[string]DownloadEvidenceRecord)
	norm := normalizeDownloadDomainList(domains)
	if len(norm) == 0 {
		return out, nil
	}
	keys := make([]string, len(norm))
	for i, dom := range norm {
		keys[i] = downloadEvidenceKeyPrefix + dom
	}
	rows, err := d.Pool.Query(ctx, `SELECT key, value FROM settings WHERE key = ANY($1::text[])`, keys)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			key string
			raw []byte
		)
		if err := rows.Scan(&key, &raw); err != nil {
			return nil, err
		}
		var rec DownloadEvidenceRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return nil, err
		}
		dom := strings.TrimPrefix(key, downloadEvidenceKeyPrefix)
		if rec.Domain == "" {
			rec.Domain = dom
		}
		out[dom] = rec
	}
	return out, rows.Err()
}

// SaveBypassRecheck persists the latest post-application recheck record for an exact domain.
func (d *DB) SaveBypassRecheck(ctx context.Context, rec BypassRecheckRecord) error {
	domain := normalizeProbeDomain(rec.Domain)
	if domain == "" {
		return errors.New("domain is required")
	}
	rec.Domain = domain
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return d.WithWritePermit(ctx, func(ctx context.Context) error {
		_, err := d.Pool.Exec(ctx,
			`INSERT INTO settings (key, value) VALUES ($1, $2::jsonb)
			 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
			bypassRecheckKeyPrefix+domain, string(b),
		)
		return err
	})
}

// GetBypassRecheck reads a persisted post-application recheck record for an exact domain.
func (d *DB) GetBypassRecheck(ctx context.Context, domain string) (*BypassRecheckRecord, error) {
	norm := normalizeProbeDomain(domain)
	if norm == "" {
		return nil, nil
	}
	var raw []byte
	err := d.Pool.QueryRow(ctx, `SELECT value FROM settings WHERE key = $1`, bypassRecheckKeyPrefix+norm).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec BypassRecheckRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// GetBypassRecheckMap loads persisted bypass recheck records for the given domains.
func (d *DB) GetBypassRecheckMap(ctx context.Context, domains []string) (map[string]BypassRecheckRecord, error) {
	out := make(map[string]BypassRecheckRecord)
	norm := normalizeDownloadDomainList(domains)
	if len(norm) == 0 {
		return out, nil
	}
	keys := make([]string, len(norm))
	for i, dom := range norm {
		keys[i] = bypassRecheckKeyPrefix + dom
	}
	rows, err := d.Pool.Query(ctx, `SELECT key, value FROM settings WHERE key = ANY($1::text[])`, keys)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			key string
			raw []byte
		)
		if err := rows.Scan(&key, &raw); err != nil {
			return nil, err
		}
		var rec BypassRecheckRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return nil, err
		}
		dom := strings.TrimPrefix(key, bypassRecheckKeyPrefix)
		if rec.Domain == "" {
			rec.Domain = dom
		}
		out[dom] = rec
	}
	return out, rows.Err()
}

func mergeSortedGroupIDs(existing, extra []int64) []int64 {
	seen := make(map[int64]struct{}, len(existing)+len(extra))
	out := make([]int64, 0, len(existing)+len(extra))
	for _, id := range existing {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	for _, id := range extra {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}
