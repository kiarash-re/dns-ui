package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// DomainEvent is a retained observation or policy decision. Timestamps are Unix milliseconds.
type DomainEvent struct {
	Kind        string `json:"kind"`
	TS          int64  `json:"ts"`
	Client      string `json:"client,omitempty"`
	GroupID     int64  `json:"group_id,omitempty"`
	NodeID      int64  `json:"node_id,omitempty"`
	Layer       string `json:"layer,omitempty"`
	Qtype       int    `json:"qtype,omitempty"`
	Rcode       *int   `json:"rcode,omitempty"`
	Answer      string `json:"answer,omitempty"`
	Result      string `json:"result,omitempty"`
	Up          int64  `json:"up,omitempty"`
	Down        int64  `json:"down,omitempty"`
	Actor       string `json:"actor,omitempty"`
	Action      string `json:"action,omitempty"`
	OperationID string `json:"operation_id,omitempty"`
	Pattern     string `json:"pattern,omitempty"`
	Status      string `json:"status,omitempty"`
}

// DomainEvents returns a stable, paginated timeline. Probe and policy records are
// global and therefore cannot be attributed to a filtered group or node.
func (d *DB) DomainEvents(ctx context.Context, domain, kind string, groupID, nodeID int64, since, until time.Time, limit, offset int) ([]DomainEvent, bool, error) {
	if limit <= 0 {
		limit = 25
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	const query = `WITH events AS (
 SELECT ts, 'dns' kind, id::text tie, jsonb_build_object('kind','dns','ts',(extract(epoch from ts)*1000)::bigint,'client',client,'group_id',group_id,'node_id',node_id,'layer',CASE layer WHEN 0 THEN 'direct' WHEN 1 THEN 'l7' WHEN 2 THEN 'l4' ELSE '' END,'qtype',qtype,'rcode',rcode,'answer',answer) data
 FROM dns_logs WHERE lower(rtrim(trim(domain),'.'))=$1 AND ts >= $4 AND ts <= $5 AND ($2::bigint=0 OR group_id=$2) AND ($3::bigint=0 OR node_id=$3)
 UNION ALL
 SELECT coalesce(end_ts,ts), 'connection', id::text || ':' || ts::text, jsonb_build_object('kind','connection','ts',(extract(epoch from coalesce(end_ts,ts))*1000)::bigint,'client',client,'group_id',group_id,'node_id',node_id,'layer',CASE layer WHEN 0 THEN 'direct' WHEN 1 THEN 'l7' WHEN 2 THEN 'l4' ELSE '' END,'result',result,'up',up,'down',down)
 FROM conn_logs WHERE lower(rtrim(trim(dest),'.'))=$1 AND ts <= $5 AND coalesce(end_ts,ts) >= $4 AND coalesce(end_ts,ts) <= $5 AND ($2::bigint=0 OR group_id=$2) AND ($3::bigint=0 OR node_id=$3)
 UNION ALL
 SELECT checked_at,'probe',id::text,jsonb_build_object('kind','probe','ts',(extract(epoch from checked_at)*1000)::bigint,'status',status)
 FROM domain_probe_history WHERE domain=$1 AND checked_at >= $4 AND checked_at <= $5 AND $2::bigint=0 AND $3::bigint=0
 UNION ALL
 SELECT created_at,'decision',seq::text,jsonb_build_object('kind','decision','ts',(extract(epoch from created_at)*1000)::bigint,'actor',actor,'action',action,'operation_id',id,'pattern',pattern,'status',CASE WHEN result->'partial' = 'true'::jsonb THEN 'partial' WHEN result->'applied' = 'true'::jsonb THEN 'applied' WHEN result->'persisted' = 'true'::jsonb THEN 'persisted' ELSE 'unknown' END)
 FROM policy_reviews WHERE lower(rtrim(trim(domain),'.'))=$1 AND created_at >= $4 AND created_at <= $5 AND $2::bigint=0 AND $3::bigint=0
 ) SELECT data FROM events WHERE ($6='' OR $6='all' OR kind=$6) ORDER BY ts DESC,kind,tie DESC LIMIT $7 OFFSET $8`
	rows, err := d.Pool.Query(ctx, query, normalizeProbeDomain(domain), groupID, nodeID, since, until, kind, limit+1, offset)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := make([]DomainEvent, 0, limit+1)
	for rows.Next() {
		var raw []byte
		var e DomainEvent
		if err = rows.Scan(&raw); err != nil {
			return nil, false, err
		}
		if err = json.Unmarshal(raw, &e); err != nil {
			return nil, false, err
		}
		out = append(out, e)
	}
	if err = rows.Err(); err != nil {
		return nil, false, err
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, nil
}

type DomainScopeRow struct {
	Client    string `json:"client"`
	GroupID   int64  `json:"group_id"`
	NodeID    int64  `json:"node_id"`
	Layer     int    `json:"layer"`
	Queries   int64  `json:"queries"`
	FirstDNS  int64  `json:"first_dns"`
	LastDNS   int64  `json:"last_dns"`
	L7Conns   int64  `json:"l7_conns"`
	L7Failed  int64  `json:"l7_failed"`
	L7Unknown int64  `json:"l7_unknown"`
	L4Conns   int64  `json:"l4_conns"`
	BytesUp   int64  `json:"bytes_up"`
	BytesDown int64  `json:"bytes_down"`
	FirstConn int64  `json:"first_conn"`
	LastConn  int64  `json:"last_conn"`
}

// DomainEvidence aggregates independently of timeline pagination. Unknown scope
// stays in its own row and is never attributed to a known group or node.
func (d *DB) DomainEvidence(ctx context.Context, domain string, groupID, nodeID int64, since, until time.Time) ([]DomainScopeRow, bool, error) {
	const query = `WITH dns AS (
 SELECT client,group_id,node_id,layer,count(*)::bigint queries,min(ts) first_dns,max(ts) last_dns
 FROM dns_logs WHERE lower(rtrim(trim(domain),'.'))=$1 AND ts >= $4 AND ts <= $5 AND client <> '' AND ` + UsableDNSAnswerSQL + ` AND ($2::bigint=0 OR group_id=$2) AND ($3::bigint=0 OR node_id=$3)
 GROUP BY client,group_id,node_id,layer
 ), evidence AS (
 SELECT client,group_id,node_id,layer,queries,first_dns,last_dns,0::bigint l7,0::bigint failed,0::bigint unknown,0::bigint l4,0::bigint up,0::bigint down,NULL::timestamptz first_conn,NULL::timestamptz last_conn FROM dns
 UNION ALL
 SELECT c.client,c.group_id,c.node_id,c.layer,0,NULL,NULL,
 (CASE WHEN c.layer=1 AND result='closed' AND (up>0 OR down>0) THEN 1 ELSE 0 END)::bigint,
 (CASE WHEN c.layer=1 AND result IN ('failed','refused') THEN 1 ELSE 0 END)::bigint,
 (CASE WHEN c.layer=1 AND result NOT IN ('failed','refused') AND NOT (result='closed' AND (up>0 OR down>0)) THEN 1 ELSE 0 END)::bigint,
 (CASE WHEN c.layer=2 THEN 1 ELSE 0 END)::bigint,greatest(c.up,0),greatest(c.down,0),c.ts,coalesce(c.end_ts,c.ts)
 FROM conn_logs c LEFT JOIN dns d ON d.client=c.client AND d.group_id=c.group_id AND d.node_id=c.node_id AND d.layer=c.layer
 WHERE lower(rtrim(trim(c.dest),'.'))=$1 AND c.client <> '' AND c.ts <= $5 AND coalesce(c.end_ts,c.ts) BETWEEN $4 AND $5 AND (d.first_dns IS NULL OR coalesce(c.end_ts,c.ts) >= d.first_dns) AND ($2::bigint=0 OR c.group_id IN ($2,0)) AND ($3::bigint=0 OR c.node_id=$3)
 ) SELECT client,group_id,node_id,layer,sum(queries)::bigint,coalesce((extract(epoch from min(first_dns))*1000)::bigint,0),coalesce((extract(epoch from max(last_dns))*1000)::bigint,0),sum(l7)::bigint,sum(failed)::bigint,sum(unknown)::bigint,sum(l4)::bigint,sum(up)::bigint,sum(down)::bigint,coalesce((extract(epoch from min(first_conn))*1000)::bigint,0),coalesce((extract(epoch from max(last_conn))*1000)::bigint,0)
 FROM evidence GROUP BY client,group_id,node_id,layer ORDER BY client,group_id,node_id,layer LIMIT 1001`
	rows, err := d.Pool.Query(ctx, query, normalizeProbeDomain(domain), groupID, nodeID, since, until)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := make([]DomainScopeRow, 0)
	for rows.Next() {
		var r DomainScopeRow
		if err = rows.Scan(&r.Client, &r.GroupID, &r.NodeID, &r.Layer, &r.Queries, &r.FirstDNS, &r.LastDNS, &r.L7Conns, &r.L7Failed, &r.L7Unknown, &r.L4Conns, &r.BytesUp, &r.BytesDown, &r.FirstConn, &r.LastConn); err != nil {
			return nil, false, fmt.Errorf("domain evidence: %w", err)
		}
		out = append(out, r)
	}
	if err = rows.Err(); err != nil {
		return nil, false, err
	}
	truncated := len(out) > 1000
	if truncated {
		out = out[:1000]
	}
	return out, truncated, nil
}
