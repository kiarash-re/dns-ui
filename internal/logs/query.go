package logs

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Cond is one filter chip: field k is (or is not) one of vals, contains text, or for ms: op n.
type Cond struct {
	K    string   `json:"k"`
	Not  bool     `json:"not,omitempty"`
	Vals []string `json:"vals,omitempty"`
	Text string   `json:"text,omitempty"`
	Op   string   `json:"op,omitempty"`
	N    float64  `json:"n,omitempty"`
}

// Filter is what the Logs page sends: chips, free text and a time range (unix ms, 0 = open).
// By default From/To filter on the event start timestamp (ts) as [From, To).
// When Overlap is true for connection queries, connections whose active interval
// [ts, end_ts] overlaps [From, To) are returned.
type Filter struct {
	F       []Cond `json:"f"`
	Text    string `json:"text"`
	From    int64  `json:"from"`
	To      int64  `json:"to"`
	Overlap bool   `json:"overlap,omitempty"`
}

// kind describes one log table family.
type kind struct {
	prefix string
	table  string
	cols   string
	fields map[string]field
	text   []string // columns searched by free text
}

type field struct {
	col  string                   // column name
	conv func(string) (any, bool) // value as stored
	show func(any) string         // stored value back to the filter value
}

func str(v string) (any, bool)   { return v, true }
func upper(v string) (any, bool) { return strings.ToUpper(v), true }
func lower(v string) (any, bool) { return strings.ToLower(v), true }
func num(v string) (any, bool) {
	if v == "none" {
		return int64(0), true
	}
	n, err := strconv.ParseInt(v, 10, 64)
	return n, err == nil
}
func layer(v string) (any, bool) {
	switch strings.ToUpper(v) {
	case "L7":
		return int16(L7), true
	case "L4":
		return int16(L4), true
	case "DIRECT":
		return int16(Direct), true
	}
	return nil, false
}
func qtype(v string) (any, bool) {
	t, ok := dns.StringToType[strings.ToUpper(v)]
	return int32(t), ok
}
func rcode(v string) (any, bool) {
	r, ok := dns.StringToRcode[strings.ToUpper(v)]
	return int16(r), ok
}
func cache(v string) (any, bool) {
	switch strings.ToLower(v) {
	case "hit":
		return true, true
	case "miss":
		return false, true
	}
	return nil, false
}

func toInt64(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int32:
		return int64(n)
	case int16:
		return int64(n)
	case int:
		return int64(n)
	case uint16:
		return int64(n)
	case uint32:
		return int64(n)
	case uint64:
		return int64(n)
	}
	return 0
}

func showAny(v any) string { return fmt.Sprint(v) }
func showLayer(v any) string {
	return LayerName(int(toInt64(v)))
}
func showType(v any) string {
	n := toInt64(v)
	if s, ok := dns.TypeToString[uint16(n)]; ok {
		return s
	}
	return fmt.Sprint(n)
}
func showRcode(v any) string {
	n := toInt64(v)
	if s, ok := dns.RcodeToString[int(n)]; ok {
		return s
	}
	return fmt.Sprint(n)
}
func showCache(v any) string {
	if b, ok := v.(bool); ok {
		if b {
			return "hit"
		}
		return "miss"
	}
	if toInt64(v) == 1 {
		return "hit"
	}
	return "miss"
}

var dnsKind = kind{
	prefix: "dns",
	table:  "dns_logs",
	cols:   "t.id,t.ts,t.client,t.cc,t.domain,t.qtype,t.group_id,t.node_id,t.layer,t.rcode,t.cache,t.answer,t.ms,t.proto",
	fields: map[string]field{
		"cc":     {col: "t.cc", conv: upper, show: showAny},
		"client": {col: "t.client", conv: str, show: showAny},
		"qname":  {col: "t.domain", conv: lower, show: showAny},
		"group":  {col: "t.group_id", conv: num, show: showAny},
		"mode":   {col: "t.layer", conv: layer, show: showLayer},
		"node":   {col: "t.node_id", conv: num, show: showAny},
		"type":   {col: "t.qtype", conv: qtype, show: showType},
		"rcode":  {col: "t.rcode", conv: rcode, show: showRcode},
		"cache":  {col: "t.cache", conv: cache, show: showCache},
		"proto":  {col: "t.proto", conv: lower, show: showAny},
	},
	text: []string{"t.domain", "t.client"},
}

var connKind = kind{
	prefix: "conn",
	table:  "conn_logs",
	cols:   "t.id,t.ts,t.end_ts,t.layer,t.client,t.cc,t.dest,t.port,t.proto,t.node_id,t.group_id,t.pool,t.up,t.down,t.result,t.outbound_tag,t.via_xray,t.client_id",
	fields: map[string]field{
		"cc":     {col: "t.cc", conv: upper, show: showAny},
		"client": {col: "t.client", conv: str, show: showAny},
		"dest":   {col: "t.dest", conv: lower, show: showAny},
		"layer":  {col: "t.layer", conv: layer, show: showLayer},
		"node":   {col: "t.node_id", conv: num, show: showAny},
		"group":  {col: "t.group_id", conv: num, show: showAny},
		"result": {col: "t.result", conv: lower, show: showAny},
		"proto":  {col: "t.proto", conv: lower, show: showAny},
	},
	text: []string{"t.dest", "t.client"},
}

func likeEsc(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(s) + "%"
}

type pgArgs struct {
	args []any
}

func (a *pgArgs) add(v any) string {
	a.args = append(a.args, v)
	return fmt.Sprintf("$%d", len(a.args))
}

// where builds the WHERE clause with positional $1..$N placeholders;
// skip leaves out the conditions on one field (value counts).
// Time bounds filter strictly on event timestamps (never t.id) so rows whose ID is assigned
// at ingestion time after a window boundary are never lost between adjacent windows.
func (k kind) where(f Filter, skip string) (string, *pgArgs, error) {
	var parts []string
	a := &pgArgs{}
	if k.prefix == "conn" && f.Overlap {
		if f.From > 0 {
			parts = append(parts, "((t.end_ts IS NULL AND t.result='open') OR COALESCE(t.end_ts,t.ts)>="+a.add(time.UnixMilli(f.From).UTC())+")")
		}
		if f.To > 0 {
			parts = append(parts, "t.ts<"+a.add(time.UnixMilli(f.To).UTC()))
		}
	} else {
		if f.From > 0 {
			parts = append(parts, "t.ts>="+a.add(time.UnixMilli(f.From).UTC()))
		}
		if f.To > 0 {
			parts = append(parts, "t.ts<"+a.add(time.UnixMilli(f.To).UTC()))
		}
	}
	for _, c := range f.F {
		if c.K == skip {
			continue
		}
		if c.K == "ms" {
			if k.prefix != "dns" {
				continue
			}
			op := ">"
			if c.Op == "<" {
				op = "<"
			}
			parts = append(parts, "t.ms"+op+a.add(c.N))
			continue
		}
		fd, ok := k.fields[c.K]
		if !ok {
			return "", nil, fmt.Errorf("unknown filter %q", c.K)
		}
		var expr string
		if c.Text != "" {
			expr = fd.col + " ILIKE " + a.add(likeEsc(c.Text)) + ` ESCAPE '\'`
		} else {
			var vals []any
			for _, v := range c.Vals {
				if x, ok := fd.conv(v); ok {
					vals = append(vals, x)
				}
			}
			if len(vals) == 0 {
				if c.Not {
					continue
				}
				expr = "FALSE"
			} else {
				phs := make([]string, len(vals))
				for i, v := range vals {
					phs[i] = a.add(v)
				}
				expr = fd.col + " IN (" + strings.Join(phs, ",") + ")"
			}
		}
		if c.Not {
			expr = "NOT (" + expr + ")"
		}
		parts = append(parts, expr)
	}
	if t := strings.TrimSpace(f.Text); t != "" {
		var or []string
		pat := likeEsc(t)
		for _, col := range k.text {
			or = append(or, col+" ILIKE "+a.add(pat)+` ESCAPE '\'`)
		}
		if len(t) == 2 {
			or = append(or, "t.cc="+a.add(strings.ToUpper(t)))
		}
		parts = append(parts, "("+strings.Join(or, " OR ")+")")
	}
	if len(parts) == 0 {
		return "TRUE", a, nil
	}
	return strings.Join(parts, " AND "), a, nil
}

// ListDNS returns up to limit queries older than before (0 = newest), newest first, and the
// cursor for the next page (0 when there is none).
func (l *Logs) ListDNS(f Filter, before int64, offset, limit int) ([]Query, int64, error) {
	var out []Query
	next, err := l.list(dnsKind, f, before, offset, limit, func(sc scanner) error {
		var (
			q     Query
			ts    time.Time
			qtype int32
			layer int16
			rcode int16
			ms    int32
		)
		if err := sc.Scan(&q.ID, &ts, &q.Client, &q.CC, &q.Name, &qtype, &q.GroupID, &q.NodeID, &layer, &rcode, &q.Cache, &q.Answer, &ms, &q.Proto); err != nil {
			return err
		}
		q.TS = ts.UnixMilli()
		q.Type = uint16(qtype)
		q.Layer = int(layer)
		q.Rcode = int(rcode)
		q.MS = int(ms)
		out = append(out, q)
		return nil
	})
	return out, next, err
}

// ListConns is ListDNS for connections.
func (l *Logs) ListConns(f Filter, before int64, offset, limit int) ([]Conn, int64, error) {
	var out []Conn
	next, err := l.list(connKind, f, before, offset, limit, func(sc scanner) error {
		var (
			c     Conn
			ts    time.Time
			endTS *time.Time
			layer int16
			port  int32
		)
		if err := sc.Scan(&c.ID, &ts, &endTS, &layer, &c.Client, &c.CC, &c.Dest, &port, &c.Proto, &c.NodeID, &c.GroupID, &c.Pool, &c.Up, &c.Down, &c.Result, &c.OutboundTag, &c.ViaXray, &c.ClientID); err != nil {
			return err
		}
		c.TS = ts.UnixMilli()
		if endTS != nil {
			c.End = endTS.UnixMilli()
		}
		c.Layer = int(layer)
		c.Port = int(port)
		out = append(out, c)
		return nil
	})
	return out, next, err
}

type scanner interface{ Scan(...any) error }

func (l *Logs) list(k kind, f Filter, before int64, offset, limit int, row func(scanner) error) (int64, error) {
	if limit <= 0 || limit > 5000 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	w, a, err := k.where(f, "")
	if err != nil {
		return 0, err
	}
	cond := w
	if before > 0 {
		cond += " AND t.id<" + a.add(before)
	}
	q := "SELECT " + k.cols + " FROM " + k.table + " t WHERE " + cond + " ORDER BY t.id DESC LIMIT " + a.add(limit+1) + " OFFSET " + a.add(offset)
	rows, err := l.db.Pool.Query(context.Background(), q, a.args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	got := 0
	var last int64
	for rows.Next() {
		if got == limit {
			return last, nil
		}
		var id int64
		if err := row(idScanner{rows, &id}); err != nil {
			return 0, err
		}
		last = id
		got++
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	return 0, nil
}

// idScanner remembers the first column (the id) of every scanned row.
type idScanner struct {
	sc interface{ Scan(...any) error }
	id *int64
}

func (s idScanner) Scan(dst ...any) error {
	if err := s.sc.Scan(dst...); err != nil {
		return err
	}
	if p, ok := dst[0].(*int64); ok {
		*s.id = *p
	}
	return nil
}

// Count returns the number of matching rows, stopping at limit (capped=true then).
func (l *Logs) Count(kindName string, f Filter, limit int) (int, bool, error) {
	k, err := kindOf(kindName)
	if err != nil {
		return 0, false, err
	}
	w, a, err := k.where(f, "")
	if err != nil {
		return 0, false, err
	}
	q := "SELECT COUNT(*) FROM (SELECT 1 FROM " + k.table + " t WHERE " + w + " LIMIT " + a.add(limit+1) + ") AS sub"
	var n int
	if err := l.db.Pool.QueryRow(context.Background(), q, a.args...).Scan(&n); err != nil {
		return 0, false, err
	}
	if n > limit {
		return limit, true, nil
	}
	return n, false, nil
}

// ValCount is one value of a field with the number of rows that have it.
type ValCount struct {
	V string `json:"v"`
	N int    `json:"n"`
}

// Values counts the values of field fk among the newest matching rows (at most scan rows),
// ignoring the conditions on fk itself, most common first.
func (l *Logs) Values(kindName, fk string, f Filter, scan int) ([]ValCount, error) {
	k, err := kindOf(kindName)
	if err != nil {
		return nil, err
	}
	fd, ok := k.fields[fk]
	if !ok {
		return nil, fmt.Errorf("unknown field %q", fk)
	}
	w, a, err := k.where(f, fk)
	if err != nil {
		return nil, err
	}
	q := "SELECT v, COUNT(*) FROM (SELECT " + fd.col + " AS v FROM " + k.table + " t WHERE " + w + " ORDER BY t.id DESC LIMIT " + a.add(scan) + ") AS sub GROUP BY v"
	rows, err := l.db.Pool.Query(context.Background(), q, a.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	counts := map[string]int{}
	for rows.Next() {
		var v any
		var n int
		if err := rows.Scan(&v, &n); err != nil {
			return nil, err
		}
		counts[fd.show(v)] += n
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out := make([]ValCount, 0, len(counts))
	for v, n := range counts {
		out = append(out, ValCount{v, n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].N > out[j].N || out[i].N == out[j].N && out[i].V < out[j].V })
	if len(out) > 100 {
		out = out[:100]
	}
	return out, nil
}

// Summary describes the matching DNS queries (over the newest scan rows).
type Summary struct {
	N         int   `json:"n"`
	Capped    bool  `json:"capped"`
	Proxied   int   `json:"proxied"`
	P95       int   `json:"p95"`
	Countries int   `json:"countries"`
	Open      int   `json:"open"`  // connections
	Bytes     int64 `json:"bytes"` // connections
}

// SummaryOf returns the numbers shown under the filters.
func (l *Logs) SummaryOf(kindName string, f Filter, scan int) (Summary, error) {
	k, err := kindOf(kindName)
	if err != nil {
		return Summary{}, err
	}
	w, a, err := k.where(f, "")
	if err != nil {
		return Summary{}, err
	}
	var q string
	if k.prefix == "dns" {
		q = "SELECT t.layer, t.ms, t.cc FROM " + k.table + " t WHERE " + w + " ORDER BY t.id DESC LIMIT " + a.add(scan)
	} else {
		q = "SELECT t.result, t.up+t.down, t.cc FROM " + k.table + " t WHERE " + w + " ORDER BY t.id DESC LIMIT " + a.add(scan)
	}
	rows, err := l.db.Pool.Query(context.Background(), q, a.args...)
	if err != nil {
		return Summary{}, err
	}
	defer rows.Close()

	var s Summary
	ccs := map[string]bool{}
	var ms []int
	for rows.Next() {
		if k.prefix == "dns" {
			var (
				layer int16
				msVal int32
				cc    string
			)
			if err := rows.Scan(&layer, &msVal, &cc); err != nil {
				return s, err
			}
			s.N++
			ccs[cc] = true
			if int(layer) != Direct {
				s.Proxied++
			}
			ms = append(ms, int(msVal))
		} else {
			var (
				result string
				bytes  int64
				cc     string
			)
			if err := rows.Scan(&result, &bytes, &cc); err != nil {
				return s, err
			}
			s.N++
			ccs[cc] = true
			if result == "open" {
				s.Open++
			}
			s.Bytes += bytes
		}
	}
	if err := rows.Err(); err != nil {
		return s, err
	}
	if scan > 0 && s.N >= scan {
		s.Capped = true
	}
	if len(ms) > 0 {
		sort.Ints(ms)
		s.P95 = ms[len(ms)*95/100]
	}
	delete(ccs, "")
	s.Countries = len(ccs)
	return s, nil
}

func kindOf(name string) (kind, error) {
	switch name {
	case "dns":
		return dnsKind, nil
	case "conn":
		return connKind, nil
	}
	return kind{}, errors.New("unknown log kind")
}
