// Package logs stores DNS queries and proxied connections in PostgreSQL/TimescaleDB and reads them back.
//
// Write path: events go to an in-memory ring (live view) and a bounded channel drained by one writer
// goroutine, which batches writes via PostgreSQL COPY and UNNEST rollup upserts.
// Read path: keyset pagination by id with ts chunk-exclusion predicates (see query.go).
package logs

import (
	"context"
	"log/slog"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/jackc/pgx/v5"
)

// Layers as stored.
const (
	Direct = 0
	L7     = 1
	L4     = 2
)

// LayerName returns DIRECT, L7 or L4.
func LayerName(l int) string {
	switch l {
	case L7:
		return "L7"
	case L4:
		return "L4"
	}
	return "DIRECT"
}

// Query is one DNS query.
type Query struct {
	ResolverID int64 `json:"-"` // in-memory poll provenance for PacketWay

	ID      int64  `json:"id"`
	TS      int64  `json:"ts"` // unix ms
	Client  string `json:"client"`
	CC      string `json:"cc"`
	Name    string `json:"name"`
	Type    uint16 `json:"type"`
	GroupID int64  `json:"group_id"`
	NodeID  int64  `json:"node_id"`
	Layer   int    `json:"layer"`
	Rcode   int    `json:"rcode"`
	Cache   bool   `json:"cache"`
	Answer  string `json:"answer"`
	MS      int    `json:"ms"`
	Proto   string `json:"proto"` // udp, tcp, dot, doh
}

// Conn is one proxied connection (L7) or flow (L4).
type Conn struct {
	ID          int64  `json:"id"`
	TS          int64  `json:"ts"`  // start, unix ms
	End         int64  `json:"end"` // 0 while open
	Layer       int    `json:"layer"`
	Client      string `json:"client"`
	CC          string `json:"cc"`
	Dest        string `json:"dest"` // SNI/host or forwarding destination
	Port        int    `json:"port"`
	Proto       string `json:"proto"` // tcp or udp
	NodeID      int64  `json:"node_id"`
	GroupID     int64  `json:"group_id"`
	Pool        string `json:"pool"`
	Up          int64  `json:"up"`
	Down        int64  `json:"down"`
	Result      string `json:"result"`               // open, closed, refused, failed
	FailStage   string `json:"fail_stage,omitempty"` // live events only
	OutboundTag string `json:"outbound_tag,omitempty"`
	ViaXray     bool   `json:"via_xray,omitempty"`
	ClientID    int64  `json:"client_id,omitempty"`
}

// Traffic is a node's byte counters for one minute and layer.
type Traffic struct {
	Minute int64
	NodeID int64
	Layer  int
	Up     int64
	Down   int64
	Conns  int64
}

const (
	defaultBufferSize    = 65536
	defaultBatchSize     = 5000
	defaultFlushInterval = time.Second
	defaultFlushTimeout  = 10 * time.Second
	shutdownFlushTimeout = 15 * time.Second
)

// Logs is the log store.
type Logs struct {
	db             *store.DB
	in             chan any
	dns            *ring[Query]
	conn           *ring[Conn]
	lastID         atomic.Int64
	droppedQueue   atomic.Int64
	droppedWrite   atomic.Int64
	lastCommitUnix atomic.Int64
	lastDropUnix   atomic.Int64
	lastErrLog     atomic.Int64
	batchSize      int
	flushInterval  time.Duration
	flushTimeout   time.Duration
	log            *slog.Logger
}

// LogStats describes writer health, drop causes, and queue backlog.
type LogStats struct {
	Dropped        int64
	DroppedQueue   int64
	DroppedWrite   int64
	QueueLen       int
	QueueCap       int
	LastCommitUnix int64
	LastDropUnix   int64
}

// RingSlice is the result of a cursor-based live ring read.
type RingSlice[T any] struct {
	Items     []T
	Truncated bool  // true if requested history was overwritten (Gap) or capped by limit n
	Gap       bool  // true if entries with id > after were overwritten before oldest retained entry
	OldestID  int64 // oldest id currently retained in the ring (0 if empty)
}

func envInt(key string, def int) int {
	if s := strings.TrimSpace(os.Getenv(key)); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func envDuration(key string, def time.Duration) time.Duration {
	if s := strings.TrimSpace(os.Getenv(key)); s != "" {
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			return d
		}
	}
	return def
}

// New creates the log store. ringSize is the number of recent queries kept in memory.
func New(db *store.DB, ringSize int, log *slog.Logger) *Logs {
	if log == nil {
		log = slog.Default()
	}
	bufSize := envInt("DNS_UI_LOG_BUFFER_SIZE", defaultBufferSize)
	batchSize := envInt("DNS_UI_LOG_BATCH_SIZE", defaultBatchSize)
	flushInterval := envDuration("DNS_UI_LOG_FLUSH_INTERVAL", defaultFlushInterval)
	return &Logs{
		db:            db,
		in:            make(chan any, bufSize),
		dns:           newRingWithID[Query](ringSize, func(q Query) int64 { return q.ID }),
		conn:          newRingWithID[Conn](ringSize/4, func(c Conn) int64 { return c.ID }),
		batchSize:     batchSize,
		flushInterval: flushInterval,
		flushTimeout:  defaultFlushTimeout,
		log:           log,
	}
}

// NextID returns a strictly monotonic, collision-free, time-ordered unique id.
func (l *Logs) NextID(ms int64) int64 {
	base := ms * 1000
	for {
		prev := l.lastID.Load()
		next := base
		if next <= prev {
			next = prev + 1
		}
		if l.lastID.CompareAndSwap(prev, next) {
			return next
		}
	}
}

// AddQuery records a DNS query.
// ID assignment and ring publication are serialized under the ring lock so ring order
// is strictly monotonic and concurrent publishers cannot cause live cursor scans to skip events.
func (l *Logs) AddQuery(q Query) {
	if q.TS == 0 {
		q.TS = time.Now().UnixMilli()
	}
	q = l.dns.pushAssign(q, func(v *Query) {
		v.ID = l.NextID(v.TS)
	})
	l.send(q)
}

// AddConn records a finished (or refused) connection.
func (l *Logs) AddConn(c Conn) {
	ms := time.Now().UnixMilli()
	if c.TS == 0 {
		c.TS = ms
	}
	c = l.conn.pushAssign(c, func(v *Conn) {
		v.ID = l.NextID(ms)
	})
	l.send(c)
}

// AddTraffic records per-minute byte counters.
func (l *Logs) AddTraffic(t Traffic) { l.send(t) }

func (l *Logs) send(v any) {
	select {
	case l.in <- v:
	default:
		l.lastDropUnix.Store(time.Now().Unix())
		l.droppedQueue.Add(1)
	}
}

// RecentQueries returns queries newer than id from memory (oldest first), at most n.
func (l *Logs) RecentQueries(after int64, n int) []Query {
	return l.dns.after(after, n, func(q Query) int64 { return q.ID })
}

// RecentQueriesMeta returns queries newer than id from memory (oldest first), at most n,
// along with explicit gap/truncation metadata when history was overwritten or capped.
func (l *Logs) RecentQueriesMeta(after int64, n int) RingSlice[Query] {
	return l.dns.afterMeta(after, n, func(q Query) int64 { return q.ID })
}

// RecentConns returns connections newer than id from memory (oldest first).
func (l *Logs) RecentConns(after int64, n int) []Conn {
	return l.conn.after(after, n, func(c Conn) int64 { return c.ID })
}

// RecentConnsMeta returns connections newer than id from memory (oldest first),
// along with explicit gap/truncation metadata when history was overwritten or capped.
func (l *Logs) RecentConnsMeta(after int64, n int) RingSlice[Conn] {
	return l.conn.afterMeta(after, n, func(c Conn) int64 { return c.ID })
}

// LastQueries returns the newest n queries in memory, newest first.
func (l *Logs) LastQueries(n int) []Query { return l.dns.last(n) }

// Run drains the channel until ctx ends, then flushes all remaining buffered events.
func (l *Logs) Run(ctx context.Context) {
	t := time.NewTicker(l.flushInterval)
	defer t.Stop()
	batch := make([]any, 0, l.batchSize)
	flush := func(timeout time.Duration) {
		if len(batch) == 0 {
			return
		}
		fctx, cancel := context.WithTimeout(context.Background(), timeout)
		_ = l.write(fctx, batch)
		cancel()
		clear(batch)
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case v := <-l.in:
					batch = append(batch, v)
					if len(batch) >= l.batchSize {
						flush(shutdownFlushTimeout)
					}
				default:
					flush(shutdownFlushTimeout)
					return
				}
			}
		case v := <-l.in:
			batch = append(batch, v)
			if len(batch) >= l.batchSize {
				flush(l.flushTimeout)
			}
		case <-t.C:
			flush(l.flushTimeout)
		}
	}
}

// Day returns the YYYYMMDD of a unix ms time (UTC).
func Day(ms int64) string { return time.UnixMilli(ms).UTC().Format("20060102") }

type rollKey struct {
	minute, node, group int64
	layer, rcode        int
	cc                  string
}

type rollVal struct {
	n, ms, hits, slow  int64
	udp, tcp, dot, doh int64
	latency            [len(store.DNSLatencyBounds)]int64
}

func (l *Logs) logWriteErr(err error, rows int) {
	now := time.Now().UnixNano()
	prev := l.lastErrLog.Load()
	if prev == 0 || now-prev >= int64(10*time.Second) {
		if l.lastErrLog.CompareAndSwap(prev, now) {
			l.log.Error("log write failed", "err", err, "rows", rows)
		}
	}
}

func (l *Logs) write(ctx context.Context, batch []any) error {
	var (
		dnsRows     []Query
		connRows    []Conn
		rollDNS     = map[rollKey]*rollVal{}
		rollTraffic = map[[3]int64]*Traffic{}
	)
	for _, v := range batch {
		switch e := v.(type) {
		case Query:
			dnsRows = append(dnsRows, e)
			k := rollKey{
				minute: e.TS / 60000 * 60,
				node:   e.NodeID,
				group:  e.GroupID,
				layer:  e.Layer,
				rcode:  e.Rcode,
				cc:     e.CC,
			}
			r := rollDNS[k]
			if r == nil {
				r = &rollVal{}
				rollDNS[k] = r
			}
			r.n++
			r.ms += int64(e.MS)
			if e.Cache {
				r.hits++
			}
			if e.MS > 100 {
				r.slow++
			}
			switch e.Proto {
			case "udp":
				r.udp++
			case "tcp":
				r.tcp++
			case "dot":
				r.dot++
			case "doh":
				r.doh++
			}
			p := min(sort.SearchInts(store.DNSLatencyBounds[:], e.MS), len(r.latency)-1)
			r.latency[p]++
		case Conn:
			connRows = append(connRows, e)
		case Traffic:
			k := [3]int64{e.Minute, e.NodeID, int64(e.Layer)}
			tr := rollTraffic[k]
			if tr == nil {
				c := e
				c.Up, c.Down, c.Conns = 0, 0, 0
				tr = &c
				rollTraffic[k] = tr
			}
			tr.Up += e.Up
			tr.Down += e.Down
			tr.Conns += e.Conns
		}
	}

	if len(dnsRows) == 0 && len(connRows) == 0 && len(rollDNS) == 0 && len(rollTraffic) == 0 {
		return nil
	}

	var (
		rBuckets               []time.Time
		rNodes                 []int64
		rGroups                []int64
		rLayers                []int16
		rCCs                   []string
		rRcodes                []int16
		rNs                    []int64
		rMSs                   []int64
		rHits                  []int64
		rSlows                 []int64
		rUDP, rTCP, rDoT, rDoH []int64
		rLatency               []string
	)
	if n := len(rollDNS); n > 0 {
		rBuckets = make([]time.Time, 0, n)
		rNodes = make([]int64, 0, n)
		rGroups = make([]int64, 0, n)
		rLayers = make([]int16, 0, n)
		rCCs = make([]string, 0, n)
		rRcodes = make([]int16, 0, n)
		rNs = make([]int64, 0, n)
		rMSs = make([]int64, 0, n)
		rHits = make([]int64, 0, n)
		rSlows = make([]int64, 0, n)
		rUDP, rTCP, rDoT, rDoH = make([]int64, 0, n), make([]int64, 0, n), make([]int64, 0, n), make([]int64, 0, n)
		rLatency = make([]string, 0, n)
		for k, r := range rollDNS {
			rBuckets = append(rBuckets, time.Unix(k.minute, 0).UTC())
			rNodes = append(rNodes, k.node)
			rGroups = append(rGroups, k.group)
			rLayers = append(rLayers, int16(k.layer))
			rCCs = append(rCCs, k.cc)
			rRcodes = append(rRcodes, int16(k.rcode))
			rNs = append(rNs, r.n)
			rMSs = append(rMSs, r.ms)
			rHits = append(rHits, r.hits)
			rSlows = append(rSlows, r.slow)
			rUDP = append(rUDP, r.udp)
			rTCP = append(rTCP, r.tcp)
			rDoT = append(rDoT, r.dot)
			rDoH = append(rDoH, r.doh)
			histogram := []byte{'{'}
			for i, count := range r.latency {
				if i != 0 {
					histogram = append(histogram, ',')
				}
				histogram = strconv.AppendInt(histogram, count, 10)
			}
			rLatency = append(rLatency, string(append(histogram, '}')))
		}
	}

	var (
		tBuckets []time.Time
		tNodes   []int64
		tLayers  []int16
		tUps     []int64
		tDowns   []int64
		tConns   []int64
	)
	if n := len(rollTraffic); n > 0 {
		tBuckets = make([]time.Time, 0, n)
		tNodes = make([]int64, 0, n)
		tLayers = make([]int16, 0, n)
		tUps = make([]int64, 0, n)
		tDowns = make([]int64, 0, n)
		tConns = make([]int64, 0, n)
		for _, tr := range rollTraffic {
			tBuckets = append(tBuckets, time.Unix(tr.Minute, 0).UTC())
			tNodes = append(tNodes, tr.NodeID)
			tLayers = append(tLayers, int16(tr.Layer))
			tUps = append(tUps, tr.Up)
			tDowns = append(tDowns, tr.Down)
			tConns = append(tConns, tr.Conns)
		}
	}

	err := l.db.WithWritePermit(ctx, func(ctx context.Context) error {
		return store.RetryTx(ctx, l.db.Pool, 3, func(tx pgx.Tx) error {
			if len(dnsRows) > 0 {
				_, err := tx.CopyFrom(
					ctx,
					pgx.Identifier{"dns_logs"},
					[]string{"id", "ts", "client", "cc", "domain", "qtype", "group_id", "node_id", "layer", "rcode", "cache", "answer", "ms", "proto"},
					pgx.CopyFromSlice(len(dnsRows), func(i int) ([]any, error) {
						e := dnsRows[i]
						return []any{
							e.ID,
							time.UnixMilli(e.TS).UTC(),
							e.Client,
							e.CC,
							strings.ToLower(e.Name),
							int32(e.Type),
							e.GroupID,
							e.NodeID,
							int16(e.Layer),
							int16(e.Rcode),
							e.Cache,
							e.Answer,
							int32(e.MS),
							e.Proto,
						}, nil
					}),
				)
				if err != nil {
					return err
				}
			}

			if len(connRows) > 0 {
				_, err := tx.CopyFrom(
					ctx,
					pgx.Identifier{"conn_logs"},
					[]string{"id", "ts", "end_ts", "layer", "client", "cc", "dest", "port", "proto", "node_id", "group_id", "pool", "up", "down", "result", "outbound_tag", "via_xray", "client_id"},
					pgx.CopyFromSlice(len(connRows), func(i int) ([]any, error) {
						e := connRows[i]
						var endTS any
						if e.End != 0 {
							endTS = time.UnixMilli(e.End).UTC()
						}
						return []any{
							e.ID,
							time.UnixMilli(e.TS).UTC(),
							endTS,
							int16(e.Layer),
							e.Client,
							e.CC,
							e.Dest,
							int32(e.Port),
							e.Proto,
							e.NodeID,
							e.GroupID,
							e.Pool,
							e.Up,
							e.Down,
							e.Result,
							e.OutboundTag,
							e.ViaXray,
							e.ClientID,
						}, nil
					}),
				)
				if err != nil {
					return err
				}
			}

			if err := writeConnRollups(ctx, tx, connRows); err != nil {
				return err
			}

			if len(rBuckets) > 0 {
				_, err := tx.Exec(ctx, `
					INSERT INTO roll_dns (bucket, node_id, group_id, layer, cc, rcode, n, ms, hits, slow, udp, tcp, dot, doh, latency)
					SELECT bucket,node_id,group_id,layer,cc,rcode,n,ms,hits,slow,udp,tcp,dot,doh,latency::bigint[]
					FROM UNNEST($1::timestamptz[], $2::bigint[], $3::bigint[], $4::smallint[], $5::text[], $6::smallint[],
						$7::bigint[], $8::bigint[], $9::bigint[], $10::bigint[], $11::bigint[], $12::bigint[],
						$13::bigint[], $14::bigint[], $15::text[])
					AS r(bucket,node_id,group_id,layer,cc,rcode,n,ms,hits,slow,udp,tcp,dot,doh,latency)
					ON CONFLICT (bucket, node_id, group_id, layer, cc, rcode) DO UPDATE SET
						n = roll_dns.n + EXCLUDED.n,
						ms = roll_dns.ms + EXCLUDED.ms,
						hits = roll_dns.hits + EXCLUDED.hits,
						slow = roll_dns.slow + EXCLUDED.slow,
						udp = roll_dns.udp + EXCLUDED.udp,
						tcp = roll_dns.tcp + EXCLUDED.tcp,
						dot = roll_dns.dot + EXCLUDED.dot,
						doh = roll_dns.doh + EXCLUDED.doh,
						latency = ARRAY(SELECT COALESCE(roll_dns.latency[i],0) + EXCLUDED.latency[i]
							FROM generate_subscripts(EXCLUDED.latency, 1) i ORDER BY i)`,
					rBuckets, rNodes, rGroups, rLayers, rCCs, rRcodes, rNs, rMSs, rHits, rSlows, rUDP, rTCP, rDoT, rDoH, rLatency,
				)
				if err != nil {
					return err
				}
			}

			if len(tBuckets) > 0 {
				_, err := tx.Exec(ctx, `
					INSERT INTO roll_traffic (bucket, node_id, layer, up, down, conns)
					SELECT * FROM UNNEST($1::timestamptz[], $2::bigint[], $3::smallint[], $4::bigint[], $5::bigint[], $6::bigint[])
					ON CONFLICT (bucket, node_id, layer) DO UPDATE SET
						up = roll_traffic.up + EXCLUDED.up,
						down = roll_traffic.down + EXCLUDED.down,
						conns = roll_traffic.conns + EXCLUDED.conns`,
					tBuckets, tNodes, tLayers, tUps, tDowns, tConns,
				)
				if err != nil {
					return err
				}
			}

			return nil
		})
	})
	if err != nil {
		l.lastDropUnix.Store(time.Now().Unix())
		l.droppedWrite.Add(int64(len(batch)))
		l.logWriteErr(err, len(batch))
		return err
	}
	l.lastCommitUnix.Store(time.Now().Unix())
	return nil
}

// Prune drops chunks (TimescaleDB) or deletes rows (plain PostgreSQL) older than keepDays (0 keeps everything).
func (l *Logs) Prune(keepDays int) (int, error) {
	if keepDays <= 0 {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cut := time.Now().UTC().AddDate(0, 0, -keepDays)

	if l.db.TimescaleDB {
		dropped := 0
		for _, tbl := range []string{"dns_logs", "conn_logs", "roll_dns", "roll_traffic", "roll_outbound_traffic", "roll_domain_traffic", "syslog"} {
			rows, err := l.db.Pool.Query(ctx, `SELECT drop_chunks($1::regclass, older_than => $2::timestamptz)`, tbl, cut)
			if err != nil {
				return dropped, err
			}
			for rows.Next() {
				var chunk string
				if err := rows.Scan(&chunk); err != nil {
					rows.Close()
					return dropped, err
				}
				dropped++
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return dropped, err
			}
			rows.Close()
		}
		if _, err := l.db.BatchedDeleteBefore(ctx, "audit", "ts", cut, 10000, 50); err != nil {
			return dropped, err
		}
		return dropped, nil
	}

	targets := []struct {
		table string
		col   string
	}{
		{"dns_logs", "ts"},
		{"conn_logs", "ts"},
		{"roll_dns", "bucket"},
		{"roll_traffic", "bucket"},
		{"roll_outbound_traffic", "bucket"},
		{"roll_domain_traffic", "bucket"},
		{"syslog", "ts"},
		{"audit", "ts"},
	}
	var total int64
	for _, tgt := range targets {
		n, err := l.db.BatchedDeleteBefore(ctx, tgt.table, tgt.col, cut, 10000, 50)
		if err != nil {
			return int(total), err
		}
		total += n
	}
	return int(total), nil
}

// Dropped is the number of events lost because the writer fell behind or a write failed.
func (l *Logs) Dropped() int64 { return l.droppedQueue.Load() + l.droppedWrite.Load() }

// Stats returns a snapshot of writer health, drop causes, queue depth, and last commit time.
func (l *Logs) Stats() LogStats {
	dq := l.droppedQueue.Load()
	dw := l.droppedWrite.Load()
	return LogStats{
		Dropped:        dq + dw,
		DroppedQueue:   dq,
		DroppedWrite:   dw,
		QueueLen:       len(l.in),
		QueueCap:       cap(l.in),
		LastCommitUnix: l.lastCommitUnix.Load(),
		LastDropUnix:   l.lastDropUnix.Load(),
	}
}

// ---- ring buffer ----

type ring[T any] struct {
	mu           sync.RWMutex
	buf          []T
	next         int
	full         bool
	evictedMaxID int64
	idFn         func(T) int64
}

func newRing[T any](n int) *ring[T] {
	return newRingWithID[T](n, nil)
}

func newRingWithID[T any](n int, idFn func(T) int64) *ring[T] {
	if n < 16 {
		n = 16
	}
	return &ring[T]{buf: make([]T, n), idFn: idFn}
}

func (r *ring[T]) pushLocked(v T) {
	if r.full && r.idFn != nil {
		if evicted := r.idFn(r.buf[r.next]); evicted > r.evictedMaxID {
			r.evictedMaxID = evicted
		}
	}
	r.buf[r.next] = v
	r.next++
	if r.next == len(r.buf) {
		r.next = 0
		r.full = true
	}
}

func (r *ring[T]) push(v T) {
	r.mu.Lock()
	r.pushLocked(v)
	r.mu.Unlock()
}

func (r *ring[T]) pushAssign(v T, assign func(*T)) T {
	r.mu.Lock()
	assign(&v)
	r.pushLocked(v)
	r.mu.Unlock()
	return v
}

// last returns up to n items, newest first.
func (r *ring[T]) last(n int) []T {
	r.mu.RLock()
	defer r.mu.RUnlock()
	size := r.next
	if r.full {
		size = len(r.buf)
	}
	if n > size {
		n = size
	}
	out := make([]T, 0, n)
	for i := 0; i < n; i++ {
		j := r.next - 1 - i
		if j < 0 {
			j += len(r.buf)
		}
		out = append(out, r.buf[j])
	}
	return out
}

// after returns items with id > after, oldest first, at most n (the newest n when more).
func (r *ring[T]) after(after int64, n int, id func(T) int64) []T {
	return r.afterMeta(after, n, id).Items
}

// afterMeta returns items with id > after, oldest first, at most n (the newest n when more),
// plus explicit gap/truncation indicators when history was overwritten or capped.
func (r *ring[T]) afterMeta(after int64, n int, id func(T) int64) RingSlice[T] {
	if n <= 0 {
		return RingSlice[T]{}
	}
	r.mu.RLock()
	size := r.next
	if r.full {
		size = len(r.buf)
	}
	var oldestID int64
	if size > 0 {
		oldestIdx := 0
		if r.full {
			oldestIdx = r.next
		}
		oldestID = id(r.buf[oldestIdx])
	}
	gap := after > 0 && r.evictedMaxID > after
	capOut := n
	if capOut > size {
		capOut = size
	}
	out := make([]T, 0, capOut)
	capped := false
	for i := 0; i < size; i++ {
		j := r.next - 1 - i
		if j < 0 {
			j += len(r.buf)
		}
		v := r.buf[j]
		if id(v) <= after {
			break
		}
		if len(out) >= n {
			capped = true
			break
		}
		out = append(out, v)
	}
	r.mu.RUnlock()
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return RingSlice[T]{
		Items:     out,
		Truncated: gap || capped,
		Gap:       gap,
		OldestID:  oldestID,
	}
}
