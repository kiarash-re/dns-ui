package node

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
)

const defaultLogBufCap = 1000

type logRing struct {
	mu    sync.Mutex
	buf   []NodeLogLine
	head  int
	count int
}

func (r *logRing) push(line NodeLogLine) {
	r.mu.Lock()
	r.buf[r.head] = line
	r.head = (r.head + 1) % len(r.buf)
	if r.count < len(r.buf) {
		r.count++
	}
	r.mu.Unlock()
}

func (r *logRing) snapshot() []NodeLogLine {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.count == 0 {
		return nil
	}
	out := make([]NodeLogLine, r.count)
	start := (r.head - r.count + len(r.buf)) % len(r.buf)
	for i := 0; i < r.count; i++ {
		out[i] = r.buf[(start+i)%len(r.buf)]
	}
	return out
}

// LogBuffer is a thread-safe ring buffer wrapping an inner slog.Handler.
type LogBuffer struct {
	inner  slog.Handler
	ring   *logRing
	comp   string
	attrs  []slog.Attr
	groups []string
}

// NewLogBuffer wraps inner in a ring buffer capturing up to capacity log entries.
func NewLogBuffer(inner slog.Handler, capacity int) *LogBuffer {
	if capacity <= 0 {
		capacity = defaultLogBufCap
	}
	return &LogBuffer{
		inner: inner,
		ring:  &logRing{buf: make([]NodeLogLine, capacity)},
	}
}

// Enabled delegates to the inner handler if present.
func (b *LogBuffer) Enabled(ctx context.Context, level slog.Level) bool {
	if b.inner != nil {
		return b.inner.Enabled(ctx, level)
	}
	return true
}

// Handle captures the record into the ring buffer and delegates to the inner handler.
func (b *LogBuffer) Handle(ctx context.Context, r slog.Record) error {
	ts := r.Time
	if ts.IsZero() {
		ts = time.Now()
	}
	comp := b.comp
	var extras []string
	prefix := ""
	if len(b.groups) > 0 {
		prefix = strings.Join(b.groups, ".") + "."
	}
	appendAttr := func(a slog.Attr, grpPrefix string) {
		a.Value = a.Value.Resolve()
		if a.Equal(slog.Attr{}) {
			return
		}
		if a.Key == "comp" && grpPrefix == "" {
			comp = a.Value.String()
			return
		}
		extras = append(extras, fmt.Sprintf("%s%s=%s", grpPrefix, a.Key, a.Value.String()))
	}
	for _, a := range b.attrs {
		appendAttr(a, "")
	}
	r.Attrs(func(a slog.Attr) bool {
		appendAttr(a, prefix)
		return true
	})

	msg := r.Message
	if len(extras) > 0 {
		if msg != "" {
			msg += " "
		}
		msg += strings.Join(extras, " ")
	}
	b.ring.push(NodeLogLine{
		TS:    ts.UnixMilli(),
		Level: slogLevelName(r.Level),
		Comp:  comp,
		Msg:   msg,
	})
	if b.inner != nil {
		return b.inner.Handle(ctx, r)
	}
	return nil
}

// WithAttrs returns a derived handler sharing the same ring buffer.
func (b *LogBuffer) WithAttrs(attrs []slog.Attr) slog.Handler {
	child := &LogBuffer{
		inner:  b.inner,
		ring:   b.ring,
		comp:   b.comp,
		attrs:  append([]slog.Attr(nil), b.attrs...),
		groups: append([]string(nil), b.groups...),
	}
	if b.inner != nil {
		child.inner = b.inner.WithAttrs(attrs)
	}
	prefix := ""
	if len(b.groups) > 0 {
		prefix = strings.Join(b.groups, ".") + "."
	}
	for _, a := range attrs {
		if a.Key == "comp" && prefix == "" {
			child.comp = a.Value.Resolve().String()
			continue
		}
		if prefix != "" {
			a.Key = prefix + a.Key
		}
		child.attrs = append(child.attrs, a)
	}
	return child
}

// WithGroup returns a derived handler sharing the same ring buffer.
func (b *LogBuffer) WithGroup(name string) slog.Handler {
	child := &LogBuffer{
		inner:  b.inner,
		ring:   b.ring,
		comp:   b.comp,
		attrs:  append([]slog.Attr(nil), b.attrs...),
		groups: append([]string(nil), b.groups...),
	}
	if b.inner != nil {
		child.inner = b.inner.WithGroup(name)
	}
	if name != "" {
		child.groups = append(child.groups, name)
	}
	return child
}

// Query returns up to lines newest log entries matching level and since.
// Default lines is 200 (max 1000). since may be Unix seconds or Unix milliseconds.
func (b *LogBuffer) Query(lines int, level string, since int64) []NodeLogLine {
	if lines <= 0 {
		lines = 200
	}
	if lines > defaultLogBufCap {
		lines = defaultLogBufCap
	}
	lvl := strings.ToLower(strings.TrimSpace(level))
	if lvl == "all" {
		lvl = ""
	}
	var sinceMS int64
	if since > 0 {
		if since < 1e11 {
			sinceMS = since * 1000
		} else {
			sinceMS = since
		}
	}

	all := b.ring.snapshot()
	out := make([]NodeLogLine, 0, min(len(all), lines))
	for _, entry := range all {
		if lvl != "" && entry.Level != lvl {
			continue
		}
		if sinceMS > 0 && entry.TS < sinceMS {
			continue
		}
		out = append(out, entry)
	}
	if len(out) > lines {
		out = out[len(out)-lines:]
	}
	return out
}

func slogLevelName(l slog.Level) string {
	switch {
	case l < slog.LevelInfo:
		return "debug"
	case l < slog.LevelWarn:
		return "info"
	case l < slog.LevelError:
		return "warn"
	default:
		return "error"
	}
}
