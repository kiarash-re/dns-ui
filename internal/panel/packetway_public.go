package panel

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

//go:embed packetway_public.html
var packetwayPublicPageHTML string

const (
	packetwayPublicMaxReportBytes   = 4096
	packetwayPublicMaxSettingsBytes = 64 << 10
	packetwayPublicMaxActionBytes   = 16 << 10
	packetwayPublicRateLimit        = 5
	packetwayPublicRateWindow       = 15 * time.Minute
	packetwayPublicMaxRateKeys      = 4096
)

var (
	packetwaySlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)

	packetwayValidSymptoms = map[string]bool{
		"unreachable":     true,
		"slow":            true,
		"blocked":         true,
		"game_disconnect": true,
		"dns_error":       true,
		"other":           true,
	}

	packetwayValidDevices = map[string]bool{
		"":        true,
		"mobile":  true,
		"desktop": true,
		"console": true,
		"router":  true,
		"tv":      true,
		"other":   true,
	}

	packetwayValidReportStatuses = map[string]bool{
		"new":           true,
		"investigating": true,
		"resolved":      true,
		"dismissed":     true,
	}

	packetwayValidIncidentStatuses = map[string]bool{
		"open":          true,
		"investigating": true,
		"resolved":      true,
		"dismissed":     true,
	}

	packetwayRejectedHostSuffixes = []string{
		".localhost",
		".local",
		".internal",
		".onion",
		".home.arpa",
		".arpa",
		".lan",
	}

	packetwayCredentialRe = regexp.MustCompile(`(?i)(?:authorization|(?:set-)?cookie|passw(?:or)?d|secret|(?:api|auth)[_-]?key|(?:access[_-]?)?token)\s*[:=]|(?:bearer|basic)\s+|-----begin |private_key|dns-ui_|://[^/\s?#]+@`)
	packetwayAttachmentRe = regexp.MustCompile(`(?i)\bdata\s*:\s*(?:[a-z0-9.+-]+/|[;,])|;\s*base64\s*,`)
	packetwayMarkupRe     = regexp.MustCompile(`(?i)<\s*[a-z/!?]|(?:java|vb)script\s*:`)
)

type packetwayPublicStore interface {
	GetPacketwayPublicSettings(ctx context.Context) (store.PacketwayPublicSettings, error)
	SavePacketwayPublicSettings(ctx context.Context, cfg store.PacketwayPublicSettings) error
	SubmitPacketwayReport(ctx context.Context, in store.PacketwayReportSubmission, now time.Time) (store.PacketwayPublicReport, bool, error)
	ListPacketwayReports(ctx context.Context, filter store.PacketwayReportFilter, now time.Time) ([]store.PacketwayPublicReport, int, store.PacketwayReportCounts, error)
	UpdatePacketwayReport(ctx context.Context, upd store.PacketwayReportUpdate, now time.Time) (store.PacketwayPublicReport, error)
	ListPacketwayIncidents(ctx context.Context, now time.Time) ([]store.PacketwayPublicIncident, error)
	CreatePacketwayIncident(ctx context.Context, in store.PacketwayIncidentCreate, now time.Time) (store.PacketwayPublicIncident, error)
	UpdatePacketwayIncident(ctx context.Context, upd store.PacketwayIncidentUpdate, now time.Time) (store.PacketwayPublicIncident, error)
	PurgeExpiredPacketwayReports(ctx context.Context, now time.Time) (int64, error)
}

// packetwayPublicStatus is the strictly allowlisted B4 public payload.
// It must never include topology, node/edge/group IDs, hostnames, client data, raw errors, or admin links.
type packetwayPublicStatus struct {
	TitleEN       string                       `json:"title_en"`
	TitleFA       string                       `json:"title_fa"`
	OverallState  string                       `json:"overall_state"`
	GeneratedAt   time.Time                    `json:"generated_at"`
	ExpiresAt     time.Time                    `json:"expires_at"`
	IntakeEnabled bool                         `json:"intake_enabled"`
	Services      []packetwayPublicServiceView `json:"services"`
	Maintenance   []packetwayPublicMaintView   `json:"maintenance"`
}

type packetwayPublicServiceView struct {
	ID             string     `json:"id"`
	LabelEN        string     `json:"label_en"`
	LabelFA        string     `json:"label_fa"`
	State          string     `json:"state"`
	LastObservedAt *time.Time `json:"last_observed_at"`
	Coverage       string     `json:"coverage"`
}

type packetwayPublicMaintView struct {
	ID         string    `json:"id"`
	TitleEN    string    `json:"title_en"`
	TitleFA    string    `json:"title_fa"`
	SummaryEN  string    `json:"summary_en"`
	SummaryFA  string    `json:"summary_fa"`
	ServiceIDs []string  `json:"service_ids"`
	StartsAt   time.Time `json:"starts_at"`
	EndsAt     time.Time `json:"ends_at"`
}

type packetwayReportM5PreviewLink struct {
	Endpoint string            `json:"endpoint"`
	Method   string            `json:"method"`
	Payload  map[string]string `json:"payload"`
}

type packetwayReportLinks struct {
	Domain         string                       `json:"domain"`
	M6DomainDetail string                       `json:"m6_domain_detail"`
	M6Evidence     string                       `json:"m6_evidence"`
	M5Preview      packetwayReportM5PreviewLink `json:"m5_preview"`
}

type packetwayAdminReportView struct {
	store.PacketwayPublicReport
	Links *packetwayReportLinks `json:"links,omitempty"`
}

type packetwayRateBucket struct {
	windowStart time.Time
	count       int
}

type packetwayPublicState struct {
	mu            sync.Mutex
	cacheGen      uint64
	cached        *packetwayPublicStatus
	cachedExpiry  time.Time
	rateBuckets   map[string]*packetwayRateBucket
	lastSweep     time.Time
	nowFn         func() time.Time
	storeOverride packetwayPublicStore
}

func (p *Panel) publicState() *packetwayPublicState { return &p.pwPublic }

func (p *Panel) publicNow() time.Time {
	st := p.publicState()
	st.mu.Lock()
	fn := st.nowFn
	st.mu.Unlock()
	if fn != nil {
		return fn().UTC()
	}
	return time.Now().UTC()
}

func (p *Panel) publicStore() (packetwayPublicStore, error) {
	st := p.publicState()
	st.mu.Lock()
	ov := st.storeOverride
	st.mu.Unlock()
	if ov != nil {
		return ov, nil
	}
	if p == nil || p.DB == nil {
		return nil, errors.New("database unavailable")
	}
	return p.DB, nil
}

func (s *packetwayPublicState) purgeCache() {
	s.mu.Lock()
	s.cacheGen++
	s.cached = nil
	s.cachedExpiry = time.Time{}
	s.mu.Unlock()
}

func (s *packetwayPublicState) allowReport(key string, now time.Time) (bool, time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.rateBuckets == nil {
		s.rateBuckets = make(map[string]*packetwayRateBucket)
	}
	if now.Sub(s.lastSweep) > time.Minute || len(s.rateBuckets) >= packetwayPublicMaxRateKeys {
		for k, b := range s.rateBuckets {
			if now.Sub(b.windowStart) >= packetwayPublicRateWindow {
				delete(s.rateBuckets, k)
			}
		}
		s.lastSweep = now
	}
	b := s.rateBuckets[key]
	if b == nil || now.Sub(b.windowStart) >= packetwayPublicRateWindow {
		if len(s.rateBuckets) >= packetwayPublicMaxRateKeys {
			return false, packetwayPublicRateWindow
		}
		s.rateBuckets[key] = &packetwayRateBucket{windowStart: now, count: 1}
		return true, 0
	}
	if b.count >= packetwayPublicRateLimit {
		retry := packetwayPublicRateWindow - now.Sub(b.windowStart)
		if retry < time.Second {
			retry = time.Second
		}
		return false, retry
	}
	b.count++
	return true, 0
}

func setPacketwayPublicHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
}

// packetwayPublic serves the opt-in standalone B4 status page (/public/),
// read-only B4 status JSON (/public/status), and B5 report submission (/public/reports).
func (p *Panel) packetwayPublic(w http.ResponseWriter, r *http.Request) {
	setPacketwayPublicHeaders(w)

	rawPath := r.URL.Path
	if rawPath == "/public" {
		stStore, err := p.publicStore()
		if err != nil {
			w.Header().Set("Cache-Control", "no-store")
			writeErr(w, http.StatusNotFound, "public status is disabled")
			return
		}
		cfg, err := stStore.GetPacketwayPublicSettings(r.Context())
		if err != nil || !cfg.PublishEnabled {
			p.publicState().purgeCache()
			w.Header().Set("Cache-Control", "no-store")
			writeErr(w, http.StatusNotFound, "public status is disabled")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		target := "/public/"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}

	sub := rawPath
	if strings.HasPrefix(sub, "/public/") {
		sub = strings.TrimPrefix(sub, "/public")
	}

	switch sub {
	case "", "/":
		p.packetwayPublicPage(w, r)
	case "/status":
		p.packetwayPublicStatusGet(w, r)
	case "/reports":
		p.packetwayPublicReportSubmit(w, r)
	default:
		w.Header().Set("Cache-Control", "no-store")
		http.NotFound(w, r)
	}
}

func (p *Panel) packetwayPublicPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.Header().Set("Cache-Control", "no-store")
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	stStore, err := p.publicStore()
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		writeErr(w, http.StatusNotFound, "public status is disabled")
		return
	}
	cfg, err := stStore.GetPacketwayPublicSettings(r.Context())
	if err != nil || !cfg.PublishEnabled {
		p.publicState().purgeCache()
		w.Header().Set("Cache-Control", "no-store")
		writeErr(w, http.StatusNotFound, "public status is disabled")
		return
	}

	lang := detectPublicLang(r)
	htmlAttrs := `lang="en" dir="ltr"`
	title := cfg.TitleEN
	skip := "Skip to content"
	if lang == "fa" {
		htmlAttrs = `lang="fa" dir="rtl"`
		title = cfg.TitleFA
		skip = "پرش به محتوا"
	}
	if strings.TrimSpace(title) == "" {
		if lang == "fa" {
			title = "وضعیت سرویس‌ها"
		} else {
			title = "Service Status"
		}
	}

	page := strings.NewReplacer(
		"{{HTML_ATTRS}}", htmlAttrs,
		"{{PAGE_TITLE}}", html.EscapeString(title),
		"{{SKIP_LABEL}}", html.EscapeString(skip),
	).Replace(packetwayPublicPageHTML)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = io.WriteString(w, page)
}

func detectPublicLang(r *http.Request) string {
	if q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("lang"))); q == "fa" || q == "en" {
		return q
	}
	al := strings.ToLower(r.Header.Get("Accept-Language"))
	if strings.HasPrefix(al, "fa") || strings.Contains(al, ",fa") {
		return "fa"
	}
	return "en"
}

func (p *Panel) packetwayPublicStatusGet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.Header().Set("Cache-Control", "no-store")
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	stStore, err := p.publicStore()
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		writeErr(w, http.StatusNotFound, "public status is disabled")
		return
	}
	// A settings write can revoke publication during either the settings
	// read or observation collection. Never serve or cache that old snapshot.
	st := p.publicState()
	st.mu.Lock()
	gen := st.cacheGen
	st.mu.Unlock()
	cfg, err := stStore.GetPacketwayPublicSettings(r.Context())
	if err != nil || !cfg.PublishEnabled {
		p.publicState().purgeCache()
		w.Header().Set("Cache-Control", "no-store")
		writeErr(w, http.StatusNotFound, "public status is disabled")
		return
	}

	now := p.publicNow()
	st.mu.Lock()
	snap := st.cached
	if snap == nil || !now.Before(st.cachedExpiry) {
		st.mu.Unlock()
		fresh := p.buildPublicStatusSnapshot(cfg, now)
		snap = &fresh
		st.mu.Lock()
	}
	if gen != st.cacheGen {
		st.mu.Unlock()
		w.Header().Set("Cache-Control", "no-store")
		writeErr(w, http.StatusNotFound, "public status is disabled")
		return
	}
	st.cached = snap
	st.cachedExpiry = snap.ExpiresAt
	st.mu.Unlock()

	// Keep only the revocable in-process cache. A shared HTTP cache cannot
	// be purged reliably when the operator disables publication.
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_ = json.NewEncoder(w).Encode(snap)
}

func (p *Panel) buildPublicStatusSnapshot(cfg store.PacketwayPublicSettings, now time.Time) packetwayPublicStatus {
	now = now.UTC()
	ttl := time.Duration(cfg.SnapshotTTLSeconds) * time.Second
	if ttl < 10*time.Second {
		ttl = 60 * time.Second
	}
	if ttl > 600*time.Second {
		ttl = 600 * time.Second
	}

	observations := p.packetwayHealth()
	// Use the A3 configuration cached by the path monitor that produced
	// these observations. Several vantage IDs can share one network.
	st := p.pathState()
	st.mu.RLock()
	networks := make(map[string]string, len(st.cfg.Vantages))
	for _, v := range st.cfg.Vantages {
		if network := strings.ToLower(strings.TrimSpace(v.Network)); network != "" {
			networks[strings.TrimSpace(v.ID)] = network
		}
	}
	st.mu.RUnlock()

	// Intermediate DNS and TLS passes cannot mask a failed application check.
	complete := observations[:0]
	for _, o := range observations {
		if o.Stage == "complete" || o.Stage == "http" || o.Stage == "https" {
			complete = append(complete, o)
		}
	}
	observations = complete
	expiresAt := now.Add(ttl)

	services := make([]packetwayPublicServiceView, 0, len(cfg.Services))
	for _, svc := range cfg.Services {
		view, earliestObsExp := evaluatePublicService(svc, observations, networks, now)
		if !earliestObsExp.IsZero() && earliestObsExp.After(now) && earliestObsExp.Before(expiresAt) {
			expiresAt = earliestObsExp
		}
		services = append(services, view)
	}

	maint := make([]packetwayPublicMaintView, 0, len(cfg.Maintenance))
	for _, m := range cfg.Maintenance {
		if !m.Approved || !m.EndsAt.After(now) {
			continue
		}
		if m.EndsAt.Before(expiresAt) && m.EndsAt.After(now) {
			expiresAt = m.EndsAt.UTC()
		}
		sids := append([]string(nil), m.ServiceIDs...)
		if sids == nil {
			sids = []string{}
		}
		maint = append(maint, packetwayPublicMaintView{
			ID:         m.ID,
			TitleEN:    m.TitleEN,
			TitleFA:    m.TitleFA,
			SummaryEN:  m.SummaryEN,
			SummaryFA:  m.SummaryFA,
			ServiceIDs: sids,
			StartsAt:   m.StartsAt.UTC(),
			EndsAt:     m.EndsAt.UTC(),
		})
	}

	return packetwayPublicStatus{
		TitleEN:       cfg.TitleEN,
		TitleFA:       cfg.TitleFA,
		OverallState:  computeOverallPublicState(services),
		GeneratedAt:   now,
		ExpiresAt:     expiresAt.UTC(),
		IntakeEnabled: cfg.IntakeEnabled,
		Services:      services,
		Maintenance:   maint,
	}
}

func evaluatePublicService(svc store.PacketwayPublicService, observations []packetwayHealthObservation, networks map[string]string, now time.Time) (packetwayPublicServiceView, time.Time) {
	groupSet := make(map[int64]bool, len(svc.GroupIDs))
	for _, gid := range svc.GroupIDs {
		if gid > 0 {
			groupSet[gid] = true
		}
	}
	hostSet := make(map[string]bool, len(svc.Hostnames))
	for _, h := range svc.Hostnames {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h != "" {
			hostSet[h] = true
		}
	}

	var (
		passCount          int
		failCount          int
		unknownCount       int
		allNetworks        = make(map[string]bool)
		definitiveNetworks = make(map[string]bool)
		failNetworks       = make(map[string]bool)
		lastObserved       time.Time
		earliestExp        time.Time
	)

	for _, o := range observations {
		if o.SchemaVersion != 1 || o.ObservedAt.IsZero() || o.ObservedAt.After(now) || !o.ExpiresAt.After(now) {
			continue
		}
		oh := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(o.Hostname), "."))
		if !groupSet[o.GroupID] && !hostSet[oh] {
			continue
		}
		vantage := strings.TrimSpace(o.VantageID)
		if vantage == "" {
			continue
		}
		identity := "vantage:" + vantage
		if network := networks[vantage]; network != "" {
			identity = "network:" + network
		}
		allNetworks[identity] = true
		if o.ObservedAt.After(lastObserved) {
			lastObserved = o.ObservedAt.UTC()
		}
		if earliestExp.IsZero() || o.ExpiresAt.Before(earliestExp) {
			earliestExp = o.ExpiresAt.UTC()
		}
		switch o.Outcome {
		case "pass":
			passCount++
			definitiveNetworks[identity] = true
		case "fail":
			failCount++
			definitiveNetworks[identity] = true
			failNetworks[identity] = true
		default:
			unknownCount++
		}
	}

	coverage := "none"
	switch {
	case len(definitiveNetworks) >= 2 && unknownCount == 0 && len(definitiveNetworks) == len(allNetworks):
		coverage = "full"
	case len(definitiveNetworks) >= 1:
		coverage = "partial"
	}

	state := "unknown"
	switch {
	case passCount == 0 && failCount == 0:
		state = "unknown"
	case passCount > 0 && failCount == 0:
		state = "healthy"
	case passCount > 0 && failCount > 0:
		state = "degraded"
	case len(failNetworks) >= 2 && failCount >= 2:
		state = "down"
	default:
		state = "degraded"
	}

	var lastObsPtr *time.Time
	if !lastObserved.IsZero() {
		t := lastObserved.UTC()
		lastObsPtr = &t
	}
	return packetwayPublicServiceView{
		ID:             svc.ID,
		LabelEN:        svc.LabelEN,
		LabelFA:        svc.LabelFA,
		State:          state,
		LastObservedAt: lastObsPtr,
		Coverage:       coverage,
	}, earliestExp
}

func computeOverallPublicState(services []packetwayPublicServiceView) string {
	if len(services) == 0 {
		return "unknown"
	}
	var healthy, degraded, down, unknown int
	for _, s := range services {
		switch s.State {
		case "healthy":
			healthy++
		case "degraded":
			degraded++
		case "down":
			down++
		default:
			unknown++
		}
	}
	if unknown == len(services) {
		return "unknown"
	}
	if healthy == len(services) {
		return "healthy"
	}
	if down > 0 && healthy == 0 && degraded == 0 {
		return "down"
	}
	return "degraded"
}

func (p *Panel) packetwayPublicReportSubmit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	stStore, err := p.publicStore()
	if err != nil {
		writeErr(w, http.StatusNotFound, "report intake is disabled")
		return
	}
	cfg, err := stStore.GetPacketwayPublicSettings(r.Context())
	if err != nil || !cfg.IntakeEnabled {
		writeErr(w, http.StatusNotFound, "report intake is disabled")
		return
	}

	if raw := r.Header.Get("Content-Type"); raw != "" {
		ct, _, err := mime.ParseMediaType(raw)
		if err != nil || ct != "application/json" {
			writeErr(w, http.StatusUnsupportedMediaType, "content type must be application/json")
			return
		}
	}

	now := p.publicNow()
	rateKey := "pubrep:" + tryKey(clientIP(r))
	if ok, retry := p.publicState().allowReport(rateKey, now); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())))
		writeErr(w, http.StatusTooManyRequests, "too many submissions, please try again later")
		return
	}

	var req struct {
		ServiceID   string `json:"service_id"`
		Hostname    string `json:"hostname"`
		Symptom     string `json:"symptom"`
		OccurredAt  string `json:"occurred_at"`
		ISP         string `json:"isp"`
		DeviceClass string `json:"device_class"`
		Notes       string `json:"notes"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, packetwayPublicMaxReportBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeErr(w, http.StatusBadRequest, "invalid report payload")
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid report payload")
		return
	}

	if err := rejectCredentialsAndAttachments(req.Hostname, req.ISP, req.Notes); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	serviceID := strings.TrimSpace(req.ServiceID)
	if serviceID != "" {
		found := false
		for _, svc := range cfg.Services {
			if svc.ID == serviceID {
				found = true
				break
			}
		}
		if !found {
			writeErr(w, http.StatusBadRequest, "unknown service")
			return
		}
	}

	hostname := ""
	if strings.TrimSpace(req.Hostname) != "" {
		norm, err := normalizePublicReportHostname(req.Hostname)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		hostname = norm
	}

	if serviceID == "" && hostname == "" {
		writeErr(w, http.StatusBadRequest, "service_id or hostname is required")
		return
	}

	symptom := strings.ToLower(strings.TrimSpace(req.Symptom))
	if !packetwayValidSymptoms[symptom] {
		writeErr(w, http.StatusBadRequest, "invalid symptom")
		return
	}

	deviceClass := strings.ToLower(strings.TrimSpace(req.DeviceClass))
	if !packetwayValidDevices[deviceClass] {
		writeErr(w, http.StatusBadRequest, "invalid device_class")
		return
	}

	occurredAt, err := parseApproximateTime(req.OccurredAt, now)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	isp, err := sanitizePublicText(req.ISP, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "isp "+err.Error())
		return
	}
	notes, err := sanitizePublicText(req.Notes, 280)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "notes "+err.Error())
		return
	}

	dedupWindow := time.Duration(cfg.DedupWindowMinutes) * time.Minute
	if dedupWindow < 5*time.Minute {
		dedupWindow = 30 * time.Minute
	}
	winSec := int64(dedupWindow.Seconds())
	bucketStart := time.Unix((occurredAt.Unix()/winSec)*winSec, 0).UTC()
	targetKey := "host:" + hostname
	if serviceID != "" {
		targetKey = "svc:" + serviceID
	}
	dedupKey := targetKey + "|" + symptom + "|" + strconv.FormatInt(bucketStart.Unix(), 10)

	retentionDays := cfg.RetentionDays
	if retentionDays < 1 || retentionDays > 90 {
		retentionDays = 14
	}
	receipt, err := generateOpaqueReceipt()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not generate receipt")
		return
	}

	_, _, err = stStore.SubmitPacketwayReport(r.Context(), store.PacketwayReportSubmission{
		Receipt:     receipt,
		DedupKey:    dedupKey,
		ServiceID:   serviceID,
		Hostname:    hostname,
		Symptom:     symptom,
		OccurredAt:  occurredAt,
		BucketStart: bucketStart,
		ISP:         isp,
		DeviceClass: deviceClass,
		Notes:       notes,
		ExpiresAt:   now.Add(time.Duration(retentionDays) * 24 * time.Hour),
	}, now)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not store report")
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"accepted": true,
		"receipt":  receipt,
	})
}

func rejectCredentialsAndAttachments(fields ...string) error {
	for _, f := range fields {
		// Inspect the same normalized text that would be stored, including
		// encoded markup and credentials in pasted URLs.
		if decoded, err := url.PathUnescape(f); err == nil {
			f = decoded
		}
		clean, err := sanitizePublicText(html.UnescapeString(f), packetwayPublicMaxReportBytes)
		if err != nil {
			return errors.New("invalid report text")
		}
		switch {
		case packetwayMarkupRe.MatchString(clean):
			return errors.New("markup is not allowed")
		case packetwayAttachmentRe.MatchString(clean):
			return errors.New("attachments are not allowed")
		case packetwayCredentialRe.MatchString(clean):
			return errors.New("credentials are not allowed")
		}
	}
	return nil
}

func normalizePublicReportHostname(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 512 {
		return "", errors.New("invalid hostname")
	}
	if strings.ContainsAny(s, "\r\n\t\x00 ") {
		return "", errors.New("invalid hostname")
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "://") {
		if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
			return "", errors.New("invalid hostname scheme")
		}
		u, err := url.Parse(s)
		if err != nil {
			return "", errors.New("invalid hostname")
		}
		if u.User != nil {
			return "", errors.New("credentials are not allowed")
		}
		s = u.Hostname()
	} else {
		// Reject schemes like javascript:, data:, file:, ftp: (colon before dot or slash without valid port).
		if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
			s = s[:idx]
		}
		if strings.Contains(s, "@") {
			return "", errors.New("credentials are not allowed")
		}
		if strings.Contains(s, ":") {
			host, port, err := net.SplitHostPort(s)
			if err != nil {
				return "", errors.New("invalid hostname")
			}
			pnum, err := strconv.Atoi(port)
			if err != nil || pnum < 1 || pnum > 65535 {
				return "", errors.New("invalid hostname")
			}
			s = host
		}
	}

	host, ok := probe.Domain(s)
	if !ok {
		return "", errors.New("invalid hostname")
	}
	for _, suffix := range packetwayRejectedHostSuffixes {
		if strings.HasSuffix(host, suffix) {
			return "", errors.New("invalid hostname")
		}
	}
	return host, nil
}

func parseApproximateTime(raw string, now time.Time) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return now.UTC(), nil
	}
	var parsed time.Time
	var err error
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02T15:04", "2006-01-02T15:04:05"} {
		parsed, err = time.Parse(layout, raw)
		if err == nil {
			break
		}
	}
	if err != nil {
		return time.Time{}, errors.New("invalid occurred_at timestamp")
	}
	parsed = parsed.UTC()
	if parsed.Before(now.Add(-7*24*time.Hour)) || parsed.After(now.Add(15*time.Minute)) {
		return time.Time{}, errors.New("occurred_at out of allowed range")
	}
	return parsed, nil
}

func sanitizePublicText(raw string, maxRunes int) (string, error) {
	if !utf8.ValidString(raw) {
		return "", errors.New("must be valid UTF-8")
	}
	var b strings.Builder
	b.Grow(len(raw))
	lastSpace := false
	for _, r := range raw {
		if isBidiOverride(r) {
			continue
		}
		if r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		}
		if unicode.IsControl(r) {
			continue
		}
		if r == ' ' {
			if lastSpace {
				continue
			}
			lastSpace = true
		} else {
			lastSpace = false
		}
		b.WriteRune(r)
	}
	clean := strings.TrimSpace(b.String())
	if utf8.RuneCountInString(clean) > maxRunes {
		return "", errors.New("exceeds maximum length")
	}
	return clean, nil
}

func isBidiOverride(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

func generateOpaqueReceipt() (string, error) {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "pw-" + hex.EncodeToString(buf[:]), nil
}

// packetwayReports serves the authenticated superadmin B4/B5 settings, monitoring review queue,
// and private incident management API at /api/v1/packetway/reports (GET, PUT, POST).
func (p *Panel) packetwayReports(w http.ResponseWriter, r *http.Request) {
	admin := reqAdmin(r)
	if admin == nil {
		writeErr(w, http.StatusUnauthorized, "sign in first")
		return
	}
	if !isSuperadmin(admin) {
		writeErr(w, http.StatusForbidden, "superadmin access required")
		return
	}

	switch r.Method {
	case http.MethodGet:
		p.packetwayReportsGet(w, r)
	case http.MethodPut:
		p.packetwayReportsPut(w, r)
	case http.MethodPost:
		p.packetwayReportsPost(w, r, admin.Username)
	default:
		w.Header().Set("Allow", "GET, PUT, POST")
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (p *Panel) packetwayReportsGet(w http.ResponseWriter, r *http.Request) {
	stStore, err := p.publicStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "database unavailable")
		return
	}
	now := p.publicNow()

	q := r.URL.Query()
	status := strings.ToLower(strings.TrimSpace(q.Get("status")))
	if status != "" && status != "all" && !packetwayValidReportStatuses[status] {
		writeErr(w, http.StatusBadRequest, "invalid status filter")
		return
	}
	serviceID := strings.TrimSpace(q.Get("service_id"))
	var incidentID int64
	if rawInc := strings.TrimSpace(q.Get("incident_id")); rawInc != "" {
		v, err := strconv.ParseInt(rawInc, 10, 64)
		if err != nil || v <= 0 {
			writeErr(w, http.StatusBadRequest, "invalid incident_id filter")
			return
		}
		incidentID = v
	}
	limit := 50
	if rawLim := strings.TrimSpace(q.Get("limit")); rawLim != "" {
		v, err := strconv.Atoi(rawLim)
		if err != nil || v < 1 || v > 200 {
			writeErr(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = v
	}
	offset := 0
	if rawOff := strings.TrimSpace(q.Get("offset")); rawOff != "" {
		v, err := strconv.Atoi(rawOff)
		if err != nil || v < 0 {
			writeErr(w, http.StatusBadRequest, "invalid offset")
			return
		}
		offset = v
	}

	cfg, err := stStore.GetPacketwayPublicSettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not load public settings")
		return
	}
	reports, total, counts, err := stStore.ListPacketwayReports(r.Context(), store.PacketwayReportFilter{
		Status:     status,
		ServiceID:  serviceID,
		IncidentID: incidentID,
		Limit:      limit,
		Offset:     offset,
	}, now)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not list reports")
		return
	}
	incidents, err := stStore.ListPacketwayIncidents(r.Context(), now)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not list incidents")
		return
	}

	svcHost := make(map[string]string, len(cfg.Services))
	for _, svc := range cfg.Services {
		if len(svc.Hostnames) > 0 {
			svcHost[svc.ID] = svc.Hostnames[0]
		}
	}

	views := make([]packetwayAdminReportView, 0, len(reports))
	for _, rep := range reports {
		views = append(views, packetwayAdminReportView{
			PacketwayPublicReport: rep,
			Links:                 buildReportEvidenceLinks(rep, svcHost),
		})
	}

	writeJSON(w, map[string]any{
		"settings":              cfg,
		"public_status_preview": p.buildPublicStatusSnapshot(cfg, now),
		"counts":                counts,
		"reports":               views,
		"incidents":             incidents,
		"total":                 total,
		"limit":                 limit,
		"offset":                offset,
	})
}

func buildReportEvidenceLinks(rep store.PacketwayPublicReport, svcHost map[string]string) *packetwayReportLinks {
	domain := rep.Hostname
	if domain == "" && rep.ServiceID != "" {
		domain = svcHost[rep.ServiceID]
	}
	if domain == "" {
		return nil
	}
	return &packetwayReportLinks{
		Domain:         domain,
		M6DomainDetail: "/api/v1/domains/detail?domain=" + url.QueryEscape(domain),
		M6Evidence:     "/api/v1/probes/evidence",
		M5Preview: packetwayReportM5PreviewLink{
			Endpoint: "/api/v1/discovery/review",
			Method:   http.MethodPost,
			Payload: map[string]string{
				"mode":   "preview",
				"domain": domain,
			},
		},
	}
}

func (p *Panel) packetwayReportsPut(w http.ResponseWriter, r *http.Request) {
	stStore, err := p.publicStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "database unavailable")
		return
	}
	var req struct {
		PublishEnabled     *bool                               `json:"publish_enabled"`
		IntakeEnabled      *bool                               `json:"intake_enabled"`
		TitleEN            *string                             `json:"title_en"`
		TitleFA            *string                             `json:"title_fa"`
		SnapshotTTLSeconds *int                                `json:"snapshot_ttl_seconds"`
		RetentionDays      *int                                `json:"retention_days"`
		DedupWindowMinutes *int                                `json:"dedup_window_minutes"`
		Services           *[]store.PacketwayPublicService     `json:"services"`
		Maintenance        *[]store.PacketwayMaintenanceNotice `json:"maintenance"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, packetwayPublicMaxSettingsBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid settings payload")
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid settings payload")
		return
	}

	cfg, err := stStore.GetPacketwayPublicSettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not load public settings")
		return
	}

	if req.PublishEnabled != nil {
		cfg.PublishEnabled = *req.PublishEnabled
	}
	if req.IntakeEnabled != nil {
		cfg.IntakeEnabled = *req.IntakeEnabled
	}
	if req.TitleEN != nil {
		clean, err := sanitizePublicText(*req.TitleEN, 80)
		if err != nil || clean == "" {
			writeErr(w, http.StatusBadRequest, "invalid title_en")
			return
		}
		cfg.TitleEN = clean
	}
	if req.TitleFA != nil {
		clean, err := sanitizePublicText(*req.TitleFA, 80)
		if err != nil || clean == "" {
			writeErr(w, http.StatusBadRequest, "invalid title_fa")
			return
		}
		cfg.TitleFA = clean
	}
	if req.SnapshotTTLSeconds != nil {
		if *req.SnapshotTTLSeconds < 10 || *req.SnapshotTTLSeconds > 600 {
			writeErr(w, http.StatusBadRequest, "snapshot_ttl_seconds must be between 10 and 600")
			return
		}
		cfg.SnapshotTTLSeconds = *req.SnapshotTTLSeconds
	}
	if req.RetentionDays != nil {
		if *req.RetentionDays < 1 || *req.RetentionDays > 90 {
			writeErr(w, http.StatusBadRequest, "retention_days must be between 1 and 90")
			return
		}
		cfg.RetentionDays = *req.RetentionDays
	}
	if req.DedupWindowMinutes != nil {
		if *req.DedupWindowMinutes < 5 || *req.DedupWindowMinutes > 180 {
			writeErr(w, http.StatusBadRequest, "dedup_window_minutes must be between 5 and 180")
			return
		}
		cfg.DedupWindowMinutes = *req.DedupWindowMinutes
	}
	if req.Services != nil {
		validated, err := validatePublicServices(*req.Services)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		cfg.Services = validated
	}
	if req.Maintenance != nil {
		validated, err := validateMaintenanceNotices(*req.Maintenance)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		cfg.Maintenance = validated
	}

	if err := stStore.SavePacketwayPublicSettings(r.Context(), cfg); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save public settings")
		return
	}
	// Always purge cached public snapshots on settings change (including disabling publication).
	p.publicState().purgeCache()

	writeJSON(w, map[string]any{
		"ok":       true,
		"settings": cfg,
	})
}

func validatePublicServices(in []store.PacketwayPublicService) ([]store.PacketwayPublicService, error) {
	if len(in) > 100 {
		return nil, errors.New("too many public services")
	}
	out := make([]store.PacketwayPublicService, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		id := strings.ToLower(strings.TrimSpace(s.ID))
		if !packetwaySlugRe.MatchString(id) {
			return nil, errors.New("invalid service id")
		}
		if seen[id] {
			return nil, errors.New("duplicate service id")
		}
		seen[id] = true
		labelEN, err := sanitizePublicText(s.LabelEN, 80)
		if err != nil {
			return nil, errors.New("invalid service label_en")
		}
		labelFA, err := sanitizePublicText(s.LabelFA, 80)
		if err != nil {
			return nil, errors.New("invalid service label_fa")
		}
		if labelEN == "" && labelFA == "" {
			return nil, errors.New("service requires label_en or label_fa")
		}
		gids := make([]int64, 0, len(s.GroupIDs))
		gseen := make(map[int64]bool, len(s.GroupIDs))
		for _, gid := range s.GroupIDs {
			if gid <= 0 {
				return nil, errors.New("invalid service group_id")
			}
			if !gseen[gid] {
				gseen[gid] = true
				gids = append(gids, gid)
			}
		}
		hosts := make([]string, 0, len(s.Hostnames))
		hseen := make(map[string]bool, len(s.Hostnames))
		for _, rawHost := range s.Hostnames {
			h, ok := probe.Domain(rawHost)
			if !ok {
				return nil, errors.New("invalid service hostname")
			}
			if !hseen[h] {
				hseen[h] = true
				hosts = append(hosts, h)
			}
		}
		out = append(out, store.PacketwayPublicService{
			ID:        id,
			LabelEN:   labelEN,
			LabelFA:   labelFA,
			GroupIDs:  gids,
			Hostnames: hosts,
		})
	}
	return out, nil
}

func validateMaintenanceNotices(in []store.PacketwayMaintenanceNotice) ([]store.PacketwayMaintenanceNotice, error) {
	if len(in) > 50 {
		return nil, errors.New("too many maintenance notices")
	}
	out := make([]store.PacketwayMaintenanceNotice, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, m := range in {
		id := strings.ToLower(strings.TrimSpace(m.ID))
		if !packetwaySlugRe.MatchString(id) {
			return nil, errors.New("invalid maintenance id")
		}
		if seen[id] {
			return nil, errors.New("duplicate maintenance id")
		}
		seen[id] = true
		titleEN, err := sanitizePublicText(m.TitleEN, 120)
		if err != nil {
			return nil, errors.New("invalid maintenance title_en")
		}
		titleFA, err := sanitizePublicText(m.TitleFA, 120)
		if err != nil {
			return nil, errors.New("invalid maintenance title_fa")
		}
		if titleEN == "" && titleFA == "" {
			return nil, errors.New("maintenance notice requires title_en or title_fa")
		}
		summaryEN, err := sanitizePublicText(m.SummaryEN, 500)
		if err != nil {
			return nil, errors.New("invalid maintenance summary_en")
		}
		summaryFA, err := sanitizePublicText(m.SummaryFA, 500)
		if err != nil {
			return nil, errors.New("invalid maintenance summary_fa")
		}
		if m.StartsAt.IsZero() || m.EndsAt.IsZero() || !m.EndsAt.After(m.StartsAt) {
			return nil, errors.New("maintenance ends_at must be after starts_at")
		}
		sids := make([]string, 0, len(m.ServiceIDs))
		for _, sid := range m.ServiceIDs {
			sid = strings.ToLower(strings.TrimSpace(sid))
			if sid != "" {
				if !packetwaySlugRe.MatchString(sid) {
					return nil, errors.New("invalid maintenance service_id")
				}
				sids = append(sids, sid)
			}
		}
		out = append(out, store.PacketwayMaintenanceNotice{
			ID:         id,
			TitleEN:    titleEN,
			TitleFA:    titleFA,
			SummaryEN:  summaryEN,
			SummaryFA:  summaryFA,
			ServiceIDs: sids,
			StartsAt:   m.StartsAt.UTC(),
			EndsAt:     m.EndsAt.UTC(),
			Approved:   m.Approved,
		})
	}
	return out, nil
}

func (p *Panel) packetwayReportsPost(w http.ResponseWriter, r *http.Request, actor string) {
	stStore, err := p.publicStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "database unavailable")
		return
	}
	var req struct {
		Action          string  `json:"action"`
		ReportID        int64   `json:"report_id"`
		IncidentID      *int64  `json:"incident_id"`
		Status          *string `json:"status"`
		ReviewNote      *string `json:"review_note"`
		Title           *string `json:"title"`
		ServiceID       string  `json:"service_id"`
		Summary         *string `json:"summary"`
		ReportIDs       []int64 `json:"report_ids"`
		AddReportIDs    []int64 `json:"add_report_ids"`
		RemoveReportIDs []int64 `json:"remove_report_ids"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, packetwayPublicMaxActionBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid action payload")
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid action payload")
		return
	}

	now := p.publicNow()
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "update_report":
		if req.ReportID <= 0 {
			writeErr(w, http.StatusBadRequest, "report_id is required")
			return
		}
		var statusPtr *string
		if req.Status != nil {
			st := strings.ToLower(strings.TrimSpace(*req.Status))
			if !packetwayValidReportStatuses[st] {
				writeErr(w, http.StatusBadRequest, "invalid report status")
				return
			}
			statusPtr = &st
		}
		var notePtr *string
		if req.ReviewNote != nil {
			clean, err := sanitizePublicText(*req.ReviewNote, 500)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "invalid review_note")
				return
			}
			notePtr = &clean
		}
		if req.IncidentID != nil && *req.IncidentID < 0 {
			writeErr(w, http.StatusBadRequest, "invalid incident_id")
			return
		}
		rep, err := stStore.UpdatePacketwayReport(r.Context(), store.PacketwayReportUpdate{
			ReportID:   req.ReportID,
			Status:     statusPtr,
			ReviewNote: notePtr,
			ReviewedBy: actor,
			IncidentID: req.IncidentID,
		}, now)
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "report or incident not found")
			return
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not update report")
			return
		}
		cfg, _ := stStore.GetPacketwayPublicSettings(r.Context())
		svcHost := make(map[string]string, len(cfg.Services))
		for _, svc := range cfg.Services {
			if len(svc.Hostnames) > 0 {
				svcHost[svc.ID] = svc.Hostnames[0]
			}
		}
		writeJSON(w, map[string]any{
			"ok": true,
			"report": packetwayAdminReportView{
				PacketwayPublicReport: rep,
				Links:                 buildReportEvidenceLinks(rep, svcHost),
			},
		})

	case "create_incident":
		if req.Title == nil {
			writeErr(w, http.StatusBadRequest, "title is required")
			return
		}
		title, err := sanitizePublicText(*req.Title, 140)
		if err != nil || title == "" {
			writeErr(w, http.StatusBadRequest, "invalid title")
			return
		}
		status := "investigating"
		if req.Status != nil && strings.TrimSpace(*req.Status) != "" {
			status = strings.ToLower(strings.TrimSpace(*req.Status))
		}
		if !packetwayValidIncidentStatuses[status] {
			writeErr(w, http.StatusBadRequest, "invalid incident status")
			return
		}
		summary := ""
		if req.Summary != nil {
			summary, err = sanitizePublicText(*req.Summary, 500)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "invalid summary")
				return
			}
		}
		serviceID := strings.ToLower(strings.TrimSpace(req.ServiceID))
		if serviceID != "" && !packetwaySlugRe.MatchString(serviceID) {
			writeErr(w, http.StatusBadRequest, "invalid service_id")
			return
		}
		inc, err := stStore.CreatePacketwayIncident(r.Context(), store.PacketwayIncidentCreate{
			Title:     title,
			Status:    status,
			ServiceID: serviceID,
			Summary:   summary,
			ReportIDs: req.ReportIDs,
		}, now)
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "one or more report_ids not found")
			return
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not create incident")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":       true,
			"incident": inc,
		})

	case "update_incident":
		if req.IncidentID == nil || *req.IncidentID <= 0 {
			writeErr(w, http.StatusBadRequest, "incident_id is required")
			return
		}
		var titlePtr, statusPtr, summaryPtr *string
		if req.Title != nil {
			t, err := sanitizePublicText(*req.Title, 140)
			if err != nil || t == "" {
				writeErr(w, http.StatusBadRequest, "invalid title")
				return
			}
			titlePtr = &t
		}
		if req.Status != nil {
			st := strings.ToLower(strings.TrimSpace(*req.Status))
			if !packetwayValidIncidentStatuses[st] {
				writeErr(w, http.StatusBadRequest, "invalid incident status")
				return
			}
			statusPtr = &st
		}
		if req.Summary != nil {
			sm, err := sanitizePublicText(*req.Summary, 500)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "invalid summary")
				return
			}
			summaryPtr = &sm
		}
		inc, err := stStore.UpdatePacketwayIncident(r.Context(), store.PacketwayIncidentUpdate{
			IncidentID:      *req.IncidentID,
			Title:           titlePtr,
			Status:          statusPtr,
			Summary:         summaryPtr,
			AddReportIDs:    req.AddReportIDs,
			RemoveReportIDs: req.RemoveReportIDs,
		}, now)
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "incident or report not found")
			return
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not update incident")
			return
		}
		writeJSON(w, map[string]any{
			"ok":       true,
			"incident": inc,
		})

	case "purge_expired":
		purged, err := stStore.PurgeExpiredPacketwayReports(r.Context(), now)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not purge expired reports")
			return
		}
		writeJSON(w, map[string]any{
			"ok":     true,
			"purged": purged,
		})

	default:
		writeErr(w, http.StatusBadRequest, "invalid action")
	}
}
