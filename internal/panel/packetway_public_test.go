package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

// memPacketwayPublicStore is an isolated in-memory packetwayPublicStore for deterministic unit tests.
type memPacketwayPublicStore struct {
	mu        sync.Mutex
	settings  store.PacketwayPublicSettings
	nextRepID int64
	nextIncID int64
	reports   map[int64]store.PacketwayPublicReport
	incidents map[int64]store.PacketwayPublicIncident
}

func newMemPacketwayPublicStore() *memPacketwayPublicStore {
	return &memPacketwayPublicStore{
		settings:  store.DefaultPacketwayPublicSettings(),
		nextRepID: 1,
		nextIncID: 1,
		reports:   make(map[int64]store.PacketwayPublicReport),
		incidents: make(map[int64]store.PacketwayPublicIncident),
	}
}

func (m *memPacketwayPublicStore) GetPacketwayPublicSettings(_ context.Context) (store.PacketwayPublicSettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.settings, nil
}

func (m *memPacketwayPublicStore) SavePacketwayPublicSettings(_ context.Context, cfg store.PacketwayPublicSettings) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.settings = cfg
	return nil
}

func (m *memPacketwayPublicStore) purgeLocked(now time.Time) int64 {
	var n int64
	for id, r := range m.reports {
		if !r.ExpiresAt.After(now) {
			delete(m.reports, id)
			n++
		}
	}
	return n
}

func (m *memPacketwayPublicStore) PurgeExpiredPacketwayReports(_ context.Context, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.purgeLocked(now.UTC()), nil
}

func (m *memPacketwayPublicStore) SubmitPacketwayReport(_ context.Context, in store.PacketwayReportSubmission, now time.Time) (store.PacketwayPublicReport, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now = now.UTC()
	m.purgeLocked(now)
	for id, r := range m.reports {
		if r.DedupKey == in.DedupKey && r.ExpiresAt.After(now) {
			r.ReportCount++
			r.LastReportedAt = now
			r.UpdatedAt = now
			if in.ExpiresAt.After(r.ExpiresAt) {
				r.ExpiresAt = in.ExpiresAt.UTC()
			}
			if r.ISP == "" && in.ISP != "" {
				r.ISP = in.ISP
			}
			if r.DeviceClass == "" && in.DeviceClass != "" {
				r.DeviceClass = in.DeviceClass
			}
			if r.Notes == "" && in.Notes != "" {
				r.Notes = in.Notes
			}
			m.reports[id] = r
			return r, true, nil
		}
	}
	id := m.nextRepID
	m.nextRepID++
	rep := store.PacketwayPublicReport{
		ID:             id,
		Receipt:        in.Receipt,
		DedupKey:       in.DedupKey,
		ServiceID:      in.ServiceID,
		Hostname:       in.Hostname,
		Symptom:        in.Symptom,
		OccurredAt:     in.OccurredAt.UTC(),
		BucketStart:    in.BucketStart.UTC(),
		ISP:            in.ISP,
		DeviceClass:    in.DeviceClass,
		Notes:          in.Notes,
		Status:         "new",
		ReportCount:    1,
		CreatedAt:      now,
		UpdatedAt:      now,
		LastReportedAt: now,
		ExpiresAt:      in.ExpiresAt.UTC(),
	}
	m.reports[id] = rep
	return rep, false, nil
}

func (m *memPacketwayPublicStore) ListPacketwayReports(_ context.Context, filter store.PacketwayReportFilter, now time.Time) ([]store.PacketwayPublicReport, int, store.PacketwayReportCounts, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now = now.UTC()
	m.purgeLocked(now)
	var counts store.PacketwayReportCounts
	var matched []store.PacketwayPublicReport
	for _, r := range m.reports {
		switch r.Status {
		case "new":
			counts.New++
		case "investigating":
			counts.Investigating++
		case "resolved":
			counts.Resolved++
		case "dismissed":
			counts.Dismissed++
		}
		counts.Total++
		if filter.Status != "" && filter.Status != "all" && r.Status != filter.Status {
			continue
		}
		if filter.ServiceID != "" && r.ServiceID != filter.ServiceID {
			continue
		}
		if filter.IncidentID > 0 && (r.IncidentID == nil || *r.IncidentID != filter.IncidentID) {
			continue
		}
		matched = append(matched, r)
	}
	sort.Slice(matched, func(i, j int) bool {
		if !matched[i].LastReportedAt.Equal(matched[j].LastReportedAt) {
			return matched[i].LastReportedAt.After(matched[j].LastReportedAt)
		}
		return matched[i].ID > matched[j].ID
	})
	total := len(matched)
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	if offset >= len(matched) {
		return []store.PacketwayPublicReport{}, total, counts, nil
	}
	end := offset + limit
	if end > len(matched) {
		end = len(matched)
	}
	return matched[offset:end], total, counts, nil
}

func (m *memPacketwayPublicStore) UpdatePacketwayReport(_ context.Context, upd store.PacketwayReportUpdate, now time.Time) (store.PacketwayPublicReport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now = now.UTC()
	m.purgeLocked(now)
	r, ok := m.reports[upd.ReportID]
	if !ok {
		return store.PacketwayPublicReport{}, store.ErrNotFound
	}
	if upd.Status != nil {
		r.Status = *upd.Status
	}
	if upd.ReviewNote != nil {
		r.ReviewNote = *upd.ReviewNote
	}
	if upd.ReviewedBy != "" {
		r.ReviewedBy = upd.ReviewedBy
	}
	if upd.IncidentID != nil {
		if *upd.IncidentID == 0 {
			r.IncidentID = nil
		} else {
			if _, exists := m.incidents[*upd.IncidentID]; !exists {
				return store.PacketwayPublicReport{}, store.ErrNotFound
			}
			v := *upd.IncidentID
			r.IncidentID = &v
		}
	}
	r.UpdatedAt = now
	m.reports[upd.ReportID] = r
	return r, nil
}

func (m *memPacketwayPublicStore) populateIncidentLocked(inc *store.PacketwayPublicIncident, now time.Time) {
	inc.ReportIDs = []int64{}
	inc.ReportCount = 0
	inc.TotalSubmissions = 0
	var ids []int64
	for _, r := range m.reports {
		if r.IncidentID != nil && *r.IncidentID == inc.ID && r.ExpiresAt.After(now) {
			ids = append(ids, r.ID)
			inc.ReportCount++
			inc.TotalSubmissions += r.ReportCount
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	if ids != nil {
		inc.ReportIDs = ids
	}
}

func (m *memPacketwayPublicStore) ListPacketwayIncidents(_ context.Context, now time.Time) ([]store.PacketwayPublicIncident, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now = now.UTC()
	out := make([]store.PacketwayPublicIncident, 0, len(m.incidents))
	for _, inc := range m.incidents {
		c := inc
		m.populateIncidentLocked(&c, now)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].UpdatedAt.After(out[j].UpdatedAt)
		}
		return out[i].ID > out[j].ID
	})
	return out, nil
}

func (m *memPacketwayPublicStore) CreatePacketwayIncident(_ context.Context, in store.PacketwayIncidentCreate, now time.Time) (store.PacketwayPublicIncident, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now = now.UTC()
	m.purgeLocked(now)
	for _, rid := range in.ReportIDs {
		if rid > 0 {
			if _, ok := m.reports[rid]; !ok {
				return store.PacketwayPublicIncident{}, store.ErrNotFound
			}
		}
	}
	id := m.nextIncID
	m.nextIncID++
	var resolvedAt *time.Time
	if in.Status == "resolved" {
		t := now
		resolvedAt = &t
	}
	inc := store.PacketwayPublicIncident{
		ID:         id,
		Title:      in.Title,
		Status:     in.Status,
		ServiceID:  in.ServiceID,
		Summary:    in.Summary,
		CreatedAt:  now,
		UpdatedAt:  now,
		ResolvedAt: resolvedAt,
	}
	m.incidents[id] = inc
	for _, rid := range in.ReportIDs {
		if rid <= 0 {
			continue
		}
		r := m.reports[rid]
		iid := id
		r.IncidentID = &iid
		r.UpdatedAt = now
		m.reports[rid] = r
	}
	m.populateIncidentLocked(&inc, now)
	return inc, nil
}

func (m *memPacketwayPublicStore) UpdatePacketwayIncident(_ context.Context, upd store.PacketwayIncidentUpdate, now time.Time) (store.PacketwayPublicIncident, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now = now.UTC()
	m.purgeLocked(now)
	inc, ok := m.incidents[upd.IncidentID]
	if !ok {
		return store.PacketwayPublicIncident{}, store.ErrNotFound
	}
	for _, rid := range upd.AddReportIDs {
		if rid > 0 {
			if _, exists := m.reports[rid]; !exists {
				return store.PacketwayPublicIncident{}, store.ErrNotFound
			}
		}
	}
	if upd.Title != nil {
		inc.Title = *upd.Title
	}
	if upd.Summary != nil {
		inc.Summary = *upd.Summary
	}
	if upd.Status != nil {
		inc.Status = *upd.Status
		if inc.Status == "resolved" && inc.ResolvedAt == nil {
			t := now
			inc.ResolvedAt = &t
		} else if inc.Status != "resolved" {
			inc.ResolvedAt = nil
		}
	}
	inc.UpdatedAt = now
	m.incidents[inc.ID] = inc
	for _, rid := range upd.AddReportIDs {
		if rid <= 0 {
			continue
		}
		r := m.reports[rid]
		iid := inc.ID
		r.IncidentID = &iid
		r.UpdatedAt = now
		m.reports[rid] = r
	}
	for _, rid := range upd.RemoveReportIDs {
		if r, exists := m.reports[rid]; exists && r.IncidentID != nil && *r.IncidentID == inc.ID {
			r.IncidentID = nil
			r.UpdatedAt = now
			m.reports[rid] = r
		}
	}
	m.populateIncidentLocked(&inc, now)
	return inc, nil
}

func newTestPublicPanel(t *testing.T, now *time.Time) (*Panel, *memPacketwayPublicStore) {
	t.Helper()
	p := &Panel{}
	ms := newMemPacketwayPublicStore()
	st := p.publicState()
	st.storeOverride = ms
	st.nowFn = func() time.Time { return *now }
	return p, ms
}

func withAdminCtx(r *http.Request, role, username string) *http.Request {
	a := &store.Admin{ID: 1, Username: username, Role: role, Enabled: true}
	ctx := context.WithValue(r.Context(), adminKey, a.ID)
	ctx = context.WithValue(ctx, adminObjKey, a)
	return r.WithContext(ctx)
}

func obs(vantage string, groupID, edgeID int64, host, outcome string, observedAt, expiresAt time.Time) packetwayHealthObservation {
	return packetwayHealthObservation{
		SchemaVersion:  1,
		ObservedAt:     observedAt.UTC(),
		ExpiresAt:      expiresAt.UTC(),
		VantageID:      vantage,
		ResolverID:     10,
		GroupID:        groupID,
		EdgeID:         edgeID,
		Hostname:       host,
		Protocol:       "https",
		Stage:          "http",
		Outcome:        outcome,
		LatencyMS:      25.5,
		Synthetic:      true,
		PolicyRevision: "rev-42",
	}
}

func assertPublicStatusAllowlist(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("unmarshal public status: %v\nbody=%s", err, string(body))
	}
	topAllowed := map[string]bool{
		"title_en": true, "title_fa": true, "overall_state": true,
		"generated_at": true, "expires_at": true, "intake_enabled": true,
		"services": true, "maintenance": true,
	}
	for k := range payload {
		if !topAllowed[k] {
			t.Fatalf("unexpected top-level key in public status payload: %q", k)
		}
	}
	if len(payload) != len(topAllowed) {
		t.Fatalf("expected exactly %d top-level keys, got %d: %v", len(topAllowed), len(payload), payload)
	}
	svcAllowed := map[string]bool{
		"id": true, "label_en": true, "label_fa": true,
		"state": true, "last_observed_at": true, "coverage": true,
	}
	if svcs, ok := payload["services"].([]any); ok {
		for i, raw := range svcs {
			m, ok := raw.(map[string]any)
			if !ok {
				t.Fatalf("service[%d] is not an object", i)
			}
			for k := range m {
				if !svcAllowed[k] {
					t.Fatalf("unexpected service key in public status payload: %q", k)
				}
			}
		}
	}
	maintAllowed := map[string]bool{
		"id": true, "title_en": true, "title_fa": true,
		"summary_en": true, "summary_fa": true, "service_ids": true,
		"starts_at": true, "ends_at": true,
	}
	if ms, ok := payload["maintenance"].([]any); ok {
		for i, raw := range ms {
			m, ok := raw.(map[string]any)
			if !ok {
				t.Fatalf("maintenance[%d] is not an object", i)
			}
			for k := range m {
				if !maintAllowed[k] {
					t.Fatalf("unexpected maintenance key in public status payload: %q", k)
				}
			}
		}
	}
	// Ensure zero internal topology, hostnames, errors, or admin links leak.
	rawStr := string(body)
	for _, forbidden := range []string{"vantage-", "rev-42", "stream.internal-secret.example", "group_ids", "edge_id", "resolver_id", "latency_ms", "/api/v1", "/login"} {
		if strings.Contains(rawStr, forbidden) {
			t.Fatalf("public status leaked forbidden token %q: %s", forbidden, rawStr)
		}
	}
	return payload
}

// TestPacketwayB4Acceptance exercises B4 acceptance criteria:
// opt-in default off, anonymous access, allowlist, partial coverage, mixed paths,
// stale snapshots, multi-network outage, recovery, maintenance approval & expiry,
// Persian RTL rendering, and disabling publication (route removal + cache purge).
func TestPacketwayB4Acceptance(t *testing.T) {
	now := time.Now().UTC()
	p, _ := newTestPublicPanel(t, &now)

	// 1. Opt-in default OFF: all public routes return 404.
	for _, path := range []string{"/public", "/public/", "/public/status", "/public/reports"} {
		rec := httptest.NewRecorder()
		method := http.MethodGet
		if path == "/public/reports" {
			method = http.MethodPost
		}
		p.packetwayPublic(rec, httptest.NewRequest(method, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("default off %s %s: got %d, want 404", method, path, rec.Code)
		}
	}

	// 2. Enable publication with services and both approved & unapproved maintenance notices.
	cfgBody := `{
		"publish_enabled": true,
		"intake_enabled": false,
		"title_en": "PacketWay Status",
		"title_fa": "وضعیت سرویس‌های پکت‌وی",
		"snapshot_ttl_seconds": 60,
		"services": [
			{"id": "streaming", "label_en": "Streaming", "label_fa": "استریم", "group_ids": [10], "hostnames": ["stream.internal-secret.example"]},
			{"id": "gaming", "label_en": "Gaming", "label_fa": "بازی", "group_ids": [20], "hostnames": ["game.internal-secret.example"]}
		],
		"maintenance": [
			{
				"id": "maint-approved",
				"title_en": "Core maintenance",
				"title_fa": "نگهداری هسته",
				"summary_en": "Short routing window",
				"summary_fa": "پنجره کوتاه مسیریابی",
				"service_ids": ["streaming"],
				"starts_at": "` + now.Add(-10*time.Minute).Format(time.RFC3339) + `",
				"ends_at": "` + now.Add(40*time.Second).Format(time.RFC3339) + `",
				"approved": true
			},
			{
				"id": "maint-draft",
				"title_en": "Unapproved draft",
				"title_fa": "پیش‌نویس",
				"summary_en": "Internal only",
				"summary_fa": "داخلی",
				"service_ids": ["gaming"],
				"starts_at": "` + now.Add(-5*time.Minute).Format(time.RFC3339) + `",
				"ends_at": "` + now.Add(time.Hour).Format(time.RFC3339) + `",
				"approved": false
			}
		]
	}`
	putRec := httptest.NewRecorder()
	putReq := withAdminCtx(httptest.NewRequest(http.MethodPut, "/api/v1/packetway/reports", strings.NewReader(cfgBody)), "superadmin", "root")
	p.packetwayReports(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("enable publication failed: %d %s", putRec.Code, putRec.Body.String())
	}

	// 3. Partial coverage & healthy / degraded / unknown checks + strict allowlist.
	var currentObs []packetwayHealthObservation
	p.packetwayObservations = func() []packetwayHealthObservation { return currentObs }

	// streaming: single vantage passing -> healthy + partial coverage
	// gaming: single vantage failing -> degraded (NOT down!) + partial coverage
	currentObs = []packetwayHealthObservation{
		obs("vantage-ir-1", 10, 1, "stream.internal-secret.example", "pass", now.Add(-10*time.Second), now.Add(50*time.Second)),
		obs("vantage-ir-1", 20, 2, "game.internal-secret.example", "fail", now.Add(-10*time.Second), now.Add(50*time.Second)),
	}

	rec := httptest.NewRecorder()
	p.packetwayPublic(rec, httptest.NewRequest(http.MethodGet, "/public/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("anonymous GET /public/status: got %d %s", rec.Code, rec.Body.String())
	}
	payload := assertPublicStatusAllowlist(t, rec.Body.Bytes())
	svcs := payload["services"].([]any)
	s0 := svcs[0].(map[string]any)
	s1 := svcs[1].(map[string]any)
	if s0["state"] != "healthy" || s0["coverage"] != "partial" {
		t.Fatalf("expected streaming healthy/partial, got %v", s0)
	}
	if s1["state"] != "degraded" || s1["coverage"] != "partial" {
		t.Fatalf("expected single-vantage failure to be degraded/partial (not down), got %v", s1)
	}
	// Only approved maintenance notice should appear (never maint-draft).
	maints := payload["maintenance"].([]any)
	if len(maints) != 1 || maints[0].(map[string]any)["id"] != "maint-approved" {
		t.Fatalf("expected only approved maintenance notice, got %v", maints)
	}
	// Snapshot must carry visible generated_at, expires_at, and Cache-Control with max-age.
	if payload["generated_at"] == "" || payload["expires_at"] == "" {
		t.Fatalf("missing snapshot timestamps: %v", payload)
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "max-age=") {
		t.Fatalf("expected bounded Cache-Control max-age, got %q", rec.Header().Get("Cache-Control"))
	}

	// 4. Maintenance expiry & stale snapshot recomputation -> expired observations become unknown.
	now = now.Add(65 * time.Second)
	rec = httptest.NewRecorder()
	p.packetwayPublic(rec, httptest.NewRequest(http.MethodGet, "/public/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /public/status after expiry: got %d", rec.Code)
	}
	payload = assertPublicStatusAllowlist(t, rec.Body.Bytes())
	if payload["overall_state"] != "unknown" {
		t.Fatalf("expected overall unknown after observations expired, got %v", payload["overall_state"])
	}
	for _, raw := range payload["services"].([]any) {
		m := raw.(map[string]any)
		if m["state"] != "unknown" || m["coverage"] != "none" || m["last_observed_at"] != nil {
			t.Fatalf("expected expired service unknown/none/null, got %v", m)
		}
	}
	if len(payload["maintenance"].([]any)) != 0 {
		t.Fatalf("expected expired maintenance notice to disappear, got %v", payload["maintenance"])
	}

	// 5. Multi-network outage (repeated failures across independent vantages -> down) and mixed paths (-> degraded).
	wall := time.Now().UTC()
	now = now.Add(70 * time.Second) // move past cached expiry
	currentObs = []packetwayHealthObservation{
		// streaming: mixed paths (vantage 1 pass, vantage 2 fail) -> degraded + full
		obs("vantage-ir-1", 10, 1, "stream.internal-secret.example", "pass", wall.Add(-5*time.Second), now.Add(2*time.Minute)),
		obs("vantage-de-1", 10, 2, "stream.internal-secret.example", "fail", wall.Add(-5*time.Second), now.Add(2*time.Minute)),
		// gaming: repeated failures across 2 independent vantages -> down + full
		obs("vantage-ir-1", 20, 2, "game.internal-secret.example", "fail", wall.Add(-8*time.Second), now.Add(2*time.Minute)),
		obs("vantage-de-1", 20, 2, "game.internal-secret.example", "fail", wall.Add(-5*time.Second), now.Add(2*time.Minute)),
	}
	rec = httptest.NewRecorder()
	p.packetwayPublic(rec, httptest.NewRequest(http.MethodGet, "/public/status", nil))
	payload = assertPublicStatusAllowlist(t, rec.Body.Bytes())
	svcs = payload["services"].([]any)
	if svcs[0].(map[string]any)["state"] != "degraded" || svcs[0].(map[string]any)["coverage"] != "full" {
		t.Fatalf("expected streaming mixed-path degraded/full, got %v", svcs[0])
	}
	if svcs[1].(map[string]any)["state"] != "down" || svcs[1].(map[string]any)["coverage"] != "full" {
		t.Fatalf("expected gaming multi-vantage outage down/full, got %v", svcs[1])
	}

	// 6. Recovery: fresh passing checks across 2 independent vantages -> healthy/full.
	now = now.Add(70 * time.Second)
	currentObs = []packetwayHealthObservation{
		obs("vantage-ir-1", 10, 1, "stream.internal-secret.example", "pass", wall.Add(-2*time.Second), now.Add(5*time.Minute)),
		obs("vantage-de-1", 10, 2, "stream.internal-secret.example", "pass", wall.Add(-2*time.Second), now.Add(5*time.Minute)),
		obs("vantage-ir-1", 20, 2, "game.internal-secret.example", "pass", wall.Add(-2*time.Second), now.Add(5*time.Minute)),
		obs("vantage-de-1", 20, 2, "game.internal-secret.example", "pass", wall.Add(-2*time.Second), now.Add(5*time.Minute)),
	}
	rec = httptest.NewRecorder()
	p.packetwayPublic(rec, httptest.NewRequest(http.MethodGet, "/public/status", nil))
	payload = assertPublicStatusAllowlist(t, rec.Body.Bytes())
	if payload["overall_state"] != "healthy" {
		t.Fatalf("expected recovered overall healthy, got %v", payload["overall_state"])
	}
	for _, raw := range payload["services"].([]any) {
		m := raw.(map[string]any)
		if m["state"] != "healthy" || m["coverage"] != "full" {
			t.Fatalf("expected recovered service healthy/full, got %v", m)
		}
	}

	// 7. Standalone public page Persian RTL rendering + zero admin links + client expiry guard.
	pageRec := httptest.NewRecorder()
	p.packetwayPublic(pageRec, httptest.NewRequest(http.MethodGet, "/public/?lang=fa", nil))
	if pageRec.Code != http.StatusOK {
		t.Fatalf("GET /public/?lang=fa: got %d", pageRec.Code)
	}
	htmlBody := pageRec.Body.String()
	for _, want := range []string{`lang="fa" dir="rtl"`, "وضعیت سرویس‌های پکت‌وی", "stale-alert", "expires_at", "state-stale"} {
		if !strings.Contains(htmlBody, want) {
			t.Fatalf("public Persian RTL page missing %q", want)
		}
	}
	for _, forbidden := range []string{"/api/v1", "/login", "/settings", "/nodes", "/clients", "innerHTML"} {
		if strings.Contains(htmlBody, forbidden) {
			t.Fatalf("public page must not contain %q", forbidden)
		}
	}

	// 8. Disabling publication removes routes AND purges cached responses immediately.
	if p.publicState().cached == nil {
		t.Fatalf("expected cached snapshot before disabling publication")
	}
	disRec := httptest.NewRecorder()
	disReq := withAdminCtx(httptest.NewRequest(http.MethodPut, "/api/v1/packetway/reports", strings.NewReader(`{"publish_enabled":false}`)), "superadmin", "root")
	p.packetwayReports(disRec, disReq)
	if disRec.Code != http.StatusOK {
		t.Fatalf("disable publication failed: %d %s", disRec.Code, disRec.Body.String())
	}
	if p.publicState().cached != nil {
		t.Fatalf("expected cached public snapshot to be purged on disable")
	}
	for _, path := range []string{"/public", "/public/", "/public/status"} {
		r := httptest.NewRecorder()
		p.packetwayPublic(r, httptest.NewRequest(http.MethodGet, path, nil))
		if r.Code != http.StatusNotFound {
			t.Fatalf("after disable GET %s: got %d, want 404", path, r.Code)
		}
		if r.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("after disable GET %s: expected Cache-Control no-store, got %q", path, r.Header().Get("Cache-Control"))
		}
	}
}

// TestPacketwayB5Acceptance exercises B5 acceptance criteria:
// duplicate and multilingual submissions, URL path/query stripping, invalid hosts,
// credential/attachment rejection, spam rate limiting, unsafe markup escaping,
// expiry deletion deadline, unauthorized access, multi-report incidents,
// M5/M6 links, no side effects, and closing intake preserving private review queue.
func TestPacketwayB5Acceptance(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	p, _ := newTestPublicPanel(t, &now)

	// 1. Unauthorized access to admin queue/settings must fail closed.
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodPost} {
		rec := httptest.NewRecorder()
		p.packetwayReports(rec, httptest.NewRequest(method, "/api/v1/packetway/reports", nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s /api/v1/packetway/reports: got %d, want 401", method, rec.Code)
		}
		resRec := httptest.NewRecorder()
		resReq := withAdminCtx(httptest.NewRequest(method, "/api/v1/packetway/reports", nil), "reseller", "reseller1")
		p.packetwayReports(resRec, resReq)
		if resRec.Code != http.StatusForbidden {
			t.Fatalf("reseller %s /api/v1/packetway/reports: got %d, want 403", method, resRec.Code)
		}
	}
	// GET /public/reports is never allowed (reports are private).
	getPubRep := httptest.NewRecorder()
	p.packetwayPublic(getPubRep, httptest.NewRequest(http.MethodGet, "/public/reports", nil))
	if getPubRep.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /public/reports: got %d, want 405", getPubRep.Code)
	}

	// Enable publication & intake with 2-day retention and 30-minute dedup window.
	setupBody := `{
		"publish_enabled": true,
		"intake_enabled": true,
		"retention_days": 2,
		"dedup_window_minutes": 30,
		"services": [
			{"id": "gaming", "label_en": "Gaming", "label_fa": "بازی", "group_ids": [1], "hostnames": ["play.example.com"]}
		]
	}`
	rec := httptest.NewRecorder()
	p.packetwayReports(rec, withAdminCtx(httptest.NewRequest(http.MethodPut, "/api/v1/packetway/reports", strings.NewReader(setupBody)), "superadmin", "admin"))
	if rec.Code != http.StatusOK {
		t.Fatalf("setup failed: %d %s", rec.Code, rec.Body.String())
	}

	submit := func(remoteAddr, contentType, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/public/reports", strings.NewReader(body))
		req.RemoteAddr = remoteAddr
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		w := httptest.NewRecorder()
		p.packetwayPublic(w, req)
		return w
	}

	// 2. Reject invalid hosts, credentials, attachments, unknown fields, and oversized bodies.
	badCases := []struct {
		name string
		ip   string
		ct   string
		body string
		code int
	}{
		{"multipart attachment", "198.51.100.1:1000", "multipart/form-data; boundary=abc", "--abc--", http.StatusUnsupportedMediaType},
		{"binary attachment", "198.51.100.2:1000", "application/octet-stream", "binary", http.StatusUnsupportedMediaType},
		{"unknown attachment field", "198.51.100.3:1000", "application/json", `{"hostname":"example.com","symptom":"unreachable","attachment":"abc"}`, http.StatusBadRequest},
		{"data uri attachment", "198.51.100.4:1000", "application/json", `{"hostname":"example.com","symptom":"unreachable","notes":"data:image/png;base64,AAAA"}`, http.StatusBadRequest},
		{"url userinfo credentials", "198.51.100.5:1000", "application/json", `{"hostname":"https://alice:secret@example.com/path","symptom":"unreachable"}`, http.StatusBadRequest},
		{"query password credentials", "198.51.100.6:1000", "application/json", `{"hostname":"https://example.com/login?password=123","symptom":"unreachable"}`, http.StatusBadRequest},
		{"bearer token in notes", "198.51.100.7:1000", "application/json", `{"hostname":"example.com","symptom":"unreachable","notes":"Bearer eyJhbGciOiJIUzI1NiJ9"}`, http.StatusBadRequest},
		{"localhost", "198.51.100.8:1000", "application/json", `{"hostname":"localhost","symptom":"unreachable"}`, http.StatusBadRequest},
		{"ip literal", "198.51.100.9:1000", "application/json", `{"hostname":"127.0.0.1","symptom":"unreachable"}`, http.StatusBadRequest},
		{"internal suffix", "198.51.100.10:1000", "application/json", `{"hostname":"panel.internal","symptom":"unreachable"}`, http.StatusBadRequest},
		{"javascript scheme", "198.51.100.11:1000", "application/json", `{"hostname":"javascript:alert(1)","symptom":"unreachable"}`, http.StatusBadRequest},
		{"missing target", "198.51.100.12:1000", "application/json", `{"symptom":"unreachable"}`, http.StatusBadRequest},
		{"invalid symptom", "198.51.100.13:1000", "application/json", `{"hostname":"example.com","symptom":"hacked"}`, http.StatusBadRequest},
		{"oversized notes", "198.51.100.14:1000", "application/json", `{"hostname":"example.com","symptom":"slow","notes":"` + strings.Repeat("a", 281) + `"}`, http.StatusBadRequest},
		{"oversized payload", "198.51.100.15:1000", "application/json", `{"hostname":"example.com","symptom":"slow","notes":"` + strings.Repeat("x", 5000) + `"}`, http.StatusRequestEntityTooLarge},
	}
	for _, tc := range badCases {
		r := submit(tc.ip, tc.ct, tc.body)
		if r.Code != tc.code {
			t.Fatalf("%s: got %d (%s), want %d", tc.name, r.Code, r.Body.String(), tc.code)
		}
	}

	// 3. Multilingual submission with URL path & query stripping + deduplication.
	r1 := submit("203.0.113.10:4000", "application/json", `{
		"service_id": "gaming",
		"hostname": "https://Play.Example.COM:443/lobby/42?mode=ranked&lang=fa#top",
		"symptom": "game_disconnect",
		"occurred_at": "2026-12-15T13:52:00Z",
		"isp": "همراه اول",
		"device_class": "console",
		"notes": "پکت‌لاس شدید در سرور"
	}`)
	if r1.Code != http.StatusCreated {
		t.Fatalf("submit 1 failed: %d %s", r1.Code, r1.Body.String())
	}
	var receipt1 struct {
		Accepted bool   `json:"accepted"`
		Receipt  string `json:"receipt"`
	}
	if err := json.Unmarshal(r1.Body.Bytes(), &receipt1); err != nil || !receipt1.Accepted || !strings.HasPrefix(receipt1.Receipt, "pw-") {
		t.Fatalf("expected opaque receipt, got %s", r1.Body.String())
	}

	// Duplicate submission within the same 30-minute window (different IP, bare hostname) -> deduplicated!
	r1Dup := submit("203.0.113.11:4000", "application/json", `{
		"service_id": "gaming",
		"hostname": "play.example.com/other?x=1",
		"symptom": "game_disconnect",
		"occurred_at": "2026-12-15T13:58:00Z",
		"isp": "ایرانسل",
		"device_class": "desktop"
	}`)
	if r1Dup.Code != http.StatusCreated {
		t.Fatalf("duplicate submit failed: %d %s", r1Dup.Code, r1Dup.Body.String())
	}

	// Second distinct report (multilingual IDN hostname + different symptom) so we can link multiple reports to one incident.
	r2 := submit("203.0.113.12:4000", "application/json", `{
		"hostname": "https://مثال.ir/watch?v=9",
		"symptom": "blocked",
		"occurred_at": "2026-12-15T13:55:00Z",
		"isp": "مخابرات",
		"device_class": "mobile",
		"notes": "دسترسی محدود شده"
	}`)
	if r2.Code != http.StatusCreated {
		t.Fatalf("submit 2 (IDN) failed: %d %s", r2.Code, r2.Body.String())
	}

	// 4. Rate limiting (spam protection) across same IPv6 /64 prefix.
	for i := 0; i < packetwayPublicRateLimit; i++ {
		sr := submit("[2001:db8:abcd:1::"+string(rune('1'+i))+"]:5000", "application/json", `{"hostname":"spam-test.example.org","symptom":"slow"}`)
		if sr.Code != http.StatusCreated {
			t.Fatalf("rate limit warmup %d failed: %d %s", i, sr.Code, sr.Body.String())
		}
	}
	throttled := submit("[2001:db8:abcd:1::99]:5000", "application/json", `{"hostname":"spam-test.example.org","symptom":"slow"}`)
	if throttled.Code != http.StatusTooManyRequests || throttled.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d headers=%v", throttled.Code, throttled.Header())
	}

	// 5. Inspect admin queue: verify deduplication, stripped hostname, IDN normalization,
	// escaped markup in JSON, M5/M6 links, and ZERO auto-published incidents.
	qRec := httptest.NewRecorder()
	p.packetwayReports(qRec, withAdminCtx(httptest.NewRequest(http.MethodGet, "/api/v1/packetway/reports", nil), "superadmin", "admin"))
	if qRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/packetway/reports: got %d %s", qRec.Code, qRec.Body.String())
	}
	rawQueueJSON := qRec.Body.String()
	if strings.Contains(rawQueueJSON, "<script>") || strings.Contains(rawQueueJSON, "<img") {
		t.Fatalf("unsafe HTML markup was not escaped in JSON response: %s", rawQueueJSON)
	}
	if strings.Contains(rawQueueJSON, "/lobby/42") || strings.Contains(rawQueueJSON, "mode=ranked") {
		t.Fatalf("URL path/query leaked into stored report: %s", rawQueueJSON)
	}
	var queueResp struct {
		Counts    store.PacketwayReportCounts     `json:"counts"`
		Reports   []packetwayAdminReportView      `json:"reports"`
		Incidents []store.PacketwayPublicIncident `json:"incidents"`
	}
	if err := json.Unmarshal(qRec.Body.Bytes(), &queueResp); err != nil {
		t.Fatalf("decode admin queue: %v", err)
	}
	if len(queueResp.Incidents) != 0 {
		t.Fatalf("public submission must never auto-create or publish incidents, got %d", len(queueResp.Incidents))
	}
	// Expect 3 deduplicated rows: play.example.com (count=2), xn--mgbh0fb.ir (count=1), spam-test.example.org (count=5).
	if len(queueResp.Reports) != 3 {
		t.Fatalf("expected 3 deduplicated reports, got %d: %+v", len(queueResp.Reports), queueResp.Reports)
	}
	var gamingRep, idnRep packetwayAdminReportView
	for _, rep := range queueResp.Reports {
		if rep.Hostname == "play.example.com" {
			gamingRep = rep
		}
		if rep.Hostname == "xn--mgbh0fb.ir" {
			idnRep = rep
		}
	}
	if gamingRep.ID == 0 || gamingRep.ReportCount != 2 {
		t.Fatalf("expected play.example.com deduplicated with count=2, got %+v", gamingRep)
	}
	if gamingRep.Links == nil ||
		!strings.Contains(gamingRep.Links.M6DomainDetail, "/api/v1/domains/detail?domain=play.example.com") ||
		gamingRep.Links.M6Evidence != "/api/v1/probes/evidence" ||
		gamingRep.Links.M5Preview.Endpoint != "/api/v1/discovery/review" ||
		gamingRep.Links.M5Preview.Payload["mode"] != "preview" {
		t.Fatalf("expected M6 & M5 preview links on report, got %+v", gamingRep.Links)
	}
	if idnRep.ID == 0 {
		t.Fatalf("expected normalized IDN report xn--mgbh0fb.ir in queue")
	}

	// 6. One incident referencing multiple reports + workflow transitions.
	incBody := `{"action":"create_incident","title":"Gaming and streaming degradation","service_id":"gaming","status":"investigating","summary":"Correlating user reports","report_ids":[` +
		itoa(int(gamingRep.ID)) + `,` + itoa(int(idnRep.ID)) + `]}`
	incRec := httptest.NewRecorder()
	p.packetwayReports(incRec, withAdminCtx(httptest.NewRequest(http.MethodPost, "/api/v1/packetway/reports", strings.NewReader(incBody)), "superadmin", "admin"))
	if incRec.Code != http.StatusCreated {
		t.Fatalf("create_incident failed: %d %s", incRec.Code, incRec.Body.String())
	}
	var incResp struct {
		Incident store.PacketwayPublicIncident `json:"incident"`
	}
	if err := json.Unmarshal(incRec.Body.Bytes(), &incResp); err != nil {
		t.Fatalf("decode incident: %v", err)
	}
	if incResp.Incident.ReportCount != 2 || len(incResp.Incident.ReportIDs) != 2 || incResp.Incident.TotalSubmissions != 3 {
		t.Fatalf("expected incident referencing 2 reports (3 submissions), got %+v", incResp.Incident)
	}

	for _, nextStatus := range []string{"investigating", "resolved", "dismissed"} {
		updBody := `{"action":"update_report","report_id":` + itoa(int(gamingRep.ID)) + `,"status":"` + nextStatus + `","review_note":"Checked M6"}`
		uRec := httptest.NewRecorder()
		p.packetwayReports(uRec, withAdminCtx(httptest.NewRequest(http.MethodPost, "/api/v1/packetway/reports", strings.NewReader(updBody)), "superadmin", "admin"))
		if uRec.Code != http.StatusOK {
			t.Fatalf("transition to %s failed: %d %s", nextStatus, uRec.Code, uRec.Body.String())
		}
	}

	// 7. Closing intake rejects new public submissions while preserving the private review queue & incidents.
	closeRec := httptest.NewRecorder()
	p.packetwayReports(closeRec, withAdminCtx(httptest.NewRequest(http.MethodPut, "/api/v1/packetway/reports", strings.NewReader(`{"intake_enabled":false}`)), "superadmin", "admin"))
	if closeRec.Code != http.StatusOK {
		t.Fatalf("close intake failed: %d", closeRec.Code)
	}
	closedSubmit := submit("203.0.113.55:4000", "application/json", `{"hostname":"after-close.example.com","symptom":"unreachable"}`)
	if closedSubmit.Code != http.StatusNotFound {
		t.Fatalf("POST /public/reports after closing intake: got %d, want 404", closedSubmit.Code)
	}
	qAfterClose := httptest.NewRecorder()
	p.packetwayReports(qAfterClose, withAdminCtx(httptest.NewRequest(http.MethodGet, "/api/v1/packetway/reports", nil), "superadmin", "admin"))
	if qAfterClose.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/packetway/reports after closing intake: got %d", qAfterClose.Code)
	}
	if err := json.Unmarshal(qAfterClose.Body.Bytes(), &queueResp); err != nil {
		t.Fatalf("decode queue after close: %v", err)
	}
	if len(queueResp.Reports) != 3 || len(queueResp.Incidents) != 1 {
		t.Fatalf("closing intake must preserve private review queue & incidents, got reports=%d incidents=%d", len(queueResp.Reports), len(queueResp.Incidents))
	}

	// 8. Configurable deletion deadline (retention_days=2): after 49h, reports are expired & purged.
	now = now.Add(49 * time.Hour)
	qAfterExp := httptest.NewRecorder()
	p.packetwayReports(qAfterExp, withAdminCtx(httptest.NewRequest(http.MethodGet, "/api/v1/packetway/reports", nil), "superadmin", "admin"))
	if qAfterExp.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/packetway/reports after expiry: got %d", qAfterExp.Code)
	}
	if err := json.Unmarshal(qAfterExp.Body.Bytes(), &queueResp); err != nil {
		t.Fatalf("decode queue after expiry: %v", err)
	}
	if len(queueResp.Reports) != 0 || queueResp.Counts.Total != 0 {
		t.Fatalf("expected all expired reports purged, got %d reports counts=%+v", len(queueResp.Reports), queueResp.Counts)
	}
}

func TestPacketwayPublicEdgeCasesAndConcurrency(t *testing.T) {
	now := time.Now().UTC()
	p, _ := newTestPublicPanel(t, &now)

	// Enable with service_id only + HTML-special title to verify HTML escaping on public page.
	cfgBody := `{
		"publish_enabled": true,
		"intake_enabled": true,
		"title_en": "Status <script>alert(1)</script>",
		"title_fa": "وضعیت <b>عمومی</b>",
		"services": [{"id": "svc-game", "label_en": "Game", "label_fa": "بازی", "group_ids": [5], "hostnames": ["game.example.net"]}]
	}`
	rec := httptest.NewRecorder()
	p.packetwayReports(rec, withAdminCtx(httptest.NewRequest(http.MethodPut, "/api/v1/packetway/reports", strings.NewReader(cfgBody)), "superadmin", "admin"))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT settings: %d %s", rec.Code, rec.Body.String())
	}

	// Accept-Language: fa-IR triggers RTL + escaped HTML title.
	req := httptest.NewRequest(http.MethodGet, "/public/", nil)
	req.Header.Set("Accept-Language", "fa-IR,fa;q=0.9")
	pageRec := httptest.NewRecorder()
	p.packetwayPublic(pageRec, req)
	if pageRec.Code != http.StatusOK {
		t.Fatalf("GET /public/ Accept-Language fa: got %d", pageRec.Code)
	}
	if !strings.Contains(pageRec.Body.String(), `lang="fa" dir="rtl"`) || strings.Contains(pageRec.Body.String(), "<b>عمومی</b>") {
		t.Fatalf("expected RTL and escaped HTML title, got snippet: %.300s", pageRec.Body.String())
	}

	// Service-only submission (no hostname) resolves M6/M5 link from configured service hostname.
	subReq := httptest.NewRequest(http.MethodPost, "/public/reports", strings.NewReader(`{"service_id":"svc-game","symptom":"unreachable"}`))
	subReq.RemoteAddr = "203.0.113.88:4444"
	subReq.Header.Set("Content-Type", "application/json")
	subRec := httptest.NewRecorder()
	p.packetwayPublic(subRec, subReq)
	if subRec.Code != http.StatusCreated {
		t.Fatalf("service-only submit: got %d %s", subRec.Code, subRec.Body.String())
	}

	qRec := httptest.NewRecorder()
	p.packetwayReports(qRec, withAdminCtx(httptest.NewRequest(http.MethodGet, "/api/v1/packetway/reports?service_id=svc-game", nil), "superadmin", "admin"))
	if qRec.Code != http.StatusOK {
		t.Fatalf("GET queue: %d %s", qRec.Code, qRec.Body.String())
	}
	var qResp struct {
		Reports []packetwayAdminReportView `json:"reports"`
	}
	if err := json.Unmarshal(qRec.Body.Bytes(), &qResp); err != nil || len(qResp.Reports) != 1 {
		t.Fatalf("expected 1 report, got err=%v len=%d", err, len(qResp.Reports))
	}
	repID := qResp.Reports[0].ID
	if qResp.Reports[0].Links == nil || qResp.Reports[0].Links.Domain != "game.example.net" {
		t.Fatalf("expected fallback service hostname in M6/M5 links, got %+v", qResp.Reports[0].Links)
	}

	// Create incident, then update_incident (resolve + detach) and purge_expired.
	cRec := httptest.NewRecorder()
	p.packetwayReports(cRec, withAdminCtx(httptest.NewRequest(http.MethodPost, "/api/v1/packetway/reports", strings.NewReader(`{"action":"create_incident","title":"Game issue","report_ids":[`+itoa(int(repID))+`]}`)), "superadmin", "admin"))
	if cRec.Code != http.StatusCreated {
		t.Fatalf("create_incident: %d %s", cRec.Code, cRec.Body.String())
	}
	var cResp struct {
		Incident store.PacketwayPublicIncident `json:"incident"`
	}
	_ = json.Unmarshal(cRec.Body.Bytes(), &cResp)

	uRec := httptest.NewRecorder()
	p.packetwayReports(uRec, withAdminCtx(httptest.NewRequest(http.MethodPost, "/api/v1/packetway/reports", strings.NewReader(`{"action":"update_incident","incident_id":`+itoa(int(cResp.Incident.ID))+`,"status":"resolved","summary":"Fixed","remove_report_ids":[`+itoa(int(repID))+`]}`)), "superadmin", "admin"))
	if uRec.Code != http.StatusOK {
		t.Fatalf("update_incident: %d %s", uRec.Code, uRec.Body.String())
	}
	var uResp struct {
		Incident store.PacketwayPublicIncident `json:"incident"`
	}
	_ = json.Unmarshal(uRec.Body.Bytes(), &uResp)
	if uResp.Incident.Status != "resolved" || uResp.Incident.ResolvedAt == nil || uResp.Incident.ReportCount != 0 {
		t.Fatalf("unexpected updated incident: %+v", uResp.Incident)
	}

	pRec := httptest.NewRecorder()
	p.packetwayReports(pRec, withAdminCtx(httptest.NewRequest(http.MethodPost, "/api/v1/packetway/reports", strings.NewReader(`{"action":"purge_expired"}`)), "superadmin", "admin"))
	if pRec.Code != http.StatusOK {
		t.Fatalf("purge_expired: %d %s", pRec.Code, pRec.Body.String())
	}

	// Concurrent GET /public/status + PUT settings cache purge race test.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			r := httptest.NewRecorder()
			p.packetwayPublic(r, httptest.NewRequest(http.MethodGet, "/public/status", nil))
		}()
		go func() {
			defer wg.Done()
			r := httptest.NewRecorder()
			p.packetwayReports(r, withAdminCtx(httptest.NewRequest(http.MethodPut, "/api/v1/packetway/reports", strings.NewReader(`{"publish_enabled":true}`)), "superadmin", "admin"))
		}()
	}
	wg.Wait()
}

// TestPacketwayPublicPostgresIntegration runs end-to-end B4/B5 + auth middleware against isolated PostgreSQL.
func TestPacketwayPublicPostgresIntegration(t *testing.T) {
	cfg, cleanup := store.TestDBConfig(t)
	t.Cleanup(cleanup)

	p, err := OpenWithConfig(t.TempDir(), cfg)
	if err != nil {
		t.Fatalf("OpenWithConfig: %v", err)
	}
	t.Cleanup(func() {
		p.Close()
	})

	// Create superadmin + reseller and test through real webServer.authed + requireSuperadmin middleware.
	superHash, _ := store.HashPassword("super-secret-pass")
	superAdmin := &store.Admin{Username: "pwsuper", PassHash: superHash, Role: "superadmin", Enabled: true}
	if err := p.DB.CreateAdmin(superAdmin); err != nil {
		t.Fatalf("CreateAdmin super: %v", err)
	}
	resHash, _ := store.HashPassword("reseller-secret-pass")
	reseller := &store.Admin{Username: "pwreseller", PassHash: resHash, Role: "reseller", Enabled: true}
	if err := p.DB.CreateAdmin(reseller); err != nil {
		t.Fatalf("CreateAdmin reseller: %v", err)
	}
	superTok, err := p.DB.NewSession(superAdmin.ID, "127.0.0.1", 3600)
	if err != nil {
		t.Fatalf("NewSession super: %v", err)
	}
	resTok, err := p.DB.NewSession(reseller.ID, "127.0.0.1", 3600)
	if err != nil {
		t.Fatalf("NewSession reseller: %v", err)
	}

	ws := newWebServer(p)
	adminHandler := ws.api().ServeHTTP
	publicMux := http.NewServeMux()
	ws.mountPacketway(publicMux)

	// Unauthenticated -> 401
	rec := httptest.NewRecorder()
	adminHandler(rec, httptest.NewRequest(http.MethodGet, "/api/v1/packetway/reports", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated middleware check: got %d, want 401", rec.Code)
	}
	// Reseller -> 403
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/packetway/reports", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: resTok})
	adminHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("reseller middleware check: got %d, want 403", rec.Code)
	}
	// Superadmin PUT without X-DNS-UI CSRF header -> 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/api/v1/packetway/reports", strings.NewReader(`{"publish_enabled":true}`))
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: superTok})
	adminHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF header: got %d, want 403", rec.Code)
	}
	// Superadmin PUT with X-DNS-UI header -> 200
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/api/v1/packetway/reports", strings.NewReader(`{
		"publish_enabled": true,
		"intake_enabled": true,
		"services": [{"id": "web", "label_en": "Web", "label_fa": "وب", "group_ids": [1], "hostnames": ["site.example.com"]}]
	}`))
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: superTok})
	req.Header.Set("X-DNS-UI", "1")
	adminHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("superadmin PUT failed: %d %s", rec.Code, rec.Body.String())
	}

	// Anonymous public status + report submission persisted in PostgreSQL.
	wall := time.Now().UTC()
	p.packetwayObservations = func() []packetwayHealthObservation {
		return []packetwayHealthObservation{
			obs("vantage-a", 1, 1, "site.example.com", "pass", wall.Add(-5*time.Second), wall.Add(2*time.Minute)),
			obs("vantage-b", 1, 2, "site.example.com", "pass", wall.Add(-5*time.Second), wall.Add(2*time.Minute)),
		}
	}
	pubRec := httptest.NewRecorder()
	publicMux.ServeHTTP(pubRec, httptest.NewRequest(http.MethodGet, "/public/status", nil))
	if pubRec.Code != http.StatusOK {
		t.Fatalf("PG GET /public/status: got %d %s", pubRec.Code, pubRec.Body.String())
	}
	payload := assertPublicStatusAllowlist(t, pubRec.Body.Bytes())
	if payload["overall_state"] != "healthy" {
		t.Fatalf("PG expected healthy, got %v", payload["overall_state"])
	}

	subReq := httptest.NewRequest(http.MethodPost, "/public/reports", strings.NewReader(`{"service_id":"web","hostname":"https://site.example.com/a/b?q=1","symptom":"slow","isp":"همراه اول"}`))
	subReq.RemoteAddr = "198.51.100.77:5555"
	subReq.Header.Set("Content-Type", "application/json")
	subRec := httptest.NewRecorder()
	publicMux.ServeHTTP(subRec, subReq)
	if subRec.Code != http.StatusCreated {
		t.Fatalf("PG POST /public/reports: got %d %s", subRec.Code, subRec.Body.String())
	}

	// Superadmin GET /api/v1/packetway/reports sees the persisted report with M5/M6 links.
	listRec := httptest.NewRecorder()
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/packetway/reports", nil)
	listReq.AddCookie(&http.Cookie{Name: sessionCookie, Value: superTok})
	adminHandler(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("PG GET /api/v1/packetway/reports: got %d %s", listRec.Code, listRec.Body.String())
	}
	if !strings.Contains(listRec.Body.String(), "site.example.com") || !strings.Contains(listRec.Body.String(), "/api/v1/domains/detail") {
		t.Fatalf("PG queue missing expected report or M6 link: %s", listRec.Body.String())
	}
}

func TestPacketwayPublicRejectsActiveContent(t *testing.T) {
	now := time.Now().UTC()
	p, ms := newTestPublicPanel(t, &now)
	ms.settings.IntakeEnabled = true
	for i, field := range []string{
		`"isp":"همراه اول <script>alert(1)</script>"`,
		`"notes":"<img src=x onerror=alert(1)>"`,
		`"notes":"&lt;svg/onload=alert(1)&gt;"`,
		`"notes":"javascript:alert(1)"`,
		`"notes":"api-key : secret"`,
		`"notes":"auth_key=secret"`,
		`"notes":"https://user:pass@example.org"`,
		`"notes":"data:font/woff,ABCD"`,
		`"notes":"pass\u0000word=secret"`,
	} {
		req := httptest.NewRequest("POST", "/public/reports", strings.NewReader(`{"hostname":"example.org","symptom":"slow",`+field+`}`))
		req.RemoteAddr = "198.51.100." + itoa(i+1) + ":1234"
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		p.packetwayPublic(rec, req)
		if rec.Code != 400 {
			t.Errorf("accepted field %s: %d", field, rec.Code)
		}
	}
	if len(ms.reports) != 0 {
		t.Fatal("unsafe report persisted")
	}
}

func TestPacketwayPublicRevokedDuringSnapshot(t *testing.T) {
	now := time.Now().UTC()
	p, ms := newTestPublicPanel(t, &now)
	ms.settings.PublishEnabled = true
	p.packetwayObservations = func() []packetwayHealthObservation {
		// Revoke while an earlier request is collecting observations.
		rec := httptest.NewRecorder()
		p.packetwayReports(rec, withAdminCtx(httptest.NewRequest("PUT", "/api/v1/packetway/reports", strings.NewReader(`{"publish_enabled":false}`)), "superadmin", "root"))
		if rec.Code != 200 {
			t.Fatal(rec.Body.String())
		}
		return nil
	}
	for _, path := range []string{"/public/status", "/public", "/public/", "/public/status"} {
		rec := httptest.NewRecorder()
		p.packetwayPublic(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 404 || rec.Header().Get("Cache-Control") != "no-store" || p.publicState().cached != nil {
			t.Errorf("%s returned %d after revocation or retained cache", path, rec.Code)
		}
	}
}

func TestPacketwayPublicReportsRejectNonJSONMediaType(t *testing.T) {
	now := time.Now().UTC()
	p, ms := newTestPublicPanel(t, &now)
	ms.settings.IntakeEnabled = true
	req := httptest.NewRequest("POST", "/public/reports", strings.NewReader(`{"hostname":"example.org","symptom":"slow"}`))
	req.Header.Set("Content-Type", "application/jsonp")
	rec := httptest.NewRecorder()
	p.packetwayPublic(rec, req)
	if rec.Code != 415 || len(ms.reports) > 0 {
		t.Fatalf("invalid media type returned %d", rec.Code)
	}
}

func TestPacketwayPublicIndependentNetworks(t *testing.T) {
	now := time.Now().UTC()
	p := &Panel{}
	defer p.ClosePathMonitor()
	p.packetwayObservations = func() []packetwayHealthObservation {
		return []packetwayHealthObservation{
			obs("north", 10, 1, "example.com", "fail", now, now.Add(time.Minute)),
			obs("south", 10, 2, "example.com", "fail", now, now.Add(time.Minute)),
		}
	}
	cfg := store.PacketwayPublicSettings{Services: []store.PacketwayPublicService{{ID: "video", GroupIDs: []int64{10}}}}
	for _, tc := range []struct{ north, south, state, coverage string }{
		{" ISP A ", "isp a", "degraded", "partial"},
		{"ISP A", "ISP B", "down", "full"},
		{" ", "", "down", "full"},
	} {
		p.cachePathConfig(probe.PathConfig{Enabled: true, Vantages: []probe.PathVantage{
			{ID: "north", Network: tc.north, Enabled: true},
			{ID: "south", Network: tc.south, Enabled: true},
		}})
		got := p.buildPublicStatusSnapshot(cfg, now).Services[0]
		if got.State != tc.state || got.Coverage != tc.coverage {
			t.Errorf("networks %q/%q: got %s/%s, want %s/%s", tc.north, tc.south, got.State, got.Coverage, tc.state, tc.coverage)
		}
	}
}
