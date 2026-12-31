package panel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/abuse"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestPacketWaySettingsReviewAndRelease(t *testing.T) {
	p := &Panel{DB: store.OpenTestDB(t), DNS: dnssrv.New(nil, nil, nil, nil, nil)}
	defer p.ClosePathMonitor()
	w := &webServer{p: p}
	count := 0
	for _, r := range w.routes() {
		if r.Path == "/packetway" || r.Path == "/packetway/release" {
			count++
			if r.Auth != "admin" || r.AllowReseller {
				t.Fatal("unprotected route")
			}
		}
	}
	if count != 3 {
		t.Fatal(count)
	}
	c, err := p.packetSettings()
	if err != nil || c.Admission.Mode != "off" || c.Abuse.Mode != "report" || c.Path.Enabled {
		t.Fatal(c, err)
	}
	put := func(want int) {
		t.Helper()
		body, _ := json.Marshal(c)
		rw := httptest.NewRecorder()
		w.packetWayPut(rw, httptest.NewRequest("PUT", "/", bytes.NewReader(body)))
		if rw.Code != want {
			t.Fatalf("got %d %s", rw.Code, rw.Body.String())
		}
	}
	c.Admission.Mode = "observe"
	put(400)
	c.Admission.QPS = 10
	c.Admission.Burst = 10
	c.Abuse.Mode = "block"
	put(200)
	put(409)
	ip := netip.MustParseAddr("192.0.2.7")
	pol := dnssrv.NewPolicy()
	pol.Whitelist = true
	pol.AddClient(&dnssrv.ClientRule{ID: 42, All: true}, []string{ip.String()})
	p.DNS.SetPolicy(pol)
	now := time.Now().UTC().Truncate(abuse.Window)
	ctx := t.Context()
	for i, kind := range []string{"throttle", "block"} {
		end := now.Add(time.Duration(i-1) * 3 * abuse.Window)
		d := abuse.Decision{Subject: "client:42", Address: ip, Start: end.Add(-2 * abuse.Window), End: end}
		d.IncidentID = fmt.Sprintf("%s:%d", d.Subject, d.Start.Unix())
		if err := p.recordIncidents(ctx, []abuse.Decision{d, d}, end); err != nil {
			t.Fatal(err)
		}
		rows, err := (abuse.Store{Pool: p.DB.Pool}).List(ctx, 10)
		if err != nil || len(rows) != i+1 || rows[0].Action != kind {
			t.Fatalf("%v %v", rows, err)
		}
		if i == 1 {
			body, _ := json.Marshal(map[string]string{"id": rows[0].ID})
			rw := httptest.NewRecorder()
			w.packetWayRelease(rw, httptest.NewRequest("POST", "/", bytes.NewReader(body)))
			if rw.Code != 200 {
				t.Fatal(rw.Body.String())
			}
			active, err := p.activeActions()
			if err != nil || len(active) != 0 {
				t.Fatal(active, err)
			}
		}
	}
	c.Revision = 1
	c.Abuse.Mode = "off"
	put(200)
}

func TestPacketWayRestoreDoesNotReplayContainment(t *testing.T) {
	src := seedBackupPanel(t)
	c, err := src.packetSettings()
	if err != nil {
		t.Fatal(err)
	}
	c.Revision = 3
	c.Admission = dnssrv.AdmissionConfig{Mode: "observe", Burst: 4, QPS: 2}
	if err := src.DB.PutJSON("packetway_a", c); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := src.WriteBackup(&b, ""); err != nil {
		t.Fatal(err)
	}
	dst, _ := openTestPanel(t)
	now := time.Now().UTC()
	a := abuse.Action{ID: "test", IncidentID: "test", Address: netip.MustParseAddr("192.0.2.10"), Subject: "fixture", Action: "throttle", Issuer: "test", Reason: "fixture", IssuedAt: now, ExpiresAt: now.Add(time.Minute), WindowStart: now.Add(-10 * time.Minute), WindowEnd: now}
	if _, err := (abuse.Store{Pool: dst.DB.Pool}).Insert(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	if err := dst.Restore(bytes.NewReader(b.Bytes()), ""); err != nil {
		t.Fatal(err)
	}
	if err := ApplyStagedRestore(dst.Dir); err != nil {
		t.Fatal(err)
	}
	got, err := dst.packetSettings()
	if err != nil || got.Revision != 3 || got.Admission.QPS != 2 {
		t.Fatal(got, err)
	}
	rows, err := dst.activeActions()
	if err != nil || len(rows) != 0 {
		t.Fatal(rows, err)
	}
}

func TestA2PanelEvidenceAndEmergencyRelease(t *testing.T) {
	p := &Panel{DB: store.OpenTestDB(t), DNS: dnssrv.New(nil, nil, nil, nil, nil)}
	defer p.ClosePathMonitor()
	ctx := t.Context()
	cfg, err := p.packetSettings()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Admission = dnssrv.AdmissionConfig{Mode: "observe", QPS: 10, Burst: 10}
	cfg.Abuse = abuse.Config{Mode: "block", Exclusions: []string{"::ffff:192.0.2.0/120"}}
	if err := p.DB.PutJSON("packetway_a", cfg); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	end := now.Truncate(abuse.Window)
	event := func(raw string, end time.Time) abuse.Decision {
		d := abuse.Decision{Address: netip.MustParseAddr(raw), Subject: "ip:" + raw, Start: end.Add(-2 * abuse.Window), End: end}
		d.IncidentID = fmt.Sprintf("%s:%d", d.Subject, d.Start.Unix())
		return d
	}
	db := abuse.Store{Pool: p.DB.Pool}
	invalid := []abuse.Decision{
		event("192.0.2.1", end),
		event("198.51.100.1", end.Add(-abuse.Window)),
		event("198.51.100.2", end.Add(abuse.Window)),
		event("198.51.100.3", end.Add(time.Second)),
	}
	if err := p.recordIncidents(ctx, invalid, end.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if rows, err := db.List(ctx, 10); err != nil || len(rows) != 0 {
		t.Errorf("invalid evidence persisted: %+v %v", rows, err)
	}

	// The panel must never escalate an anonymous IP, even after a prior throttle.
	const ip = "198.51.100.7"
	if err := p.DB.AddPublicUsage(ctx, "2025-01", map[string]int64{ip: 5000}); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{now.Add(-3 * abuse.Window), now} {
		d := event(ip, at.Truncate(abuse.Window))
		if err := p.recordIncidents(ctx, []abuse.Decision{d, d}, at); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := db.List(ctx, 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("duplicate actions: %+v %v", rows, err)
	}
	for _, x := range rows {
		if x.Identified || x.Action != "throttle" || x.ExpiresAt.Sub(x.IssuedAt) != 2*time.Minute || x.ID == "" || x.Reason == "" || x.Issuer != "packetway" || x.WindowEnd.Sub(x.WindowStart) != 2*abuse.Window {
			t.Fatalf("anonymous action %+v", x)
		}
	}
	active, err := p.activeActions()
	if err != nil || len(active) != 1 || active[0].ID != rows[0].ID || !active[0].ExpiresAt.Equal(now.Add(2*time.Minute)) {
		t.Fatalf("reload: %+v %v", active, err)
	}
	cfg.Abuse.Mode = "off"
	body, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rw := httptest.NewRecorder()
	(&webServer{p: p}).packetWayPut(rw, httptest.NewRequest("PUT", "/", bytes.NewReader(body)))
	if rw.Code != 200 {
		t.Fatal(rw.Body.String())
	}
	if got, err := p.activeActions(); err != nil || len(got) != 0 {
		t.Fatalf("emergency release: %v %v", got, err)
	}
	if got, err := p.DB.PublicUsageOverLimit(ctx, "2025-01", 4000); err != nil || len(got) != 1 || got[0] != ip {
		t.Fatalf("monthly accounting changed: %v %v", got, err)
	}
}
