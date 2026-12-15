package panel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
)

func genPanelTestCert(t *testing.T, hosts ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(777),
		Subject:               pkix.Name{CommonName: hosts[0]},
		DNSNames:              hosts,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, pool
}

// simulatedResolver wraps a real dnssrv.Server over UDP and TCP loopback sockets.
type simulatedResolver struct {
	id      int64
	srv     *dnssrv.Server
	udpAddr string
	tcpAddr string
}

func startSimulatedResolver(t *testing.T, id int64, pol *dnssrv.Policy, upstreamAddr, policyRev, secret string, nowFn func() time.Time) *simulatedResolver {
	t.Helper()
	ds := dnssrv.New(slog.Default(), nil, nil, nil, nil)
	t.Cleanup(func() { ds.CloseSyntheticProbe() })
	res, err := resolver.New([]string{upstreamAddr}, 0)
	if err != nil {
		t.Fatal(err)
	}
	ds.SetResolver(res)
	ds.SetPolicy(pol)
	ds.SetSyntheticClock(nowFn)
	if err := ds.SetSyntheticConfig(dnssrv.SyntheticConfig{
		Enabled:        true,
		AllowedSources: []string{"127.0.0.1"},
		Secret:         secret,
		PolicyRevision: policyRev,
		MaxQPS:         100,
	}); err != nil {
		t.Fatal(err)
	}

	makeHandler := func(proto string) dns.HandlerFunc {
		return func(w dns.ResponseWriter, r *dns.Msg) {
			client := netip.MustParseAddr("127.0.0.1")
			if m, ok := ds.AnswerSyntheticProbe(context.Background(), r, client, proto); ok && m != nil {
				_ = w.WriteMsg(m)
				return
			}
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeRefused)
			_ = w.WriteMsg(m)
		}
	}

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpReady := make(chan struct{})
	udpSrv := &dns.Server{PacketConn: pc, Handler: makeHandler("udp"), NotifyStartedFunc: func() { close(udpReady) }}
	go func() { _ = udpSrv.ActivateAndServe() }()
	<-udpReady
	t.Cleanup(func() { _ = udpSrv.Shutdown() })

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpReady := make(chan struct{})
	tcpSrv := &dns.Server{Listener: ln, Handler: makeHandler("tcp"), NotifyStartedFunc: func() { close(tcpReady) }}
	go func() { _ = tcpSrv.ActivateAndServe() }()
	<-tcpReady
	t.Cleanup(func() { _ = tcpSrv.Shutdown() })

	return &simulatedResolver{
		id:      id,
		srv:     ds,
		udpAddr: pc.LocalAddr().String(),
		tcpAddr: ln.Addr().String(),
	}
}

func TestPathVerificationAcceptanceEndToEndAndBetaGate(t *testing.T) {
	const (
		l7Host      = "app.example.com"
		controlHost = "control.example.com"
		secret      = "sim-a3-secret"
		policyRev   = "rev-2026-1"
	)

	// Simulated direct upstream DNS returning 127.0.0.9 for control.example.com.
	upPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upReady := make(chan struct{})
	upSrv := &dns.Server{
		PacketConn: upPC,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			if len(r.Question) == 1 {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
					A:   net.ParseIP("127.0.0.9").To4(),
				})
			}
			_ = w.WriteMsg(m)
		}),
		NotifyStartedFunc: func() { close(upReady) },
	}
	go func() { _ = upSrv.ActivateAndServe() }()
	<-upReady
	defer upSrv.Shutdown()

	// Simulated HTTPS server accepting both L7 and direct control hostnames via SNI.
	cert, pool := genPanelTestCert(t, l7Host, controlHost)
	httpsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == l7Host {
			w.Header().Set("X-PacketWay-Edge", "edge-ok")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok-body"))
	}))
	httpsSrv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	httpsSrv.StartTLS()
	defer httpsSrv.Close()
	_, httpsPortStr, _ := net.SplitHostPort(strings.TrimPrefix(httpsSrv.URL, "https://"))
	httpsPort, _ := strconv.Atoi(httpsPortStr)

	// Fake clock shared across resolvers and scheduler.
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	// Policy with 2 intended L7 edges (edge 101 -> 127.0.0.1, edge 102 -> 127.0.0.2) round-robin.
	buildPolicy := func() *dnssrv.Policy {
		pol := dnssrv.NewPolicy()
		pol.Whitelist = true
		pol.AddClient(&dnssrv.ClientRule{ID: 1, All: true}, []string{"127.0.0.1"})
		pol.Targets[101] = &dnssrv.Target{NodeID: 101, Name: "edge-de", Addr4: netip.MustParseAddr("127.0.0.1"), Up: true}
		pol.Targets[102] = &dnssrv.Target{NodeID: 102, Name: "edge-nl", Addr4: netip.MustParseAddr("127.0.0.2"), Up: true}
		pol.Groups[7] = &dnssrv.GroupRule{ID: 7, Name: "l7-app", Layer: logs.L7, NodeID: 101, NodeIDs: []int64{101, 102}}
		pol.Matcher = match.Build([]match.Group{{ID: 7, Domains: []string{l7Host}}}, nil)
		return pol
	}

	res1 := startSimulatedResolver(t, 10, buildPolicy(), upPC.LocalAddr().String(), policyRev, secret, nowFn)
	res2 := startSimulatedResolver(t, 11, buildPolicy(), upPC.LocalAddr().String(), policyRev, secret, nowFn)
	resolversByID := map[int64]*simulatedResolver{10: res1, 11: res2}

	cfg := probe.DefaultPathConfig()
	cfg.Enabled = true
	cfg.MaxConcurrency = 3
	cfg.Vantages = []probe.PathVantage{
		{ID: "ir-mci-1", NodeID: 1, Network: "MCI", SourceIP: "127.0.0.1", Enabled: true},
		{ID: "ir-irancell-1", NodeID: 2, Network: "Irancell", SourceIP: "127.0.0.1", Enabled: true},
	}
	cfg.Resolvers = []probe.PathResolver{
		{ID: 10, Name: "res-tehran", Address: res1.udpAddr, Protocols: []string{"udp", "tcp"}, Enabled: true},
		{ID: 11, Name: "res-mashhad", Address: res2.udpAddr, Protocols: []string{"udp", "tcp"}, Enabled: true},
	}
	cfg.Targets = []probe.PathTarget{
		{
			ID:               "l7-app",
			Kind:             probe.PathTargetKindL7,
			GroupID:          7,
			Hostname:         l7Host,
			Port:             httpsPort,
			Path:             "/health",
			ExpectedStatus:   []int{http.StatusOK},
			ExpectedBody:     "ok-body",
			ExitMarkerHeader: "X-PacketWay-Edge",
			ExitMarkerValue:  "edge-ok",
			Enabled:          true,
		},
		{
			ID:             "direct-ctrl",
			Kind:           probe.PathTargetKindDirectControl,
			GroupID:        0,
			Hostname:       controlHost,
			Port:           httpsPort,
			Path:           "/",
			ExpectedStatus: []int{http.StatusOK},
			ExpectedBody:   "ok-body",
			Enabled:        true,
		},
	}

	snapshot := PathPolicySnapshot{
		PolicyRevision: policyRev,
		EligibleEdgesByGroup: map[int64]map[netip.Addr]int64{
			7: {
				netip.MustParseAddr("127.0.0.1"): 101,
				netip.MustParseAddr("127.0.0.2"): 102,
			},
		},
		AllEdgeIPs: map[netip.Addr]int64{
			netip.MustParseAddr("127.0.0.1"): 101,
			netip.MustParseAddr("127.0.0.2"): 102,
		},
		IntendedEdges: []int64{101, 102},
		LogCoverage:   &LogCoverageStatus{State: "complete", LastCommitAt: nowFn().UnixMilli()},
	}

	p := &Panel{}
	defer p.ClosePathMonitor()
	p.cachePathConfig(cfg)

	var inFlight, maxInFlight atomic.Int32
	sched := NewPathScheduler(PathSchedulerOptions{
		AllowLoopback:   true,
		LoadConfig:      func(context.Context) (probe.PathConfig, error) { return cfg, nil },
		LoadSnapshot:    func(context.Context, probe.PathConfig) (PathPolicySnapshot, error) { return snapshot, nil },
		SyntheticSecret: func() string { return secret },
		Now:             nowFn,
		RandFloat:       func() float64 { return 0.75 }, // deterministic +10% jitter
		RunProbe: func(ctx context.Context, _ probe.PathVantage, req probe.PathProbeRequest) (probe.PathProbeResult, error) {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer inFlight.Add(-1)

			simRes := resolversByID[req.ResolverID]
			if req.Protocol == "tcp" {
				req.ResolverAddr = simRes.tcpAddr
			} else {
				req.ResolverAddr = simRes.udpAddr
			}
			// Route simulated 127.0.0.2 / 127.0.0.9 dials to our local TLS test server while
			// preserving the returned IP verification against eligible edges!
			deps := probe.PathProbeDeps{
				AllowLoopback: true,
				Now:           nowFn,
				RootCAs:       pool,
				DialTCP: func(dctx context.Context, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dctx, "tcp", strings.TrimPrefix(httpsSrv.URL, "https://"))
				},
			}
			return probe.RunPathProbe(ctx, req, deps), nil
		},
		FetchObservations: func(_ context.Context, r probe.PathResolver, since time.Time) (node.PathObservationsResponse, error) {
			simRes := resolversByID[r.ID]
			st := simRes.srv.SyntheticStatus()
			return node.PathObservationsResponse{
				NodeID:         r.ID,
				DNSRunning:     true,
				PolicyRevision: st.PolicyRevision,
				ServerTimeMS:   st.ServerTimeMS,
				LastUpdatedMS:  st.LastUpdatedMS,
				Observations:   simRes.srv.SyntheticObservations(since, ""),
			}, nil
		},
		OnReport: func(rep PathHealthReport) {
			p.recordPathReport(rep)
		},
	})

	// Verify jittered delay is bounded within +/-20% of 300s (0.75 -> +10% = 330s).
	if d := sched.NextDelay(cfg); d != 330*time.Second {
		t.Fatalf("NextDelay = %v, want 330s", d)
	}

	report, err := sched.RunCycle(context.Background())
	if err != nil {
		t.Fatalf("RunCycle failed: %v", err)
	}

	if maxInFlight.Load() > int32(cfg.MaxConcurrency) {
		t.Fatalf("maxInFlight = %d exceeded MaxConcurrency=%d", maxInFlight.Load(), cfg.MaxConcurrency)
	}
	if report.Status != probe.HealthOutcomePass {
		t.Fatalf("report.Status = %q, want pass; gaps=%v blocking=%v results=%+v",
			report.Status, report.Coverage.Gaps, report.BetaReadiness.BlockingReasons, report.Results)
	}
	if report.Unavailable || report.SuppressAutomation {
		t.Fatalf("expected healthy path report without suppression, got unavailable=%v suppress=%v", report.Unavailable, report.SuppressAutomation)
	}
	if !report.BetaReadiness.Ready {
		t.Fatalf("expected BetaReadiness.Ready=true, got %+v", report.BetaReadiness)
	}
	if len(report.BetaReadiness.VerifiedResolvers) != 2 || len(report.BetaReadiness.VerifiedEdges) != 2 {
		t.Fatalf("expected both resolvers and both edges verified, got %+v", report.BetaReadiness)
	}

	// Verify v1 HealthObservation JSON roundtrip on all emitted observations.
	rawJSON, err := probe.MarshalHealthObservationsJSON(report.Observations)
	if err != nil {
		t.Fatalf("emitted observations failed v1 contract validation: %v", err)
	}
	decoded, err := probe.UnmarshalHealthObservationsJSON(rawJSON)
	if err != nil || len(decoded) == 0 {
		t.Fatalf("v1 contract consumer decode failed: err=%v len=%d", err, len(decoded))
	}

	// Verify resolver synthetic exclusion (0 client queries counted on both simulated resolvers).
	if res1.srv.Total() != 0 || res2.srv.Total() != 0 {
		t.Fatalf("synthetic queries polluted resolver totals: res1=%d res2=%d", res1.srv.Total(), res2.srv.Total())
	}
	u := newUsageTracker(p)
	u.add(map[string]int64{"127.0.0.1": 123})
	if u.pending["127.0.0.1"] != 123 {
		t.Fatal("ordinary usage from vantage NAT lost")
	}
	// Advancing fake clock past ObservationTTL must mark report unavailable and suppress automation.
	expiredReport := p.PathHealthReport(nowFn().Add(time.Duration(cfg.ObservationTTLSeconds+1) * time.Second))
	if !expiredReport.Unavailable || !expiredReport.SuppressAutomation || expiredReport.BetaReadiness.Ready {
		t.Fatalf("expired observations must become unavailable and suppress automation: %+v", expiredReport)
	}
}

func TestPathVerificationAcceptanceFaultScenarios(t *testing.T) {
	now := time.Date(2026, 12, 15, 15, 0, 0, 0, time.UTC)
	cfg := probe.DefaultPathConfig()
	cfg.Enabled = true
	cfg.Vantages = []probe.PathVantage{
		{ID: "ir-mci-1", NodeID: 1, Network: "MCI", Enabled: true},
		{ID: "ir-irancell-1", NodeID: 2, Network: "Irancell", Enabled: true},
	}
	cfg.Resolvers = []probe.PathResolver{
		{ID: 10, Address: "185.51.200.2:53", Protocols: []string{"udp", "tcp"}, Enabled: true},
	}
	cfg.Targets = []probe.PathTarget{
		{ID: "l7-app", Kind: probe.PathTargetKindL7, GroupID: 7, Hostname: "app.example.com", Port: 443, Enabled: true},
		{ID: "direct-ctrl", Kind: probe.PathTargetKindDirectControl, GroupID: 0, Hostname: "control.example.com", Port: 443, Enabled: true},
	}

	snap := PathPolicySnapshot{
		PolicyRevision: "rev-50",
		EligibleEdgesByGroup: map[int64]map[netip.Addr]int64{
			7: {netip.MustParseAddr("198.51.100.10"): 101},
		},
		AllEdgeIPs: map[netip.Addr]int64{
			netip.MustParseAddr("198.51.100.10"): 101,
		},
		IntendedEdges: []int64{101},
		LogCoverage:   &LogCoverageStatus{State: "complete", LastCommitAt: now.UnixMilli()},
	}

	makeMatchingObs := func(testID, host, proto, ip, rev string, edgeID int64) node.PathObservationsResponse {
		return node.PathObservationsResponse{
			NodeID:         10,
			DNSRunning:     true,
			PolicyRevision: rev,
			ServerTimeMS:   now.UnixMilli(),
			LastUpdatedMS:  now.UnixMilli(),
			Observations: []dnssrv.SyntheticObservation{{
				TestID:         testID,
				ObservedAtMS:   now.UnixMilli(),
				VantageIP:      "2.176.10.10",
				Hostname:       host,
				Protocol:       proto,
				GroupID:        7,
				EdgeID:         edgeID,
				Answers:        []string{ip},
				Rcode:          dns.RcodeSuccess,
				PolicyRevision: rev,
			}},
		}
	}

	t.Run("healthy management channel with broken data path", func(t *testing.T) {
		testID := "broken0000000001"
		res := probe.PathProbeResult{
			TestID:           testID,
			VantageID:        "ir-mci-1",
			ResolverID:       10,
			Protocol:         "udp",
			TargetID:         "l7-app",
			TargetKind:       probe.PathTargetKindL7,
			GroupID:          7,
			Hostname:         "app.example.com",
			SentAtMS:         now.UnixMilli(),
			FinishedAtMS:     now.UnixMilli(),
			DNSOK:            true,
			ResolvedIPs:      []string{"198.51.100.10"},
			SelectedIP:       "198.51.100.10",
			ConnectOK:        false,
			DNSLatencyMS:     12.5,
			ConnectLatencyMS: 2000,
			FailingStage:     probe.PathStageConnect,
			Error:            "tcp connect failed: connection refused",
		}
		rec := EvaluatePathProbeRecord(cfg, cfg.Vantages[0], res, makeMatchingObs(testID, "app.example.com", "udp", "198.51.100.10", "rev-50", 101), nil, snap, now)
		if !rec.ManagementHealthy || !rec.Correlated || !rec.AnswerValid || rec.Outcome != probe.HealthOutcomeFail || rec.FailingStage != probe.PathStageConnect {
			t.Fatalf("expected broken data path at connect stage with healthy mgmt, got %+v", rec)
		}
		p := &Panel{}
		defer p.ClosePathMonitor()
		p.SetPathHealthReport(BuildPathHealthReport(cfg, snap, []PathProbeRecord{rec}, now))
		ev := p.MonitorPathEvidence(now)
		if ev.Status != probe.HealthOutcomeFail || !ev.SuppressAutomation || ev.BetaReadiness.Ready {
			t.Fatalf("unexpected MonitorPathEvidence: %+v", ev)
		}
		if len(ev.Issues) == 0 || ev.Issues[0].FailingStage != probe.PathStageConnect {
			t.Fatalf("expected MonitorPathEvidence to surface connect stage failure, got %+v", ev.Issues)
		}
	})

	t.Run("wrong DNS answer vs eligible edges", func(t *testing.T) {
		testID := "wrongans00000001"
		res := probe.PathProbeResult{
			TestID:       testID,
			VantageID:    "ir-mci-1",
			ResolverID:   10,
			Protocol:     "udp",
			TargetID:     "l7-app",
			TargetKind:   probe.PathTargetKindL7,
			GroupID:      7,
			Hostname:     "app.example.com",
			SentAtMS:     now.UnixMilli(),
			FinishedAtMS: now.UnixMilli(),
			DNSOK:        true,
			ResolvedIPs:  []string{"203.0.113.99"}, // not in eligible edges!
			SelectedIP:   "203.0.113.99",
			ConnectOK:    true,
			TLSOK:        true,
			AppOK:        true,
		}
		rec := EvaluatePathProbeRecord(cfg, cfg.Vantages[0], res, makeMatchingObs(testID, "app.example.com", "udp", "203.0.113.99", "rev-50", 0), nil, snap, now)
		if rec.Outcome != probe.HealthOutcomeFail || rec.FailingStage != probe.PathStageAnswer || rec.Reason != "wrong_edge_answer" {
			t.Fatalf("expected wrong_edge_answer at answer stage, got %+v", rec)
		}
	})

	t.Run("wrong policy revision", func(t *testing.T) {
		testID := "wrongrev00000001"
		res := probe.PathProbeResult{
			TestID:       testID,
			VantageID:    "ir-mci-1",
			ResolverID:   10,
			Protocol:     "tcp",
			TargetID:     "l7-app",
			TargetKind:   probe.PathTargetKindL7,
			GroupID:      7,
			Hostname:     "app.example.com",
			SentAtMS:     now.UnixMilli(),
			FinishedAtMS: now.UnixMilli(),
			DNSOK:        true,
			ResolvedIPs:  []string{"198.51.100.10"},
			SelectedIP:   "198.51.100.10",
			ConnectOK:    true,
			TLSOK:        true,
			AppOK:        true,
		}
		rec := EvaluatePathProbeRecord(cfg, cfg.Vantages[0], res, makeMatchingObs(testID, "app.example.com", "tcp", "198.51.100.10", "rev-old-1", 101), nil, snap, now)
		if rec.Outcome != probe.HealthOutcomeFail || rec.FailingStage != probe.PathStageAnswer || rec.Reason != "policy_revision_mismatch" {
			t.Fatalf("expected policy_revision_mismatch at answer stage, got %+v", rec)
		}
	})

	t.Run("intercepted or unconfirmed DNS query flagged unknown", func(t *testing.T) {
		testID := "intercept0000001"
		res := probe.PathProbeResult{
			TestID:       testID,
			VantageID:    "ir-mci-1",
			ResolverID:   10,
			Protocol:     "udp",
			TargetID:     "l7-app",
			TargetKind:   probe.PathTargetKindL7,
			GroupID:      7,
			Hostname:     "app.example.com",
			SentAtMS:     now.UnixMilli(),
			FinishedAtMS: now.UnixMilli(),
			DNSOK:        true,
			ResolvedIPs:  []string{"198.51.100.10"},
			SelectedIP:   "198.51.100.10",
			ConnectOK:    true,
			TLSOK:        true,
			AppOK:        true,
		}
		emptyObs := node.PathObservationsResponse{
			NodeID:       10,
			DNSRunning:   true,
			ServerTimeMS: now.UnixMilli(),
			Observations: []dnssrv.SyntheticObservation{},
		}
		rec := EvaluatePathProbeRecord(cfg, cfg.Vantages[0], res, emptyObs, nil, snap, now)
		if rec.Outcome != probe.HealthOutcomeUnknown || rec.FailingStage != probe.PathStageCorrelation || rec.CorrelationState != "unconfirmed" {
			t.Fatalf("expected unconfirmed unknown correlation, got %+v", rec)
		}
	})

	t.Run("TLS error shows failing stage tls", func(t *testing.T) {
		testID := "tlserr0000000001"
		res := probe.PathProbeResult{
			TestID:       testID,
			VantageID:    "ir-mci-1",
			ResolverID:   10,
			Protocol:     "tcp",
			TargetID:     "l7-app",
			TargetKind:   probe.PathTargetKindL7,
			GroupID:      7,
			Hostname:     "app.example.com",
			SentAtMS:     now.UnixMilli(),
			FinishedAtMS: now.UnixMilli(),
			DNSOK:        true,
			ResolvedIPs:  []string{"198.51.100.10"},
			SelectedIP:   "198.51.100.10",
			ConnectOK:    true,
			TLSOK:        false,
			FailingStage: probe.PathStageTLS,
			Error:        "tls certificate hostname mismatch",
		}
		rec := EvaluatePathProbeRecord(cfg, cfg.Vantages[0], res, makeMatchingObs(testID, "app.example.com", "tcp", "198.51.100.10", "rev-50", 101), nil, snap, now)
		if rec.Outcome != probe.HealthOutcomeFail || rec.FailingStage != probe.PathStageTLS {
			t.Fatalf("expected tls failing stage, got %+v", rec)
		}
	})

	t.Run("stale logs produce unknown coverage and suppress automation", func(t *testing.T) {
		testID := "stalelogs0000001"
		staleSnap := snap
		staleSnap.LogCoverage = &LogCoverageStatus{
			State:        "complete",
			LastCommitAt: now.Add(-10 * time.Minute).UnixMilli(), // older than 120s LogStaleAfterSeconds
		}
		res := probe.PathProbeResult{
			TestID:       testID,
			VantageID:    "ir-mci-1",
			ResolverID:   10,
			Protocol:     "udp",
			TargetID:     "l7-app",
			TargetKind:   probe.PathTargetKindL7,
			GroupID:      7,
			Hostname:     "app.example.com",
			SentAtMS:     now.UnixMilli(),
			FinishedAtMS: now.UnixMilli(),
			DNSOK:        true,
			ResolvedIPs:  []string{"198.51.100.10"},
			SelectedIP:   "198.51.100.10",
			ConnectOK:    true,
			TLSOK:        true,
			AppOK:        true,
		}
		rec := EvaluatePathProbeRecord(cfg, cfg.Vantages[0], res, makeMatchingObs(testID, "app.example.com", "udp", "198.51.100.10", "rev-50", 101), nil, staleSnap, now)
		if !rec.StaleLogs || rec.Outcome != probe.HealthOutcomeUnknown || rec.FailingStage != probe.PathStageCorrelation {
			t.Fatalf("stale logs must yield unknown outcome without fabricating pass, got %+v", rec)
		}
		rep := BuildPathHealthReport(cfg, staleSnap, []PathProbeRecord{rec}, now)
		if rep.Coverage.State != "unknown" || !rep.Unavailable || !rep.SuppressAutomation || rep.BetaReadiness.Ready {
			t.Fatalf("stale logs must set unknown coverage + suppress automation + block beta, got %+v", rep)
		}
	})

	t.Run("missing vantage produces unknown coverage and blocks beta expansion", func(t *testing.T) {
		// Only vantage 1 (MCI) reports passing UDP+TCP for L7 & direct control; vantage 2 (Irancell) is missing.
		makePass := func(id, proto, tid, kind, host, ip string, gid, eid int64) PathProbeRecord {
			res := probe.PathProbeResult{
				TestID:       id,
				VantageID:    "ir-mci-1",
				ResolverID:   10,
				Protocol:     proto,
				TargetID:     tid,
				TargetKind:   kind,
				GroupID:      gid,
				Hostname:     host,
				SentAtMS:     now.UnixMilli(),
				FinishedAtMS: now.UnixMilli(),
				DNSOK:        true,
				ResolvedIPs:  []string{ip},
				SelectedIP:   ip,
				ConnectOK:    true,
				TLSOK:        true,
				AppOK:        true,
			}
			return EvaluatePathProbeRecord(cfg, cfg.Vantages[0], res, makeMatchingObs(id, host, proto, ip, "rev-50", eid), nil, snap, now)
		}
		recs := []PathProbeRecord{
			makePass("p1", "udp", "l7-app", probe.PathTargetKindL7, "app.example.com", "198.51.100.10", 7, 101),
			makePass("p2", "tcp", "l7-app", probe.PathTargetKindL7, "app.example.com", "198.51.100.10", 7, 101),
			makePass("p3", "udp", "direct-ctrl", probe.PathTargetKindDirectControl, "control.example.com", "93.184.216.34", 0, 0),
			makePass("p4", "tcp", "direct-ctrl", probe.PathTargetKindDirectControl, "control.example.com", "93.184.216.34", 0, 0),
		}
		rep := BuildPathHealthReport(cfg, snap, recs, now)
		if rep.Status != probe.HealthOutcomeUnknown || rep.Coverage.State != "unknown" || !rep.Unavailable || !rep.SuppressAutomation {
			t.Fatalf("missing vantage must produce unknown coverage + suppress automation, got %+v", rep)
		}
		if len(rep.Coverage.MissingVantages) != 1 || rep.Coverage.MissingVantages[0] != "ir-irancell-1" {
			t.Fatalf("MissingVantages = %v, want [ir-irancell-1]", rep.Coverage.MissingVantages)
		}
		if rep.BetaReadiness.Ready || rep.BetaReadiness.DistinctNetworksOK {
			t.Fatalf("missing second Iranian network must block beta expansion, got %+v", rep.BetaReadiness)
		}
		// Must emit an explicit v1 coverage=unknown observation for the missing vantage.
		foundCoverageObs := false
		for _, o := range rep.Observations {
			if o.Stage == probe.PathStageCoverage && o.Outcome == probe.HealthOutcomeUnknown && o.VantageID == "ir-irancell-1" {
				foundCoverageObs = true
			}
		}
		if !foundCoverageObs {
			t.Fatal("expected explicit v1 HealthObservation with stage=coverage outcome=unknown for missing vantage")
		}
	})

	t.Run("beta gate blocks when one intended edge or resolver protocol is missing", func(t *testing.T) {
		twoEdgeSnap := snap
		twoEdgeSnap.IntendedEdges = []int64{101, 102}
		twoEdgeSnap.EligibleEdgesByGroup = map[int64]map[netip.Addr]int64{
			7: {
				netip.MustParseAddr("198.51.100.10"): 101,
				netip.MustParseAddr("198.51.100.11"): 102,
			},
		}
		makePass := func(v probe.PathVantage, id, proto, tid, kind, host, ip string, gid, eid int64) PathProbeRecord {
			res := probe.PathProbeResult{
				TestID:       id,
				VantageID:    v.ID,
				ResolverID:   10,
				Protocol:     proto,
				TargetID:     tid,
				TargetKind:   kind,
				GroupID:      gid,
				Hostname:     host,
				SentAtMS:     now.UnixMilli(),
				FinishedAtMS: now.UnixMilli(),
				DNSOK:        true,
				ResolvedIPs:  []string{ip},
				SelectedIP:   ip,
				ConnectOK:    true,
				TLSOK:        true,
				AppOK:        true,
			}
			return EvaluatePathProbeRecord(cfg, v, res, makeMatchingObs(id, host, proto, ip, "rev-50", eid), nil, twoEdgeSnap, now)
		}
		// Both vantages pass UDP+TCP, direct control passes, but ONLY edge 101 was verified (edge 102 missing).
		recs := []PathProbeRecord{
			makePass(cfg.Vantages[0], "e1", "udp", "l7-app", probe.PathTargetKindL7, "app.example.com", "198.51.100.10", 7, 101),
			makePass(cfg.Vantages[0], "e2", "tcp", "l7-app", probe.PathTargetKindL7, "app.example.com", "198.51.100.10", 7, 101),
			makePass(cfg.Vantages[1], "e3", "udp", "direct-ctrl", probe.PathTargetKindDirectControl, "control.example.com", "93.184.216.34", 0, 0),
			makePass(cfg.Vantages[1], "e4", "tcp", "direct-ctrl", probe.PathTargetKindDirectControl, "control.example.com", "93.184.216.34", 0, 0),
		}
		rep := BuildPathHealthReport(cfg, twoEdgeSnap, recs, now)
		if rep.BetaReadiness.Ready || len(rep.BetaReadiness.MissingEdges) != 1 || rep.BetaReadiness.MissingEdges[0] != 102 {
			t.Fatalf("expected beta gate to block on missing intended edge 102, got %+v", rep.BetaReadiness)
		}

		// Adding passing sample through edge 102 unblocks beta readiness!
		recs = append(recs, makePass(cfg.Vantages[1], "e5", "udp", "l7-app", probe.PathTargetKindL7, "app.example.com", "198.51.100.11", 7, 102))
		repReady := BuildPathHealthReport(cfg, twoEdgeSnap, recs, now)
		if !repReady.BetaReadiness.Ready {
			t.Fatalf("expected beta readiness once all resolvers (UDP+TCP), edges, direct control, and 2 networks pass, got %+v", repReady.BetaReadiness)
		}
	})

	t.Run("arbitrary report text rejected by ValidateApprovedPathTarget", func(t *testing.T) {
		if _, err := ValidateApprovedPathTarget(cfg, "app.example.com"); err != nil {
			t.Fatalf("approved target rejected: %v", err)
		}
		if _, err := ValidateApprovedPathTarget(cfg, "report: check evil.example.org right now"); err == nil {
			t.Fatal("arbitrary report text must be rejected")
		}
		if _, err := ValidateApprovedPathTarget(cfg, "unlisted.example.org"); err == nil {
			t.Fatal("unlisted domain must be rejected")
		}
	})

	t.Run("vantage RPC error in scheduler produces unknown coverage", func(t *testing.T) {
		sched := NewPathScheduler(PathSchedulerOptions{
			LoadConfig:   func(context.Context) (probe.PathConfig, error) { return cfg, nil },
			LoadSnapshot: func(context.Context, probe.PathConfig) (PathPolicySnapshot, error) { return snap, nil },
			Now:          func() time.Time { return now },
			RunProbe: func(_ context.Context, v probe.PathVantage, req probe.PathProbeRequest) (probe.PathProbeResult, error) {
				if v.ID == "ir-irancell-1" {
					return probe.PathProbeResult{}, errors.New("vantage node mTLS offline")
				}
				return probe.PathProbeResult{
					TestID:       req.TestID,
					VantageID:    v.ID,
					ResolverID:   req.ResolverID,
					Protocol:     req.Protocol,
					TargetID:     req.Target.ID,
					TargetKind:   req.Target.Kind,
					GroupID:      req.Target.GroupID,
					Hostname:     req.Target.Hostname,
					SentAtMS:     now.UnixMilli(),
					FinishedAtMS: now.UnixMilli(),
					DNSOK:        true,
					ResolvedIPs:  []string{"198.51.100.10"},
					SelectedIP:   "198.51.100.10",
					ConnectOK:    true,
					TLSOK:        true,
					AppOK:        true,
				}, nil
			},
			FetchObservations: func(_ context.Context, _ probe.PathResolver, _ time.Time) (node.PathObservationsResponse, error) {
				return node.PathObservationsResponse{NodeID: 10, DNSRunning: true, ServerTimeMS: now.UnixMilli()}, nil
			},
		})
		rep, err := sched.RunCycle(context.Background())
		if err != nil {
			t.Fatalf("RunCycle failed: %v", err)
		}
		if rep.Coverage.State != "unknown" || !rep.Unavailable || !rep.SuppressAutomation || rep.BetaReadiness.Ready {
			t.Fatalf("unreachable vantage must produce unknown coverage & suppress automation: %+v", rep)
		}
	})
}
