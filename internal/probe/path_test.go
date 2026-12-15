package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestHealthObservationV1JSONContract(t *testing.T) {
	obsAt := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	expAt := obsAt.Add(15 * time.Minute)

	obs := NewHealthObservation(obsAt, expAt, HealthObservation{
		VantageID:      "ir-mci-1",
		ResolverID:     10,
		GroupID:        0, // zero must still serialize explicitly
		EdgeID:         0,
		Hostname:       "control.example.com",
		Protocol:       "udp",
		Stage:          PathStageComplete,
		Outcome:        HealthOutcomePass,
		LatencyMS:      14.25,
		Synthetic:      true,
		PolicyRevision: "rev-42",
	})

	raw, err := MarshalHealthObservationsJSON([]HealthObservation{obs})
	if err != nil {
		t.Fatalf("MarshalHealthObservationsJSON: %v", err)
	}

	// Verify all 14 contract fields exist in serialized JSON (no omitempty omission).
	var maps []map[string]any
	if err := json.Unmarshal(raw, &maps); err != nil {
		t.Fatalf("json unmarshal raw: %v", err)
	}
	if len(maps) != 1 {
		t.Fatalf("len = %d, want 1", len(maps))
	}
	requiredKeys := []string{
		"schema_version", "observed_at", "expires_at", "vantage_id",
		"resolver_id", "group_id", "edge_id", "hostname", "protocol",
		"stage", "outcome", "latency_ms", "synthetic", "policy_revision",
	}
	for _, k := range requiredKeys {
		if _, ok := maps[0][k]; !ok {
			t.Fatalf("missing required v1 health contract field %q in %s", k, string(raw))
		}
	}
	if maps[0]["schema_version"] != float64(1) {
		t.Fatalf("schema_version = %v, want 1", maps[0]["schema_version"])
	}

	decoded, err := UnmarshalHealthObservationsJSON(raw)
	if err != nil {
		t.Fatalf("UnmarshalHealthObservationsJSON: %v", err)
	}
	if len(decoded) != 1 || decoded[0] != obs {
		t.Fatalf("roundtrip mismatch: got %+v want %+v", decoded, obs)
	}
	if decoded[0].IsExpired(obsAt.Add(5 * time.Minute)) {
		t.Fatal("observation should not be expired before expires_at")
	}
	if !decoded[0].IsExpired(expAt) {
		t.Fatal("observation should be expired at expires_at")
	}

	// Negative contract validations.
	badCases := []struct {
		name string
		edit func(*HealthObservation)
	}{
		{"wrong schema version", func(o *HealthObservation) { o.SchemaVersion = 2 }},
		{"non-UTC timestamp", func(o *HealthObservation) { o.ObservedAt = "2026-12-15T12:00:00+03:30" }},
		{"expires before observed", func(o *HealthObservation) { o.ExpiresAt = o.ObservedAt }},
		{"invalid outcome", func(o *HealthObservation) { o.Outcome = "degraded" }},
		{"invalid stage", func(o *HealthObservation) { o.Stage = "arbitrary" }},
		{"negative latency", func(o *HealthObservation) { o.LatencyMS = -1 }},
		{"missing vantage", func(o *HealthObservation) { o.VantageID = "" }},
		{"negative edge_id", func(o *HealthObservation) { o.EdgeID = -3 }},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			cp := obs
			tc.edit(&cp)
			if err := cp.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestPathConfigValidateAndRejectArbitraryReportText(t *testing.T) {
	// Zero value and DefaultPathConfig must be valid (opt-in disabled default).
	if err := (PathConfig{}).Validate(); err != nil {
		t.Fatalf("zero PathConfig should be valid: %v", err)
	}
	if err := DefaultPathConfig().Validate(); err != nil {
		t.Fatalf("DefaultPathConfig should be valid: %v", err)
	}

	validEnabled := func() PathConfig {
		cfg := DefaultPathConfig()
		cfg.Enabled = true
		cfg.Vantages = []PathVantage{
			{ID: "ir-mci-1", NodeID: 1, Network: "MCI", SourceIP: "2.176.10.10", Enabled: true},
			{ID: "ir-irancell-1", NodeID: 2, Network: "Irancell", SourceIP: "5.112.20.20", Enabled: true},
		}
		cfg.Resolvers = []PathResolver{
			{ID: 10, Name: "res-1", Address: "185.51.200.2:53", Protocols: []string{"udp", "tcp"}, Enabled: true},
		}
		cfg.Targets = []PathTarget{
			{ID: "l7-app", Kind: PathTargetKindL7, GroupID: 1, Hostname: "app.example.com", Port: 443, Path: "/health", Enabled: true},
			{ID: "direct-ctrl", Kind: PathTargetKindDirectControl, GroupID: 0, Hostname: "control.example.com", Port: 443, Path: "/", Enabled: true},
		}
		return cfg
	}

	if err := validEnabled().Validate(); err != nil {
		t.Fatalf("valid enabled PathConfig failed validation: %v", err)
	}

	// Single independent network must be rejected even with 2 vantages.
	sameNet := validEnabled()
	sameNet.Vantages[1].Network = "mci"
	if err := sameNet.Validate(); err == nil {
		t.Fatal("expected rejection when enabled vantages do not span two independent networks")
	}

	// Missing direct control must be rejected.
	noControl := validEnabled()
	noControl.Targets = noControl.Targets[:1]
	if err := noControl.Validate(); err == nil {
		t.Fatal("expected rejection when direct_control target is missing")
	}

	// Missing L7 target must be rejected.
	noL7 := validEnabled()
	noL7.Targets = noL7.Targets[1:]
	if err := noL7.Validate(); err == nil {
		t.Fatal("expected rejection when l7 target is missing")
	}

	// Resolver missing TCP or UDP must be rejected.
	udpOnly := validEnabled()
	udpOnly.Resolvers[0].Protocols = []string{"udp"}
	if err := udpOnly.Validate(); err == nil {
		t.Fatal("expected rejection when enabled resolver omits tcp")
	}

	// Arbitrary report text / non-public destinations must NEVER be accepted.
	arbitraryInputs := []string{
		"user says example.com is broken please check http://169.254.169.254/latest",
		"https://app.example.com/path?foo=bar",
		"*.example.com",
		"127.0.0.1",
		"metadata.internal",
		"printer.local",
		"evil.localhost",
		"",
	}
	for _, raw := range arbitraryInputs {
		cfg := validEnabled()
		cfg.Targets[0].Hostname = raw
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected arbitrary/unsafe target hostname %q to be rejected", raw)
		}
	}

	// Private resolver IP must be rejected in production Validate().
	privRes := validEnabled()
	privRes.Resolvers[0].Address = "127.0.0.1:5353"
	if err := privRes.Validate(); err == nil {
		t.Fatal("expected loopback resolver to be rejected by production Validate()")
	}
	if err := privRes.ValidateWithOptions(PathValidationOptions{AllowLoopback: true}); err != nil {
		t.Fatalf("expected loopback resolver to pass AllowLoopback option: %v", err)
	}
}

func TestSyntheticEDNSRoundtripAndAuth(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("app.example.com.", dns.TypeA)
	AttachSyntheticEDNS(msg, "abc123def4560001", "shared-secret")

	id, ok := ExtractSyntheticEDNS(msg, "shared-secret")
	if !ok || id != "abc123def4560001" {
		t.Fatalf("ExtractSyntheticEDNS = (%q, %v), want (abc123def4560001, true)", id, ok)
	}
	if _, ok := ExtractSyntheticEDNS(msg, "wrong-secret"); ok {
		t.Fatal("forged/wrong secret must not validate")
	}

	stripped := StripSyntheticEDNS(msg)
	if _, ok := ExtractSyntheticEDNS(stripped, "shared-secret"); ok {
		t.Fatal("StripSyntheticEDNS must remove synthetic EDNS0 option before upstream forwarding")
	}
}

func generateTestCertForHost(t *testing.T, host string, notAfter time.Time) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter,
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

func startLocalTestDNS(t *testing.T, answerIP string, onQuery func(proto, testID string)) (udpAddr, tcpAddr string) {
	t.Helper()
	handler := func(proto string) dns.HandlerFunc {
		return func(w dns.ResponseWriter, r *dns.Msg) {
			if id, ok := ExtractSyntheticEDNS(r, "test-secret"); ok && onQuery != nil {
				onQuery(proto, id)
			}
			m := new(dns.Msg)
			m.SetReply(r)
			if answerIP != "" && len(r.Question) == 1 {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
					A:   net.ParseIP(answerIP).To4(),
				})
			}
			_ = w.WriteMsg(m)
		}
	}

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpReady := make(chan struct{})
	udpSrv := &dns.Server{PacketConn: pc, Handler: handler("udp"), NotifyStartedFunc: func() { close(udpReady) }}
	go func() { _ = udpSrv.ActivateAndServe() }()
	<-udpReady
	t.Cleanup(func() { _ = udpSrv.Shutdown() })

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpReady := make(chan struct{})
	tcpSrv := &dns.Server{Listener: ln, Handler: handler("tcp"), NotifyStartedFunc: func() { close(tcpReady) }}
	go func() { _ = tcpSrv.ActivateAndServe() }()
	<-tcpReady
	t.Cleanup(func() { _ = tcpSrv.Shutdown() })

	return pc.LocalAddr().String(), ln.Addr().String()
}

func TestRunPathProbeIsolatedEndToEndAndFailureStages(t *testing.T) {
	const host = "app.example.com"
	cert, pool := generateTestCertForHost(t, host, time.Now().Add(24*time.Hour))

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host {
			http.Error(w, "wrong host", http.StatusMisdirectedRequest)
			return
		}
		w.Header().Set("X-PacketWay-Edge", "edge-de-1")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("packetway-ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portStr)

	var seenUDP, seenTCP atomic.Int32
	udpAddr, tcpAddr := startLocalTestDNS(t, "127.0.0.1", func(proto, testID string) {
		if testID == "" {
			return
		}
		if proto == "udp" {
			seenUDP.Add(1)
		} else if proto == "tcp" {
			seenTCP.Add(1)
		}
	})

	baseTarget := PathTarget{
		ID:               "l7-app",
		Kind:             PathTargetKindL7,
		GroupID:          7,
		Hostname:         host,
		Port:             port,
		Path:             "/health",
		ExpectedStatus:   []int{http.StatusOK},
		ExpectedBody:     "packetway-ok",
		ExitMarkerHeader: "X-PacketWay-Edge",
		ExitMarkerValue:  "edge-de-1",
		Enabled:          true,
	}

	// 1. Pass over explicit UDP and TCP with SNI, cert verification, body & exit marker.
	for _, tc := range []struct {
		proto string
		addr  string
	}{
		{"udp", udpAddr},
		{"tcp", tcpAddr},
	} {
		res := RunPathProbe(context.Background(), PathProbeRequest{
			TestID:          NewPathTestID(),
			VantageID:       "ir-mci-1",
			ResolverID:      10,
			ResolverAddr:    tc.addr,
			Protocol:        tc.proto,
			Target:          baseTarget,
			SyntheticSecret: "test-secret",
			TimeoutMS:       3000,
			MaxRetries:      1,
		}, PathProbeDeps{AllowLoopback: true, RootCAs: pool})

		if !res.DNSOK || !res.ConnectOK || !res.TLSOK || !res.AppOK || res.FailingStage != "" {
			t.Fatalf("%s path probe failed unexpectedly: %+v", tc.proto, res)
		}
		if res.HTTPStatus != http.StatusOK || res.ExitMarker != "edge-de-1" {
			t.Fatalf("%s unexpected app result: status=%d marker=%q", tc.proto, res.HTTPStatus, res.ExitMarker)
		}
		if res.DNSLatencyMS < 0 || res.ConnectLatencyMS < 0 || res.TLSLatencyMS < 0 || res.AppLatencyMS < 0 {
			t.Fatalf("%s negative stage timings: %+v", tc.proto, res)
		}
	}
	if seenUDP.Load() != 1 || seenTCP.Load() != 1 {
		t.Fatalf("expected resolver to observe both udp and tcp synthetic EDNS0 tags, got udp=%d tcp=%d", seenUDP.Load(), seenTCP.Load())
	}

	// 2. Broken data path (TCP connect fails while DNS succeeds).
	deadLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := deadLn.Addr().(*net.TCPAddr).Port
	_ = deadLn.Close()

	brokenTarget := baseTarget
	brokenTarget.Port = deadPort
	connFail := RunPathProbe(context.Background(), PathProbeRequest{
		TestID:          NewPathTestID(),
		VantageID:       "ir-mci-1",
		ResolverID:      10,
		ResolverAddr:    udpAddr,
		Protocol:        "udp",
		Target:          brokenTarget,
		SyntheticSecret: "test-secret",
		TimeoutMS:       2000,
	}, PathProbeDeps{AllowLoopback: true, RootCAs: pool})
	if !connFail.DNSOK || connFail.ConnectOK || connFail.FailingStage != PathStageConnect {
		t.Fatalf("expected connect stage failure, got %+v", connFail)
	}

	// 3. TLS certificate verification failure (untrusted CA).
	tlsFail := RunPathProbe(context.Background(), PathProbeRequest{
		TestID:          NewPathTestID(),
		VantageID:       "ir-mci-1",
		ResolverID:      10,
		ResolverAddr:    udpAddr,
		Protocol:        "udp",
		Target:          baseTarget,
		SyntheticSecret: "test-secret",
		TimeoutMS:       2000,
	}, PathProbeDeps{AllowLoopback: true, RootCAs: x509.NewCertPool()})
	if !tlsFail.DNSOK || !tlsFail.ConnectOK || tlsFail.TLSOK || tlsFail.FailingStage != PathStageTLS {
		t.Fatalf("expected tls stage failure, got %+v", tlsFail)
	}

	// 4. Exit marker mismatch -> app stage failure.
	badMarkerTarget := baseTarget
	badMarkerTarget.ExitMarkerValue = "edge-nl-9"
	appFail := RunPathProbe(context.Background(), PathProbeRequest{
		TestID:          NewPathTestID(),
		VantageID:       "ir-mci-1",
		ResolverID:      10,
		ResolverAddr:    udpAddr,
		Protocol:        "udp",
		Target:          badMarkerTarget,
		SyntheticSecret: "test-secret",
		TimeoutMS:       2000,
	}, PathProbeDeps{AllowLoopback: true, RootCAs: pool})
	if !appFail.TLSOK || appFail.AppOK || appFail.FailingStage != PathStageApp {
		t.Fatalf("expected app stage failure on exit marker mismatch, got %+v", appFail)
	}

	// 5. Poisoned Iran DNS answer (10.10.34.35) -> answer stage failure without dialing.
	poisonUDP, _ := startLocalTestDNS(t, "10.10.34.35", nil)
	poisonRes := RunPathProbe(context.Background(), PathProbeRequest{
		TestID:       NewPathTestID(),
		VantageID:    "ir-mci-1",
		ResolverID:   10,
		ResolverAddr: poisonUDP,
		Protocol:     "udp",
		Target:       baseTarget,
		TimeoutMS:    2000,
	}, PathProbeDeps{AllowLoopback: true, RootCAs: pool})
	if !poisonRes.DNSPoisoned || poisonRes.ConnectOK || poisonRes.FailingStage != PathStageAnswer {
		t.Fatalf("expected poisoned answer failure without TCP dial, got %+v", poisonRes)
	}

	// 6. Bounded retry behavior: fails first attempt, succeeds on retry within MaxRetries=1.
	var attempts atomic.Int32
	retryRes := RunPathProbe(context.Background(), PathProbeRequest{
		TestID:       NewPathTestID(),
		VantageID:    "ir-mci-1",
		ResolverID:   10,
		ResolverAddr: udpAddr,
		Protocol:     "udp",
		Target:       baseTarget,
		TimeoutMS:    2000,
		MaxRetries:   1,
	}, PathProbeDeps{
		AllowLoopback: true,
		RootCAs:       pool,
		ExchangeDNS: func(ctx context.Context, proto, addr string, msg *dns.Msg) (*dns.Msg, error) {
			if attempts.Add(1) == 1 {
				return nil, errors.New("transient udp drop")
			}
			c := &dns.Client{Net: proto, Timeout: 2 * time.Second}
			reply, _, err := c.ExchangeContext(ctx, msg, addr)
			return reply, err
		},
	})
	if !retryRes.AppOK || retryRes.Attempts != 2 {
		t.Fatalf("expected bounded retry recovery in 2 attempts, got %+v", retryRes)
	}
}
