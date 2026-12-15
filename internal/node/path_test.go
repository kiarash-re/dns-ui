package node

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/probe"
)

func generateNodeTestCert(t *testing.T, host string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host},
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

func TestNodePathProbeRPCAllowlistAndObservations(t *testing.T) {
	const host = "app.example.com"
	cert, pool := generateNodeTestCert(t, host)

	// Simulated operator-approved L7 HTTPS edge.
	edgeHTTP := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-PacketWay-Edge", "edge-1")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("edge-ready"))
	}))
	edgeHTTP.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	edgeHTTP.StartTLS()
	defer edgeHTTP.Close()
	_, edgePortStr, _ := net.SplitHostPort(strings.TrimPrefix(edgeHTTP.URL, "https://"))
	edgePort, _ := strconv.Atoi(edgePortStr)

	// Simulated dnssrv resolver recording synthetic observations.
	dnsSrv := dnssrv.New(slog.Default(), nil, nil, nil, nil)
	defer dnsSrv.CloseSyntheticProbe()

	pol := dnssrv.NewPolicy()
	pol.Targets[20] = &dnssrv.Target{NodeID: 20, Name: "edge-1", Addr4: netip.MustParseAddr("127.0.0.1"), Up: true}
	pol.Groups[3] = &dnssrv.GroupRule{ID: 3, Name: "app", Layer: logs.L7, NodeID: 20, NodeIDs: []int64{20}}
	pol.Matcher = match.Build([]match.Group{{ID: 3, Domains: []string{host}}}, nil)
	dnsSrv.SetPolicy(pol)
	if err := dnsSrv.SetSyntheticConfig(dnssrv.SyntheticConfig{
		Enabled:        true,
		AllowedSources: []string{"127.0.0.1"},
		Secret:         "node-rpc-secret",
		PolicyRevision: "rev-7",
	}); err != nil {
		t.Fatal(err)
	}

	// Wire UDP DNS listener delegating authorized synthetic queries to AnswerSyntheticProbe.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsReady := make(chan struct{})
	udpDNS := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			client := netip.MustParseAddr("127.0.0.1")
			if m, ok := dnsSrv.AnswerSyntheticProbe(context.Background(), r, client, "udp"); ok && m != nil {
				_ = w.WriteMsg(m)
				return
			}
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeRefused)
			_ = w.WriteMsg(m)
		}),
		NotifyStartedFunc: func() { close(dnsReady) },
	}
	go func() { _ = udpDNS.ActivateAndServe() }()
	<-dnsReady
	defer udpDNS.Shutdown()

	resolverAddr := pc.LocalAddr().String()

	// Create node Server with RegisterPathRoutes helper.
	srv := &Server{
		state: State{ID: 10, Name: "ir-vantage-1"},
		dns:   dnsSrv,
	}
	defer srv.ClosePathProbeState()

	srv.SetPathProbeDeps(probe.PathProbeDeps{
		AllowLoopback: true,
		RootCAs:       pool,
	})
	srv.SetPathProbeAllowlist(probe.PathConfig{
		Enabled: true,
		Resolvers: []probe.PathResolver{
			{ID: 10, Address: resolverAddr, Protocols: []string{"udp", "tcp"}, Enabled: true},
		},
		Targets: []probe.PathTarget{
			{
				ID:               "l7-app",
				Kind:             probe.PathTargetKindL7,
				GroupID:          3,
				Hostname:         host,
				Port:             edgePort,
				Path:             "/",
				ExpectedStatus:   []int{http.StatusOK},
				ExpectedBody:     "edge-ready",
				ExitMarkerHeader: "X-PacketWay-Edge",
				ExitMarkerValue:  "edge-1",
				Enabled:          true,
			},
		},
	})

	mux := http.NewServeMux()
	srv.RegisterPathRoutes(mux)
	apiSrv := httptest.NewTLSServer(mux)
	defer apiSrv.Close()

	client := &Client{
		ID:   10,
		Addr: strings.TrimPrefix(apiSrv.URL, "https://"),
		hc:   apiSrv.Client(),
	}

	// 1. Operator-approved probe succeeds via node.Client.PathProbe.
	testID := probe.NewPathTestID()
	res, err := client.PathProbe(context.Background(), probe.PathProbeRequest{
		TestID:          testID,
		VantageID:       "ir-mci-1",
		ResolverID:      10,
		ResolverAddr:    resolverAddr,
		Protocol:        "udp",
		SyntheticSecret: "node-rpc-secret",
		TimeoutMS:       3000,
		Target: probe.PathTarget{
			ID:               "l7-app",
			Kind:             probe.PathTargetKindL7,
			GroupID:          3,
			Hostname:         host,
			Port:             edgePort,
			Path:             "/",
			ExpectedStatus:   []int{http.StatusOK},
			ExpectedBody:     "edge-ready",
			ExitMarkerHeader: "X-PacketWay-Edge",
			ExitMarkerValue:  "edge-1",
			Enabled:          true,
		},
	})
	if err != nil {
		t.Fatalf("Client.PathProbe failed: %v", err)
	}
	if !res.DNSOK || !res.ConnectOK || !res.TLSOK || !res.AppOK || res.ExitMarker != "edge-1" {
		t.Fatalf("unexpected path probe result: %+v", res)
	}

	// 2. Fetch correlated synthetic observations via node.Client.PathObservations.
	obsResp, err := client.PathObservations(context.Background(), 0, testID)
	if err != nil {
		t.Fatalf("Client.PathObservations failed: %v", err)
	}
	if obsResp.NodeID != 10 || obsResp.PolicyRevision != "rev-7" || len(obsResp.Observations) != 1 {
		t.Fatalf("unexpected observations response: %+v", obsResp)
	}
	if obsResp.Observations[0].TestID != testID || obsResp.Observations[0].EdgeID != 20 {
		t.Fatalf("unexpected observation entry: %+v", obsResp.Observations[0])
	}

	// 3. Unapproved domain (arbitrary report text) must be rejected with 403/400.
	unapprovedBody, _ := json.Marshal(probe.PathProbeRequest{
		TestID:       probe.NewPathTestID(),
		VantageID:    "ir-mci-1",
		ResolverID:   10,
		ResolverAddr: resolverAddr,
		Protocol:     "udp",
		Target: probe.PathTarget{
			ID:       "unapproved",
			Kind:     probe.PathTargetKindL7,
			GroupID:  3,
			Hostname: "unapproved.example.org",
			Port:     edgePort,
			Path:     "/",
			Enabled:  true,
		},
	})
	resp, err := apiSrv.Client().Post(apiSrv.URL+"/v1/probe/path", "application/json", bytes.NewReader(unapprovedBody))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unapproved target status = %d, want 403", resp.StatusCode)
	}

	// 4. Arbitrary report text with spaces/URL must be rejected with 400.
	reportTextBody, _ := json.Marshal(probe.PathProbeRequest{
		TestID:       probe.NewPathTestID(),
		VantageID:    "ir-mci-1",
		ResolverID:   10,
		ResolverAddr: resolverAddr,
		Protocol:     "udp",
		Target: probe.PathTarget{
			ID:       "report",
			Kind:     probe.PathTargetKindL7,
			GroupID:  3,
			Hostname: "user report: please check http://169.254.169.254/",
			Port:     edgePort,
			Path:     "/",
			Enabled:  true,
		},
	})
	resp2, err := apiSrv.Client().Post(apiSrv.URL+"/v1/probe/path", "application/json", bytes.NewReader(reportTextBody))
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("arbitrary report text status = %d, want 400", resp2.StatusCode)
	}

	// 5. Bounded probe concurrency returns 429 when all slots are busy.
	for i := 0; i < cap(probeSlots); i++ {
		probeSlots <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(probeSlots); i++ {
			<-probeSlots
		}
	}()
	approvedBody, _ := json.Marshal(probe.PathProbeRequest{
		TestID:       probe.NewPathTestID(),
		VantageID:    "ir-mci-1",
		ResolverID:   10,
		ResolverAddr: resolverAddr,
		Protocol:     "udp",
		Target:       srv.pathState().allowlist.Targets[0],
	})
	resp3, err := apiSrv.Client().Post(apiSrv.URL+"/v1/probe/path", "application/json", bytes.NewReader(approvedBody))
	if err != nil {
		t.Fatal(err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("saturated probe slots status = %d, want 429", resp3.StatusCode)
	}
}
