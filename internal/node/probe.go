package node

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"golang.org/x/net/http2"
)

const edgeProbeProtocol = "dns-ui-edge-health/1"

var probeSlots = make(chan struct{}, 4)

type ServiceProbeRequest struct {
	URL string `json:"url"`
}

type EdgeProbeRequest struct {
	PeerID int64 `json:"peer_id"`
}

type EdgeProbeResult struct {
	Sent        int   `json:"sent"`
	Received    int   `json:"received"`
	TCPMS       int64 `json:"tcp_ms"`
	TLSMS       int64 `json:"tls_ms"`
	Unsupported bool  `json:"unsupported,omitempty"`
}

// A probe-only TLS handshake returns one fixed byte, without exposing an HTTP route
// or relaxing the panel authentication used by the rest of the node API.
func edgeProbeTLS(base *tls.Config) func(*tls.ClientHelloInfo) (*tls.Config, error) {
	health := base.Clone()
	health.ClientAuth = tls.NoClientCert
	health.VerifyPeerCertificate = nil
	health.NextProtos = []string{edgeProbeProtocol}
	return func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == edgeProbeProtocol {
			return health, nil
		}
		return nil, nil
	}
}

func configureEdgeProbe(srv *http.Server) error {
	if err := http2.ConfigureServer(srv, nil); err != nil {
		return err
	}
	srv.TLSConfig.GetConfigForClient = edgeProbeTLS(srv.TLSConfig)
	srv.TLSNextProto[edgeProbeProtocol] = serveEdgeProbe
	return nil
}

func serveEdgeProbe(_ *http.Server, conn *tls.Conn, _ http.Handler) {
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = conn.Write([]byte{1})
}

func acquireProbe(w http.ResponseWriter) bool {
	select {
	case probeSlots <- struct{}{}:
		return true
	default:
		http.Error(w, "node probe capacity reached", http.StatusTooManyRequests)
		return false
	}
}

func (s *Server) serviceProbe(w http.ResponseWriter, r *http.Request) {
	var in ServiceProbeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		http.Error(w, "invalid service probe", http.StatusBadRequest)
		return
	}
	if _, err := probe.HTTPSURL(in.URL); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !acquireProbe(w) {
		return
	}
	defer func() { <-probeSlots }()
	writeJSON(w, probe.Service(r.Context(), in.URL))
}

func (s *Server) edgeProbe(w http.ResponseWriter, r *http.Request) {
	var in EdgeProbeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil || in.PeerID <= 0 {
		http.Error(w, "invalid edge probe", http.StatusBadRequest)
		return
	}
	for _, peer := range s.eng.Config().ProbePeers {
		if peer.ID == in.PeerID && s.caPool != nil {
			if !acquireProbe(w) {
				return
			}
			defer func() { <-probeSlots }()
			writeJSON(w, s.probePeer(r.Context(), peer))
			return
		}
	}
	http.Error(w, "peer is not enrolled for this probe", http.StatusNotFound)
}

func (s *Server) probePeer(ctx context.Context, peer engine.ProbePeer) EdgeProbeResult {
	const samples = 3
	result := EdgeProbeResult{Sent: samples}
	addr, err := netip.ParseAddrPort(peer.Address)
	if err != nil || !probe.PublicIP(addr.Addr()) || addr.Port() == 0 || peer.Serial == "" {
		return result
	}
	cfg := &tls.Config{
		ServerName: pki.NodeName(peer.ID), RootCAs: s.caPool, MinVersion: tls.VersionTLS13,
		NextProtos: []string{edgeProbeProtocol}, VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || state.PeerCertificates[0].SerialNumber.Text(16) != peer.Serial {
				return errors.New("unexpected enrolled peer certificate")
			}
			return nil
		},
	}
	for i := 0; i < samples; i++ {
		tcpMS, tlsMS, unsupported, err := peerSample(ctx, addr.String(), cfg)
		if unsupported {
			result.Unsupported = true
			return result
		}
		if err == nil {
			result.Received++
			result.TCPMS += tcpMS
			result.TLSMS += tlsMS
		}
	}
	if result.Received > 0 {
		result.TCPMS /= int64(result.Received)
		result.TLSMS /= int64(result.Received)
	}
	return result
}

func peerSample(ctx context.Context, addr string, cfg *tls.Config) (tcpMS, tlsMS int64, unsupported bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, 0, false, err
	}
	defer conn.Close()
	tcpMS = time.Since(start).Milliseconds()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	secured := tls.Client(conn, cfg)
	start = time.Now()
	if err := secured.HandshakeContext(ctx); err != nil {
		// A TLS peer can reject the probe protocol before it selects a certificate.
		// Go's stream TLS wraps remote alerts in a net.OpError.
		var alert tls.AlertError
		var remote *net.OpError
		unsupported := errors.As(err, &alert) && alert == 120 ||
			errors.As(err, &remote) && remote.Op == "remote error" && strings.Contains(remote.Err.Error(), "no application protocol")
		return tcpMS, 0, unsupported, err
	}
	if secured.ConnectionState().NegotiatedProtocol != edgeProbeProtocol {
		return tcpMS, 0, true, errors.New("peer probe protocol unavailable")
	}
	var reply [1]byte
	if _, err := io.ReadFull(secured, reply[:]); err != nil || reply[0] != 1 {
		return tcpMS, 0, false, errors.New("peer probe reply unavailable")
	}
	return tcpMS, time.Since(start).Milliseconds(), false, nil
}

func (c *Client) ServiceProbe(ctx context.Context, raw string) (probe.ServiceResult, error) {
	var out probe.ServiceResult
	err := c.do(ctx, http.MethodPost, "/v1/probe", ServiceProbeRequest{URL: raw}, &out)
	return out, err
}

func (c *Client) EdgeProbe(ctx context.Context, peerID int64) (EdgeProbeResult, error) {
	var out EdgeProbeResult
	err := c.do(ctx, http.MethodPost, "/v1/probe/edge", EdgeProbeRequest{PeerID: peerID}, &out)
	return out, err
}
