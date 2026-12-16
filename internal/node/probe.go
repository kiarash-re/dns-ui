package node

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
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
	// Individual TCP + TLS + first reply timings. A failed attempt is -1.
	// Older nodes only return averages, which cannot establish link jitter.
	SamplesMS       []int64 `json:"samples_ms,omitempty"`
	Sent            int     `json:"sent"`
	Received        int     `json:"received"`
	TCPMS           int64   `json:"tcp_ms"`
	TLSMS           int64   `json:"tls_ms"`
	ReplyMS         int64   `json:"reply_ms,omitempty"`
	Unsupported     bool    `json:"unsupported,omitempty"`
	EnrollmentError string  `json:"enrollment_error,omitempty"`
}

var errPeerCertificate = errors.New("unexpected enrolled peer certificate")

type peerSampleResult struct {
	tcpMS         int64
	tlsMS         int64
	replyMS       int64
	attempted     bool
	unsupported   bool
	enrollmentErr string
	err           error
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
	var result EdgeProbeResult
	addr, err := netip.ParseAddrPort(peer.Address)
	if err != nil || !probe.PublicIP(addr.Addr()) || addr.Port() == 0 || peer.Serial == "" {
		result.EnrollmentError = "invalid enrolled peer"
		return result
	}
	if s.caPool == nil {
		result.EnrollmentError = "missing peer CA pool"
		return result
	}
	cfg := &tls.Config{
		ServerName: pki.NodeName(peer.ID), RootCAs: s.caPool, MinVersion: tls.VersionTLS13,
		NextProtos: []string{edgeProbeProtocol}, VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || state.PeerCertificates[0].SerialNumber.Text(16) != peer.Serial {
				return errPeerCertificate
			}
			return nil
		},
	}
	return runEdgeProbe(ctx, addr.String(), cfg, peerSample)
}

func runEdgeProbe(ctx context.Context, addr string, cfg *tls.Config, sampleFn func(context.Context, string, *tls.Config) peerSampleResult) EdgeProbeResult {
	const samples = 3
	var result EdgeProbeResult
	for i := 0; i < samples; i++ {
		if ctx.Err() != nil {
			break
		}
		sample := sampleFn(ctx, addr, cfg)
		if sample.unsupported {
			result.Unsupported = true
			return result
		}
		if sample.attempted {
			result.Sent++
			ms := int64(-1)
			if sample.err == nil {
				ms = sample.tcpMS + sample.tlsMS + sample.replyMS
			}
			result.SamplesMS = append(result.SamplesMS, ms)
		}
		if sample.enrollmentErr != "" {
			result.EnrollmentError = sample.enrollmentErr
			return result
		}
		if sample.err == nil {
			result.Received++
			result.TCPMS += sample.tcpMS
			result.TLSMS += sample.tlsMS
			result.ReplyMS += sample.replyMS
		}
	}
	if result.Received > 0 {
		result.TCPMS /= int64(result.Received)
		result.TLSMS /= int64(result.Received)
		result.ReplyMS /= int64(result.Received)
	}
	return result
}

func classifyEnrollmentError(err error) string {
	if errors.Is(err, errPeerCertificate) {
		return "certificate serial mismatch"
	}
	var unknownAuth x509.UnknownAuthorityError
	if errors.As(err, &unknownAuth) {
		return "untrusted peer certificate"
	}
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &certInvalid) {
		return "invalid peer certificate"
	}
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return "peer certificate hostname mismatch"
	}
	return ""
}

func peerSample(ctx context.Context, addr string, cfg *tls.Config) peerSampleResult {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return peerSampleResult{attempted: true, err: err}
	}
	defer conn.Close()
	tcpMS := time.Since(start).Milliseconds()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	secured := tls.Client(conn, cfg)
	tlsStart := time.Now()
	if err := secured.HandshakeContext(ctx); err != nil {
		// A TLS peer can reject the probe protocol before it selects a certificate.
		// Go's stream TLS wraps remote alerts in a net.OpError.
		var alert tls.AlertError
		var remote *net.OpError
		unsupported := errors.As(err, &alert) && alert == 120 ||
			errors.As(err, &remote) && remote.Op == "remote error" && strings.Contains(remote.Err.Error(), "no application protocol")
		if unsupported {
			return peerSampleResult{tcpMS: tcpMS, unsupported: true, err: err}
		}
		if enrollmentErr := classifyEnrollmentError(err); enrollmentErr != "" {
			return peerSampleResult{tcpMS: tcpMS, attempted: true, enrollmentErr: enrollmentErr, err: err}
		}
		return peerSampleResult{tcpMS: tcpMS, attempted: true, err: err}
	}
	tlsMS := time.Since(tlsStart).Milliseconds()
	if secured.ConnectionState().NegotiatedProtocol != edgeProbeProtocol {
		return peerSampleResult{tcpMS: tcpMS, tlsMS: tlsMS, unsupported: true, err: errors.New("peer probe protocol unavailable")}
	}
	replyStart := time.Now()
	var reply [1]byte
	if _, err := io.ReadFull(secured, reply[:]); err != nil || reply[0] != 1 {
		return peerSampleResult{tcpMS: tcpMS, tlsMS: tlsMS, attempted: true, err: errors.New("peer probe reply unavailable")}
	}
	replyMS := time.Since(replyStart).Milliseconds()
	return peerSampleResult{tcpMS: tcpMS, tlsMS: tlsMS, replyMS: replyMS, attempted: true}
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

// PathProbe executes a bounded operator-approved PacketWay A3 path verification from this node.
func (c *Client) PathProbe(ctx context.Context, req probe.PathProbeRequest) (probe.PathProbeResult, error) {
	var out probe.PathProbeResult
	err := c.do(ctx, http.MethodPost, "/v1/probe/path", req, &out)
	return out, err
}

// PathObservations fetches synthetic DNS path-probe observations recorded by this resolver node.
func (c *Client) PathObservations(ctx context.Context, sinceMS int64, testID string) (PathObservationsResponse, error) {
	q := url.Values{}
	if sinceMS > 0 {
		q.Set("since_ms", strconv.FormatInt(sinceMS, 10))
	}
	if id := strings.TrimSpace(testID); id != "" {
		q.Set("test_id", id)
	}
	path := "/v1/probe/path/observations"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	var out PathObservationsResponse
	err := c.do(ctx, http.MethodGet, path, nil, &out)
	return out, err
}
