package node

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	RelayAuthorizationHeader = "X-Node-Relay"
	RelayMapL4Path           = "/api/v1/node/mapl4"
	RelayLearnPath           = "/api/v1/node/learn"
	RelayActivatePath        = "/api/v1/node/activate"

	relayClockSkew = 30 * time.Second
	maxRelayNonces = 65536
)

func relayMAC(key, method, action, timestamp, nonce string, body []byte) []byte {
	mac := hmac.New(sha256.New, []byte(key))
	fmt.Fprintf(mac, "dns-ui-relay-v1\n%s\n%s\n%s\n%s\n", method, action, timestamp, nonce)
	mac.Write(body)
	return mac.Sum(nil)
}

func signRelay(key, method, action string, body []byte, now time.Time) string {
	var random [16]byte
	rand.Read(random[:])
	nonce := hex.EncodeToString(random[:])
	timestamp := strconv.FormatInt(now.Unix(), 10)
	signature := hex.EncodeToString(relayMAC(key, method, action, timestamp, nonce, body))
	return "v1:" + timestamp + ":" + nonce + ":" + signature
}

type relayNonce struct {
	nodeID int64
	value  [16]byte
}

// RelayAuthorizer verifies request proofs and accepts each nonce once in the clock-skew window.
type RelayAuthorizer struct {
	mu      sync.Mutex
	seen    map[relayNonce]time.Time
	sweepAt time.Time
}

func (a *RelayAuthorizer) Authorized(nodeID int64, key, action string, r *http.Request, body []byte, now time.Time) bool {
	header := r.Header.Get(RelayAuthorizationHeader)
	if nodeID <= 0 || key == "" || len(header) > 128 {
		return false
	}
	fields := strings.Split(header, ":")
	if len(fields) != 4 || fields[0] != "v1" || len(fields[2]) != 32 || len(fields[3]) != 64 {
		return false
	}
	sec, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return false
	}
	signedAt := time.Unix(sec, 0)
	expires := signedAt.Add(relayClockSkew)
	if !expires.After(now) || signedAt.After(now.Add(relayClockSkew)) {
		return false
	}
	nonce := relayNonce{nodeID: nodeID}
	if _, err := hex.Decode(nonce.value[:], []byte(fields[2])); err != nil {
		return false
	}
	signature, err := hex.DecodeString(fields[3])
	if err != nil || !hmac.Equal(signature, relayMAC(key, r.Method, action, fields[1], fields[2], body)) {
		return false
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.seen == nil {
		a.seen = make(map[relayNonce]time.Time)
	}
	if !a.sweepAt.After(now) {
		for n, deadline := range a.seen {
			if !deadline.After(now) {
				delete(a.seen, n)
			}
		}
		a.sweepAt = now.Add(time.Second)
	}
	if a.seen[nonce].After(now) || len(a.seen) >= maxRelayNonces {
		return false
	}
	a.seen[nonce] = expires
	return true
}

// A configured private panel certificate can be trusted as the exact leaf for this
// panel client. Other certificates still need to chain to a system root.
func newRelayHTTPClient(certPEM string) *http.Client {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if block, _ := pem.Decode([]byte(certPEM)); block != nil && block.Type == "CERTIFICATE" {
		if leaf, err := x509.ParseCertificate(block.Bytes); err == nil {
			roots, err := x509.SystemCertPool()
			if err != nil {
				roots = x509.NewCertPool()
			}
			roots.AddCert(leaf)
			tlsConfig.RootCAs = roots
			tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
				for _, chain := range state.VerifiedChains {
					if len(chain) == 1 || !chain[len(chain)-1].Equal(leaf) {
						return nil
					}
				}
				return errors.New("panel relay certificate does not match the configured leaf")
			}
		}
	}
	return &http.Client{
		Timeout: 2500 * time.Millisecond,
		Transport: &http.Transport{
			TLSClientConfig:     tlsConfig,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     2 * time.Minute,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (s *Server) setRelay(base, key, certPEM string) {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil ||
		u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		base = ""
	}

	s.relayMu.Lock()
	defer s.relayMu.Unlock()
	s.relayKey = key
	if s.relayURL == base && s.relayCert == certPEM {
		return
	}
	if s.relayHTTP != nil {
		s.relayHTTP.CloseIdleConnections()
		s.relayHTTP = nil
	}
	s.relayURL, s.relayCert = base, certPEM
	if base != "" {
		s.relayHTTP = newRelayHTTPClient(certPEM)
	}
}

func (s *Server) relayRequest(ctx context.Context, action string, payload any) (*http.Response, error) {
	s.relayMu.RLock()
	u, key, client := s.relayURL, s.relayKey, s.relayHTTP
	s.relayMu.RUnlock()
	if u == "" || key == "" || client == nil {
		return nil, errors.New("panel relay not configured")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u+action, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(RelayAuthorizationHeader, signRelay(key, req.Method, action, body, time.Now()))
	return client.Do(req)
}
