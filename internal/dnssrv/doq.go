package dnssrv

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

const (
	doqInternalError = 0x1
	doqProtocolError = 0x2
	doqExcessiveLoad = 0x4
	doqTimeout       = 5 * time.Second

	defaultMaxQUICConns      = 1024
	defaultMaxQUICConnsPerIP = 32
	quicInitStreamWindow     = 64 << 10  // 64 KiB
	quicMaxStreamWindow      = 128 << 10 // 128 KiB
	quicInitConnWindow       = 256 << 10 // 256 KiB
	quicMaxConnWindow        = 512 << 10 // 512 KiB
)

// QUICListener owns the UDP socket and established connections. Closing a
// quic.Listener alone only stops new handshakes. It also enforces bounded
// global and per-IP active QUIC connection caps for both DoQ and HTTP/3 DoH.
type QUICListener struct {
	*quic.Listener
	transport *quic.Transport

	connMu      sync.Mutex
	activeConns int
	perIP       map[netip.Addr]int
	maxConns    int
	maxPerIP    int
	reapWG      sync.WaitGroup
}

// ListenQUIC synchronously binds an IPv4 socket before a DNS configuration
// is published. HTTP/3 needs unidirectional control streams, DoQ forbids them.
func ListenQUIC(addr string, tc *tls.Config, uniStreams int64) (*QUICListener, error) {
	pc, err := net.ListenPacket("udp4", addr)
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: pc}
	ln, err := tr.Listen(tc, &quic.Config{
		MaxIncomingStreams:             64,
		MaxIncomingUniStreams:          uniStreams,
		MaxIdleTimeout:                 30 * time.Second,
		HandshakeIdleTimeout:           doqTimeout,
		InitialStreamReceiveWindow:     quicInitStreamWindow,
		MaxStreamReceiveWindow:         quicMaxStreamWindow,
		InitialConnectionReceiveWindow: quicInitConnWindow,
		MaxConnectionReceiveWindow:     quicMaxConnWindow,
	})
	if err != nil {
		tr.Close()
		pc.Close()
		return nil, err
	}
	return &QUICListener{
		Listener:  ln,
		transport: tr,
		perIP:     make(map[netip.Addr]int),
		maxConns:  defaultMaxQUICConns,
		maxPerIP:  defaultMaxQUICConnsPerIP,
	}, nil
}

// Accept returns the next admitted QUIC connection, immediately closing
// connections that exceed the global or per-IP connection cap.
func (l *QUICListener) Accept(ctx context.Context) (*quic.Conn, error) {
	for {
		c, err := l.Listener.Accept(ctx)
		if err != nil {
			return nil, err
		}
		var ip netip.Addr
		if ua, ok := c.RemoteAddr().(*net.UDPAddr); ok {
			ip = ua.AddrPort().Addr().Unmap()
		}
		if !l.admitConn(ip) {
			_ = c.CloseWithError(doqExcessiveLoad, "connection limit")
			continue
		}
		l.reapWG.Add(1)
		go func() {
			defer l.reapWG.Done()
			<-c.Context().Done()
			l.releaseConn(ip)
		}()
		return c, nil
	}
}

func (l *QUICListener) admitConn(ip netip.Addr) bool {
	l.connMu.Lock()
	defer l.connMu.Unlock()
	if l.maxConns > 0 && l.activeConns >= l.maxConns {
		return false
	}
	if ip.IsValid() && l.maxPerIP > 0 && l.perIP[ip] >= l.maxPerIP {
		return false
	}
	l.activeConns++
	if ip.IsValid() {
		l.perIP[ip]++
	}
	return true
}

func (l *QUICListener) releaseConn(ip netip.Addr) {
	l.connMu.Lock()
	defer l.connMu.Unlock()
	if l.activeConns > 0 {
		l.activeConns--
	}
	if ip.IsValid() {
		if n := l.perIP[ip]; n <= 1 {
			delete(l.perIP, ip)
		} else {
			l.perIP[ip] = n - 1
		}
	}
}

func (l *QUICListener) Close() error {
	err := errors.Join(l.transport.Close(), l.transport.Conn.Close())
	l.reapWG.Wait()
	return err
}

type doqListener struct {
	*QUICListener
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func (l *doqListener) Close() error {
	l.cancel()
	l.wg.Wait()
	return l.QUICListener.Close()
}

func (s *Server) listenDoQ(addr string) (*doqListener, error) {
	if s.certs == nil || s.certs() == nil {
		return nil, errors.New("DoQ requires a TLS certificate")
	}
	ln, err := ListenQUIC(addr, &tls.Config{
		MinVersion:     tls.VersionTLS13,
		NextProtos:     []string{"doq"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.certs(), nil },
	}, -1)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &doqListener{QUICListener: ln, cancel: cancel}
	l.wg.Go(func() {
		for {
			c, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			l.wg.Go(func() { s.serveDoQConn(ctx, c, &l.wg) })
		}
	})
	return l, nil
}

func (s *Server) serveDoQConn(ctx context.Context, c *quic.Conn, wg *sync.WaitGroup) {
	// Signal DOQ_NO_ERROR before closing the transport. This also unblocks
	// reads on incomplete streams so shutdown need not wait for deadlines.
	defer c.CloseWithError(0, "")
	for {
		st, err := c.AcceptStream(ctx)
		if err != nil {
			return
		}
		select {
		case s.doqInflight <- struct{}{}:
			select {
			case s.inflight <- struct{}{}:
				ip := c.RemoteAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
				wg.Go(func() {
					defer func() {
						<-s.inflight
						<-s.doqInflight
					}()
					s.serveDoQ(st, ip)
				})
			default:
				<-s.doqInflight
				st.CancelRead(doqExcessiveLoad)
				st.CancelWrite(doqExcessiveLoad)
			}
		default:
			st.CancelRead(doqExcessiveLoad)
			st.CancelWrite(doqExcessiveLoad)
		}
	}
}

// readDoQQuery waits for FIN so an extra byte or a second message cannot
// cause any policy, cache, or upstream work.
func readDoQQuery(st *quic.Stream) *dns.Msg {
	st.SetReadDeadline(time.Now().Add(doqTimeout))
	var header [2]byte
	if _, err := io.ReadFull(st, header[:]); err != nil {
		return nil
	}
	n := binary.BigEndian.Uint16(header[:])
	if n == 0 {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(st, int64(n)+1))
	if err != nil || len(b) != int(n) {
		return nil
	}
	q := new(dns.Msg)
	if q.Unpack(b) != nil || q.Id != 0 || q.Response || len(q.Question) != 1 {
		return nil
	}
	if opt := q.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if o.Option() == dns.EDNS0TCPKEEPALIVE {
				return nil
			}
		}
	}
	return q
}

func (s *Server) serveDoQ(st *quic.Stream, ip netip.Addr) {
	q := readDoQQuery(st)
	if q == nil {
		st.CancelRead(doqProtocolError)
		st.CancelWrite(doqProtocolError)
		return
	}
	ctx, cancel := context.WithTimeout(st.Context(), doqTimeout)
	defer cancel()
	var m *dns.Msg
	if !s.admit(ip, "doq") {
		m = new(dns.Msg).SetRcode(q, dns.RcodeRefused)
	} else if probe, ok := s.AnswerSyntheticProbe(ctx, q, ip, "doq"); ok {
		m = probe
	} else {
		m, _, _ = s.answerWithToken(ctx, q, ip, "doq", "", true)
	}
	b, err := m.Pack()
	if err != nil || len(b) > dns.MaxMsgSize {
		st.CancelWrite(doqInternalError)
		return
	}
	st.SetWriteDeadline(time.Now().Add(doqTimeout))
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(b)))
	if _, err = st.Write(header[:]); err == nil {
		_, err = st.Write(b)
	}
	if err != nil {
		st.CancelWrite(doqInternalError)
		return
	}
	st.Close()
}
