package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"

	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
)

func (g GroupConf) wtMark() (uint32, error) {
	if g.WTTunnelID <= 0 || !isSafeIface(g.WTTunnelIface) {
		return 0, errors.New("WatTunnel interface unavailable")
	}
	return wattunnel.TunnelMarkForSlot(g.WTTunnelSlot)
}

func (g GroupConf) wtTag() string {
	if g.WTTunnelName != "" {
		return "wt:" + g.WTTunnelName
	}
	return "wt:" + strconv.FormatInt(g.WTTunnelID, 10)
}

func wtSocketDialer(g GroupConf) (*net.Dialer, error) {
	mark, err := g.wtMark()
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Control: wattunnel.ControlMark(mark)}
	if g.WTTunnelLocalIP != "" {
		ip := net.ParseIP(g.WTTunnelLocalIP)
		if ip.To4() == nil || !ip.IsGlobalUnicast() {
			return nil, errors.New("invalid WatTunnel local IPv4 address")
		}
		d.LocalAddr = &net.TCPAddr{IP: ip}
	}
	return d, nil
}

// WTTunnelDialer connects only to a validated, resolved IPv4 address. The
// caller decides whether an error permits a separate, unmarked direct dial.
func (e *Engine) WTTunnelDialer(ctx context.Context, g GroupConf, destIP string, port int) (net.Conn, error) {
	ip, err := netip.ParseAddr(destIP)
	if err != nil || !ip.Is4() || !e.allowedDest(ip) || port < 1 || port > 65535 {
		return nil, errors.New("invalid WatTunnel destination")
	}
	d, err := wtSocketDialer(g)
	if err != nil {
		return nil, err
	}
	addr := netip.AddrPortFrom(ip, uint16(port)).String()
	if e.wtDial != nil {
		conn, err := e.wtDial(ctx, g, addr)
		if err != nil {
			if conn != nil {
				conn.Close()
			}
			return nil, err
		}
		if conn == nil {
			return nil, errors.New("WatTunnel dial returned no connection")
		}
		return conn, nil
	}
	iface, err := net.InterfaceByName(g.WTTunnelIface)
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return nil, errors.New("WatTunnel interface unavailable")
	}
	return d.DialContext(ctx, "tcp4", addr)
}
