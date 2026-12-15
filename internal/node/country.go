package node

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"

	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/xray"
)

type CountryRequest struct {
	GroupID  int64
	Endpoint string
	Tag      string
}
type CountryResult struct {
	Country  string
	Outbound string
}

func CheckCountry(ctx context.Context, cfg engine.Config, x *xray.Manager, in CountryRequest) (CountryResult, error) {
	for _, g := range cfg.Groups {
		if g.ID != in.GroupID || g.Layer == "L4" || g.XrayOutbound != in.Tag {
			continue
		}
		var dial func(context.Context, string, string) (net.Conn, error)
		out := CountryResult{Outbound: "direct"}
		if cfg.XrayEnabled && g.XrayOutbound != "" {
			if x == nil || !cfg.XrayKillSwitch {
				return CountryResult{}, errors.New("outbound can fall back to direct")
			}
			dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, tag, err := x.DialWithOutbound(ctx, g.XrayOutbound, addr)
				out.Outbound = tag
				return conn, err
			}
		}
		cc, err := probe.ExitCountry(ctx, in.Endpoint, dial)
		out.Country = cc
		return out, err
	}
	return CountryResult{}, errors.New("group not applied")
}

func (s *Server) packetwayCountry(w http.ResponseWriter, r *http.Request) {
	var in CountryRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	if !acquireProbe(w) {
		return
	}
	defer func() { <-probeSlots }()
	out, err := CheckCountry(r.Context(), s.eng.Config(), s.xray, in)
	if err != nil {
		http.Error(w, "country unavailable", 503)
		return
	}
	writeJSON(w, out)
}
func (c *Client) PacketwayCountry(ctx context.Context, in CountryRequest) (CountryResult, error) {
	var out CountryResult
	err := c.do(ctx, http.MethodPost, "/v1/probe/country", in, &out)
	return out, err
}
