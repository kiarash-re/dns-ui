package probe

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
)

// ExitCountry expects a controlled HTTPS endpoint returning only an ISO
// alpha-2 code. Pin public addresses even when the dial goes through Xray.
func ExitCountry(ctx context.Context, endpoint string, dial func(context.Context, string, string) (net.Conn, error)) (string, error) {
	u, err := HTTPSURL(endpoint)
	if err != nil {
		return "", err
	}
	c, tr := httpsClient(false)
	if dial != nil {
		tr.DialContext = publicDial(net.DefaultResolver.LookupNetIP, dial)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 9))
	cc := strings.TrimSpace(string(b))
	if err != nil || resp.StatusCode != 200 || len(b) > 8 || len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' || cc == "ZZ" {
		return "", errors.New("invalid country observation")
	}
	return cc, nil
}
