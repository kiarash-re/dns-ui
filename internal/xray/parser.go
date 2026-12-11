package xray

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

func newID() string {
	var b [6]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// SanitizeTag turns an arbitrary name into a safe Xray outbound tag.
func SanitizeTag(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			b.WriteRune(r)
		case r == ' ' || r == '.' || r == '/':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-_")
	if out == "" || out == "direct" || out == "block" || out == "auto" || out == "__active__" {
		out = "out-" + newID()[:6]
	}
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

// UniqueTag ensures tag does not collide with any existing outbound tag.
func UniqueTag(base string, existing []Outbound, skipID string) string {
	tag := SanitizeTag(base)
	used := map[string]bool{"direct": true, "block": true, "auto": true, "__active__": true}
	for _, o := range existing {
		if o.ID != skipID {
			used[o.Tag] = true
		}
	}
	if !used[tag] {
		return tag
	}
	for i := 2; i < 1000; i++ {
		cand := fmt.Sprintf("%s-%d", tag, i)
		if !used[cand] {
			return cand
		}
	}
	return tag + "-" + newID()[:4]
}

// ParseURI parses a vless://, vmess://, trojan://, ss:// or wireguard:// share link
// into an Xray Outbound.
func ParseURI(raw string) (*Outbound, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty URI")
	}
	lower := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(lower, "vless://"):
		return parseVLESS(raw)
	case strings.HasPrefix(lower, "vmess://"):
		return parseVMess(raw)
	case strings.HasPrefix(lower, "trojan://"):
		return parseTrojan(raw)
	case strings.HasPrefix(lower, "ss://"):
		return parseShadowsocks(raw)
	case strings.HasPrefix(lower, "wireguard://"), strings.HasPrefix(lower, "wg://"):
		return parseWireGuard(raw)
	default:
		return nil, errors.New("unsupported scheme (supported: vless, vmess, trojan, ss, wireguard)")
	}
}

// ParseRawJSON validates an Xray outbound JSON object and extracts its metadata.
func ParseRawJSON(raw []byte, tag, name string) (*Outbound, error) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	proto, _ := obj["protocol"].(string)
	if proto == "" {
		return nil, errors.New("outbound JSON must include a \"protocol\" field")
	}
	if tag == "" {
		if t, ok := obj["tag"].(string); ok && t != "" {
			tag = t
		} else if name != "" {
			tag = name
		} else {
			tag = proto
		}
	}
	tag = SanitizeTag(tag)
	obj["tag"] = tag
	if name == "" {
		name = tag
	}
	clean, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	addr, port, _ := ExtractServerAddress(clean)
	return &Outbound{
		ID:       newID(),
		Tag:      tag,
		Name:     name,
		Enabled:  true,
		Source:   "json",
		RawJSON:  clean,
		Protocol: proto,
		Address:  addr,
		Port:     port,
	}, nil
}

func parseVLESS(raw string) (*Outbound, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("vless URI: %w", err)
	}
	uuid := u.User.Username()
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if uuid == "" || host == "" || err != nil || port <= 0 || port > 65535 {
		return nil, errors.New("vless URI missing uuid, host or valid port")
	}
	q := u.Query()
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("vless-%s", host)
	}
	tag := SanitizeTag(name)
	enc := q.Get("encryption")
	if enc == "" {
		enc = "none"
	}
	user := map[string]any{"id": uuid, "encryption": enc}
	if flow := q.Get("flow"); flow != "" {
		user["flow"] = flow
	}
	ob := map[string]any{
		"tag":      tag,
		"protocol": "vless",
		"settings": map[string]any{
			"vnext": []any{
				map[string]any{
					"address": host,
					"port":    port,
					"users":   []any{user},
				},
			},
		},
		"streamSettings": buildStreamSettings(q, host),
	}
	b, err := json.Marshal(ob)
	if err != nil {
		return nil, err
	}
	return &Outbound{
		ID: newID(), Tag: tag, Name: name, Enabled: true, Source: "uri", URI: raw,
		RawJSON: b, Protocol: "vless", Address: host, Port: port,
	}, nil
}

func parseTrojan(raw string) (*Outbound, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("trojan URI: %w", err)
	}
	var pass string
	if u.User != nil {
		if p, ok := u.User.Password(); ok {
			pass = u.User.Username() + ":" + p
		} else {
			pass = u.User.Username()
		}
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if pass == "" || host == "" || err != nil || port <= 0 || port > 65535 {
		return nil, errors.New("trojan URI missing password, host or valid port")
	}
	q := u.Query()
	if q.Get("security") == "" {
		q.Set("security", "tls")
	}
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("trojan-%s", host)
	}
	tag := SanitizeTag(name)
	ob := map[string]any{
		"tag":      tag,
		"protocol": "trojan",
		"settings": map[string]any{
			"servers": []any{
				map[string]any{
					"address":  host,
					"port":     port,
					"password": pass,
				},
			},
		},
		"streamSettings": buildStreamSettings(q, host),
	}
	b, err := json.Marshal(ob)
	if err != nil {
		return nil, err
	}
	return &Outbound{
		ID: newID(), Tag: tag, Name: name, Enabled: true, Source: "uri", URI: raw,
		RawJSON: b, Protocol: "trojan", Address: host, Port: port,
	}, nil
}

func parseVMess(raw string) (*Outbound, error) {
	payload := raw
	if strings.HasPrefix(strings.ToLower(payload), "vmess://") {
		payload = payload[len("vmess://"):]
	}
	data, err := decodeBase64Flexible(payload)
	if err != nil {
		return nil, fmt.Errorf("vmess base64: %w", err)
	}
	var v struct {
		PS   string `json:"ps"`
		Add  string `json:"add"`
		Port any    `json:"port"`
		ID   string `json:"id"`
		Aid  any    `json:"aid"`
		Scy  string `json:"scy"`
		Net  string `json:"net"`
		Type string `json:"type"`
		Host string `json:"host"`
		Path string `json:"path"`
		TLS  string `json:"tls"`
		SNI  string `json:"sni"`
		ALPN string `json:"alpn"`
		FP   string `json:"fp"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("vmess JSON: %w", err)
	}
	port := anyToInt(v.Port)
	if v.Add == "" || v.ID == "" || port <= 0 || port > 65535 {
		return nil, errors.New("vmess URI missing add, id or valid port")
	}
	name := strings.TrimSpace(v.PS)
	if name == "" {
		name = fmt.Sprintf("vmess-%s", v.Add)
	}
	tag := SanitizeTag(name)
	scy := v.Scy
	if scy == "" {
		scy = "auto"
	}
	q := url.Values{}
	if v.Net != "" {
		q.Set("type", v.Net)
	}
	if v.Host != "" {
		q.Set("host", v.Host)
	}
	if v.Path != "" {
		q.Set("path", v.Path)
	}
	if v.TLS == "tls" {
		q.Set("security", "tls")
	}
	if v.SNI != "" {
		q.Set("sni", v.SNI)
	}
	if v.ALPN != "" {
		q.Set("alpn", v.ALPN)
	}
	if v.FP != "" {
		q.Set("fp", v.FP)
	}
	if v.Type != "" {
		q.Set("headerType", v.Type)
	}
	ob := map[string]any{
		"tag":      tag,
		"protocol": "vmess",
		"settings": map[string]any{
			"vnext": []any{
				map[string]any{
					"address": v.Add,
					"port":    port,
					"users": []any{
						map[string]any{"id": v.ID, "security": scy},
					},
				},
			},
		},
		"streamSettings": buildStreamSettings(q, v.Add),
	}
	b, err := json.Marshal(ob)
	if err != nil {
		return nil, err
	}
	return &Outbound{
		ID: newID(), Tag: tag, Name: name, Enabled: true, Source: "uri", URI: raw,
		RawJSON: b, Protocol: "vmess", Address: v.Add, Port: port,
	}, nil
}

func parseShadowsocks(raw string) (*Outbound, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("ss URI: %w", err)
	}
	var method, pass, host string
	var port int
	if u.Host != "" && u.User != nil {
		host = u.Hostname()
		port, _ = strconv.Atoi(u.Port())
		if p, ok := u.User.Password(); ok {
			method = u.User.Username()
			pass = p
		} else if dec, err := decodeBase64Flexible(u.User.Username()); err == nil {
			parts := strings.SplitN(string(dec), ":", 2)
			if len(parts) == 2 {
				method, pass = parts[0], parts[1]
			}
		}
	} else {
		// Legacy ss://base64(method:pass@host:port)#name
		body := strings.TrimPrefix(raw, "ss://")
		body = strings.TrimPrefix(body, "SS://")
		if i := strings.IndexByte(body, '#'); i >= 0 {
			body = body[:i]
		}
		dec, err := decodeBase64Flexible(body)
		if err != nil {
			return nil, fmt.Errorf("ss base64: %w", err)
		}
		u2, err := url.Parse("ss://" + string(dec))
		if err != nil {
			return nil, err
		}
		host = u2.Hostname()
		port, _ = strconv.Atoi(u2.Port())
		method = u2.User.Username()
		pass, _ = u2.User.Password()
	}
	if method == "" || pass == "" || host == "" || port <= 0 || port > 65535 {
		return nil, errors.New("ss URI missing method, password, host or valid port")
	}
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("ss-%s", host)
	}
	tag := SanitizeTag(name)
	ob := map[string]any{
		"tag":      tag,
		"protocol": "shadowsocks",
		"settings": map[string]any{
			"servers": []any{
				map[string]any{
					"address":  host,
					"port":     port,
					"method":   method,
					"password": pass,
				},
			},
		},
	}
	b, err := json.Marshal(ob)
	if err != nil {
		return nil, err
	}
	return &Outbound{
		ID: newID(), Tag: tag, Name: name, Enabled: true, Source: "uri", URI: raw,
		RawJSON: b, Protocol: "shadowsocks", Address: host, Port: port,
	}, nil
}

func parseWireGuard(raw string) (*Outbound, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("wireguard URI: %w", err)
	}
	var privKey string
	if u.User != nil {
		privKey = strings.ReplaceAll(u.User.Username(), " ", "+")
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	q := u.Query()
	pubKey := q.Get("publickey")
	if pubKey == "" {
		pubKey = q.Get("publicKey")
	}
	pubKey = strings.ReplaceAll(pubKey, " ", "+")
	if privKey == "" || pubKey == "" || host == "" || err != nil || port <= 0 || port > 65535 {
		return nil, errors.New("wireguard URI missing private key, publickey, host or valid port")
	}
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("wg-%s", host)
	}
	tag := SanitizeTag(name)
	addrs := []string{"172.16.0.2/32"}
	if a := q.Get("address"); a != "" {
		addrs = strings.Split(a, ",")
	}
	mtu := 1420
	if m, err := strconv.Atoi(q.Get("mtu")); err == nil && m > 0 {
		mtu = m
	}
	settings := map[string]any{
		"secretKey": privKey,
		"address":   addrs,
		"mtu":       mtu,
		"peers": []any{
			map[string]any{
				"publicKey": pubKey,
				"endpoint":  net.JoinHostPort(host, strconv.Itoa(port)),
			},
		},
	}
	if res := q.Get("reserved"); res != "" {
		var nums []int
		for _, p := range strings.Split(res, ",") {
			if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil {
				nums = append(nums, n)
			}
		}
		if len(nums) > 0 {
			settings["reserved"] = nums
		}
	}
	ob := map[string]any{
		"tag":      tag,
		"protocol": "wireguard",
		"settings": settings,
	}
	b, err := json.Marshal(ob)
	if err != nil {
		return nil, err
	}
	return &Outbound{
		ID: newID(), Tag: tag, Name: name, Enabled: true, Source: "uri", URI: raw,
		RawJSON: b, Protocol: "wireguard", Address: host, Port: port,
	}, nil
}

func buildStreamSettings(q url.Values, host string) map[string]any {
	netType := strings.ToLower(q.Get("type"))
	if netType == "" {
		netType = "tcp"
	}
	if netType == "splithttp" {
		netType = "xhttp"
	}
	ss := map[string]any{"network": netType}
	sec := strings.ToLower(q.Get("security"))
	if sec == "" {
		sec = "none"
	}
	ss["security"] = sec

	sni := q.Get("sni")
	if sni == "" {
		sni = q.Get("host")
	}
	if sni == "" {
		sni = host
	}
	fp := q.Get("fp")
	if fp == "" {
		fp = "chrome"
	}

	switch sec {
	case "tls":
		tlsCfg := map[string]any{"serverName": sni, "fingerprint": fp}
		if alpn := q.Get("alpn"); alpn != "" {
			tlsCfg["alpn"] = strings.Split(alpn, ",")
		}
		if q.Get("allowInsecure") == "1" || q.Get("insecure") == "1" {
			tlsCfg["allowInsecure"] = true
		}
		ss["tlsSettings"] = tlsCfg
	case "reality":
		rc := map[string]any{
			"serverName":  sni,
			"fingerprint": fp,
			"publicKey":   q.Get("pbk"),
			"shortId":     q.Get("sid"),
		}
		if spx := q.Get("spx"); spx != "" {
			rc["spiderX"] = spx
		}
		ss["realitySettings"] = rc
	}

	path := q.Get("path")
	if path == "" {
		path = "/"
	}
	h := q.Get("host")
	switch netType {
	case "ws":
		ws := map[string]any{"path": path}
		if h != "" {
			ws["host"] = h
		}
		ss["wsSettings"] = ws
	case "grpc":
		sn := q.Get("serviceName")
		if sn == "" {
			sn = strings.TrimPrefix(path, "/")
		}
		grpc := map[string]any{"serviceName": sn}
		if q.Get("mode") == "multi" {
			grpc["multiMode"] = true
		}
		ss["grpcSettings"] = grpc
	case "xhttp", "splithttp":
		xh := map[string]any{"path": path}
		if h != "" {
			xh["host"] = h
		}
		if m := q.Get("mode"); m != "" {
			xh["mode"] = m
		}
		ss["xhttpSettings"] = xh
	case "httpupgrade":
		hu := map[string]any{"path": path}
		if h != "" {
			hu["host"] = h
		}
		ss["httpupgradeSettings"] = hu
	case "tcp":
		if ht := q.Get("headerType"); ht == "http" {
			req := map[string]any{"path": []string{path}}
			if h != "" {
				req["headers"] = map[string]any{"Host": []string{h}}
			}
			ss["tcpSettings"] = map[string]any{"header": map[string]any{"type": "http", "request": req}}
		}
	}
	return ss
}

// ExtractServerAddress inspects a raw Xray outbound JSON object for its server address, port and protocol.
func ExtractServerAddress(raw json.RawMessage) (addr string, port int, proto string) {
	var ob struct {
		Protocol string `json:"protocol"`
		Settings struct {
			Vnext []struct {
				Address string `json:"address"`
				Port    int    `json:"port"`
			} `json:"vnext"`
			Servers []struct {
				Address string `json:"address"`
				Port    int    `json:"port"`
			} `json:"servers"`
			Peers []struct {
				Endpoint string `json:"endpoint"`
			} `json:"peers"`
		} `json:"settings"`
	}
	if json.Unmarshal(raw, &ob) != nil {
		return "", 0, ""
	}
	proto = ob.Protocol
	if len(ob.Settings.Vnext) > 0 {
		return ob.Settings.Vnext[0].Address, ob.Settings.Vnext[0].Port, proto
	}
	if len(ob.Settings.Servers) > 0 {
		return ob.Settings.Servers[0].Address, ob.Settings.Servers[0].Port, proto
	}
	if len(ob.Settings.Peers) > 0 {
		ep := ob.Settings.Peers[0].Endpoint
		if i := strings.LastIndexByte(ep, ':'); i > 0 {
			p, _ := strconv.Atoi(ep[i+1:])
			return strings.Trim(ep[:i], "[]"), p, proto
		}
		return ep, 0, proto
	}
	return "", 0, proto
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	return base64.StdEncoding.DecodeString(s)
}

func anyToInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}
