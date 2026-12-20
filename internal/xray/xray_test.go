package xray

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestParseVLESSReality(t *testing.T) {
	uri := "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.google.com&fp=chrome&pbk=PUBKEY123&sid=abcd&type=tcp#DE%20Reality"
	ob, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI vless: %v", err)
	}
	if ob.Protocol != "vless" || ob.Address != "example.com" || ob.Port != 443 {
		t.Fatalf("unexpected metadata: %+v", ob)
	}
	if ob.Name != "DE Reality" || ob.Tag != "de-reality" {
		t.Fatalf("unexpected name/tag: %q / %q", ob.Name, ob.Tag)
	}
	var m map[string]any
	if err := json.Unmarshal(ob.RawJSON, &m); err != nil {
		t.Fatalf("invalid raw json: %v", err)
	}
	ss := m["streamSettings"].(map[string]any)
	if ss["security"] != "reality" {
		t.Fatalf("expected reality security, got %v", ss["security"])
	}
}

func TestParseVMess(t *testing.T) {
	raw := `{"ps":"NL WS","add":"nl.example.com","port":"443","id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","net":"ws","path":"/ws","host":"nl.example.com","tls":"tls","sni":"nl.example.com"}`
	uri := "vmess://" + base64.StdEncoding.EncodeToString([]byte(raw))
	ob, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI vmess: %v", err)
	}
	if ob.Protocol != "vmess" || ob.Address != "nl.example.com" || ob.Port != 443 {
		t.Fatalf("unexpected metadata: %+v", ob)
	}
}

func TestParseTrojan(t *testing.T) {
	uri := "trojan://secretpass@tr.example.com:8443?type=grpc&serviceName=mygrpc&sni=tr.example.com#TR-GRPC"
	ob, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI trojan: %v", err)
	}
	if ob.Protocol != "trojan" || ob.Port != 8443 || ob.Tag != "tr-grpc" {
		t.Fatalf("unexpected trojan: %+v", ob)
	}
}

func TestParseShadowsocks(t *testing.T) {
	creds := base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:mysecret"))
	uri := "ss://" + creds + "@ss.example.com:9000#SS-Node"
	ob, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI ss: %v", err)
	}
	if ob.Protocol != "shadowsocks" || ob.Address != "ss.example.com" || ob.Port != 9000 {
		t.Fatalf("unexpected ss: %+v", ob)
	}
}

func TestParseWireGuard(t *testing.T) {
	uri := "wireguard://PRIVKEY=@engage.cloudflareclient.com:2408?publickey=PUBKEY=&address=172.16.0.2/32&mtu=1280&reserved=1,2,3#WARP"
	ob, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI wireguard: %v", err)
	}
	if ob.Protocol != "wireguard" || ob.Port != 2408 || ob.Tag != "warp" {
		t.Fatalf("unexpected wg: %+v", ob)
	}
}

func TestBuildConfigAndLoopMark(t *testing.T) {
	ob1, err := ParseURI("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls#Primary")
	if err != nil {
		t.Fatal(err)
	}
	ob1.Priority = 1
	ob2, err := ParseURI("trojan://pw@5.6.7.8:443#Backup")
	if err != nil {
		t.Fatal(err)
	}
	ob2.Priority = 2

	cfg := DefaultSettings()
	cfg.Enabled = true
	cfg.Outbounds = []Outbound{*ob1, *ob2}

	data, active, err := BuildConfig(cfg, "testpass")
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	if active != "primary" {
		t.Fatalf("expected active=primary, got %q", active)
	}
	s := string(data)
	if !strings.Contains(s, `"mark": 255`) {
		t.Fatalf("expected loop prevention mark 255 in config:\n%s", s)
	}
	if !strings.Contains(s, `"protocol": "tun"`) || !strings.Contains(s, `"protocol": "socks"`) {
		t.Fatalf("expected both tun and socks inbounds:\n%s", s)
	}
	if !strings.Contains(s, `"__active__"`) {
		t.Fatalf("expected __active__ socks account:\n%s", s)
	}
}

func TestParseXrayVersionOutput(t *testing.T) {
	got := parseXrayVersionOutput("Xray 25.3.6 (Xray, Penetrates Everything.) Custom (go1.24.0 linux/amd64)\nA unified platform...")
	if got != "v25.3.6" {
		t.Fatalf("got %q, want v25.3.6", got)
	}
}

func TestPrepareConfigForTest(t *testing.T) {
	ob, err := ParseURI("wireguard://PRIVKEY=@engage.cloudflareclient.com:2408?publickey=PUBKEY=&address=172.16.0.2/32&mtu=1280#WARP")
	if err != nil {
		t.Fatalf("ParseURI: %v", err)
	}
	cfg := DefaultSettings()
	cfg.Enabled = true
	cfg.TUNName = "xray0"
	cfg.Outbounds = []Outbound{*ob}

	data, _, err := BuildConfig(cfg, "testpass")
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	testData := string(prepareConfigForTest(data))
	if strings.Contains(testData, `"name":"xray0"`) || strings.Contains(testData, `"name": "xray0"`) {
		t.Fatalf("expected TUN name to be renamed for config test:\n%s", testData)
	}
	if !strings.Contains(testData, `"kernelMode":false`) {
		t.Fatalf("expected wireguard kernelMode=false for config test:\n%s", testData)
	}
}
