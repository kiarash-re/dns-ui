package engine

import (
	"net/netip"
	"testing"
)

func TestParseL4FlowCounters(t *testing.T) {
	const body = `{"nftables":[{"metainfo":{"json_schema_version":1}},{"set":{"family":"ip","name":"flow_up","table":"dns-ui","type":["mark","ipv4_addr","ipv4_addr","ifname"],"elem":[{"elem":{"val":{"concat":[1146290177,"10.0.0.5","93.184.216.34","eth0"]},"counter":{"packets":1,"bytes":1234}}}]}},{"set":{"family":"ip","name":"flow_down","elem":[{"elem":{"val":{"concat":["0x44530001","10.0.0.5","93.184.216.34","eth0"]},"counter":{"packets":1,"bytes":4321}}}]}}]}`
	flows := parseL4FlowCounters([]byte(body))
	flow := l4FlowKey{mark: 1146290177, client: netip.MustParseAddr("10.0.0.5"), dest: netip.MustParseAddr("93.184.216.34"), iface: "eth0"}
	if len(flows) != 2 || flows[l4FlowCounter{l4FlowKey: flow}] != 1234 || flows[l4FlowCounter{l4FlowKey: flow, down: true}] != 4321 {
		t.Fatalf("unexpected flow set: %+v", flows)
	}
}
