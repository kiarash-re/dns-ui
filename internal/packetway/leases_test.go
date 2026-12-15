package packetway

import (
	"net/netip"
	"testing"
	"time"
)

func TestLeaseReplication(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 59, 0, 0, time.UTC)
	p := Policy{Seed: make([]byte, 32)}
	key := p.LeaseKey(8, "game", netip.MustParseAddr("192.0.2.1"))
	if key != p.LeaseKey(8, "game", netip.MustParseAddr("::ffff:192.0.2.1")) {
		t.Fatal("normalization")
	}
	var first, central, restarted LeaseBook
	rev := map[int64]string{8: "r1"}
	first.Configure(rev, nil, now)
	central.Configure(rev, nil, now)
	first.Remember(Lease{Group: 8, Key: key, Country: "NL", Revision: "r1", Expires: now.Add(time.Hour)})
	if len(first.Snapshot(0, true, now)) != 1 {
		t.Fatal("missing initial poll")
	}
	// Discard the first poll response. It must still be sent on retry.
	central.Merge(first.Snapshot(0, true, now), now)
	first.Configure(rev, central.Snapshot(8, false, now), now)
	if len(first.Snapshot(0, true, now)) != 0 {
		t.Fatal("acknowledged lease sent again")
	}
	restarted.Configure(rev, central.Snapshot(8, false, now), now)
	if restarted.Lookup(key, "r1", now.Add(2*time.Minute)) != "NL" {
		t.Fatal("lost lease across hour or restart")
	}
	if restarted.Lookup(key, "r1", now.Add(time.Hour)) != "" {
		t.Fatal("expired lease")
	}
	restarted.Configure(map[int64]string{8: "r2"}, nil, now)
	if restarted.Lookup(key, "r1", now) != "" {
		t.Fatal("revision change retained lease")
	}
	first.Configure(nil, nil, now)
	if len(first.Snapshot(0, false, now)) != 0 {
		t.Fatal("disable retained lease")
	}
}
