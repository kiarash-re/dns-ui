package dnssrv

import (
	"net/netip"
	"sync"
	"testing"

	"github.com/miekg/dns"
)

func TestEdgeAffinitySelection(t *testing.T) {
	targets := map[int64]*Target{1: {NodeID: 1, Addr4: netip.MustParseAddr("192.0.2.1"), Up: true}, 2: {NodeID: 2, Addr4: netip.MustParseAddr("192.0.2.2"), Up: true}, 3: {NodeID: 3, Addr4: netip.MustParseAddr("192.0.2.3"), Up: true}}
	g := &GroupRule{NodeIDs: []int64{1, 2}, PreferredNodeID: 2}
	assert := func(id int64) {
		t.Helper()
		if got := g.PickTargetFor(targets, dns.TypeA); got == nil || got.NodeID != id {
			t.Fatalf("got %v, want node %d", got, id)
		}
	}
	for i := 0; i < 20; i++ {
		assert(2)
	}
	targets[2].Up = false
	assert(1)
	targets[2].Up = true
	targets[2].Addr4 = netip.Addr{}
	assert(1)
	saved := targets[2]
	delete(targets, 2)
	assert(1)
	targets[2] = saved
	targets[2].Addr4 = netip.MustParseAddr("192.0.2.2")
	assert(2)
	g.PreferredNodeID = 3
	for i := 0; i < 6; i++ {
		assert(int64(i%2 + 1))
	}
	g.PreferredNodeID = 0
	for i := 0; i < 6; i++ {
		assert(int64(i%2 + 1))
	}
}

func TestEdgeAffinityConcurrentSelection(t *testing.T) {
	targets := map[int64]*Target{1: {NodeID: 1, Addr4: netip.MustParseAddr("192.0.2.1"), Up: true}, 2: {NodeID: 2, Addr4: netip.MustParseAddr("192.0.2.2"), Up: true}}
	for _, preferred := range []int64{0, 2} {
		g := &GroupRule{NodeIDs: []int64{1, 2}, PreferredNodeID: preferred}
		var wg sync.WaitGroup
		counts := make(chan int64, 32*100)
		for i := 0; i < 32; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 100; j++ {
					got := g.PickTargetFor(targets, dns.TypeA)
					if got == nil {
						counts <- 0
					} else {
						counts <- got.NodeID
					}
				}
			}()
		}
		wg.Wait()
		close(counts)
		n := map[int64]int{}
		for id := range counts {
			n[id]++
		}
		if preferred == 0 && (n[1] != 1600 || n[2] != 1600) {
			t.Errorf("round robin counts: %v", n)
		}
		if preferred == 2 && n[2] != 3200 {
			t.Errorf("affinity counts: %v", n)
		}
	}
}
