package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestClientNetworksConcurrentConflictingPrefixesAndNormalization(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()

	// 1. Simultaneous overlapping prefix assignments across distinct clients (no application locks):
	// /24, /25, /32, and IPv4-mapped IPv6 forms all overlap 203.0.113.42.
	candidates := []struct {
		name string
		ips  []string
	}{
		{"c-cidr24", []string{"203.0.113.99/24"}},
		{"c-cidr25", []string{"203.0.113.1/25"}},
		{"c-single", []string{"203.0.113.42"}},
		{"c-mapped4", []string{"::ffff:203.0.113.42"}},
		{"c-mapped-cidr", []string{"::ffff:203.0.113.7/120"}},
	}

	errs := make([]error, len(candidates))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, cand := range candidates {
		wg.Add(1)
		go func(idx int, name string, ips []string) {
			defer wg.Done()
			<-start
			errs[idx] = db.SaveClient(&Client{
				Name:      name,
				Enabled:   true,
				IPs:       ips,
				AllGroups: true,
				Reset:     "month",
			})
		}(i, cand.name, cand.ips)
	}
	close(start)
	wg.Wait()

	var winners, conflicts int
	for i, err := range errs {
		switch {
		case err == nil:
			winners++
		case errors.Is(err, ErrAddressConflict):
			conflicts++
		default:
			t.Fatalf("candidate %d (%s) unexpected error: %v", i, candidates[i].name, err)
		}
	}
	if winners != 1 || conflicts != len(candidates)-1 {
		t.Fatalf("expected 1 winner and %d conflicts, got winners=%d conflicts=%d errs=%v", len(candidates)-1, winners, conflicts, errs)
	}

	// 2. Same client may hold both a narrower IP and its subsuming CIDR; another client cannot overlap either.
	broad := &Client{
		Name:      "broad-owner",
		Enabled:   true,
		IPs:       []string{"198.51.100.10", "198.51.100.0/24", "2001:db8:1::1", "2001:db8:1::/64"},
		AllGroups: true,
		Reset:     "month",
	}
	if err := db.SaveClient(broad); err != nil {
		t.Fatalf("SaveClient(broad) failed: %v", err)
	}
	if err := db.SaveClient(&Client{
		Name:      "v4-overlap",
		Enabled:   true,
		IPs:       []string{"198.51.100.200"},
		AllGroups: true,
		Reset:     "month",
	}); !errors.Is(err, ErrAddressConflict) {
		t.Fatalf("expected ErrAddressConflict for IPv4 overlap, got %v", err)
	}
	if err := db.SaveClient(&Client{
		Name:      "v6-overlap",
		Enabled:   true,
		IPs:       []string{"2001:0db8:0001::42"},
		AllGroups: true,
		Reset:     "month",
	}); !errors.Is(err, ErrAddressConflict) {
		t.Fatalf("expected ErrAddressConflict for IPv6 overlap, got %v", err)
	}

	// 3. SetClientAuthIP also enforces client_networks and maps overlap to ErrAddressConflict.
	other := &Client{
		Name:      "set-auth-target",
		Enabled:   true,
		IPs:       []string{"192.0.2.10"},
		AllGroups: true,
		Reset:     "month",
	}
	if err := db.SaveClient(other); err != nil {
		t.Fatalf("SaveClient(other): %v", err)
	}
	if err := db.SetClientAuthIP(other.ID, []string{"192.0.2.10", "198.51.100.55"}, "198.51.100.55"); !errors.Is(err, ErrAddressConflict) {
		t.Fatalf("expected ErrAddressConflict from SetClientAuthIP, got %v", err)
	}

	var netCount int
	if err := db.Pool.QueryRow(ctx, `SELECT count(*) FROM client_networks WHERE client_id = $1`, broad.ID).Scan(&netCount); err != nil {
		t.Fatalf("count client_networks: %v", err)
	}
	if netCount != 2 {
		t.Fatalf("expected broad client to have 2 subsumed networks (v4 /24 + v6 /64), got %d", netCount)
	}
}

func TestOwnerQuotaConcurrentDBEnforcementAndRenewals(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()

	node := &Node{Name: "local", Local: true, Enabled: true, Joined: true, Addr: "198.51.100.1", L7: true}
	if err := db.SaveNode(node); err != nil {
		t.Fatalf("SaveNode: %v", err)
	}
	grp := &Group{Name: "G1", Enabled: true, Layer: "L7", NodeID: node.ID, Domains: []string{"example.com"}}
	if err := db.SaveGroup(grp); err != nil {
		t.Fatalf("SaveGroup: %v", err)
	}

	// 1. Concurrent max_clients enforcement directly in DB (without panel ownerLocks).
	resCount := &Admin{
		Username:        "res-count",
		PassHash:        "hash",
		Role:            "reseller",
		Enabled:         true,
		MaxClients:      2,
		MaxTrafficGB:    500,
		AllowedGroupIDs: []int64{grp.ID},
	}
	if err := db.CreateAdmin(resCount); err != nil {
		t.Fatalf("CreateAdmin(res-count): %v", err)
	}

	const writers = 6
	errs := make([]error, writers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			ownerID := resCount.ID
			errs[idx] = db.SaveClient(&Client{
				Name:    fmt.Sprintf("cnt-client-%d", idx),
				Enabled: true,
				OwnerID: &ownerID,
				IPs:     []string{fmt.Sprintf("198.51.100.%d", 10+idx)},
				Groups:  []int64{grp.ID},
				LimitGB: 10,
				Reset:   "month",
			})
		}(i)
	}
	close(start)
	wg.Wait()

	var okCount, quotaErrs int
	for i, err := range errs {
		switch {
		case err == nil:
			okCount++
		case errors.Is(err, ErrOwnerQuota):
			quotaErrs++
		default:
			t.Fatalf("count writer %d unexpected err: %v", i, err)
		}
	}
	if okCount != 2 || quotaErrs != writers-2 {
		t.Fatalf("max_clients=2: expected 2 ok and %d ErrOwnerQuota, got ok=%d quota=%d errs=%v", writers-2, okCount, quotaErrs, errs)
	}

	// 2. Concurrent max_traffic_gb enforcement (including next_plan effective allocation + unlimited rejection).
	resGB := &Admin{
		Username:        "res-gb",
		PassHash:        "hash",
		Role:            "reseller",
		Enabled:         true,
		MaxClients:      10,
		MaxTrafficGB:    100,
		AllowedGroupIDs: []int64{grp.ID},
	}
	if err := db.CreateAdmin(resGB); err != nil {
		t.Fatalf("CreateAdmin(res-gb): %v", err)
	}
	ownerGB := resGB.ID

	// Unlimited active or unlimited next_plan must be rejected at DB level.
	if err := db.SaveClient(&Client{
		Name: "unlim-active", Enabled: true, OwnerID: &ownerGB,
		IPs: []string{"203.0.113.1"}, Groups: []int64{grp.ID}, LimitGB: 0, Reset: "month",
	}); !errors.Is(err, ErrOwnerQuota) {
		t.Fatalf("expected ErrOwnerQuota for unlimited active client, got %v", err)
	}
	if err := db.SaveClient(&Client{
		Name: "unlim-next", Enabled: true, OwnerID: &ownerGB,
		IPs: []string{"203.0.113.2"}, Groups: []int64{grp.ID}, LimitGB: 10, Reset: "month",
		NextPlan: &NextPlan{LimitGB: 0, Groups: []int64{grp.ID}, Reset: "month"},
	}); !errors.Is(err, ErrOwnerQuota) {
		t.Fatalf("expected ErrOwnerQuota for unlimited next_plan, got %v", err)
	}

	// 5 concurrent writers each claiming 40 GB (via active or queued next_plan) under 100 GB cap -> at most 2 succeed (80 GB <= 100 GB).
	gbErrs := make([]error, 5)
	startGB := make(chan struct{})
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startGB
			oid := resGB.ID
			c := &Client{
				Name:    fmt.Sprintf("gb-client-%d", idx),
				Enabled: true,
				OwnerID: &oid,
				IPs:     []string{fmt.Sprintf("203.0.113.%d", 10+idx)},
				Groups:  []int64{grp.ID},
				LimitGB: 10,
				Reset:   "month",
				NextPlan: &NextPlan{
					LimitGB: 40,
					Groups:  []int64{grp.ID},
					Reset:   "month",
				},
			}
			gbErrs[idx] = db.SaveClient(c)
		}(i)
	}
	close(startGB)
	wg.Wait()

	okCount, quotaErrs = 0, 0
	for i, err := range gbErrs {
		switch {
		case err == nil:
			okCount++
		case errors.Is(err, ErrOwnerQuota):
			quotaErrs++
		default:
			t.Fatalf("gb writer %d unexpected err: %v", i, err)
		}
	}
	if okCount != 2 || quotaErrs != 3 {
		t.Fatalf("max_traffic_gb=100 (40GB each): expected 2 ok and 3 ErrOwnerQuota, got ok=%d quota=%d errs=%v", okCount, quotaErrs, gbErrs)
	}
	cnt, allocGB, _, err := db.OwnerQuotaUsage(ctx, resGB.ID)
	if err != nil || cnt != 2 || allocGB != 80 {
		t.Fatalf("OwnerQuotaUsage(res-gb) = (%d, %v, %v), want (2, 80, nil)", cnt, allocGB, err)
	}

	// 3. 10 GB active / 100 GB queued next_plan under 100 GB cap: resave unchanged + ApplyNextPlan renewal.
	resRenew := &Admin{
		Username:        "res-renew",
		PassHash:        "hash",
		Role:            "reseller",
		Enabled:         true,
		MaxClients:      5,
		MaxTrafficGB:    100,
		AllowedGroupIDs: []int64{grp.ID},
	}
	if err := db.CreateAdmin(resRenew); err != nil {
		t.Fatalf("CreateAdmin(res-renew): %v", err)
	}
	oid := resRenew.ID
	cRenew := &Client{
		Name:      "renew-10-100",
		Enabled:   true,
		OwnerID:   &oid,
		IPs:       []string{"192.0.2.50"},
		Groups:    []int64{grp.ID},
		LimitGB:   10,
		UsedBytes: 11_000_000_000,
		Reset:     "month",
		NextPlan: &NextPlan{
			LimitGB:      100,
			DurationDays: 30,
			Groups:       []int64{grp.ID},
			Reset:        "month",
		},
	}
	if err := db.SaveClient(cRenew); err != nil {
		t.Fatalf("SaveClient(10/100): %v", err)
	}
	// Re-save unchanged must succeed.
	if err := db.SaveClient(cRenew); err != nil {
		t.Fatalf("re-save unchanged 10/100 failed: %v", err)
	}
	renewed, ok, err := db.ApplyNextPlan(ctx, cRenew.ID, time.Now().UTC())
	if err != nil || !ok || renewed == nil || renewed.LimitGB != 100 || renewed.NextPlan != nil || renewed.UsedBytes != 0 {
		t.Fatalf("ApplyNextPlan(10/100) failed: renewed=%+v ok=%v err=%v", renewed, ok, err)
	}
	cnt, allocGB, _, err = db.OwnerQuotaUsage(ctx, resRenew.ID)
	if err != nil || cnt != 1 || allocGB != 100 {
		t.Fatalf("OwnerQuotaUsage after renewal = (%d, %v, %v), want (1, 100, nil)", cnt, allocGB, err)
	}

	// 4. Concurrent renewal (100GB -> 20GB) vs creating a new 80GB client under 100GB cap:
	// final allocation must never exceed 100GB regardless of scheduling order.
	renewed.UsedBytes = 101_000_000_000
	renewed.NextPlan = &NextPlan{LimitGB: 20, DurationDays: 30, Groups: []int64{grp.ID}, Reset: "month"}
	if err := db.SaveClient(renewed); err != nil {
		t.Fatalf("SaveClient(prep downgrade renewal): %v", err)
	}
	if err := db.AddClientUsage(map[int64]int64{renewed.ID: 101_000_000_000}); err != nil {
		t.Fatalf("AddClientUsage: %v", err)
	}

	var renewErr, createErr error
	var renewOK bool
	startRace := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-startRace
		_, renewOK, renewErr = db.ApplyNextPlan(ctx, renewed.ID, time.Now().UTC())
	}()
	go func() {
		defer wg.Done()
		<-startRace
		oid2 := resRenew.ID
		createErr = db.SaveClient(&Client{
			Name:    "new-80gb",
			Enabled: true,
			OwnerID: &oid2,
			IPs:     []string{"192.0.2.51"},
			Groups:  []int64{grp.ID},
			LimitGB: 80,
			Reset:   "month",
		})
	}()
	close(startRace)
	wg.Wait()

	if renewErr != nil || !renewOK {
		t.Fatalf("concurrent ApplyNextPlan failed: ok=%v err=%v", renewOK, renewErr)
	}
	if createErr != nil && !errors.Is(createErr, ErrOwnerQuota) {
		t.Fatalf("concurrent SaveClient(80GB) unexpected err: %v", createErr)
	}
	_, allocGB, _, err = db.OwnerQuotaUsage(ctx, resRenew.ID)
	if err != nil || allocGB > 100+1e-9 {
		t.Fatalf("reseller quota exceeded after concurrent renewal: allocGB=%v err=%v", allocGB, err)
	}
}

func TestTransferClientAuthIPConcurrencyAndStaticProtection(t *testing.T) {
	db := OpenTestDB(t)
	ctx := context.Background()

	alice := &Client{Name: "alice", Enabled: true, IPs: []string{"198.51.100.1"}, AllGroups: true, Reset: "month"}
	bob := &Client{Name: "bob", Enabled: true, IPs: []string{"198.51.100.2"}, AllGroups: true, Reset: "month"}
	if err := db.SaveClient(alice); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveClient(bob); err != nil {
		t.Fatal(err)
	}

	// Self-registering Alice's own static IP must NOT turn it into a stealable dynamic auth_ip.
	gotAlice, prev, err := db.TransferClientAuthIP(ctx, 0, alice.ID, "198.51.100.1")
	if err != nil || prev != nil || gotAlice.AuthIP != "" {
		t.Fatalf("self-registering static IP should stay static: got=%+v prev=%+v err=%v", gotAlice, prev, err)
	}
	// Bob still cannot steal Alice's static IP.
	if _, _, err := db.TransferClientAuthIP(ctx, 0, bob.ID, "198.51.100.1"); !errors.Is(err, ErrAddressConflict) {
		t.Fatalf("expected ErrAddressConflict for Bob claiming Alice's static IP, got %v", err)
	}

	// Alice dynamically claims 203.0.113.50 (with IPv4-mapped input normalized), then Bob transfers it via LWW.
	if got, _, err := db.TransferClientAuthIP(ctx, 0, alice.ID, "::ffff:203.0.113.50"); err != nil || got.AuthIP != "203.0.113.50" {
		t.Fatalf("Alice dynamic register failed: got=%+v err=%v", got, err)
	}
	gotBob, prevAlice, err := db.TransferClientAuthIP(ctx, 0, bob.ID, "203.0.113.50")
	if err != nil || prevAlice == nil || prevAlice.ID != alice.ID || prevAlice.AuthIP != "" || gotBob.AuthIP != "203.0.113.50" {
		t.Fatalf("Bob LWW transfer failed: bob=%+v prev=%+v err=%v", gotBob, prevAlice, err)
	}

	// Direct DB concurrency test (no panel portalMu): 8 clients racing TransferClientAuthIP on the same IP.
	racers := make([]*Client, 8)
	for i := range racers {
		c := &Client{Name: fmt.Sprintf("racer-%d", i), Enabled: true, IPs: []string{}, AllGroups: true, Reset: "month"}
		if err := db.SaveClient(c); err != nil {
			t.Fatal(err)
		}
		racers[i] = c
	}

	errs := make([]error, len(racers))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, c := range racers {
		wg.Add(1)
		go func(idx int, id int64) {
			defer wg.Done()
			<-start
			_, _, errs[idx] = db.TransferClientAuthIP(ctx, 0, id, "203.0.113.88")
		}(i, c.ID)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("racer %d TransferClientAuthIP failed: %v", i, err)
		}
	}

	all, err := db.Clients()
	if err != nil {
		t.Fatal(err)
	}
	authOwners, ipOwners := 0, 0
	for _, c := range all {
		if c.AuthIP == "203.0.113.88" {
			authOwners++
		}
		for _, ip := range c.IPs {
			if ip == "203.0.113.88" {
				ipOwners++
				if c.AuthIP != "203.0.113.88" {
					t.Fatalf("client %d has stale dynamic IP without auth_ip: %+v", c.ID, c)
				}
			}
		}
	}
	if authOwners != 1 || ipOwners != 1 {
		t.Fatalf("expected exactly 1 final owner, got authOwners=%d ipOwners=%d", authOwners, ipOwners)
	}

	var netOwners int
	if err := db.Pool.QueryRow(ctx, `SELECT count(*) FROM client_networks WHERE network && '203.0.113.88/32'::cidr`).Scan(&netOwners); err != nil {
		t.Fatal(err)
	}
	if netOwners != 1 {
		t.Fatalf("expected exactly 1 row in client_networks for 203.0.113.88, got %d", netOwners)
	}
}
