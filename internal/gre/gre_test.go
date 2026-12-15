package gre

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

type cmdCall struct {
	name string
	args []string
}

type fakeRunner struct {
	goos        string
	binaries    map[string]string
	files       map[string][]byte
	written     map[string][]byte
	calls       []cmdCall
	runHandler  func(name string, args []string) ([]byte, error)
}

func newFakeLinuxRunner() *fakeRunner {
	return &fakeRunner{
		goos: "linux",
		binaries: map[string]string{
			"ip":       "/sbin/ip",
			"modprobe": "/sbin/modprobe",
		},
		files: map[string][]byte{
			"/sys/module/ip_gre/initstate":            []byte("live\n"),
			"/sys/module/ip6_gre/initstate":           []byte("live\n"),
			"/proc/sys/net/ipv6/conf/all/disable_ipv6": []byte("0\n"),
		},
		written: map[string][]byte{},
	}
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	cp := append([]string(nil), args...)
	f.calls = append(f.calls, cmdCall{name: name, args: cp})
	if f.runHandler != nil {
		return f.runHandler(name, cp)
	}
	return nil, nil
}

func (f *fakeRunner) LookPath(file string) (string, error) {
	if p, ok := f.binaries[file]; ok {
		return p, nil
	}
	return "", errors.New("not found")
}

func (f *fakeRunner) ReadFile(path string) ([]byte, error) {
	if b, ok := f.files[path]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}

func (f *fakeRunner) WriteFile(path string, data []byte, _ os.FileMode) error {
	f.written[path] = append([]byte(nil), data...)
	return nil
}

func (f *fakeRunner) GOOS() string {
	return f.goos
}

func sampleGRE4Spec() Spec {
	return Spec{
		Mode:          ModeGRE4,
		Interface:     "dnsgre2",
		LocalOuterIP:  "203.0.113.10",
		RemoteOuterIP: "198.51.100.20",
		LocalInnerIP:  "10.250.2.1",
		PeerInnerIP:   "10.250.2.2",
		PrefixLen:     30,
		MTU:           1400,
		TTL:           64,
		Key:           4242,
		MSS:           1360,
	}
}

func sampleGRE6Spec() Spec {
	return Spec{
		Mode:          ModeGRE6,
		Interface:     "dnsgre3",
		LocalOuterIP:  "2001:db8:1::1",
		RemoteOuterIP: "2001:db8:2::2",
		LocalInnerIP:  "fd00:250:3::1",
		PeerInnerIP:   "fd00:250:3::2",
		PrefixLen:     126,
		MTU:           1380,
		TTL:           64,
		Key:           99,
		MSS:           1320,
	}
}

func TestApplyGRE4WithKeyAndMSS(t *testing.T) {
	r := newFakeLinuxRunner()
	r.runHandler = func(name string, args []string) ([]byte, error) {
		if name == "ip" && len(args) >= 2 && args[0] == "link" && args[1] == "del" {
			return []byte(`Cannot find device "dnsgre2"`), errors.New("exit status 1")
		}
		return nil, nil
	}
	mgr := NewManager(r)

	if err := mgr.Apply(context.Background(), sampleGRE4Spec()); err != nil {
		t.Fatalf("Apply() error: %v", err)
	}

	want := []cmdCall{
		{name: "ip", args: []string{"-o", "addr", "show"}},
		{name: "ip", args: []string{"-d", "-o", "link", "show"}},
		{name: "modprobe", args: []string{"ip_gre"}},
		{name: "ip", args: []string{"-d", "-o", "link", "show", "dev", "dnsgre2"}},
		{name: "ip", args: []string{"link", "del", "dev", "dnsgre2"}},
		{name: "ip", args: []string{"link", "add", "dnsgre2", "type", "gre", "local", "203.0.113.10", "remote", "198.51.100.20", "ttl", "64", "key", "4242"}},
		{name: "ip", args: []string{"link", "set", "dev", "dnsgre2", "mtu", "1400", "up"}},
		{name: "ip", args: []string{"addr", "replace", "10.250.2.1/30", "dev", "dnsgre2"}},
		{name: "ip", args: []string{"route", "replace", "10.250.2.0/30", "dev", "dnsgre2", "advmss", "1360"}},
	}
	if !reflect.DeepEqual(r.calls, want) {
		t.Fatalf("calls mismatch:\ngot:  %#v\nwant: %#v", r.calls, want)
	}
	if string(r.written["/proc/sys/net/ipv4/conf/dnsgre2/rp_filter"]) != "0\n" {
		t.Fatalf("expected rp_filter=0 write, got %q", string(r.written["/proc/sys/net/ipv4/conf/dnsgre2/rp_filter"]))
	}
}

func TestApplyGRE6InnerIPv6(t *testing.T) {
	r := newFakeLinuxRunner()
	mgr := NewManager(r)

	if err := mgr.Apply(context.Background(), sampleGRE6Spec()); err != nil {
		t.Fatalf("Apply() error: %v", err)
	}

	want := []cmdCall{
		{name: "ip", args: []string{"-o", "addr", "show"}},
		{name: "ip", args: []string{"-d", "-o", "link", "show"}},
		{name: "modprobe", args: []string{"ip6_gre"}},
		{name: "ip", args: []string{"-d", "-o", "link", "show", "dev", "dnsgre3"}},
		{name: "ip", args: []string{"link", "del", "dev", "dnsgre3"}},
		{name: "ip", args: []string{"link", "add", "dnsgre3", "type", "ip6gre", "local", "2001:db8:1::1", "remote", "2001:db8:2::2", "hoplimit", "64", "key", "99"}},
		{name: "ip", args: []string{"link", "set", "dev", "dnsgre3", "mtu", "1380", "up"}},
		{name: "ip", args: []string{"addr", "replace", "fd00:250:3::1/126", "dev", "dnsgre3"}},
		{name: "ip", args: []string{"route", "replace", "fd00:250:3::/126", "dev", "dnsgre3", "advmss", "1320"}},
	}
	if !reflect.DeepEqual(r.calls, want) {
		t.Fatalf("calls mismatch:\ngot:  %#v\nwant: %#v", r.calls, want)
	}
	if string(r.written["/proc/sys/net/ipv6/conf/dnsgre3/disable_ipv6"]) != "0\n" {
		t.Fatalf("expected disable_ipv6=0 write, got %q", string(r.written["/proc/sys/net/ipv6/conf/dnsgre3/disable_ipv6"]))
	}
}

func TestApplyGRE4InnerIPv6NoKeyNoMSS(t *testing.T) {
	r := newFakeLinuxRunner()
	spec := sampleGRE4Spec()
	spec.LocalInnerIP = "fd00:250:2::1"
	spec.PeerInnerIP = "fd00:250:2::2"
	spec.PrefixLen = 126
	spec.Key = 0
	spec.MSS = 0

	mgr := NewManager(r)
	if err := mgr.Apply(context.Background(), spec); err != nil {
		t.Fatalf("Apply() error: %v", err)
	}

	want := []cmdCall{
		{name: "ip", args: []string{"-o", "addr", "show"}},
		{name: "ip", args: []string{"-d", "-o", "link", "show"}},
		{name: "modprobe", args: []string{"ip_gre"}},
		{name: "ip", args: []string{"-d", "-o", "link", "show", "dev", "dnsgre2"}},
		{name: "ip", args: []string{"link", "del", "dev", "dnsgre2"}},
		{name: "ip", args: []string{"link", "add", "dnsgre2", "type", "gre", "local", "203.0.113.10", "remote", "198.51.100.20", "ttl", "64"}},
		{name: "ip", args: []string{"link", "set", "dev", "dnsgre2", "mtu", "1400", "up"}},
		{name: "ip", args: []string{"addr", "replace", "fd00:250:2::1/126", "dev", "dnsgre2"}},
	}
	if !reflect.DeepEqual(r.calls, want) {
		t.Fatalf("calls mismatch:\ngot:  %#v\nwant: %#v", r.calls, want)
	}
	if string(r.written["/proc/sys/net/ipv6/conf/dnsgre2/disable_ipv6"]) != "0\n" {
		t.Fatalf("expected disable_ipv6=0 write")
	}
}

func TestApplyRefusesNonGREInterface(t *testing.T) {
	r := newFakeLinuxRunner()
	r.runHandler = func(name string, args []string) ([]byte, error) {
		if name == "ip" && len(args) >= 4 && args[0] == "-d" && args[2] == "link" && args[3] == "show" {
			return []byte(`5: wg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue state UNKNOWN link/none wireguard`), nil
		}
		return nil, nil
	}
	spec := sampleGRE4Spec()
	spec.Interface = "wg0"
	mgr := NewManager(r)
	err := mgr.Apply(context.Background(), spec)
	if err == nil || !strings.Contains(err.Error(), "not a GRE tunnel") {
		t.Fatalf("expected refusal to overwrite non-GRE interface, got: %v", err)
	}
	for _, c := range r.calls {
		if c.name == "ip" && len(c.args) >= 2 && c.args[0] == "link" && c.args[1] == "del" {
			t.Fatalf("unexpected ip link del on non-GRE interface wg0")
		}
	}
}

func TestCheckHostConflictsInnerSubnetOverlap(t *testing.T) {
	r := newFakeLinuxRunner()
	r.runHandler = func(name string, args []string) ([]byte, error) {
		if name == "ip" && len(args) == 3 && args[0] == "-o" && args[1] == "addr" && args[2] == "show" {
			return []byte("4: gre3    inet 10.250.2.1/30 scope global gre3\\       valid_lft forever\n"), nil
		}
		return nil, nil
	}
	mgr := NewManager(r)
	err := mgr.CheckHostConflicts(context.Background(), sampleGRE4Spec())
	if err == nil || !strings.Contains(err.Error(), "overlaps with existing address") || !strings.Contains(err.Error(), "gre3") {
		t.Fatalf("expected inner subnet overlap error with gre3, got: %v", err)
	}

	// Same interface recreating itself must be allowed.
	selfSpec := sampleGRE4Spec()
	selfSpec.Interface = "gre3"
	if err := mgr.CheckHostConflicts(context.Background(), selfSpec); err != nil {
		t.Fatalf("expected self-interface recreation to be allowed, got: %v", err)
	}
}

func TestCheckHostConflictsOuterEndpointsAndKey(t *testing.T) {
	r := newFakeLinuxRunner()
	r.runHandler = func(name string, args []string) ([]byte, error) {
		if name == "ip" && len(args) == 4 && args[0] == "-d" && args[1] == "-o" && args[2] == "link" && args[3] == "show" {
			// Dotted-quad key 0.0.16.146 == 4242, plus a keyless tunnel on gre1.
			return []byte(
				"4: gre3@NONE: <POINTOPOINT,NOARP,UP> mtu 1400 link/gre 203.0.113.10 peer 198.51.100.20 gre remote 198.51.100.20 local 203.0.113.10 ttl 64 ikey 0.0.16.146 okey 0.0.16.146\n" +
					"5: gre1@NONE: <POINTOPOINT,NOARP,UP> mtu 1400 link/gre 203.0.113.10 peer 198.51.100.20 gre remote 198.51.100.20 local 203.0.113.10 ttl 64\n",
			), nil
		}
		return nil, nil
	}
	mgr := NewManager(r)

	// Same (local, remote, key=4242) must conflict with gre3.
	if err := mgr.CheckHostConflicts(context.Background(), sampleGRE4Spec()); err == nil || !strings.Contains(err.Error(), "gre3") {
		t.Fatalf("expected outer+key conflict with gre3, got: %v", err)
	}

	// Same (local, remote, key=0) must conflict with gre1.
	keyless := sampleGRE4Spec()
	keyless.Key = 0
	if err := mgr.CheckHostConflicts(context.Background(), keyless); err == nil || !strings.Contains(err.Error(), "gre1") {
		t.Fatalf("expected keyless outer conflict with gre1, got: %v", err)
	}

	// Different GRE key (20974) must coexist cleanly!
	uniqueKey := sampleGRE4Spec()
	uniqueKey.Key = 20974
	if err := mgr.CheckHostConflicts(context.Background(), uniqueKey); err != nil {
		t.Fatalf("expected unique GRE key to coexist, got: %v", err)
	}
}

func TestApplyCleanupOnPartialFailure(t *testing.T) {
	failSteps := []struct {
		name      string
		matchArgs func(args []string) bool
		wantErr   string
	}{
		{
			name:      "fail_link_set",
			matchArgs: func(args []string) bool { return len(args) >= 2 && args[0] == "link" && args[1] == "set" },
			wantErr:   "set MTU and bring link up",
		},
		{
			name:      "fail_addr_replace",
			matchArgs: func(args []string) bool { return len(args) >= 2 && args[0] == "addr" && args[1] == "replace" },
			wantErr:   "assign inner address",
		},
		{
			name:      "fail_route_replace",
			matchArgs: func(args []string) bool { return len(args) >= 2 && args[0] == "route" && args[1] == "replace" },
			wantErr:   "configure TCP MSS route",
		},
	}

	for _, tc := range failSteps {
		t.Run(tc.name, func(t *testing.T) {
			r := newFakeLinuxRunner()
			r.runHandler = func(name string, args []string) ([]byte, error) {
				if name == "ip" && tc.matchArgs(args) {
					return []byte("RTNETLINK answers: Operation not permitted"), errors.New("exit status 2")
				}
				return nil, nil
			}
			mgr := NewManager(r)
			err := mgr.Apply(context.Background(), sampleGRE4Spec())
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Apply() err = %v, want substring %q", err, tc.wantErr)
			}
			last := r.calls[len(r.calls)-1]
			wantCleanup := cmdCall{name: "ip", args: []string{"link", "del", "dev", "dnsgre2"}}
			if !reflect.DeepEqual(last, wantCleanup) {
				t.Fatalf("expected cleanup call %#v as last command, got %#v", wantCleanup, last)
			}
		})
	}
}

func TestApplyNonLinuxReturnsClearError(t *testing.T) {
	r := newFakeLinuxRunner()
	r.goos = "darwin"
	mgr := NewManager(r)

	err := mgr.Apply(context.Background(), sampleGRE4Spec())
	if err == nil || !strings.Contains(err.Error(), "require Linux") {
		t.Fatalf("expected non-Linux error, got %v", err)
	}
	if len(r.calls) != 0 {
		t.Fatalf("expected no commands executed on non-Linux, got %#v", r.calls)
	}
}

func TestDeleteIdempotentAndValidation(t *testing.T) {
	r := newFakeLinuxRunner()
	r.runHandler = func(name string, args []string) ([]byte, error) {
		return []byte(`Cannot find device "dnsgre2"`), errors.New("exit status 1")
	}
	mgr := NewManager(r)
	if err := mgr.Delete(context.Background(), "dnsgre2"); err != nil {
		t.Fatalf("expected missing device delete to succeed, got %v", err)
	}

	// Real error should propagate.
	r.runHandler = func(name string, args []string) ([]byte, error) {
		return []byte("Operation not permitted"), errors.New("exit status 2")
	}
	if err := mgr.Delete(context.Background(), "dnsgre2"); err == nil {
		t.Fatal("expected permission error to propagate")
	}

	// Injection / invalid name rejected before running any command.
	before := len(r.calls)
	if err := mgr.Delete(context.Background(), "dnsgre2;rm -rf /"); err == nil {
		t.Fatal("expected invalid iface name error")
	}
	if len(r.calls) != before {
		t.Fatal("expected no command executed for invalid iface name")
	}
}

func TestStatusParsingAndEnsure(t *testing.T) {
	r := newFakeLinuxRunner()
	r.files["/sys/class/net/dnsgre2/statistics/rx_bytes"] = []byte("12345\n")
	r.files["/sys/class/net/dnsgre2/statistics/tx_bytes"] = []byte("67890\n")
	r.files["/sys/class/net/dnsgre2/statistics/rx_packets"] = []byte("111\n")
	r.files["/sys/class/net/dnsgre2/statistics/tx_packets"] = []byte("222\n")

	linkLine := `12: dnsgre2@NONE: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1400 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\    link/gre 203.0.113.10 peer 198.51.100.20`
	addrLine := `12: dnsgre2    inet 10.250.2.1/30 scope global dnsgre2\       valid_lft forever preferred_lft forever`

	r.runHandler = func(name string, args []string) ([]byte, error) {
		if name == "ip" && len(args) >= 3 && args[0] == "-o" && args[1] == "link" {
			return []byte(linkLine), nil
		}
		if name == "ip" && len(args) >= 3 && args[0] == "-o" && args[1] == "addr" {
			return []byte(addrLine), nil
		}
		return nil, nil
	}

	mgr := NewManager(r)
	st := mgr.Status(context.Background(), "dnsgre2")
	if !st.Exists || !st.Up || st.MTU != 1400 || st.OperState != "UNKNOWN" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if !reflect.DeepEqual(st.Addrs, []string{"10.250.2.1/30"}) {
		t.Fatalf("unexpected addrs: %#v", st.Addrs)
	}
	if st.RxBytes != 12345 || st.TxBytes != 67890 || st.RxPackets != 111 || st.TxPackets != 222 {
		t.Fatalf("unexpected counters: %+v", st)
	}

	// Ensure should NOT recreate when everything matches.
	recreated, err := mgr.Ensure(context.Background(), sampleGRE4Spec())
	if err != nil || recreated {
		t.Fatalf("Ensure() = (%v, %v), want (false, nil)", recreated, err)
	}

	// Ensure SHOULD recreate when MTU mismatches.
	spec := sampleGRE4Spec()
	spec.MTU = 1380
	spec.MSS = 1340
	recreated, err = mgr.Ensure(context.Background(), spec)
	if err != nil || !recreated {
		t.Fatalf("Ensure() with MTU mismatch = (%v, %v), want (true, nil)", recreated, err)
	}

	// Missing interface returns Exists=false without error.
	r.runHandler = func(name string, args []string) ([]byte, error) {
		return []byte(`Device "dnsgre9" does not exist.`), errors.New("exit status 1")
	}
	missing := mgr.Status(context.Background(), "dnsgre9")
	if missing.Exists || missing.Error != "" {
		t.Fatalf("expected missing status without error, got %+v", missing)
	}
}

func TestPreflight(t *testing.T) {
	r := newFakeLinuxRunner()
	mgr := NewManager(r)

	res4 := mgr.Preflight(context.Background(), ModeGRE4)
	if !res4.OK || !res4.HasIPBinary || !res4.KernelModuleLoaded || !res4.CanManageLinks {
		t.Fatalf("expected healthy GRE4 preflight, got %+v", res4)
	}

	res6 := mgr.Preflight(context.Background(), ModeGRE6)
	if !res6.OK || !res6.IPv6Enabled {
		t.Fatalf("expected healthy GRE6 preflight, got %+v", res6)
	}

	// IPv6 disabled fails GRE6 preflight.
	r.files["/proc/sys/net/ipv6/conf/all/disable_ipv6"] = []byte("1\n")
	res6Disabled := mgr.Preflight(context.Background(), ModeGRE6)
	if res6Disabled.OK || res6Disabled.IPv6Enabled {
		t.Fatalf("expected GRE6 preflight to fail when IPv6 disabled, got %+v", res6Disabled)
	}

	// Missing kernel module produces warning (still OK when modprobe exists).
	delete(r.files, "/sys/module/ip_gre/initstate")
	resWarn := mgr.Preflight(context.Background(), ModeGRE4)
	if !resWarn.OK || resWarn.KernelModuleLoaded || len(resWarn.Warnings) == 0 {
		t.Fatalf("expected warning for unloaded module, got %+v", resWarn)
	}

	// Non-Linux fails preflight.
	r.goos = "darwin"
	resDarwin := mgr.Preflight(context.Background(), ModeGRE4)
	if resDarwin.OK || len(resDarwin.Errors) == 0 {
		t.Fatalf("expected non-Linux preflight failure, got %+v", resDarwin)
	}
}

func TestSpecValidateRejectsInjectionAndRoutingLoops(t *testing.T) {
	badSpecs := []Spec{
		func() Spec { s := sampleGRE4Spec(); s.Interface = "dnsgre1;id"; return s }(),
		func() Spec { s := sampleGRE4Spec(); s.Interface = "$(whoami)"; return s }(),
		func() Spec { s := sampleGRE4Spec(); s.Interface = "eth0"; return s }(),
		func() Spec { s := sampleGRE4Spec(); s.LocalOuterIP = "203.0.113.10 && id"; return s }(),
		func() Spec { s := sampleGRE4Spec(); s.RemoteOuterIP = "10.250.2.2"; return s }(), // routing loop
		func() Spec { s := sampleGRE6Spec(); s.LocalOuterIP = "fe80::1"; return s }(),
	}
	r := newFakeLinuxRunner()
	mgr := NewManager(r)
	for i, s := range badSpecs {
		if err := mgr.Apply(context.Background(), s); err == nil {
			t.Fatalf("case %d: expected validation error, got nil", i)
		}
	}
	if len(r.calls) != 0 {
		t.Fatalf("expected zero commands executed for invalid specs, got %#v", r.calls)
	}
}
