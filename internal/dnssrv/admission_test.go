package dnssrv

import (
	"net/netip"
	"testing"
	"time"
)

func TestAdmissionSharedRefillAndExpiry(t *testing.T) {
	s := &Server{}
	now := time.Unix(100, 0)
	s.admission.now = func() time.Time { return now }
	if err := s.SetAdmission(AdmissionConfig{Mode: "enforce", QPS: 1, Burst: 2}); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("192.0.2.1")
	mapped := netip.MustParseAddr("::ffff:192.0.2.1")
	if !s.admit(ip, "udp") || !s.admit(mapped, "tcp") || s.admit(ip, "doh") {
		t.Fatal("shared burst")
	}
	now = now.Add(time.Second)
	if !s.admit(ip, "dot") || s.admit(ip, "udp") {
		t.Fatal("refill")
	}
	now = now.Add(admissionIdle)
	if !s.admit(ip, "udp") || !s.admit(ip, "udp") {
		t.Fatal("expiry")
	}
}
func TestAdmissionOverflowObserveAndHooks(t *testing.T) {
	s := &Server{}
	now := time.Unix(100, 0)
	s.admission.now = func() time.Time { return now }
	if err := s.SetAdmission(AdmissionConfig{Mode: "observe", QPS: 1, Burst: 1, Exceptions: []string{"2001:db8::/32"}}); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("2001:db9::1")
	n := 0
	s.SetSaturation(func(netip.Addr) { n++ })
	if !s.admit(ip, "udp") || !s.admit(ip, "tcp") || n != 1 {
		t.Fatal("observe")
	}
	for i := 0; i < admissionMaxBuckets+100; i++ {
		s.admit(netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xba, byte(i >> 8), byte(i)}), "udp")
	}
	if len(s.admission.buckets) > admissionMaxBuckets {
		t.Fatal("unbounded buckets")
	}
	s.SetContainment(func(a netip.Addr) bool { return a == ip })
	if s.admit(ip, "doh") {
		t.Fatal("containment")
	}
	if err := s.SetAdmission(AdmissionConfig{Mode: "off"}); err != nil {
		t.Fatal(err)
	}
	s.SetContainment(nil)
	if !s.admit(ip, "udp") {
		t.Fatal("live disable")
	}
}
