package dnssrv

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/abuse"
)

type evidenceWindow struct {
	start       time.Time
	samples     []abuse.Sample
	current     abuse.Sample
	first, last time.Time
	incident    bool
}

// Only complete, contiguous, post-startup samples can produce an incident.
// Bound both per-peer history and the evidence sent on the management channel.
func (s *Server) observePeer(ip netip.Addr, now time.Time, excess bool, token string) {
	a := &s.admission
	if a.abuse.Mode == "off" || a.abuse.Mode == "" || !ip.IsValid() {
		return
	}
	start := now.UTC().Truncate(abuse.Window)
	w := a.windows[ip]
	if w == nil {
		if len(a.windows) >= 8192 {
			if !now.Before(a.nextPrune) {
				a.nextPrune = now.Add(time.Minute)
				for k, v := range a.windows {
					if start.Sub(v.start) > abuse.Window {
						delete(a.windows, k)
					}
				}
			}
			if len(a.windows) >= 8192 {
				return
			}
		}
		w = &evidenceWindow{}
		a.windows[ip] = w
	}
	subject := "ip:" + ip.String()
	var identified, ambiguous bool
	if p := s.policy.Load(); p != nil {
		if c, ok := p.Client(ip); c != nil && ok {
			subject = fmt.Sprintf("client:%d", c.ID)
			identified = true
			// A static IP or CIDR cannot establish unique ownership behind NAT.
			ambiguous = token == ""
		} else if p.Whitelist {
			ambiguous = true
		}
		if token != "" {
			c, ok := p.ClientByToken(token)
			if !ok || c == nil || !identified || subject != fmt.Sprintf("client:%d", c.ID) {
				ambiguous = true
			}
		}
	}
	if !start.Equal(w.start) {
		if start.Sub(w.start) == abuse.Window && w.current.Complete {
			w.current.Saturated = w.last.Sub(w.first) >= time.Minute
			w.samples = append(w.samples, w.current)
			if len(w.samples) > 8 {
				w.samples = w.samples[1:]
			}
			d, ok := abuse.Detect(a.abuse, w.samples, 3000, 4, 6)
			if ok && !w.incident && len(a.events) < 128 {
				a.events = append(a.events, d)
			}
			w.incident = ok
		} else {
			w.samples = nil
			w.incident = false
		}
		w.current = abuse.Sample{Subject: subject, Address: ip, Start: start, Complete: !start.Before(a.started), Identified: identified}
		w.start = start
		w.first = time.Time{}
		w.last = time.Time{}
	}
	w.current.Ambiguous = w.current.Ambiguous || ambiguous || subject != w.current.Subject
	w.current.Volume++
	if excess {
		if w.first.IsZero() {
			w.first = now
		}
		w.last = now
	}
}

func (s *Server) Incidents(now time.Time) []abuse.Decision {
	a := &s.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.events[:0]
	for _, e := range a.events {
		if now.Before(e.End.Add(abuse.Window)) {
			out = append(out, e)
		}
	}
	a.events = out
	return append([]abuse.Decision(nil), out...)
}

func (s *Server) SetAbuse(c abuse.Config, actions []abuse.Action, revision int64) error {
	if c.Mode == "" {
		c.Mode = "report"
	}
	if err := c.Validate(); err != nil {
		return err
	}
	a := &s.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.windows == nil || revision != a.revision || c.Mode != a.abuse.Mode {
		a.started = time.Now()
		a.windows = make(map[netip.Addr]*evidenceWindow)
		a.events = nil
		a.revision = revision
	}
	a.abuse = c
	a.actions = make(map[netip.Addr]abuse.Action)
	for _, x := range actions {
		if x.ReleasedAt == nil && x.Action != "report" && !c.Excluded(x.Address) {
			a.actions[x.Address.Unmap()] = x
		}
	}
	a.throttles = make(map[netip.Addr]admissionBucket)
	return nil
}

func (s *Server) restricted(ip netip.Addr, now time.Time, token string) bool {
	a := &s.admission
	x, ok := a.actions[ip]
	if !ok || now.Before(x.IssuedAt) || !now.Before(x.ExpiresAt) || (a.abuse.Mode != "block" && a.abuse.Mode != "throttle") {
		return false
	}
	c, _ := s.ClientForIP(ip)
	if x.Identified {
		auth, valid := s.policy.Load().ClientByToken(token)
		if !valid || auth == nil || c == nil || auth.ID != c.ID || fmt.Sprintf("client:%d", c.ID) != x.Subject {
			return false
		}
	} else if c != nil || token != "" {
		return false
	}
	if x.Action == "block" && x.Identified && a.abuse.Mode == "block" {
		return true
	}
	b, allow := admissionTake(a.throttles[ip], now, 5, 10)
	a.throttles[ip] = b
	return !allow
}
