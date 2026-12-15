package node

import "github.com/Sir-MmD/dns-ui/internal/engine"

func (s *Server) applyPacketWay(dc *engine.DNSConfig) error {
	if err := s.dns.SetAdmission(dc.Admission); err != nil {
		return err
	}
	if err := s.dns.SetAbuse(dc.Abuse, dc.Containment, dc.AdmissionRevision); err != nil {
		return err
	}
	return s.dns.SetSyntheticConfig(dc.Synthetic)
}
