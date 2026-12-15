package panel

import (
	"context"
	"time"
)

// MonitorReport reads the last published sample without triggering network work.
// Re-check operator decisions because they can change between monitoring cycles.
type MonitorReport struct {
	Path      *PathEvidenceSummary     `json:"path,omitempty"`
	CheckedAt int64                    `json:"checked_at,omitempty"`
	Findings  []MonitorEvidenceFinding `json:"findings"`
	Coverage  ReportCoverage           `json:"coverage"`
	Stale     bool                     `json:"stale"`
}

func (p *Panel) MonitorReport(ctx context.Context) (MonitorReport, error) {
	out := MonitorReport{Findings: []MonitorEvidenceFinding{}, Stale: true}
	if path := p.MonitorPathEvidence(time.Now()); path.Enabled {
		out.Path = &path
	}
	settings, err := p.monitoring()
	if err != nil || !settings.Enabled {
		return out, err
	}
	p.monitor.mu.RLock()
	if settings.Revision != p.monitor.revision {
		p.monitor.mu.RUnlock()
		return out, nil
	}
	sampled := p.monitor.evidenceAt
	rows := p.monitor.evidenceFindings
	out.Coverage = p.monitor.evidenceCoverage
	out.Coverage.Gaps = append([]string(nil), out.Coverage.Gaps...)
	p.monitor.mu.RUnlock()
	if out.Path != nil {
		mergePathCoverageIntoReport(&out.Coverage, p.PathHealthReport(time.Now()))
	}
	if sampled.IsZero() {
		return out, nil
	}
	now := time.Now()
	out.CheckedAt = sampled.UnixMilli()
	out.Stale = sampled.After(now) || now.Sub(sampled) > 2*settings.interval()
	if len(rows) == 0 {
		return out, nil
	}
	names := make([]string, 0, len(rows)*2)
	for _, f := range rows {
		names = append(names, f.Domain, FoldWildcardDomain(f.Domain))
	}
	probes, err := p.DB.GetDomainProbesMap(ctx, names)
	if err != nil {
		return out, err
	}
	groups, err := p.DB.Groups()
	if err != nil {
		return out, err
	}
	policy, err := p.buildMonitorSuppression(now, groups, probes)
	if err != nil {
		return out, err
	}
	for _, f := range rows {
		if skip, _ := policy.suppressed(f.GroupID, f.Domain); !skip {
			out.Findings = append(out.Findings, f)
		}
	}
	return out, nil
}
