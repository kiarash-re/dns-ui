package panel

import (
	"context"
	"errors"
	"strings"

	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

// Only exact host/path/digest tuples explicitly provisioned by the operator
// can cause outbound transfers. Rechecks use the same pinned range.
func (p *Panel) approvedArtifact(ctx context.Context, n *store.Node, request probe.DownloadProbeSpec) (probe.DownloadProbeResult, error) {
	unavailable := probe.DownloadProbeResult{Domain: request.Host, Outcome: "unknown", FailureReason: "artifact_unavailable"}
	var approved map[string]probe.DownloadProbeSpec
	if err := p.DB.GetJSON("packetway.c.artifacts", &approved); err != nil {
		return unavailable, err
	}
	host, ok := probe.Domain(request.Host)
	spec, found := approved[host]
	if !ok || !found || n == nil || spec.Host != host || spec.Path != request.Path || spec.ExpectedSHA256 == "" || len(spec.ApprovedPaths) > 0 || (request.ExpectedSHA256 != "" && !strings.EqualFold(request.ExpectedSHA256, spec.ExpectedSHA256)) {
		return unavailable, errors.New("artifact not approved")
	}
	if _, err := probe.ValidateDownloadTarget(spec); err != nil {
		return unavailable, err
	}
	if n.Local {
		return probe.ProbeDownload(ctx, spec), nil
	}
	if p.nodes == nil {
		return unavailable, errors.New("node manager unavailable")
	}
	c, err := p.nodes.clientFor(n.ID)
	if err != nil {
		return unavailable, err
	}
	return c.DownloadArtifact(ctx, spec)
}

func (p *Panel) bindApprovedArtifacts() {
	RegisterDownloadEvidenceProber(p, p.approvedArtifact)
	var approved map[string]probe.DownloadProbeSpec
	if err := p.DB.GetJSON("packetway.c.artifacts", &approved); err != nil {
		p.Log.Warn("approved artifact configuration unavailable", "comp", "analytics")
		return
	}
	paths := map[string][]string{}
	for host, spec := range approved {
		if _, err := probe.ValidateDownloadTarget(spec); err == nil && spec.Host == host && spec.ExpectedSHA256 != "" && len(spec.ApprovedPaths) == 0 {
			paths[host] = []string{spec.Path}
		}
	}
	RegisterApprovedDownloadArtifacts(p, paths)
}
