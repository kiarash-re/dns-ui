package node

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Sir-MmD/dns-ui/internal/probe"
)

// The panel supplies a pinned artifact digest over the existing authenticated
// node channel. Nodes enforce the same size, path and public-address limits.
func (s *Server) downloadArtifact(w http.ResponseWriter, r *http.Request) {
	var spec probe.DownloadProbeSpec
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&spec); err != nil || spec.ExpectedSHA256 == "" || len(spec.ApprovedPaths) > 0 {
		http.Error(w, "invalid approved artifact", 400)
		return
	}
	if _, err := probe.ValidateDownloadTarget(spec); err != nil {
		http.Error(w, "invalid artifact target", 400)
		return
	}
	if !acquireProbe(w) {
		return
	}
	defer func() { <-probeSlots }()
	writeJSON(w, probe.ProbeDownload(r.Context(), spec))
}

func (c *Client) DownloadArtifact(ctx context.Context, spec probe.DownloadProbeSpec) (probe.DownloadProbeResult, error) {
	var out probe.DownloadProbeResult
	err := c.do(ctx, http.MethodPost, "/v1/probe/download", spec, &out)
	return out, err
}
