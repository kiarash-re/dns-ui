package mcp

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// MaxBodyBytes caps a single MCP JSON-RPC request payload.
const MaxBodyBytes = 128 << 10 // 128 KiB

// ServeHTTP handles an MCP Streamable HTTP request (POST JSON-RPC 2.0).
// Authentication must be verified by the caller before invoking ServeHTTP.
func (s *Server) ServeHTTP(rw http.ResponseWriter, r *http.Request, readOnly bool) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", "POST")
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Reject cross-origin browser requests to protect against DNS rebinding / CSRF.
	if orig := strings.TrimSpace(r.Header.Get("Origin")); orig != "" {
		if !sameOrigin(orig, r.Host) {
			writeRPC(rw, http.StatusForbidden, errResp(nil, CodeForbidden, "cross-origin MCP requests are not allowed"))
			return
		}
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes+1))
	if err != nil {
		writeRPC(rw, http.StatusBadRequest, errResp(nil, CodeParseError, "failed to read request body"))
		return
	}
	if len(body) > MaxBodyBytes {
		writeRPC(rw, http.StatusRequestEntityTooLarge, errResp(nil, CodeInvalidRequest, "request body exceeds 128 KiB limit"))
		return
	}

	var req Request
	if err := json.Unmarshal(body, &req); err != nil {
		writeRPC(rw, http.StatusBadRequest, errResp(nil, CodeParseError, "invalid JSON: "+err.Error()))
		return
	}

	resp := s.Handle(r.Context(), &req, readOnly)
	if resp == nil {
		rw.WriteHeader(http.StatusAccepted)
		return
	}
	writeRPC(rw, http.StatusOK, resp)
}

func sameOrigin(origin, host string) bool {
	o := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(origin), "https://"), "http://")
	if i := strings.IndexByte(o, '/'); i >= 0 {
		o = o[:i]
	}
	return o == strings.ToLower(host)
}

func writeRPC(rw http.ResponseWriter, status int, resp *Response) {
	rw.Header().Set("Content-Type", "application/json")
	rw.Header().Set("Cache-Control", "no-store")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(resp)
}
