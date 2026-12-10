package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// RunStdioBridge forwards newline-delimited JSON-RPC 2.0 messages from stdin to a remote
// DNS-UI MCP HTTP endpoint and writes responses to stdout.
func RunStdioBridge(ctx context.Context, endpointURL, token string, insecure bool, in io.Reader, out io.Writer) error {
	endpointURL = strings.TrimSpace(endpointURL)
	token = strings.TrimSpace(token)
	if endpointURL == "" {
		return errors.New("MCP endpoint URL is required (--url or DNS_UI_URL)")
	}
	if token == "" {
		return errors.New("API token is required (--token or DNS_UI_TOKEN)")
	}
	if !strings.HasSuffix(endpointURL, "/mcp") {
		endpointURL = strings.TrimRight(endpointURL, "/") + "/api/v1/mcp"
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure},
	}
	client := &http.Client{Transport: tr, Timeout: 60 * time.Second}

	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), MaxBodyBytes)
	enc := json.NewEncoder(out)

	for sc.Scan() {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewReader(line))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)

		resp, err := client.Do(req)
		if err != nil {
			var parsed Request
			_ = json.Unmarshal(line, &parsed)
			if !isNotification(parsed.ID) {
				_ = enc.Encode(errResp(parsed.ID, CodeInternalError, "bridge transport error: "+err.Error()))
			}
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()

		if resp.StatusCode == http.StatusAccepted || len(bytes.TrimSpace(body)) == 0 {
			continue
		}
		if resp.StatusCode >= 400 && !json.Valid(body) {
			var parsed Request
			_ = json.Unmarshal(line, &parsed)
			if !isNotification(parsed.ID) {
				_ = enc.Encode(errResp(parsed.ID, CodeInternalError, fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))))
			}
			continue
		}
		if _, err := out.Write(append(bytes.TrimSpace(body), '\n')); err != nil {
			return err
		}
	}
	return sc.Err()
}
