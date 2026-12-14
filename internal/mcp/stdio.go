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

const maxBridgeRespBytes = 4 << 20 // 4 MiB

// RunStdioBridge forwards newline-delimited JSON-RPC 2.0 messages from stdin to a remote
// DNS-UI MCP HTTP endpoint and writes responses to stdout.
func RunStdioBridge(ctx context.Context, endpointURL, token string, insecure bool, in io.Reader, out io.Writer) error {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure},
	}
	client := &http.Client{Transport: tr, Timeout: 60 * time.Second}
	return runStdioBridge(ctx, client, endpointURL, token, in, out)
}

func runStdioBridge(ctx context.Context, client *http.Client, endpointURL, token string, in io.Reader, out io.Writer) error {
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

		var parsed Request
		_ = json.Unmarshal(line, &parsed)
		notify := isNotification(parsed.ID)

		emitErr := func(code int, msg string) error {
			if notify {
				return nil
			}
			return enc.Encode(errResp(parsed.ID, code, msg))
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewReader(line))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)

		resp, err := client.Do(req)
		if err != nil {
			if err := emitErr(CodeInternalError, "bridge transport error: "+err.Error()); err != nil {
				return err
			}
			continue
		}

		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBridgeRespBytes+1))
		resp.Body.Close()

		if readErr != nil {
			if err := emitErr(CodeInternalError, "bridge read error: "+readErr.Error()); err != nil {
				return err
			}
			continue
		}
		if len(body) > maxBridgeRespBytes {
			if err := emitErr(CodeInternalError, fmt.Sprintf("upstream response exceeded %d bytes", maxBridgeRespBytes)); err != nil {
				return err
			}
			continue
		}

		if notify {
			continue
		}

		trimmed := bytes.TrimSpace(body)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			if len(trimmed) == 0 {
				if err := emitErr(CodeInternalError, fmt.Sprintf("HTTP %d: %s", resp.StatusCode, http.StatusText(resp.StatusCode))); err != nil {
					return err
				}
				continue
			}
			var rpcResp Response
			if json.Unmarshal(trimmed, &rpcResp) == nil && rpcResp.JSONRPC == "2.0" && rpcResp.Error != nil {
				if err := emitErr(rpcResp.Error.Code, rpcResp.Error.Message); err != nil {
					return err
				}
				continue
			}
			if err := emitErr(CodeInternalError, fmt.Sprintf("HTTP %d: %s", resp.StatusCode, string(trimmed))); err != nil {
				return err
			}
			continue
		}

		if len(trimmed) == 0 {
			if err := emitErr(CodeInternalError, fmt.Sprintf("empty upstream response (HTTP %d)", resp.StatusCode)); err != nil {
				return err
			}
			continue
		}

		var compacted bytes.Buffer
		if err := json.Compact(&compacted, trimmed); err != nil {
			if err := emitErr(CodeInternalError, "invalid JSON in upstream response"); err != nil {
				return err
			}
			continue
		}
		compacted.WriteByte('\n')
		if _, err := out.Write(compacted.Bytes()); err != nil {
			return err
		}
	}
	return sc.Err()
}
