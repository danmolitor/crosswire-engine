// Package mcp implements the Crosswire Model Context Protocol (MCP) stdio
// server over engine.Verify / engine.VerifyBatch.
//
// Exposed both via `crosswire mcp` (the single-binary entrypoint) and the thin
// `cmd/crosswire-mcp` wrapper.
package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"

	"crosswire/engine"
)

const protocolVersion = "2024-11-05"

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"` // absent => notification
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ServeStdio reads newline-delimited JSON-RPC 2.0 requests from r and writes
// responses to w until EOF.
func ServeStdio(r io.Reader, w io.Writer, version string) {
	if version == "" {
		version = "dev"
	}
	in := bufio.NewScanner(r)
	in.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	out := bufio.NewWriter(w)
	defer out.Flush()

	for in.Scan() {
		line := in.Bytes()
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			continue // ignore unparseable input
		}

		result, rerr, isNotification := dispatch(req, version)
		if isNotification {
			continue // notifications get no response
		}
		writeJSON(out, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rerr})
	}
}

// ClientConfigSnippet returns a ready-to-paste MCP server configuration JSON
// snippet for Claude Code, Cursor, and other MCP hosts.
func ClientConfigSnippet() string {
	return `{
  "mcpServers": {
    "crosswire": {
      "command": "crosswire",
      "args": ["mcp"]
    }
  }
}`
}

// dispatch handles one request. Returns (result, error, isNotification).
func dispatch(req rpcRequest, version string) (any, *rpcError, bool) {
	notification := len(req.ID) == 0

	switch req.Method {
	case "initialize":
		return map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "crosswire", "version": version},
		}, nil, false

	case "notifications/initialized":
		return nil, nil, true

	case "ping":
		return map[string]any{}, nil, false

	case "tools/list":
		return map[string]any{"tools": []any{toolSchema()}}, nil, false

	case "tools/call":
		return callTool(req.Params), nil, false

	default:
		if notification {
			return nil, nil, true
		}
		return nil, &rpcError{Code: -32601, Message: "method not found: " + req.Method}, false
	}
}

func toolSchema() map[string]any {
	return map[string]any{
		"name":        "crosswire_verify",
		"description": "Independently verify cross-provider infrastructure contracts against live AWS, Cloudflare, and Google state. Returns a structured PASS/FAIL/UNKNOWN report.",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"domain": map[string]any{
					"type":        "string",
					"description": "The domain to verify, e.g. example.com",
				},
				"alb": map[string]any{
					"type":        "string",
					"description": "Optional ALB name. When set with domain, also runs ACM_SNI_ATTACHMENT.",
				},
				"cognito_pool": map[string]any{
					"type":        "string",
					"description": "Optional Cognito user pool id. Runs CALLBACK_REGISTERED (live unauthenticated probe to Google's authorize endpoint).",
				},
			},
		},
	}
}

func callTool(params json.RawMessage) map[string]any {
	var p struct {
		Name      string `json:"name"`
		Arguments struct {
			Domain      string `json:"domain"`
			ALB         string `json:"alb"`
			CognitoPool string `json:"cognito_pool"`
		} `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return textResult(true, "invalid params: "+err.Error())
	}
	if p.Name != "crosswire_verify" {
		return textResult(true, "unknown tool: "+p.Name)
	}

	target := engine.Target{}
	for k, v := range map[string]string{
		"domain":       p.Arguments.Domain,
		"alb":          p.Arguments.ALB,
		"cognito-pool": p.Arguments.CognitoPool,
	} {
		if v != "" {
			target[k] = v
		}
	}
	if len(target) == 0 {
		return textResult(true, "no target given (provide at least domain or cognito_pool)")
	}

	rep, err := engine.Verify(target)
	if err != nil {
		return textResult(true, "verify failed: "+err.Error())
	}

	b, _ := json.MarshalIndent(rep, "", "  ")
	return textResult(rep.OverallStatus == engine.StatusFail, string(b))
}

func textResult(isError bool, text string) map[string]any {
	return map[string]any{
		"content": []any{map[string]any{"type": "text", "text": text}},
		"isError": isError,
	}
}

func writeJSON(w *bufio.Writer, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	fmt.Fprintf(w, "%s\n", b)
	w.Flush()
}
