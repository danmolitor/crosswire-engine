// Command crosswire-mcp is the smallest possible MCP server over engine.Verify.
//
// It speaks the Model Context Protocol over stdio (newline-delimited JSON-RPC
// 2.0) and exposes exactly one tool, crosswire_verify, with one parameter,
// domain. The tool calls the same engine.Verify as the CLI and returns the same
// Report as JSON. It is deliberately unadorned — it exists so an agent can call
// the verifier.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"

	"github.com/joho/godotenv"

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

func main() {
	// Load .env from the working dir if present; real environment variables
	// already set take precedence (Load does not override).
	_ = godotenv.Load()

	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	out := bufio.NewWriter(os.Stdout)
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

		result, rerr, isNotification := dispatch(req)
		if isNotification {
			continue // notifications get no response
		}
		writeJSON(out, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rerr})
	}
}

// dispatch handles one request. Returns (result, error, isNotification).
func dispatch(req rpcRequest) (any, *rpcError, bool) {
	notification := len(req.ID) == 0

	switch req.Method {
	case "initialize":
		return map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "crosswire", "version": "0.1.0"},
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
		"description": "Independently verify that a domain's AWS ACM certificate and its Cloudflare DNS validation record agree. Returns a PASS/FAIL report.",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"domain": map[string]any{
					"type":        "string",
					"description": "The domain to verify, e.g. example.com",
				},
				"alb": map[string]any{
					"type":        "string",
					"description": "Optional ALB name. When set, also runs the ACM_SNI_ATTACHMENT contract (is the cert actually attached to this load balancer's HTTPS listener).",
				},
				"cognito_pool": map[string]any{
					"type":        "string",
					"description": "Optional Cognito user pool id. Runs CALLBACK_REGISTERED, which makes a live unauthenticated probe to Google's authorize endpoint to check the pool's idpresponse URL is a registered redirect URI for its Google client.",
				},
			},
		},
	}
}

// callTool runs crosswire_verify and returns an MCP tools/call result. On any
// failure it returns an isError result rather than a protocol error, so the
// agent sees the message.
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
		return textResult(true, "no target given (provide at least domain, or cognito_pool+google_creds, etc.)")
	}

	rep, err := engine.Verify(target)
	if err != nil {
		return textResult(true, "verify failed: "+err.Error())
	}

	// A completed verification is a successful tool call regardless of verdict;
	// the JSON carries the real status. Flag isError only on FAIL so an
	// agent-loop reacts to a genuine contract break, not an UNKNOWN it should
	// investigate rather than treat as a tool error.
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
