// Package mcp implements the Crosswire Model Context Protocol (MCP) stdio
// server over engine.VerifyBatch and internal/config.
//
// Exposed both via `crosswire mcp` (the single-binary entrypoint) and the thin
// `cmd/crosswire-mcp` wrapper. Exposes two read-only tools:
//   - crosswire_list_contracts: discover supported contracts, required inputs,
//     minimum permissions, coverage boundaries, and configured environments.
//   - crosswire_verify: evaluate contracts using crosswire.yaml and/or explicit
//     target/assertion parameters, returning the structured PASS/FAIL/UNKNOWN
//     Report as JSON.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"crosswire/engine"
	"crosswire/internal/config"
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
		return map[string]any{
			"tools": []any{
				listContractsToolSchema(),
				verifyToolSchema(),
			},
		}, nil, false

	case "tools/call":
		return callTool(req.Params), nil, false

	default:
		if notification {
			return nil, nil, true
		}
		return nil, &rpcError{Code: -32601, Message: "method not found: " + req.Method}, false
	}
}

func listContractsToolSchema() map[string]any {
	return map[string]any{
		"name":        "crosswire_list_contracts",
		"description": "List all supported Crosswire infrastructure contracts, their kind (relational/behavioral/assertion), required and optional inputs, minimum read-only permissions, out-of-scope boundaries, and any environments configured in crosswire.yaml.",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"config_path": map[string]any{
					"type":        "string",
					"description": "Optional path to a v2 crosswire.yaml file (default: ./crosswire.yaml if present).",
				},
				"kind": map[string]any{
					"type":        "string",
					"enum":        []string{"relational", "behavioral", "assertion"},
					"description": "Optional filter by contract kind.",
				},
				"provider": map[string]any{
					"type":        "string",
					"description": "Optional filter by provider name (e.g. aws, cloudflare, google).",
				},
			},
		},
	}
}

func verifyToolSchema() map[string]any {
	strProp := func(desc string) map[string]any {
		return map[string]any{"type": "string", "description": desc}
	}
	strArrProp := func(desc string) map[string]any {
		return map[string]any{
			"type":        "array",
			"items":       map[string]any{"type": "string"},
			"description": desc,
		}
	}

	return map[string]any{
		"name":        "crosswire_verify",
		"description": "Independently verify cross-provider infrastructure contracts against live provider state (read-only). Auto-loads ./crosswire.yaml if present, supports multi-environment and contract filtering, and accepts explicit target/assertion overrides. Returns a structured PASS/FAIL/UNKNOWN report.",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"config_path":       strProp("Optional path to a v2 crosswire.yaml file (default: ./crosswire.yaml if present)."),
				"environments":      strArrProp("Optional list of environment names from crosswire.yaml to verify (default: all configured)."),
				"contracts":         strArrProp("Optional list of contract names to run (e.g. [\"acm-dns-validation\", \"acm-sni-attachment\"]); omit to run all applicable."),
				"aws_profile":       strProp("Optional AWS profile override (takes precedence over env and config)."),
				"aws_region":        strProp("Optional AWS region override (takes precedence over env and config)."),
				"cf_zone":           strProp("Optional Cloudflare zone override."),
				"domain":            strProp("Target domain for ACM_DNS_VALIDATION / ACM_SNI_ATTACHMENT."),
				"alb":               strProp("Target ALB name for ACM_SNI_ATTACHMENT / ALB_ROUTES_TO_TG."),
				"target_group":      strProp("Intended target group name for ALB_ROUTES_TO_TG (call-time assertion)."),
				"ec2":               strProp("Target EC2 instance id or Name tag for EC2_INSTANCE_PROFILE."),
				"instance_profile":  strProp("Intended IAM instance profile name for EC2_INSTANCE_PROFILE (call-time assertion)."),
				"iam_role":          strProp("Target IAM role name for GITHUB_OIDC_ASSUMES_ROLE."),
				"github_repo":       strProp("Target GitHub repository (owner/repo) for GITHUB_OIDC_ASSUMES_ROLE."),
				"github_branch":     strProp("Optional GitHub branch for GITHUB_OIDC_ASSUMES_ROLE."),
				"github_workflow":   strProp("Optional local path to .github/workflows/*.yml for two-sided OIDC verification (id-token: write, role-to-assume, and exact environment/branch/PR sub claims)."),
				"security_group":    strProp("Target security group id or name for SECURITY_GROUP_PORTS."),
				"expect_ports":      strProp("Comma-separated expected inbound ports for SECURITY_GROUP_PORTS, e.g. \"22,443\"."),
				"ssm_param":         strProp("Target SSM Parameter Store name for SSM_PARAMETER."),
				"expect_value":      strProp("Asserted parameter value for SSM_PARAMETER (redacted in output)."),
				"cf_record":         strProp("Target Cloudflare CNAME record name for DNS_CNAME."),
				"cf_expect_target":  strProp("Asserted CNAME target for DNS_CNAME."),
				"cf_expect_proxied": strProp("Optional asserted proxy status for DNS_CNAME (\"true\" or \"false\")."),
				"cognito_pool":      strProp("Target Cognito user pool id for CALLBACK_REGISTERED."),
				"tls_host":          strProp("HTTPS hostname for TLS_LIVE_PRESENTATION."),
				"tls_min_days":      strProp("Optional minimum remaining validity days for TLS_LIVE_PRESENTATION (default: \"14\")."),
				"dns_zone":          strProp("DNS zone name for DNS_DELEGATION_HEALTH."),
				"email_domain":      strProp("Domain name for EMAIL_AUTH_DNS."),
				"resend_domain":     strProp("Resend sending domain name or id for RESEND_DNS_VERIFICATION."),
				"stripe_webhook":    strProp("Stripe webhook endpoint id (we_...) or URL for STRIPE_WEBHOOK_REACHABILITY."),
				"vercel_domain":     strProp("Vercel custom domain for VERCEL_CLOUDFLARE_DNS."),
				"railway_domain":    strProp("Railway custom domain for RAILWAY_CLOUDFLARE_DNS."),
				"deployment":        strProp("Deployment identity (vercel:<project>:<target> or railway:<project>/<env>/<service>) for API_ENDPOINT_ALIGNMENT, STRIPE_ENVIRONMENT_ALIGNMENT, and EMAIL_SENDER_ALIGNMENT."),
				"api_var":           strProp("Optional API URL env var name for API_ENDPOINT_ALIGNMENT."),
				"target_deployment": strProp("Optional target backend deployment ID for API_ENDPOINT_ALIGNMENT."),
				"peer_deployment":   strProp("Optional linked peer deployment ID for STRIPE_ENVIRONMENT_ALIGNMENT."),
				"sender_domain":     strProp("Optional explicit email sender domain for EMAIL_SENDER_ALIGNMENT."),
				"frontend_origin":   strProp("Frontend origin (https://...) for FRONTEND_API_CORS."),
				"api_url":           strProp("API URL (https://...) for FRONTEND_API_CORS."),
				"cors_method":       strProp("Optional HTTP method for FRONTEND_API_CORS preflight (default: POST)."),
				"cors_headers":      strProp("Optional requested headers for FRONTEND_API_CORS preflight (default: authorization,content-type)."),
				"cors_credentials":  strProp("Optional \"true\" to require Access-Control-Allow-Credentials: true for FRONTEND_API_CORS."),
			},
		},
	}
}

func callTool(params json.RawMessage) map[string]any {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return textResult(true, "invalid params: "+err.Error())
	}

	switch p.Name {
	case "crosswire_list_contracts":
		return callListContracts(p.Arguments)
	case "crosswire_verify":
		return callVerify(p.Arguments)
	default:
		return textResult(true, "unknown tool: "+p.Name)
	}
}

func callListContracts(raw json.RawMessage) map[string]any {
	var args struct {
		ConfigPath string `json:"config_path"`
		Kind       string `json:"kind"`
		Provider   string `json:"provider"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			return textResult(true, "invalid arguments: "+err.Error())
		}
	}

	all := engine.ContractMetas()
	filtered := make([]engine.ContractMeta, 0, len(all))
	for _, m := range all {
		if args.Kind != "" && string(m.Kind) != strings.ToLower(strings.TrimSpace(args.Kind)) {
			continue
		}
		if args.Provider != "" && !slices.Contains(m.Providers, strings.ToLower(strings.TrimSpace(args.Provider))) {
			continue
		}
		filtered = append(filtered, m)
	}

	cfgPath := args.ConfigPath
	required := cfgPath != ""
	if cfgPath == "" {
		cfgPath = config.DefaultPath
	}

	out := map[string]any{
		"contracts": filtered,
	}
	if cfg, err := config.Load(cfgPath, required); err != nil {
		if required {
			return textResult(true, "config error: "+err.Error())
		}
		out["config_note"] = err.Error()
	} else if cfg != nil {
		out["config_path"] = cfgPath
		out["environments"] = cfg.EnvironmentNames()
	}

	b, _ := json.MarshalIndent(out, "", "  ")
	return textResult(false, string(b))
}

func callVerify(raw json.RawMessage) map[string]any {
	var args struct {
		ConfigPath      string   `json:"config_path"`
		Environments    []string `json:"environments"`
		Contracts       []string `json:"contracts"`
		AWSProfile      string   `json:"aws_profile"`
		AWSRegion       string   `json:"aws_region"`
		CFZone          string   `json:"cf_zone"`
		Domain          string   `json:"domain"`
		ALB             string   `json:"alb"`
		TargetGroup     string   `json:"target_group"`
		EC2             string   `json:"ec2"`
		InstanceProfile string   `json:"instance_profile"`
		IAMRole         string   `json:"iam_role"`
		GitHubRepo      string   `json:"github_repo"`
		GitHubBranch    string   `json:"github_branch"`
		GitHubWorkflow  string   `json:"github_workflow"`
		SecurityGroup   string   `json:"security_group"`
		ExpectPorts     string   `json:"expect_ports"`
		SSMParam        string   `json:"ssm_param"`
		ExpectValue     string   `json:"expect_value"`
		CFRecord        string   `json:"cf_record"`
		CFExpectTarget  string   `json:"cf_expect_target"`
		CFExpectProxied string   `json:"cf_expect_proxied"`
		CognitoPool     string   `json:"cognito_pool"`
		TLSHost         string   `json:"tls_host"`
		TLSMinDays      string   `json:"tls_min_days"`
		DNSZone         string   `json:"dns_zone"`
		EmailDomain     string   `json:"email_domain"`
		ResendDomain    string   `json:"resend_domain"`
		StripeWebhook   string   `json:"stripe_webhook"`
		VercelDomain     string   `json:"vercel_domain"`
		RailwayDomain    string   `json:"railway_domain"`
		Deployment       string   `json:"deployment"`
		APIVar           string   `json:"api_var"`
		TargetDeployment string   `json:"target_deployment"`
		PeerDeployment   string   `json:"peer_deployment"`
		SenderDomain     string   `json:"sender_domain"`
		FrontendOrigin   string   `json:"frontend_origin"`
		APIURL           string   `json:"api_url"`
		CORSMethod       string   `json:"cors_method"`
		CORSHeaders      string   `json:"cors_headers"`
		CORSCredentials  string   `json:"cors_credentials"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			return textResult(true, "invalid arguments: "+err.Error())
		}
	}

	ov := config.Overrides{
		AWSProfile:      args.AWSProfile,
		AWSRegion:       args.AWSRegion,
		CloudflareZone:  args.CFZone,
		Domain:          args.Domain,
		ALB:             args.ALB,
		TargetGroup:     args.TargetGroup,
		EC2:             args.EC2,
		InstanceProfile: args.InstanceProfile,
		IAMRole:         args.IAMRole,
		GitHubRepo:      args.GitHubRepo,
		GitHubBranch:    args.GitHubBranch,
		GitHubWorkflow:  args.GitHubWorkflow,
		SecurityGroup:   args.SecurityGroup,
		ExpectPorts:     args.ExpectPorts,
		SSMParam:        args.SSMParam,
		ExpectValue:     args.ExpectValue,
		CFRecord:        args.CFRecord,
		CFExpectTarget:  args.CFExpectTarget,
		CFExpectProxied: args.CFExpectProxied,
		CognitoPool:     args.CognitoPool,
		TLSHost:         args.TLSHost,
		TLSMinDays:      args.TLSMinDays,
		DNSZone:         args.DNSZone,
		EmailDomain:     args.EmailDomain,
		ResendDomain:    args.ResendDomain,
		StripeWebhook:   args.StripeWebhook,
		VercelDomain:     args.VercelDomain,
		RailwayDomain:    args.RailwayDomain,
		Deployment:       args.Deployment,
		APIVar:           args.APIVar,
		TargetDeployment: args.TargetDeployment,
		PeerDeployment:   args.PeerDeployment,
		SenderDomain:     args.SenderDomain,
		FrontendOrigin:   args.FrontendOrigin,
		APIURL:           args.APIURL,
		CORSMethod:       args.CORSMethod,
		CORSHeaders:      args.CORSHeaders,
		CORSCredentials:  args.CORSCredentials,
	}

	// Only auto-load ./crosswire.yaml when config_path is explicit OR no direct
	// addressing overrides were supplied (so ad-hoc calls with explicit args
	// aren't blocked by an unrelated local file).
	var cfg *config.File
	if args.ConfigPath != "" || !ov.HasAddressingOverride() {
		path := args.ConfigPath
		required := path != ""
		if path == "" {
			path = config.DefaultPath
		}
		var err error
		cfg, err = config.Load(path, required)
		if err != nil {
			return textResult(true, "config: "+err.Error())
		}
	}

	runs, err := cfg.BuildRuns(args.Environments, ov, len(args.Contracts) > 0)
	if err != nil {
		return textResult(true, err.Error())
	}
	if len(runs) == 0 {
		return textResult(true, "no target given — provide a v2 crosswire.yaml (or config_path) and/or explicit target parameters (call crosswire_list_contracts to see required keys)")
	}

	rep, err := engine.VerifyBatch(context.Background(), runs, cfg.BaseRunConfig(ov), args.Contracts)
	if err != nil {
		return textResult(true, "verify failed: "+err.Error())
	}

	// A completed verification is a successful tool execution regardless of
	// PASS/FAIL/UNKNOWN; reserve isError=true for failures to execute the
	// verification itself (bad arguments, unreadable config, unknown contract).
	b, _ := json.MarshalIndent(rep, "", "  ")
	return textResult(false, string(b))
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
