// Command crosswire is the single-binary CLI shell over the Crosswire engine:
//
//	crosswire verify [--config crosswire.yaml] [--env prod,staging] [--contract <name>] [--json] [flags…]
//	crosswire setup [--config crosswire.yaml]
//	crosswire permissions [--config crosswire.yaml] [--env <name>] [--contract <name>]
//	crosswire mcp [--print-config]
//	crosswire --version
//
// Precedence: CLI flags > shell env vars > environment block > defaults.
// Exit codes for verify: 0 PASS · 1 FAIL · 2 UNKNOWN (or usage/error).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/joho/godotenv"

	"crosswire/engine"
	"crosswire/internal/baseline"
	"crosswire/internal/config"
	"crosswire/internal/mcp"
	"time"
)

// version is overridable at build time: -ldflags "-X main.version=v1.2.3".
var version = "dev"

func main() {
	_ = godotenv.Load()

	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "version", "--version", "-v":
		fmt.Printf("crosswire %s\n", version)
		return
	case "setup":
		sf := flag.NewFlagSet("setup", flag.ExitOnError)
		out := sf.String("config", config.DefaultPath, "targets file to write")
		_ = sf.Parse(os.Args[2:])
		if err := runSetup(*out); err != nil {
			fatal("setup: %v", err)
		}
		return
	case "permissions":
		pf := flag.NewFlagSet("permissions", flag.ExitOnError)
		configPath := pf.String("config", "", "targets file (default: ./crosswire.yaml if present)")
		envSel := pf.String("env", "", "comma-separated environments to inspect")
		contractSel := pf.String("contract", "", "comma-separated contracts to inspect")
		_ = pf.Parse(os.Args[2:])

		contracts := splitList(*contractSel)
		var cfg *config.File
		if len(contracts) == 0 || *configPath != "" {
			path := *configPath
			required := path != ""
			if path == "" {
				path = config.DefaultPath
			}
			var err error
			cfg, err = config.Load(path, required)
			if err != nil {
				fatal("config: %v", err)
			}
		}
		if err := printPermissions(os.Stdout, cfg, splitList(*envSel), contracts); err != nil {
			fatal("%v", err)
		}
		return
	case "mcp":
		mf := flag.NewFlagSet("mcp", flag.ExitOnError)
		printCfg := mf.Bool("print-config", false, "print ready-to-paste MCP client configuration JSON and exit")
		_ = mf.Parse(os.Args[2:])
		if *printCfg {
			fmt.Println(mcp.ClientConfigSnippet())
			return
		}
		mcp.ServeStdio(os.Stdin, os.Stdout, version)
		return
	case "ci":
		cf := flag.NewFlagSet("ci", flag.ExitOnError)
		printWF := cf.Bool("print-workflow", true, "print ready-to-paste GitHub Actions verification step")
		_ = cf.Parse(os.Args[2:])
		if *printWF {
			fmt.Println(githubActionSnippet())
		}
		return
	case "verify":
		runVerifyCLI(os.Args[2:])
		return
	case "discover":
		runDiscoverCLI(os.Args[2:])
		return
	default:
		usage()
		os.Exit(2)
	}
}

func runVerifyCLI(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	configPath := fs.String("config", "", "targets file (default: ./crosswire.yaml if present)")
	envSel := fs.String("env", "", "comma-separated environments to verify (default: all configured)")
	contractSel := fs.String("contract", "", "run only these contract(s), comma-separated; omit to run all applicable")
	baselinePath := fs.String("baseline", "", "compare verification results against a saved baseline JSON (fails on regressions or disappeared contracts)")
	saveBaselinePath := fs.String("save-baseline", "", "save verification results to a secret-free baseline JSON file")
	force := fs.Bool("force", false, "overwrite existing --save-baseline file without prompting")
	jsonOut := fs.Bool("json", false, "output the verification report as JSON")

	// Scope override flags (highest precedence: flags > env > config).
	awsProfile := fs.String("aws-profile", "", "AWS profile override")
	awsRegion := fs.String("aws-region", "", "AWS region override")
	cfZone := fs.String("cf-zone", "", "Cloudflare zone override")

	// Addressing flags — override the config file when set.
	domain := fs.String("domain", "", "cert/record domain (or set in config)")
	alb := fs.String("alb", "", "ALB name (or config)")
	ec2Ref := fs.String("ec2", "", "EC2 instance id or Name (or config)")
	iamRole := fs.String("iam-role", "", "IAM role name (or config)")
	ghRepo := fs.String("github-repo", "", "org/repo (or config)")
	ghBranch := fs.String("github-branch", "", "branch (or config)")
	ghWorkflow := fs.String("github-workflow", "", "optional path to .github/workflows/*.yml for two-sided OIDC verification")
	sgRef := fs.String("security-group", "", "security group id or name (or config)")
	ssmParam := fs.String("ssm-param", "", "SSM parameter name (or config)")
	cfRecord := fs.String("cf-record", "", "Cloudflare CNAME name (or config)")
	cognitoPool := fs.String("cognito-pool", "", "Cognito user pool id (or config)")
	tlsHost := fs.String("tls-host", "", "HTTPS hostname for TLS_LIVE_PRESENTATION (or config)")
	dnsZone := fs.String("dns-zone", "", "DNS zone for DNS_DELEGATION_HEALTH (or config)")
	emailDomain := fs.String("email-domain", "", "Domain for EMAIL_AUTH_DNS (or config)")
	resendDomain := fs.String("resend-domain", "", "Resend sending domain for RESEND_DNS_VERIFICATION (or config)")
	stripeWebhook := fs.String("stripe-webhook", "", "Stripe webhook id (we_...) or URL for STRIPE_WEBHOOK_REACHABILITY (or config)")
	vercelDomain := fs.String("vercel-domain", "", "Vercel custom domain for VERCEL_CLOUDFLARE_DNS (or config)")
	railwayDomain := fs.String("railway-domain", "", "Railway custom domain for RAILWAY_CLOUDFLARE_DNS (or config)")
	deployment := fs.String("deployment", "", "Deployment identity (vercel:<project>:<target> or railway:<project>/<env>/<service>)")
	apiVar := fs.String("api-var", "", "Optional API URL env var name for API_ENDPOINT_ALIGNMENT")
	targetDeployment := fs.String("target-deployment", "", "Optional target backend deployment ID for API_ENDPOINT_ALIGNMENT")
	peerDeployment := fs.String("peer-deployment", "", "Optional linked peer deployment ID for STRIPE_ENVIRONMENT_ALIGNMENT")
	senderDomain := fs.String("sender-domain", "", "Optional explicit email sender domain for EMAIL_SENDER_ALIGNMENT")
	frontendOrigin := fs.String("frontend-origin", "", "Frontend origin (https://...) for FRONTEND_API_CORS")
	apiURL := fs.String("api-url", "", "API URL (https://...) for FRONTEND_API_CORS")
	corsMethod := fs.String("cors-method", "", "HTTP method for FRONTEND_API_CORS preflight (default: POST)")
	corsHeaders := fs.String("cors-headers", "", "Comma-separated headers for FRONTEND_API_CORS preflight (default: authorization,content-type)")
	corsCredentials := fs.String("cors-credentials", "", "Require Access-Control-Allow-Credentials: true (true|false)")

	// Call-time asserted-value / counterpart flags — never stored in config.
	targetGroup := fs.String("target-group", "", "ALB_ROUTES_TO_TG: intended target group (call-time flag)")
	instProfile := fs.String("instance-profile", "", "EC2_INSTANCE_PROFILE: intended instance profile (call-time flag)")
	expectPorts := fs.String("expect-ports", "", "SECURITY_GROUP_PORTS: asserted inbound port list, e.g. 22,443")
	expectValue := fs.String("expect-value", "", "SSM_PARAMETER: asserted parameter value")
	cfExpectTarget := fs.String("cf-expect-target", "", "DNS_CNAME: asserted CNAME target")
	cfExpectProxied := fs.String("cf-expect-proxied", "", "DNS_CNAME: asserted proxy status (true|false)")
	tlsMinDays := fs.String("tls-min-days", "", "TLS_LIVE_PRESENTATION: minimum valid days before warning (default: 14)")

	_ = fs.Parse(args)

	path := *configPath
	required := path != ""
	if path == "" {
		path = config.DefaultPath
	}
	cfg, err := config.Load(path, required)
	if err != nil {
		fatal("config: %v", err)
	}

	ov := config.Overrides{
		AWSProfile:      *awsProfile,
		AWSRegion:       *awsRegion,
		CloudflareZone:  *cfZone,
		Domain:          *domain,
		ALB:             *alb,
		EC2:             *ec2Ref,
		IAMRole:         *iamRole,
		GitHubRepo:      *ghRepo,
		GitHubBranch:    *ghBranch,
		GitHubWorkflow:  *ghWorkflow,
		SecurityGroup:   *sgRef,
		SSMParam:        *ssmParam,
		CFRecord:        *cfRecord,
		CognitoPool:     *cognitoPool,
		TLSHost:         *tlsHost,
		DNSZone:         *dnsZone,
		EmailDomain:     *emailDomain,
		ResendDomain:    *resendDomain,
		StripeWebhook:   *stripeWebhook,
		VercelDomain:     *vercelDomain,
		RailwayDomain:    *railwayDomain,
		Deployment:       *deployment,
		APIVar:           *apiVar,
		TargetDeployment: *targetDeployment,
		PeerDeployment:   *peerDeployment,
		SenderDomain:     *senderDomain,
		FrontendOrigin:   *frontendOrigin,
		APIURL:           *apiURL,
		CORSMethod:       *corsMethod,
		CORSHeaders:      *corsHeaders,
		CORSCredentials:  *corsCredentials,
		TargetGroup:     *targetGroup,
		InstanceProfile: *instProfile,
		ExpectPorts:     *expectPorts,
		ExpectValue:     *expectValue,
		CFExpectTarget:  *cfExpectTarget,
		CFExpectProxied: *cfExpectProxied,
		TLSMinDays:      *tlsMinDays,
	}

	contracts := splitList(*contractSel)
	envs := splitList(*envSel)
	runs, err := cfg.BuildRuns(envs, ov, len(contracts) > 0)
	if err != nil {
		fatal("%v", err)
	}
	if len(runs) == 0 {
		fmt.Fprintln(os.Stderr, "no targets given — supply a crosswire.yaml (or --config) and/or flags")
		usage()
		os.Exit(2)
	}

	var loadedBaseline *baseline.File
	if *baselinePath != "" {
		bf, err := baseline.Load(*baselinePath)
		if err != nil {
			fatal("baseline: %v", err)
		}
		loadedBaseline = &bf
	}

	baseCfg := cfg.BaseRunConfig(ov)
	rep, err := engine.VerifyBatch(context.Background(), runs, baseCfg, contracts)
	if err != nil {
		fatal("%v", err)
	}

	var diffRes *baseline.DiffResult
	entries := make([]baseline.Entry, 0, len(rep.Results))
	for _, r := range rep.Results {
		subj := baseline.SubjectFromResult(r)
		entries = append(entries, baseline.Entry{
			Key:         baseline.MakeKey(r.Env, r.Contract, subj),
			Env:         r.Env,
			Contract:    r.Contract,
			Subject:     subj,
			Status:      r.Status,
			FailureMode: r.FailureMode,
			Observed:    r.Observed,
			Reason:      r.Reason,
		})
	}
	if loadedBaseline != nil {
		d := baseline.Diff(*loadedBaseline, entries)
		diffRes = &d
		if d.HasBreakingChange() {
			rep.OverallStatus = engine.StatusFail
		}
	}
	if *saveBaselinePath != "" {
		bf := baseline.NewFile(entries, nil, time.Now().UTC())
		if _, err := writeBaselineFile(*saveBaselinePath, bf, *force, os.Stdin, os.Stderr); err != nil {
			fatal("save-baseline %s: %v", *saveBaselinePath, err)
		}
	}

	if *jsonOut {
		if diffRes != nil {
			wrapper := struct {
				engine.Report
				BaselineDiff *baseline.DiffResult `json:"baseline_diff,omitempty"`
			}{Report: rep, BaselineDiff: diffRes}
			b, _ := json.MarshalIndent(wrapper, "", "  ")
			fmt.Println(string(b))
		} else {
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
		}
	} else {
		printReport(rep)
		if diffRes != nil {
			fmt.Println()
			printBaselineDiff(os.Stdout, *diffRes)
		}
	}
	os.Exit(exitCode(rep.OverallStatus))
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func printReport(r engine.Report) {
	printReportTo(os.Stdout, r)
}

func printReportTo(w io.Writer, r engine.Report) {
	switch r.OverallStatus {
	case engine.StatusPass:
		fmt.Fprintln(w, "✓ Verification passed")
	case engine.StatusFail:
		fmt.Fprintln(w, "✗ Verification failed")
	default:
		fmt.Fprintln(w, "? Verification unknown")
	}
	fmt.Fprintln(w)
	if r.Domain != "" {
		fmt.Fprintf(w, "Domain:       %s\n", r.Domain)
	}
	if len(r.Environments) > 0 {
		fmt.Fprintf(w, "Environments: %s\n", strings.Join(r.Environments, ", "))
	}
	fmt.Fprintf(w, "Checked:      %s\n", r.CheckedAt.Format("2006-01-02T15:04:05Z07:00"))
	fmt.Fprintln(w)

	lastEnv := "\x00"
	for _, c := range r.Results {
		if len(r.Environments) > 0 && c.Env != lastEnv {
			if c.Env != "" {
				fmt.Fprintf(w, "── %s ──\n", c.Env)
			}
			lastEnv = c.Env
		}
		printContractTo(w, c)
	}

	if len(r.Providers) > 0 {
		fmt.Fprintln(w, "Providers:")
		for _, p := range r.Providers {
			state := "readable"
			if !p.Readable {
				state = "UNREADABLE"
			}
			fmt.Fprintf(w, "  %-11s %-11s %s\n", p.Provider, state, p.Detail)
		}
	}
}

func printContractTo(w io.Writer, c engine.ContractResult) {
	tag := ""
	if c.ObservationMethod == engine.ObservationProbe {
		tag = " [probe]"
	}
	switch c.Status {
	case engine.StatusFail:
		fmt.Fprintf(w, "Contract: %s%s — FAIL (%s)\n", c.Contract, tag, c.FailureMode)
		fmt.Fprintf(w, "Expected: %s\n", c.Expected)
		fmt.Fprintf(w, "Observed: %s\n", c.Observed)
	case engine.StatusUnknown:
		fmt.Fprintf(w, "Contract: %s%s — UNKNOWN\n", c.Contract, tag)
		fmt.Fprintf(w, "Reason:   %s\n", c.Reason)
	default:
		fmt.Fprintf(w, "Contract: %s%s — PASS\n", c.Contract, tag)
		fmt.Fprintf(w, "Observed: %s\n", c.Observed)
	}
	if s := c.Context["acm_status"]; s != "" {
		fmt.Fprintf(w, "AWS ACM status: %s\n", s)
	}
	fmt.Fprintln(w)
}

func exitCode(s engine.Status) int {
	switch s {
	case engine.StatusPass:
		return 0
	case engine.StatusFail:
		return 1
	default:
		return 2
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: crosswire discover [--domain example.com] [--all] [--baseline file.json] [--save-baseline file.json] [--regions us-east-1,us-east-2] [--no-verify] [--write crosswire.yaml] [--json]")
	fmt.Fprintln(os.Stderr, "       crosswire verify [--config crosswire.yaml] [--env <envs>] [--contract <name>] [--baseline file.json] [--save-baseline file.json] [--json] [flags]")
	fmt.Fprintln(os.Stderr, "       crosswire setup [--config crosswire.yaml]             # interactive picker -> crosswire.yaml")
	fmt.Fprintln(os.Stderr, "       crosswire permissions [--config crosswire.yaml]       # print minimum read-only IAM policy & scopes")
	fmt.Fprintln(os.Stderr, "       crosswire mcp [--print-config]                        # MCP stdio server (or print client config)")
	fmt.Fprintln(os.Stderr, "       crosswire ci --print-workflow                         # print GitHub Actions verification step")
	fmt.Fprintln(os.Stderr, "       crosswire --version")
	fmt.Fprintf(os.Stderr, "contracts: %s\n", strings.Join(engine.ContractNames(), ", "))
}

func githubActionSnippet() string {
	return `- name: Verify infrastructure contracts (Crosswire)
  uses: danmolitor/crosswire-engine@v0.3.0
  with:
    mode: discover
    domain: example.com
    baseline: crosswire.baseline.json
    fail-on-unknown: "true"
  env:
    CLOUDFLARE_API_TOKEN: ${{ secrets.CLOUDFLARE_API_TOKEN }}
    CROSSWIRE_STRIPE_KEY: ${{ secrets.CROSSWIRE_STRIPE_KEY }}`
}

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "crosswire: "+format+"\n", a...)
	os.Exit(2)
}
