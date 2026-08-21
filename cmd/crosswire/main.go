// Command crosswire is the CLI shell over engine.Verify / engine.VerifyOnly.
//
//	crosswire verify [--config crosswire.yaml] [--contract acm-dns-validation] [flags…]
//	crosswire --version
//
// Addressing (domains, IDs, zones, profiles) comes from a targets file
// (crosswire.yaml, auto-discovered or --config); asserted/expected values
// (--expect-ports, --expect-value, --cf-expect-target, --cf-expect-proxied) are
// always supplied as flags. Explicit flags override the config file.
//
// Exit: 0 PASS · 1 FAIL · 2 UNKNOWN (or usage/error), so it composes with CI.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/joho/godotenv"

	"crosswire/engine"
)

// version is overridable at build time: -ldflags "-X main.version=v1.2.3".
var version = "dev"

func main() {
	_ = godotenv.Load()

	if len(os.Args) >= 2 && isVersionArg(os.Args[1]) {
		fmt.Printf("crosswire %s\n", version)
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "setup" {
		sf := flag.NewFlagSet("setup", flag.ExitOnError)
		out := sf.String("config", defaultConfigPath, "targets file to write")
		_ = sf.Parse(os.Args[2:])
		if err := runSetup(*out); err != nil {
			fatal("setup: %v", err)
		}
		return
	}
	if len(os.Args) < 2 || os.Args[1] != "verify" {
		usage()
		os.Exit(2)
	}

	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	configPath := fs.String("config", "", "targets file (default: ./crosswire.yaml if present)")
	contractSel := fs.String("contract", "", "run only this contract, e.g. acm-dns-validation (comma-separated for several); omit to run all applicable")

	// Addressing flags — override the config file when set.
	addr := map[string]*string{
		"domain":           fs.String("domain", "", "cert/record domain (or set in config)"),
		"alb":              fs.String("alb", "", "ALB name (or config)"),
		"target-group":     fs.String("target-group", "", "ALB_ROUTES_TO_TG: intended target group (call-time flag, not config)"),
		"ec2":              fs.String("ec2", "", "EC2 instance id or Name (or config)"),
		"instance-profile": fs.String("instance-profile", "", "EC2_INSTANCE_PROFILE: intended instance profile (call-time flag, not config)"),
		"iam-role":         fs.String("iam-role", "", "IAM role name (or config)"),
		"github-repo":      fs.String("github-repo", "", "org/repo (or config)"),
		"github-branch":    fs.String("github-branch", "", "branch (or config)"),
		"security-group":   fs.String("security-group", "", "security group id or name (or config)"),
		"ssm-param":        fs.String("ssm-param", "", "SSM parameter name (or config)"),
		"cf-record":        fs.String("cf-record", "", "Cloudflare CNAME name (or config)"),
		"cognito-pool":     fs.String("cognito-pool", "", "Cognito user pool id (or config)"),
	}
	// Asserted-value flags — call-time only, never read from the config file.
	assert := map[string]*string{
		"expect-ports":      fs.String("expect-ports", "", "SECURITY_GROUP_PORTS: asserted inbound port list, e.g. 22,443"),
		"expect-value":      fs.String("expect-value", "", "SSM_PARAMETER: asserted parameter value"),
		"cf-expect-target":  fs.String("cf-expect-target", "", "DNS_CNAME: asserted CNAME target"),
		"cf-expect-proxied": fs.String("cf-expect-proxied", "", "DNS_CNAME: asserted proxy status (true|false)"),
	}
	_ = fs.Parse(os.Args[2:])

	// Load the targets file (addressing only).
	path := *configPath
	required := path != ""
	if path == "" {
		path = defaultConfigPath
	}
	cfg, err := loadConfig(path, required)
	if err != nil {
		fatal("config: %v", err)
	}

	target := engine.Target{}
	if cfg != nil {
		cfg.applyEnv()
		for k, v := range cfg.target() {
			target[k] = v
		}
	}
	// Explicit flags override the config; asserted-value flags are flag-only.
	for k, v := range addr {
		if *v != "" {
			target[k] = v2(v)
		}
	}
	for k, v := range assert {
		if *v != "" {
			target[k] = v2(v)
		}
	}

	if len(target) == 0 {
		fmt.Fprintln(os.Stderr, "no targets given — supply a crosswire.yaml (or --config) and/or flags")
		usage()
		os.Exit(2)
	}

	var rep engine.Report
	if *contractSel != "" {
		rep, err = engine.VerifyOnly(target, splitList(*contractSel))
	} else {
		rep, err = engine.Verify(target)
	}
	if err != nil {
		fatal("%v", err)
	}

	printReport(rep)
	os.Exit(exitCode(rep.OverallStatus))
}

func v2(p *string) string { return *p }

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func isVersionArg(s string) bool {
	return s == "version" || s == "--version" || s == "-v"
}

func printReport(r engine.Report) {
	switch r.OverallStatus {
	case engine.StatusPass:
		fmt.Println("✓ Verification passed")
	case engine.StatusFail:
		fmt.Println("✗ Verification failed")
	default:
		fmt.Println("? Verification unknown")
	}
	fmt.Println()
	if r.Domain != "" {
		fmt.Printf("Domain:  %s\n", r.Domain)
	}
	fmt.Printf("Checked: %s\n", r.CheckedAt.Format("2006-01-02T15:04:05Z07:00"))
	fmt.Println()

	for _, c := range r.Results {
		printContract(c)
	}

	if len(r.Providers) > 0 {
		fmt.Println("Providers:")
		for _, p := range r.Providers {
			state := "readable"
			if !p.Readable {
				state = "UNREADABLE"
			}
			fmt.Printf("  %-11s %-11s %s\n", p.Provider, state, p.Detail)
		}
	}
}

func printContract(c engine.ContractResult) {
	switch c.Status {
	case engine.StatusFail:
		fmt.Printf("Contract: %s — FAIL (%s)\n", c.Contract, c.FailureMode)
		fmt.Printf("Expected: %s\n", c.Expected)
		fmt.Printf("Observed: %s\n", c.Observed)
	case engine.StatusUnknown:
		fmt.Printf("Contract: %s — UNKNOWN\n", c.Contract)
		fmt.Printf("Reason:   %s\n", c.Reason)
	default:
		fmt.Printf("Contract: %s — PASS\n", c.Contract)
		fmt.Printf("Observed: %s\n", c.Observed)
	}
	if s := c.Context["acm_status"]; s != "" {
		fmt.Printf("AWS ACM status: %s\n", s)
	}
	fmt.Println()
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
	fmt.Fprintln(os.Stderr, "usage: crosswire verify [--config crosswire.yaml] [--contract <name>] [flags]")
	fmt.Fprintln(os.Stderr, "       crosswire setup [--config crosswire.yaml]   # interactive AWS picker -> crosswire.yaml")
	fmt.Fprintln(os.Stderr, "       crosswire --version")
	fmt.Fprintf(os.Stderr, "contracts: %s\n", strings.Join(engine.ContractNames(), ", "))
	fmt.Fprintln(os.Stderr, "addressing (domain, alb, ids, …) comes from crosswire.yaml; expected values (--expect-ports, --expect-value, --cf-expect-*) are flags")
}

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "crosswire: "+format+"\n", a...)
	os.Exit(2)
}
