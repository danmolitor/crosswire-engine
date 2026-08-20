// Command crosswire is the CLI shell over engine.Verify.
//
//	crosswire verify --domain example.com
//
// It prints a human-readable report to stdout and exits:
//
//	0  PASS     — every contract agreed
//	1  FAIL     — at least one contract failed
//	2  UNKNOWN  — nothing failed, but something couldn't be verified
//
// so it composes with CI (any non-zero is "not a clean pass," and 1 vs 2 lets a
// pipeline tell a real break from an unreadable provider).
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/joho/godotenv"

	"crosswire/engine"
)

func main() {
	// Load .env from the working dir if present; real environment variables
	// already set take precedence (Load does not override).
	_ = godotenv.Load()

	if len(os.Args) < 2 || os.Args[1] != "verify" {
		usage()
		os.Exit(2)
	}

	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	// Each flag feeds the target; a contract runs only when its keys are present.
	flags := map[string]*string{
		"domain":           fs.String("domain", "", "cert domain — ACM_DNS_VALIDATION (+ ACM_SNI_ATTACHMENT with --alb)"),
		"alb":              fs.String("alb", "", "ALB name — ACM_SNI_ATTACHMENT (with --domain), ALB_ROUTES_TO_TG (with --target-group)"),
		"target-group":     fs.String("target-group", "", "target group name — ALB_ROUTES_TO_TG (with --alb)"),
		"ec2":              fs.String("ec2", "", "EC2 instance id or Name — EC2_INSTANCE_PROFILE (with --instance-profile)"),
		"instance-profile": fs.String("instance-profile", "", "intended IAM instance profile — EC2_INSTANCE_PROFILE (with --ec2)"),
		"iam-role":          fs.String("iam-role", "", "IAM role name — GITHUB_OIDC_ASSUMES_ROLE (with --github-repo)"),
		"github-repo":       fs.String("github-repo", "", "org/repo — GITHUB_OIDC_ASSUMES_ROLE (with --iam-role)"),
		"github-branch":     fs.String("github-branch", "", "optional branch to check for GITHUB_OIDC_ASSUMES_ROLE"),
		"cf-record":         fs.String("cf-record", "", "Cloudflare CNAME name — DNS_CNAME (with --cf-expect-target)"),
		"cf-expect-target":  fs.String("cf-expect-target", "", "asserted CNAME target — DNS_CNAME"),
		"cf-expect-proxied": fs.String("cf-expect-proxied", "", "optional asserted proxy status (true|false) — DNS_CNAME"),
		"security-group":    fs.String("security-group", "", "security group id or name — SECURITY_GROUP_PORTS (with --expect-ports)"),
		"expect-ports":      fs.String("expect-ports", "", "asserted inbound port list, e.g. 22,443 — SECURITY_GROUP_PORTS"),
		"ssm-param":         fs.String("ssm-param", "", "SSM Parameter Store name — SSM_PARAMETER (with --expect-value)"),
		"expect-value":      fs.String("expect-value", "", "asserted parameter value — SSM_PARAMETER"),
		"cognito-pool":      fs.String("cognito-pool", "", "Cognito user pool id — CALLBACK_REGISTERED (probes Google live to check the idpresponse URL is registered)"),
	}
	_ = fs.Parse(os.Args[2:])

	target := engine.Target{}
	for k, v := range flags {
		if *v != "" {
			target[k] = *v
		}
	}
	if len(target) == 0 {
		usage()
		os.Exit(2)
	}

	rep, err := engine.Verify(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crosswire: %v\n", err)
		os.Exit(2)
	}

	printReport(rep)
	os.Exit(exitCode(rep.OverallStatus))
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
	fmt.Printf("Domain:  %s\n", r.Domain)
	fmt.Printf("Checked: %s\n", r.CheckedAt.Format("2006-01-02T15:04:05Z07:00"))
	fmt.Println()

	for _, c := range r.Results {
		printContract(c)
	}

	fmt.Println("Providers:")
	for _, p := range r.Providers {
		state := "readable"
		if !p.Readable {
			state = "UNREADABLE"
		}
		fmt.Printf("  %-11s %-11s %s\n", p.Provider, state, p.Detail)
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
	fmt.Fprintln(os.Stderr, "usage: crosswire verify [--domain d] [--alb a] [--target-group tg] [--ec2 i] [--instance-profile p] [--iam-role r] [--github-repo org/repo] [--github-branch b]")
	fmt.Fprintln(os.Stderr, "  contracts run based on which flags you provide")
}
