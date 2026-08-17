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
	domain := fs.String("domain", "", "domain whose ACM cert + Cloudflare DNS to verify")
	albName := fs.String("alb", "", "ALB name — enables the ACM_SNI_ATTACHMENT contract")
	_ = fs.Parse(os.Args[2:])

	if *domain == "" {
		usage()
		os.Exit(2)
	}

	target := engine.Target{"domain": *domain}
	if *albName != "" {
		target["alb"] = *albName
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
	fmt.Fprintln(os.Stderr, "usage: crosswire verify --domain <domain> [--alb <alb-name>]")
}
