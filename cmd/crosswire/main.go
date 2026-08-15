// Command crosswire is the CLI shell over engine.Verify.
//
//	crosswire verify --domain example.com
//
// It prints a human-readable PASS/FAIL to stdout and exits 0 on pass, 1 on
// fail (or on any error), so it composes with CI.
package main

import (
	"flag"
	"fmt"
	"os"

	"crosswire/engine"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "verify" {
		usage()
		os.Exit(2)
	}

	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	domain := fs.String("domain", "", "domain whose ACM cert + Cloudflare DNS to verify")
	_ = fs.Parse(os.Args[2:])

	if *domain == "" {
		usage()
		os.Exit(2)
	}

	rep, err := engine.Verify(*domain)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crosswire: %v\n", err)
		os.Exit(1)
	}

	printReport(rep)
	if !rep.Passed {
		os.Exit(1)
	}
}

func printReport(r engine.Report) {
	if r.Passed {
		fmt.Println("✓ Verification passed")
	} else {
		fmt.Println("✗ Verification failed")
	}
	fmt.Println()
	fmt.Printf("Contract: %s\n", r.Contract)
	fmt.Printf("Expected: %s\n", r.Expected)
	fmt.Printf("Observed: %s\n", r.Observed)
	fmt.Printf("AWS ACM status: %s\n", r.ACMStatus)
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: crosswire verify --domain <domain>")
}
