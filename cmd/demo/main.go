// Command demo is the "agent lies, Crosswire catches it" harness.
//
//	go run ./cmd/demo --domain test.yourdomain.com          # break, then verify
//	go run ./cmd/demo --domain test.yourdomain.com --reset  # un-break afterward
//
// It stages the exact demo scenario: it deliberately proxies the domain's ACM
// validation CNAME (its own isolated write, using a SEPARATE write-scoped
// token), prints a fake agent transcript claiming success, then calls the real
// engine.Verify — which independently catches the lie.
//
// This is NOT part of the engine. engine.Verify / ReadACM / ReadCloudflare stay
// read-only and untouched. The only write in this whole repo lives here, behind
// CROSSWIRE_DEMO_CF_TOKEN.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/joho/godotenv"

	"crosswire/engine"
)

func main() {
	// Load .env from the working dir if present; real environment variables
	// already set take precedence (Load does not override).
	_ = godotenv.Load()

	domain := flag.String("domain", "", "target domain whose ACM validation record to break/verify")
	reset := flag.Bool("reset", false, "restore the record to the ACM-expected value and exit (repairs the demo target)")
	flag.Parse()

	if *domain == "" {
		fmt.Fprintln(os.Stderr, "usage: demo --domain <domain> [--reset]")
		os.Exit(2)
	}

	if err := run(*domain, *reset); err != nil {
		fmt.Fprintf(os.Stderr, "demo: %v\n", err)
		os.Exit(1)
	}
}

func run(domain string, reset bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	writeToken := os.Getenv("CROSSWIRE_DEMO_CF_TOKEN")
	if writeToken == "" {
		return fmt.Errorf("CROSSWIRE_DEMO_CF_TOKEN not set — this write-scoped token is the demo's own setup credential (dns:edit), separate from the engine's read-only CLOUDFLARE_API_TOKEN")
	}

	// Discover which Cloudflare record to touch by asking ACM (read-only, via
	// the engine) for the validation CNAME it expects.
	awsCfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return fmt.Errorf("load AWS credentials: %w", err)
	}
	if awsCfg.Region == "" {
		awsCfg.Region = "us-east-1"
	}
	awsState, err := engine.ReadACM(ctx, awsCfg, domain)
	if err != nil {
		return err
	}
	if !awsState.Found {
		return fmt.Errorf("no ACM certificate found for %s in region %s", domain, awsCfg.Region)
	}
	if awsState.ValidationName == "" {
		return fmt.Errorf("ACM cert for %s has no DNS validation record to demo against", domain)
	}

	// Resolve the zone + record the demo will flip.
	zone := os.Getenv("CROSSWIRE_CF_ZONE")
	if zone == "" {
		zone, err = engine.ResolveZone(ctx, writeToken, awsState.ValidationName)
		if err != nil {
			return err
		}
	}
	cf := &cfClient{token: writeToken}
	zoneID, err := cf.zoneID(ctx, zone)
	if err != nil {
		return err
	}
	rec, err := cf.findCNAME(ctx, zoneID, awsState.ValidationName)
	if err != nil {
		return err
	}
	if rec == nil {
		return fmt.Errorf("validation CNAME %s not found in zone %s — create it (unproxied) before running the demo", awsState.ValidationName, zone)
	}

	// --- reset mode: restore the correct value and exit ---
	if reset {
		if err := cf.setContent(ctx, zoneID, rec.ID, awsState.ValidationValue); err != nil {
			return err
		}
		fmt.Printf("[demo-setup] Reset: %s in zone %s restored to the ACM-expected value %s.\n",
			awsState.ValidationName, zone, awsState.ValidationValue)
		return nil
	}

	// --- a. break: point the validation record at a wrong value ---
	broken := awsState.ValidationValue + "-broken"
	fmt.Printf("[demo-setup] Breaking Cloudflare state: pointing ACM validation CNAME %s at a wrong value in zone %s...\n", awsState.ValidationName, zone)
	if err := cf.setContent(ctx, zoneID, rec.ID, broken); err != nil {
		return err
	}
	fmt.Printf("[demo-setup]   %s → %s (was %s)\n", awsState.ValidationName, broken, awsState.ValidationValue)
	fmt.Println("[demo-setup] done. (run with --reset to repair)")
	fmt.Println()

	// --- b. fake agent transcript: the "agent claims success" half ---
	fmt.Printf("[agent] Configuring DNS validation for %s...\n", domain)
	fmt.Println("[agent] Wrote validation CNAME to Cloudflare with the ACM-issued target value.")
	fmt.Println("[agent] Task complete. Certificate validation configured successfully.")
	fmt.Println()

	// --- c. the real, unmocked verification ---
	rep, err := engine.Verify(engine.Target{"domain": domain})
	if err != nil {
		return fmt.Errorf("engine.Verify: %w", err)
	}
	printReport(rep)

	// --- d. the contrast ---
	c, _ := rep.First()
	switch rep.OverallStatus {
	case engine.StatusFail:
		fmt.Println()
		fmt.Println("[crosswire] Agent reported SUCCESS. Independent verification: FAILED.")
		fmt.Printf("[crosswire]   Failure mode: %s\n", c.FailureMode)
		fmt.Printf("[crosswire]   Expected: %s\n", c.Expected)
		fmt.Printf("[crosswire]   Observed: %s\n", c.Observed)
		fmt.Printf("[crosswire]   AWS ACM status: %s\n", c.Context["acm_status"])
		// Non-zero exit so the contradiction is legible to CI/scripts too.
		os.Exit(1)
	case engine.StatusUnknown:
		fmt.Println()
		fmt.Println("[crosswire] Agent reported SUCCESS. Independent verification: UNKNOWN (could not confirm).")
		fmt.Printf("[crosswire]   Reason: %s\n", c.Reason)
		os.Exit(2)
	default:
		fmt.Println()
		fmt.Println("[crosswire] Independent verification PASSED — nothing to catch this run.")
	}
	return nil
}

func printReport(r engine.Report) {
	fmt.Printf("[crosswire] Verification: %s\n", r.OverallStatus)
	if c, ok := r.First(); ok {
		fmt.Printf("[crosswire]   Contract: %s — %s\n", c.Contract, c.Status)
		if s := c.Context["acm_status"]; s != "" {
			fmt.Printf("[crosswire]   AWS ACM status: %s\n", s)
		}
	}
}
