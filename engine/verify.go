package engine

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
)

// Verify is the one function that does the real work. The CLI, the MCP tool,
// and any future CI action or dashboard all call this and nothing else —
// there is no second copy of this logic anywhere.
//
// It reads the ACM certificate for domain (AWS), reads the matching validation
// CNAME (Cloudflare), runs the ACM↔DNS contract, and returns a Report.
//
// Credentials come from the ambient environment, read-only:
//   - AWS: the default credential chain (~/.aws profile, AWS_PROFILE,
//     AWS_REGION, env vars). Region falls back to us-east-1 if unset.
//   - Cloudflare: CLOUDFLARE_API_TOKEN. The zone is auto-resolved from the
//     token's visible zones, or pinned with CROSSWIRE_CF_ZONE.
//
// A returned error means verification could not be performed (missing
// credentials, cert not found, API failure). A cert that exists but is
// misconfigured is not an error — it comes back as a Report with Passed=false.
func Verify(domain string) (Report, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	rep := Report{Domain: domain, Contract: ContractACMDNSValidation}

	// --- AWS side ---
	awsCfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return rep, fmt.Errorf("load AWS credentials (~/.aws / env): %w", err)
	}
	if awsCfg.Region == "" {
		awsCfg.Region = "us-east-1"
	}

	awsState, err := ReadACM(ctx, awsCfg, domain)
	if err != nil {
		return rep, err
	}
	if !awsState.Found {
		return rep, fmt.Errorf("no ACM certificate found for %s in region %s", domain, awsCfg.Region)
	}
	rep.AWS = awsState
	rep.ACMStatus = awsState.Status

	if awsState.ValidationName == "" {
		return rep, fmt.Errorf("ACM cert for %s has no DNS validation record (email-validated cert?)", domain)
	}

	// --- Cloudflare side ---
	token := os.Getenv("CLOUDFLARE_API_TOKEN")
	if token == "" {
		return rep, fmt.Errorf("CLOUDFLARE_API_TOKEN not set — cannot read the Cloudflare side")
	}

	zone := os.Getenv("CROSSWIRE_CF_ZONE")
	if zone == "" {
		zone, err = ResolveZone(ctx, token, awsState.ValidationName)
		if err != nil {
			return rep, err
		}
	}

	cfState, err := ReadCloudflare(ctx, token, zone, awsState.ValidationName)
	if err != nil {
		return rep, err
	}
	rep.CF = cfState

	// --- The contract ---
	res := ACMDNSValidationContract(awsState, cfState)
	rep.Passed = res.Passed
	rep.Expected = res.Expected
	rep.Observed = res.Observed

	return rep, nil
}
