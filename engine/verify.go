package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
)

// Verify is the one function that does the real work. The CLI, the MCP tool,
// and any future CI action or dashboard all call this and nothing else —
// there is no second copy of this logic anywhere.
//
// It reads each provider's current state once (read-only), evaluates every
// registered contract against that shared state, and returns a Report with an
// overall status plus each contract's individual outcome. Today one contract is
// registered (ACM_DNS_VALIDATION); the shape generalizes to many.
//
// Credentials come from the ambient environment, read-only:
//   - AWS: the default credential chain (~/.aws profile, AWS_PROFILE,
//     AWS_REGION, env vars). Region falls back to us-east-1 if unset.
//   - Cloudflare: CLOUDFLARE_API_TOKEN. The zone is auto-resolved from the
//     token's visible zones, or pinned with CROSSWIRE_CF_ZONE.
//
// Verify does not return an error for a provider it simply couldn't read or a
// cert that's misconfigured — those are recorded as Unknown/Fail in the Report,
// never coerced to Pass. The error return is reserved for a caller mistake
// (empty domain).
func Verify(domain string) (Report, error) {
	if domain == "" {
		return Report{}, fmt.Errorf("domain is required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	rep := Report{Domain: domain, CheckedAt: time.Now().UTC()}

	// --- Read each provider once. ---
	// The only contract today needs AWS then Cloudflare. Cloudflare's target
	// (which record to read) comes from AWS, so AWS is read first; if AWS is
	// unreadable we can't even know what to ask Cloudflare for. An unreadable
	// provider is recorded, never skipped.
	aws, awsErr := readAWS(ctx, domain)
	rep.Providers = append(rep.Providers, providerRead("aws", awsErr, awsFact(aws)))

	cf, cfErr := CFState{}, errors.New("not read: AWS did not yield a target record")
	if awsErr == nil && aws.Found && aws.ValidationName != "" {
		cf, cfErr = readCloudflare(ctx, aws.ValidationName)
	}
	rep.Providers = append(rep.Providers, providerRead("cloudflare", cfErr, cfFact(cf)))

	// --- Evaluate each registered contract against the shared state. ---
	rep.Results = append(rep.Results, evalACMDNS(domain, aws, awsErr, cf, cfErr))

	rep.OverallStatus = overall(rep.Results)
	return rep, nil
}

// evalACMDNS applies the ACM_DNS_VALIDATION contract. It gates on provider
// readability and preconditions first — any of which yields Unknown with a
// reason — and only calls the pure contract once it has trustworthy data. A
// failed read never falls through to Pass.
func evalACMDNS(domain string, aws AWSState, awsErr error, cf CFState, cfErr error) ContractResult {
	cr := ContractResult{Contract: ContractACMDNSValidation}

	switch {
	case awsErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read AWS: " + awsErr.Error()
		return cr
	case !aws.Found:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("no ACM certificate found for %s", domain)
		return cr
	case aws.ValidationName == "":
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("ACM cert for %s has no DNS validation record", domain)
		return cr
	case cfErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read Cloudflare: " + cfErr.Error()
		return cr
	}

	res := ACMDNSValidationContract(aws, cf)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = map[string]string{"acm_status": aws.Status}
	return cr
}

// readAWS loads the default credential chain and reads the ACM cert for domain.
// A non-nil error means the provider was unreadable (bad creds, wrong region,
// API failure). A cert that simply doesn't exist is a successful read with
// AWSState{Found:false}.
func readAWS(ctx context.Context, domain string) (AWSState, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return AWSState{}, fmt.Errorf("load AWS credentials (~/.aws / env): %w", err)
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	return ReadACM(ctx, cfg, domain)
}

// readCloudflare resolves the zone for recordName and reads that record. A
// non-nil error means the provider was unreadable (token missing/rejected, zone
// not visible, API failure). A record that doesn't exist is a successful read
// with CFState{Found:false}.
func readCloudflare(ctx context.Context, recordName string) (CFState, error) {
	token := os.Getenv("CLOUDFLARE_API_TOKEN")
	if token == "" {
		return CFState{}, fmt.Errorf("CLOUDFLARE_API_TOKEN not set")
	}
	zone := os.Getenv("CROSSWIRE_CF_ZONE")
	if zone == "" {
		z, err := ResolveZone(ctx, token, recordName)
		if err != nil {
			return CFState{}, err
		}
		zone = z
	}
	return ReadCloudflare(ctx, token, zone, recordName)
}

func providerRead(name string, err error, fact string) ProviderRead {
	if err != nil {
		return ProviderRead{Provider: name, Readable: false, Detail: err.Error()}
	}
	return ProviderRead{Provider: name, Readable: true, Detail: fact}
}

func awsFact(s AWSState) string {
	if !s.Found {
		return "no certificate found"
	}
	return fmt.Sprintf("status=%s arn=%s", s.Status, s.CertificateARN)
}

func cfFact(s CFState) string {
	if !s.Found {
		return fmt.Sprintf("record not found in zone %s", orDash(s.Zone))
	}
	return fmt.Sprintf("content=%s proxied=%v", s.Content, s.Proxied)
}
