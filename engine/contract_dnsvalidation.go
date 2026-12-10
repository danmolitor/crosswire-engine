package engine

import (
	"context"
	"errors"
	"fmt"
)

// dnsValidationContract is the ACM ↔ Cloudflare DNS-validation contract, wired
// into the registry. The pure comparison lives in ACMDNSValidationContract
// (contract.go); the readability/precondition gating lives in judgeACMDNS, kept
// pure so it can be unit-tested without hitting a provider.
type dnsValidationContract struct{}

func (dnsValidationContract) Name() string            { return ContractACMDNSValidation }
func (dnsValidationContract) Providers() []string     { return []string{"aws", "cloudflare"} }
func (dnsValidationContract) RequiredKeys() []string { return []string{"domain"} }

func (dnsValidationContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	domain := t.Domain()

	// AWS first: Cloudflare's target record comes from ACM's expected value.
	aws, awsErr := readCert(ctx, p, domain)

	cf, cfErr := CFState{}, errors.New("not read: AWS did not yield a target record")
	if awsErr == nil && aws.Found && aws.ValidationName != "" {
		if zone, zErr := resolveZone(ctx, p, aws.ValidationName); zErr != nil {
			cfErr = zErr
		} else {
			cf, cfErr = readRecord(ctx, p, zone, aws.ValidationName)
		}
	}
	return judgeACMDNS(domain, aws, awsErr, cf, cfErr)
}

// judgeACMDNS gates on provider readability and preconditions — any of which
// yields UNKNOWN with a reason — and only calls the pure contract once it has
// trustworthy data. A failed read never falls through to PASS.
func judgeACMDNS(domain string, aws AWSState, awsErr error, cf CFState, cfErr error) ContractResult {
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
	case aws.ValidationName == "" || aws.ValidationValue == "":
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
	if res.Status == StatusFail {
		if aws.Status == "ISSUED" {
			cr.Context["impact"] = "renewal-at-risk"
		} else if aws.Status == "PENDING_VALIDATION" {
			cr.Context["impact"] = "issuance-blocked"
		}
	}
	return cr
}
