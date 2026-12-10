package engine

import "fmt"

// ACMDNSValidationContract checks whether an ACM certificate and the Cloudflare
// DNS record it depends on actually agree.
//
// ACM requires the validation CNAME to remain present, unproxied, and pointing
// at its exact target value both for initial issuance (PENDING_VALIDATION) and
// for automatic renewal (ISSUED). Three independent failures can break either
// issuance or renewal, and they need different fixes:
//
//   - Missing record — the validation CNAME isn't in Cloudflare at all, so
//     there's nothing for ACM to see. Fix: add the record (unproxied).
//   - Proxied record — the CNAME exists but is orange-clouded, so Cloudflare
//     answers DNS queries with its own edge IPs instead of the record's real
//     value; ACM's crawler never sees the token. Fix: flip it to DNS-only.
//   - Value mismatch — the CNAME exists and is unproxied, but points at the
//     wrong target, so ACM sees a value that isn't its token. Fix: correct the
//     record's value to the one ACM expects.
//
// All look fine in isolation: ACM shows either "waiting on DNS" or "ISSUED"
// (masking a future silent renewal failure), while Cloudflare either has no
// record or shows one that "exists." Neither console tells you which problem
// you have. This contract does — with a distinct verdict for each.
//
// Expected and Observed are always populated with the real state so the report
// is honest whether it passes or fails.
func ACMDNSValidationContract(aws AWSState, cf CFState) Result {
	renewalNote := ""
	if aws.Status == "ISSUED" {
		renewalNote = " (cert is ISSUED, but ACM auto-renewal requires this record)"
	}

	// Failure 1: the validation CNAME is missing from Cloudflare entirely.
	if !cf.Found {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureMissing,
			Expected:    fmt.Sprintf("%s exists in Cloudflare zone, unproxied", orDash(aws.ValidationName)),
			Observed:    "no matching record found in zone" + renewalNote,
		}
	}

	// Failure 2: the CNAME exists but is proxied (orange cloud), so ACM's
	// crawler can't see the token.
	if cf.Proxied {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureProxied,
			Expected:    fmt.Sprintf("%s → %s (direct, unproxied)", orDash(aws.ValidationName), orDash(aws.ValidationValue)),
			Observed:    "Cloudflare proxy = enabled on this record" + renewalNote,
		}
	}

	// Failure 3: the CNAME exists and is unproxied, but points at the wrong
	// value — ACM sees something other than its validation token.
	if aws.ValidationValue != "" && cf.Content != aws.ValidationValue {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureMismatch,
			Expected:    fmt.Sprintf("%s → %s", orDash(aws.ValidationName), aws.ValidationValue),
			Observed:    fmt.Sprintf("%s → %s%s", orDash(aws.ValidationName), orDash(cf.Content), renewalNote),
		}
	}

	// Both sides agree: record exists, is unproxied, and matches ACM's target.
	return Result{
		Status:   StatusPass,
		Expected: fmt.Sprintf("%s → %s (direct, unproxied)", orDash(aws.ValidationName), orDash(aws.ValidationValue)),
		Observed: fmt.Sprintf("Cloudflare proxy = disabled; CNAME → %s", orDash(cf.Content)),
	}
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
