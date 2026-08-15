package engine

import "fmt"

// ACMDNSValidationContract checks whether an ACM certificate and the Cloudflare
// DNS record it depends on actually agree.
//
// While ACM is PENDING_VALIDATION it is waiting to see its validation CNAME in
// public DNS. Two independent things can keep it stuck, and they need different
// fixes:
//
//   - Missing record — the validation CNAME isn't in Cloudflare at all, so
//     there's nothing for ACM to see. Fix: add the record (unproxied).
//   - Proxied record — the CNAME exists but is orange-clouded, so Cloudflare
//     answers DNS queries with its own edge IPs instead of the record's real
//     value; ACM's crawler never sees the token. Fix: flip it to DNS-only.
//
// Both look fine in isolation: ACM says "waiting on DNS," Cloudflare either has
// no record or shows one that "exists." Neither console tells you which of the
// two problems you have. This contract does — with a distinct verdict for each.
//
// The contract FAILS when ACM is PENDING_VALIDATION and either problem holds.
// Expected and Observed are always populated with the real state so the report
// is honest whether it passes or fails.
func ACMDNSValidationContract(aws AWSState, cf CFState) Result {
	pending := aws.Status == "PENDING_VALIDATION"

	// Failure 1: the validation CNAME is missing from Cloudflare entirely.
	if pending && !cf.Found {
		return Result{
			Passed:   false,
			Expected: fmt.Sprintf("%s exists in Cloudflare zone, unproxied", orDash(aws.ValidationName)),
			Observed: "no matching record found in zone",
		}
	}

	// Failure 2: the CNAME exists but is proxied (orange cloud), so ACM's
	// crawler can't see the token.
	if pending && cf.Proxied {
		return Result{
			Passed:   false,
			Expected: fmt.Sprintf("%s → %s (direct, unproxied)", orDash(aws.ValidationName), orDash(aws.ValidationValue)),
			Observed: "Cloudflare proxy = enabled on this record",
		}
	}

	// Otherwise the two sides agree (or ACM is already ISSUED). Report the real
	// observed state honestly.
	return Result{
		Passed:   true,
		Expected: fmt.Sprintf("%s → %s (direct, unproxied)", orDash(aws.ValidationName), orDash(aws.ValidationValue)),
		Observed: observe(aws, cf),
	}
}

// observe describes what we actually saw on the Cloudflare side for the passing
// path, so the report line reads truthfully.
func observe(aws AWSState, cf CFState) string {
	switch {
	case cf.Found && cf.Proxied:
		return "Cloudflare proxy = enabled on this record"
	case !cf.Found:
		return fmt.Sprintf("no CNAME record found in Cloudflare zone %s", orDash(cf.Zone))
	case cf.Content != aws.ValidationValue && aws.ValidationValue != "":
		return fmt.Sprintf("Cloudflare proxy = disabled; CNAME points to %s (ACM expects %s)",
			orDash(cf.Content), aws.ValidationValue)
	default:
		return fmt.Sprintf("Cloudflare proxy = disabled; CNAME → %s", orDash(cf.Content))
	}
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
