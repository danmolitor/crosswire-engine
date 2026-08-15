package engine

import "fmt"

// ACMDNSValidationContract checks whether an ACM certificate and the Cloudflare
// DNS record it depends on actually agree.
//
// The failure it exists to catch: ACM is PENDING_VALIDATION (waiting to see its
// validation CNAME in public DNS) while that exact CNAME is sitting in
// Cloudflare orange-clouded. When a record is proxied, Cloudflare answers DNS
// queries for it with its own edge IPs instead of the record's real value — so
// ACM's validation crawler never sees the token, and the cert stays stuck
// forever. Both consoles look fine on their own: ACM says "waiting on DNS,"
// Cloudflare says "the record exists." Neither tells you it is proxied. This
// contract does.
//
// Per the MVP spec, the contract FAILS on exactly one condition:
//
//	ACM status == PENDING_VALIDATION  AND  the matching Cloudflare record is proxied
//
// Expected and Observed are always filled with the real, observed state so the
// report is honest whether it passes or fails.
func ACMDNSValidationContract(aws AWSState, cf CFState) Result {
	expected := fmt.Sprintf("%s → %s (direct, unproxied)",
		orDash(aws.ValidationName), orDash(aws.ValidationValue))

	failing := aws.Status == "PENDING_VALIDATION" && cf.Found && cf.Proxied

	return Result{
		Passed:   !failing,
		Expected: expected,
		Observed: observe(aws, cf),
	}
}

// observe describes what we actually saw on the Cloudflare side, in the context
// of the ACM status, so the line reads truthfully in both PASS and FAIL cases.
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
