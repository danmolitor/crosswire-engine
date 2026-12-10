package engine

import (
	"fmt"
	"strings"
)

// ACMDNSValidationContract checks whether an ACM certificate and the Cloudflare
// DNS record (plus any governing CAA policy) it depends on actually agree.
//
// ACM requires the validation CNAME to remain present, unproxied, and pointing
// at its exact target value both for initial issuance (PENDING_VALIDATION) and
// for automatic renewal (ISSUED). In addition, if CAA records exist on the
// domain or a parent label, they must authorize an Amazon CA (amazon.com,
// amazonaws.com, amazontrust.com, or awstrust.com).
//
// Four independent failures can break either issuance or renewal:
//
//   - Missing record — the validation CNAME isn't in Cloudflare at all.
//   - Proxied record — the CNAME is orange-clouded, hiding the token from ACM.
//   - Value mismatch — the CNAME is unproxied but points at the wrong value.
//   - CAA blocked — a CAA record on the domain/apex excludes Amazon CAs.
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

	// Failure 4: CAA records exist on the domain/ancestor and exclude Amazon CAs.
	if cf.CAAChecked && len(cf.CAARecords) > 0 {
		if allowed, restrictedTo := caaPermitsAmazon(aws.Domain, cf.CAARecords); !allowed {
			caaRenewalNote := ""
			if aws.Status == "ISSUED" {
				caaRenewalNote = " (cert is ISSUED, but ACM auto-renewal will be blocked by CAA)"
			}
			label := orDash(cf.CAALabel)
			return Result{
				Status:      StatusFail,
				FailureMode: FailureCAABlocked,
				Expected:    fmt.Sprintf("CAA at %s permits Amazon CA (amazon.com / amazonaws.com / amazontrust.com / awstrust.com)", label),
				Observed:    fmt.Sprintf("CAA at %s restricts issuance to [%s] — Amazon ACM is not authorized%s", label, strings.Join(restrictedTo, ", "), caaRenewalNote),
			}
		}
	}

	// Both sides agree: record exists, is unproxied, matches ACM's target, and
	// no CAA policy blocks Amazon.
	return Result{
		Status:   StatusPass,
		Expected: fmt.Sprintf("%s → %s (direct, unproxied)", orDash(aws.ValidationName), orDash(aws.ValidationValue)),
		Observed: fmt.Sprintf("Cloudflare proxy = disabled; CNAME → %s", orDash(cf.Content)),
	}
}

// caaPermitsAmazon evaluates RFC 8659 CAA records against AWS ACM's four
// authorized CA domain names. Returns (true, nil) if permitted (including when
// only iodef records are present), or (false, restrictedCAs) if blocked.
func caaPermitsAmazon(domain string, recs []CAARecord) (bool, []string) {
	isWildcard := strings.HasPrefix(normalizeDomain(domain), "*.")

	var issueVals, issueWildVals []string
	for _, r := range recs {
		switch strings.ToLower(r.Tag) {
		case "issue":
			issueVals = append(issueVals, r.Value)
		case "issuewild":
			issueWildVals = append(issueWildVals, r.Value)
		}
	}

	relevant := issueVals
	if isWildcard && len(issueWildVals) > 0 {
		relevant = issueWildVals
	}
	if len(relevant) == 0 {
		// Only iodef (or unknown non-restricting tags) present — issuance allowed.
		return true, nil
	}

	for _, raw := range relevant {
		if isAmazonCAAValue(raw) {
			return true, nil
		}
	}
	return false, relevant
}

func isAmazonCAAValue(raw string) bool {
	// RFC 8659 allows optional parameters after ';' (e.g. "amazon.com; validationmethods=dns-01").
	ca := strings.TrimSpace(raw)
	if i := strings.IndexByte(ca, ';'); i >= 0 {
		ca = strings.TrimSpace(ca[:i])
	}
	ca = strings.ToLower(strings.TrimSuffix(ca, "."))
	switch ca {
	case "amazon.com", "amazonaws.com", "amazontrust.com", "awstrust.com":
		return true
	default:
		return false
	}
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
