package engine

import (
	"context"
	"fmt"
	"strings"
)

// ContractResendDNS is the machine-readable name of the Resend ↔ Cloudflare DNS
// verification contract.
const ContractResendDNS = "RESEND_DNS_VERIFICATION"

// resendDNSContract verifies that every DNS record Resend requires for a
// registered sending domain (DKIM, SPF MX/TXT, CNAME) exists in Cloudflare,
// matches Resend's exact expected value, is unproxied (for CNAMEs), and that
// Resend reports the domain as verified.
type resendDNSContract struct{}

func (resendDNSContract) Name() string          { return ContractResendDNS }
func (resendDNSContract) Providers() []string   { return []string{"resend", "cloudflare"} }
func (resendDNSContract) RequiredKeys() []string { return []string{"resend-domain"} }
func (resendDNSContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractResendDNS,
		Kind:              KindRelational,
		ObservationMethod: ObservationAPI,
		Providers:         []string{"resend", "cloudflare"},
		RequiredKeys:      []string{"resend-domain"},
		OptionalKeys:      []string{"cf-zone"},
		Summary:           "All DNS records Resend requires (DKIM, SPF MX/TXT) exist in Cloudflare with matching values and Resend reports the domain verified",
		Permissions:       []string{"resend:domains:read", "cloudflare:zone:read", "cloudflare:dns:read"},
		OutOfScope:        "Verifies Cloudflare DNS agreement with Resend's expected records; does not test live SMTP delivery or check DMARC reporting policies.",
	}
}

func (resendDNSContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	ref := t.Get("resend-domain")
	dom, rErr := readResendDomain(ctx, p, ref)

	observed := map[string][]CFRecordInfo{}
	var cfErr error
	if rErr == nil && dom.Found && len(dom.Records) > 0 {
		zone, zErr := resolveZone(ctx, p, t, dom.Name)
		if zErr != nil {
			cfErr = zErr
		} else {
			for _, req := range dom.Records {
				fqdn := resolveRelativeRecordName(req.Name, dom.Name)
				key := resendRecordKey(req.Type, fqdn)
				if _, already := observed[key]; already {
					continue
				}
				recs, err := readRecords(ctx, p, zone, req.Type, fqdn)
				if err != nil {
					cfErr = err
					break
				}
				observed[key] = recs
			}
		}
	}
	return judgeResendDNS(ref, dom, rErr, observed, cfErr)
}

func judgeResendDNS(ref string, dom ResendDomainState, rErr error, observed map[string][]CFRecordInfo, cfErr error) ContractResult {
	cr := ContractResult{Contract: ContractResendDNS}
	switch {
	case rErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read Resend: " + rErr.Error()
		return cr
	case !dom.Found:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("Resend domain %q not found", ref)
		return cr
	case len(dom.Records) == 0:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("Resend domain %s returned no required DNS records", dom.Name)
		return cr
	case cfErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read Cloudflare: " + cfErr.Error()
		return cr
	}

	res := ResendDNSContract(dom, observed)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = map[string]string{
		"domain":        dom.Name,
		"resend_status": dom.Status,
		"record_count":  fmt.Sprintf("%d", len(dom.Records)),
	}
	return cr
}

// ResendDNSContract is the pure comparison of Resend's required DNS records
// against the Cloudflare records observed for each (type, fqdn) key.
func ResendDNSContract(dom ResendDomainState, observed map[string][]CFRecordInfo) Result {
	expected := fmt.Sprintf("all %d Resend DNS record(s) for %s present and matching in Cloudflare, and Resend status=verified", len(dom.Records), dom.Name)

	var missing []string
	var proxied []string
	var mismatches []string

	for _, req := range dom.Records {
		fqdn := resolveRelativeRecordName(req.Name, dom.Name)
		recType := strings.ToUpper(strings.TrimSpace(req.Type))
		recs := observed[resendRecordKey(recType, fqdn)]

		if len(recs) == 0 {
			missing = append(missing, fmt.Sprintf("%s %s (%s)", recType, fqdn, req.Record))
			continue
		}

		wantVal := normalizeDNSValue(recType, req.Value)
		matched := false
		matchedProxied := false
		var seenVals []string
		for _, cfRec := range recs {
			gotVal := normalizeDNSValue(recType, cfRec.Content)
			seenVals = append(seenVals, gotVal)
			if gotVal == wantVal {
				matched = true
				if recType == "CNAME" && cfRec.Proxied {
					matchedProxied = true
				}
			}
		}

		if matchedProxied {
			proxied = append(proxied, fmt.Sprintf("CNAME %s (%s) has Cloudflare proxy enabled", fqdn, req.Record))
			continue
		}
		if !matched {
			mismatches = append(mismatches, fmt.Sprintf("%s %s (%s): expected %q, found %q", recType, fqdn, req.Record, wantVal, strings.Join(seenVals, ", ")))
		}
	}

	if len(missing) > 0 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureMissing,
			Expected:    expected,
			Observed:    "missing required Resend DNS record(s) in Cloudflare: " + strings.Join(missing, "; "),
		}
	}
	if len(proxied) > 0 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureProxied,
			Expected:    expected,
			Observed:    strings.Join(proxied, "; "),
		}
	}
	if len(mismatches) > 0 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureMismatch,
			Expected:    expected,
			Observed:    "Resend DNS value mismatch in Cloudflare: " + strings.Join(mismatches, "; "),
		}
	}
	if !strings.EqualFold(dom.Status, "verified") {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureNotVerified,
			Expected:    expected,
			Observed:    fmt.Sprintf("all %d DNS record(s) match in Cloudflare, but Resend status is %q (not verified)", len(dom.Records), orDash(dom.Status)),
		}
	}

	return Result{
		Status:   StatusPass,
		Expected: expected,
		Observed: fmt.Sprintf("all %d Resend DNS record(s) match in Cloudflare; Resend status=%s", len(dom.Records), dom.Status),
	}
}

// resolveRelativeRecordName converts a provider's relative host label ("send",
// "resend._domainkey", "@", "") into a normalized FQDN under domain.
func resolveRelativeRecordName(label, domain string) string {
	d := normalizeDomain(domain)
	l := normalizeDomain(label)
	if l == "" || l == "@" {
		return d
	}
	if l == d || strings.HasSuffix(l, "."+d) {
		return l
	}
	return l + "." + d
}

func resendRecordKey(recType, fqdn string) string {
	return strings.ToUpper(strings.TrimSpace(recType)) + "|" + normalizeDomain(fqdn)
}

func normalizeDNSValue(recType, val string) string {
	switch strings.ToUpper(strings.TrimSpace(recType)) {
	case "TXT":
		return cleanTXTContent(val)
	case "MX", "CNAME":
		return normalizeDomain(val)
	default:
		return strings.TrimSpace(val)
	}
}
