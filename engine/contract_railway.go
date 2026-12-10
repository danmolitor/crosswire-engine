package engine

import (
	"context"
	"fmt"
	"strings"
)

// ContractRailwayDNS is the machine-readable name of the Railway custom domain
// ↔ Cloudflare DNS contract.
const ContractRailwayDNS = "RAILWAY_CLOUDFLARE_DNS"

// railwayDNSContract verifies that every DNS record Railway requires for a
// service's custom domain exists in Cloudflare, matches Railway's requiredValue,
// is not blocked by Cloudflare proxying, and that Railway reports a valid TLS
// certificate.
type railwayDNSContract struct{}

func (railwayDNSContract) Name() string          { return ContractRailwayDNS }
func (railwayDNSContract) Providers() []string   { return []string{"railway", "cloudflare"} }
func (railwayDNSContract) RequiredKeys() []string { return []string{"railway-domain"} }
func (railwayDNSContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractRailwayDNS,
		Kind:              KindRelational,
		ObservationMethod: ObservationAPI,
		Providers:         []string{"railway", "cloudflare"},
		RequiredKeys:      []string{"railway-domain"},
		OptionalKeys:      []string{"cf-zone"},
		Summary:           "Railway custom domain's required DNS records match Cloudflare DNS and Railway's certificate status is valid",
		Permissions:       []string{"railway:projects:read", "railway:domains:read", "cloudflare:zone:read", "cloudflare:dns:read"},
		OutOfScope:        "Verifies Cloudflare DNS agreement with Railway's required custom domain records and certificate status; does not check Railway deployment runtime health.",
	}
}

func (railwayDNSContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	domain := t.Get("railway-domain")
	rd, rErr := readRailwayDomain(ctx, p, domain)

	observed := map[string][]CFRecordInfo{}
	var cfErr error
	var resolvedZone string
	if rErr == nil && rd.Found && len(rd.DNSRecords) > 0 {
		zone, zErr := resolveZone(ctx, p, t, rd.Domain)
		if zErr != nil {
			cfErr = zErr
		} else {
			resolvedZone = zone
			for _, req := range rd.DNSRecords {
				recType := normalizeRailwayRecordType(req.RecordType)
				fqdn := resolveRailwayHostlabel(req.Hostlabel, rd.Domain, zone)
				key := resendRecordKey(recType, fqdn)
				if _, already := observed[key]; already {
					continue
				}
				recs, err := readRecords(ctx, p, zone, recType, fqdn)
				if err != nil {
					cfErr = err
					break
				}
				observed[key] = recs
			}
		}
	}
	return judgeRailwayDNS(domain, resolvedZone, rd, rErr, observed, cfErr)
}

func judgeRailwayDNS(domain, zone string, rd RailwayDomainState, rErr error, observed map[string][]CFRecordInfo, cfErr error) ContractResult {
	cr := ContractResult{Contract: ContractRailwayDNS}
	switch {
	case rErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read Railway: " + rErr.Error()
		return cr
	case !rd.Found:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("Railway custom domain %q not found in accessible projects", domain)
		return cr
	case len(rd.DNSRecords) == 0:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("Railway custom domain %s reported no required DNS records", rd.Domain)
		return cr
	case cfErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read Cloudflare: " + cfErr.Error()
		return cr
	}

	res := RailwayDNSContract(rd, zone, observed)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = map[string]string{
		"domain":             rd.Domain,
		"project":            rd.ProjectName,
		"service":            rd.ServiceName,
		"certificate_status": rd.CertificateStatus,
	}
	return cr
}

// RailwayDNSContract is the pure comparison of Railway's required DNS records
// and certificate status against observed Cloudflare DNS records.
func RailwayDNSContract(rd RailwayDomainState, zone string, observed map[string][]CFRecordInfo) Result {
	expected := fmt.Sprintf("all %d Railway DNS record(s) for %s match in Cloudflare and certificate status is VALID", len(rd.DNSRecords), rd.Domain)
	certValid := railwayCertIsValid(rd.CertificateStatus)

	var missing, proxied, mismatches []string
	for _, req := range rd.DNSRecords {
		recType := normalizeRailwayRecordType(req.RecordType)
		fqdn := resolveRailwayHostlabel(req.Hostlabel, rd.Domain, zone)
		recs := observed[resendRecordKey(recType, fqdn)]

		if len(recs) == 0 {
			missing = append(missing, fmt.Sprintf("%s %s", recType, fqdn))
			continue
		}

		wantVal := normalizeDNSValue(recType, req.RequiredValue)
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

		if !matched {
			mismatches = append(mismatches, fmt.Sprintf("%s %s: expected %q, found %q", recType, fqdn, wantVal, strings.Join(seenVals, ", ")))
			continue
		}
		if matchedProxied && !certValid {
			proxied = append(proxied, fmt.Sprintf("CNAME %s has Cloudflare proxy enabled while Railway certificate status is %q", fqdn, orDash(rd.CertificateStatus)))
		}
	}

	if len(missing) > 0 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureMissing,
			Expected:    expected,
			Observed:    "missing required Railway DNS record(s) in Cloudflare: " + strings.Join(missing, "; "),
		}
	}
	if len(mismatches) > 0 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureMismatch,
			Expected:    expected,
			Observed:    "Railway DNS value mismatch in Cloudflare: " + strings.Join(mismatches, "; "),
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
	if rd.CertificateStatus != "" && !certValid {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureNotVerified,
			Expected:    expected,
			Observed:    fmt.Sprintf("all %d DNS record(s) match in Cloudflare, but Railway certificate status is %q", len(rd.DNSRecords), rd.CertificateStatus),
		}
	}

	return Result{
		Status:   StatusPass,
		Expected: expected,
		Observed: fmt.Sprintf("all %d Railway DNS record(s) match in Cloudflare; certificate status=%s", len(rd.DNSRecords), orDash(rd.CertificateStatus)),
	}
}

func normalizeRailwayRecordType(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "DNS_RECORD_TYPE_")
	if s == "" {
		return "CNAME"
	}
	return s
}

// resolveRailwayHostlabel turns Railway's hostlabel (e.g. "api", "@", "",
// "_railway-verify.api", or a full FQDN) into a normalized FQDN.
func resolveRailwayHostlabel(hostlabel, domain, zone string) string {
	h := normalizeDomain(hostlabel)
	d := normalizeDomain(domain)
	z := normalizeDomain(zone)
	if h == "" || h == "@" {
		return d
	}
	if h == d || strings.HasSuffix(h, "."+d) {
		return h
	}
	if z != "" {
		if h == z || strings.HasSuffix(h, "."+z) {
			return h
		}
		return h + "." + z
	}
	return h + "." + d
}

func railwayCertIsValid(status string) bool {
	s := strings.ToUpper(strings.TrimSpace(status))
	return s == "CERTIFICATE_STATUS_TYPE_VALID" || s == "VALID"
}
