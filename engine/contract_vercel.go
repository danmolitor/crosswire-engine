package engine

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// ContractVercelDNS is the machine-readable name of the Vercel custom domain ↔
// Cloudflare DNS contract.
const ContractVercelDNS = "VERCEL_CLOUDFLARE_DNS"

// vercelDNSContract verifies that a Vercel project's custom domain has a
// matching Cloudflare A or CNAME record pointing at Vercel's recommended target
// and that Vercel reports the domain verified and not misconfigured.
type vercelDNSContract struct{}

func (vercelDNSContract) Name() string          { return ContractVercelDNS }
func (vercelDNSContract) Providers() []string   { return []string{"vercel", "cloudflare"} }
func (vercelDNSContract) RequiredKeys() []string { return []string{"vercel-domain"} }
func (vercelDNSContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractVercelDNS,
		Kind:              KindRelational,
		ObservationMethod: ObservationAPI,
		Providers:         []string{"vercel", "cloudflare"},
		RequiredKeys:      []string{"vercel-domain"},
		OptionalKeys:      []string{"cf-zone"},
		Summary:           "Vercel custom domain's Cloudflare A/CNAME matches Vercel's recommended DNS target and Vercel reports it verified",
		Permissions:       []string{"vercel:projects:read", "vercel:domains:read", "cloudflare:zone:read", "cloudflare:dns:read"},
		OutOfScope:        "Verifies Cloudflare A/CNAME agreement with Vercel's domain config; does not check Vercel deployment runtime health or _vercel TXT ownership transfers unless misconfigured.",
	}
}

func (vercelDNSContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	domain := t.Get("vercel-domain")
	vd, vErr := readVercelDomain(ctx, p, domain)

	var cfRecs []CFRecordInfo
	var cfErr error
	if vErr == nil && vd.Found {
		if zone, zErr := resolveZone(ctx, p, t, vd.Domain); zErr != nil {
			cfErr = zErr
		} else {
			all, rErr := readRecords(ctx, p, zone, "", vd.Domain)
			if rErr != nil {
				cfErr = rErr
			} else {
				for _, r := range all {
					if r.Type == "A" || r.Type == "CNAME" {
						cfRecs = append(cfRecs, r)
					}
				}
			}
		}
	}
	return judgeVercelDNS(domain, vd, vErr, cfRecs, cfErr)
}

func judgeVercelDNS(domain string, vd VercelDomainState, vErr error, cfRecs []CFRecordInfo, cfErr error) ContractResult {
	cr := ContractResult{Contract: ContractVercelDNS}
	switch {
	case vErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read Vercel: " + vErr.Error()
		return cr
	case !vd.Found:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("Vercel custom domain %q not found in accessible projects", domain)
		return cr
	case cfErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read Cloudflare: " + cfErr.Error()
		return cr
	}

	res := VercelDNSContract(vd, cfRecs)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = map[string]string{
		"domain":        vd.Domain,
		"project":       vd.ProjectName,
		"verified":      fmt.Sprintf("%v", vd.Verified),
		"misconfigured": fmt.Sprintf("%v", vd.Misconfigured),
	}
	return cr
}

// VercelDNSContract is the pure comparison of Vercel's domain config against
// Cloudflare A/CNAME records for that domain.
func VercelDNSContract(vd VercelDomainState, cfRecs []CFRecordInfo) Result {
	cnames := vd.RecommendedCNAMEs
	if len(cnames) == 0 {
		cnames = []string{"cname.vercel-dns.com"}
	}
	ipv4s := vd.RecommendedIPv4s
	if len(ipv4s) == 0 {
		ipv4s = []string{"76.76.21.21", "216.198.79.1"}
	}
	expected := fmt.Sprintf("%s points to Vercel (%s or %s) and Vercel reports verified & configured",
		vd.Domain, strings.Join(cnames, "/"), strings.Join(ipv4s, "/"))

	if len(cfRecs) == 0 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureMissing,
			Expected:    expected,
			Observed:    fmt.Sprintf("no A or CNAME record for %s found in Cloudflare", vd.Domain),
		}
	}

	matched := false
	matchedProxied := false
	var observed []string
	for _, r := range cfRecs {
		observed = append(observed, fmt.Sprintf("%s → %s (proxied=%v)", r.Type, r.Content, r.Proxied))
		switch r.Type {
		case "CNAME":
			val := normalizeDomain(r.Content)
			if slices.Contains(cnames, val) || strings.HasSuffix(val, ".vercel-dns.com") || strings.Contains(val, ".vercel-dns-") {
				matched = true
				if r.Proxied {
					matchedProxied = true
				}
			}
		case "A":
			ip := strings.TrimSpace(r.Content)
			if slices.Contains(ipv4s, ip) || isVercelAnycastIPv4(ip) {
				matched = true
				if r.Proxied {
					matchedProxied = true
				}
			}
		}
	}

	if !matched {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureWrongTarget,
			Expected:    expected,
			Observed:    fmt.Sprintf("Cloudflare has %s (does not match Vercel targets)", strings.Join(observed, ", ")),
		}
	}

	if (vd.Misconfigured || !vd.Verified) && matchedProxied {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureProxied,
			Expected:    expected,
			Observed:    fmt.Sprintf("Cloudflare proxy is enabled on %s while Vercel reports verified=%v, misconfigured=%v (proxy can block Vercel SSL verification)", vd.Domain, vd.Verified, vd.Misconfigured),
		}
	}

	if vd.Misconfigured || !vd.Verified {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureNotVerified,
			Expected:    expected,
			Observed:    fmt.Sprintf("Cloudflare DNS matches (%s), but Vercel reports verified=%v, misconfigured=%v", strings.Join(observed, ", "), vd.Verified, vd.Misconfigured),
		}
	}

	return Result{
		Status:   StatusPass,
		Expected: expected,
		Observed: fmt.Sprintf("Cloudflare %s matches Vercel (verified=true, misconfigured=false)", strings.Join(observed, ", ")),
	}
}

// isVercelAnycastIPv4 recognizes Vercel's documented apex A-record IPv4 targets:
// legacy 76.76.21.21 and the modern 216.198.79.0/24 range (e.g. 216.198.79.1).
func isVercelAnycastIPv4(ip string) bool {
	return ip == "76.76.21.21" || strings.HasPrefix(ip, "216.198.79.")
}
