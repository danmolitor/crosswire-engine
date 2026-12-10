package engine

import (
	"context"
	"fmt"
	"strings"
)

// ContractEmailAuthDNS is the machine-readable name of the email authentication
// DNS coherence contract (MX ↔ SPF ↔ DMARC).
const ContractEmailAuthDNS = "EMAIL_AUTH_DNS"

// emailAuthDNSContract verifies that a domain's email authentication DNS
// records in Cloudflare (SPF and DMARC) are coherent and RFC-valid:
//   - No duplicate v=spf1 records (RFC 7208 §3.2 PermError)
//   - No duplicate v=DMARC1 records (RFC 7489 §6.6.3 discard)
//   - No permissive `+all` SPF qualifier
//   - Valid DMARC policy tag (`p=none`, `p=quarantine`, or `p=reject`)
//   - Both SPF and DMARC present when email/auth records are configured
type emailAuthDNSContract struct{}

func (emailAuthDNSContract) Name() string          { return ContractEmailAuthDNS }
func (emailAuthDNSContract) Providers() []string   { return []string{"cloudflare"} }
func (emailAuthDNSContract) RequiredKeys() []string { return []string{"email-domain"} }
func (emailAuthDNSContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractEmailAuthDNS,
		Kind:              KindRelational,
		ObservationMethod: ObservationAPI,
		Providers:         []string{"cloudflare"},
		RequiredKeys:      []string{"email-domain"},
		OptionalKeys:      []string{"cf-zone"},
		Summary:           "Domain's email authentication DNS records (MX, SPF, DMARC) have no duplicates, valid DMARC policy, and no permissive +all SPF",
		Permissions:       []string{"cloudflare:zone:read", "cloudflare:dns:read"},
		OutOfScope:        "Verifies SPF and DMARC coherence in Cloudflare DNS; does not count nested SPF DNS lookup chains (>10 lookups) or verify provider-specific DKIM selector keys.",
	}
}

func (emailAuthDNSContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	domain := t.Get("email-domain")

	var st EmailDNSState
	var cfErr error
	if zone, zErr := resolveZone(ctx, p, t, domain); zErr != nil {
		cfErr = zErr
	} else {
		st, cfErr = readEmailDNS(ctx, p, zone, domain)
	}
	return judgeEmailAuthDNS(domain, st, cfErr)
}

func judgeEmailAuthDNS(domain string, st EmailDNSState, err error) ContractResult {
	cr := ContractResult{Contract: ContractEmailAuthDNS}
	if err != nil {
		cr.Status = StatusUnknown
		cr.Reason = "could not read Cloudflare email DNS records: " + err.Error()
		return cr
	}

	res := EmailAuthDNSContract(st)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = map[string]string{
		"domain":      st.Domain,
		"mx_count":    fmt.Sprintf("%d", len(st.MXRecords)),
		"spf_count":   fmt.Sprintf("%d", len(st.SPFRecords)),
		"dmarc_count": fmt.Sprintf("%d", len(st.DMARCRecords)),
	}
	return cr
}

// EmailAuthDNSContract is the pure RFC 7208 / RFC 7489 coherence check over a
// domain's observed MX, SPF, and DMARC records.
func EmailAuthDNSContract(st EmailDNSState) Result {
	domain := orDash(st.Domain)
	expected := fmt.Sprintf("%s has a single non-permissive SPF (v=spf1) record and a single valid DMARC (_dmarc.%s, p=none|quarantine|reject) record", domain, domain)

	// 1. Duplicate SPF causes RFC 7208 PermError across all mail.
	if len(st.SPFRecords) > 1 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureDuplicateSPF,
			Expected:    expected,
			Observed:    fmt.Sprintf("%d v=spf1 TXT records found on %s (RFC 7208 PermError — merge into one record)", len(st.SPFRecords), domain),
		}
	}

	// 2. Duplicate DMARC causes receivers to ignore DMARC.
	if len(st.DMARCRecords) > 1 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureDuplicateDMARC,
			Expected:    expected,
			Observed:    fmt.Sprintf("%d v=DMARC1 TXT records found on _dmarc.%s (RFC 7489 requires exactly one)", len(st.DMARCRecords), domain),
		}
	}

	// 3. Missing SPF record.
	if len(st.SPFRecords) == 0 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureMissingSPF,
			Expected:    expected,
			Observed:    fmt.Sprintf("no v=spf1 TXT record found on %s (MX records: %d)", domain, len(st.MXRecords)),
		}
	}

	// 4. Permissive `+all` in SPF authorizes any host on the internet.
	spf := st.SPFRecords[0]
	if hasPermissiveSPFAll(spf) {
		return Result{
			Status:      StatusFail,
			FailureMode: FailurePermissiveSPF,
			Expected:    expected,
			Observed:    fmt.Sprintf("SPF record on %s uses '+all' (allows any sender): %q", domain, spf),
		}
	}

	// 5. Missing DMARC record.
	if len(st.DMARCRecords) == 0 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureMissingDMARC,
			Expected:    expected,
			Observed:    fmt.Sprintf("no v=DMARC1 TXT record found on _dmarc.%s (SPF is present)", domain),
		}
	}

	// 6. Validate DMARC p= policy tag.
	dmarc := st.DMARCRecords[0]
	policy, ok := parseDMARCPolicy(dmarc)
	if !ok {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureInvalidDMARC,
			Expected:    expected,
			Observed:    fmt.Sprintf("DMARC record on _dmarc.%s is missing a valid p= policy (none|quarantine|reject): %q", domain, dmarc),
		}
	}

	return Result{
		Status:   StatusPass,
		Expected: expected,
		Observed: fmt.Sprintf("single valid SPF + DMARC (p=%s) configured on %s (MX records: %d)", policy, domain, len(st.MXRecords)),
	}
}

func hasPermissiveSPFAll(spf string) bool {
	for _, tok := range strings.Fields(spf) {
		if strings.EqualFold(tok, "+all") {
			return true
		}
	}
	return false
}

func parseDMARCPolicy(dmarc string) (string, bool) {
	for _, part := range strings.Split(dmarc, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "p") {
			val := strings.ToLower(strings.TrimSpace(v))
			switch val {
			case "none", "quarantine", "reject":
				return val, true
			default:
				return val, false
			}
		}
	}
	return "", false
}
