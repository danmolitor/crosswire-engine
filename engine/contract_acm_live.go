package engine

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"time"
)

// ContractACMLiveCertMatch is the machine-readable name of the managed AWS ACM
// certificate <-> live presented TLS:443 certificate comparison contract
// (inspired by GoCardless's renewed-but-not-loaded certificate outage).
const ContractACMLiveCertMatch = "ACM_LIVE_CERT_MATCH"

// acmLiveCertMatchContract verifies that the live HTTPS endpoint for a domain
// actually presents the exact certificate managed by AWS ACM (matching serial
// number on a valid TLS chain), rather than a stale pre-renewal certificate or
// an unrelated certificate.
type acmLiveCertMatchContract struct{}

func (acmLiveCertMatchContract) Name() string          { return ContractACMLiveCertMatch }
func (acmLiveCertMatchContract) Providers() []string   { return []string{"aws", "tls"} }
func (acmLiveCertMatchContract) RequiredKeys() []string { return []string{"domain"} }
func (acmLiveCertMatchContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractACMLiveCertMatch,
		Kind:              KindRelational,
		ObservationMethod: ObservationProbe,
		Providers:         []string{"aws", "tls"},
		RequiredKeys:      []string{"domain"},
		OptionalKeys:      []string{"tls-host", "aws-region", "aws-profile"},
		Summary:           "Live HTTPS endpoint presents the exact certificate serial managed by AWS ACM (catches renewed certificates not loaded by the serving edge)",
		Permissions:       []string{"aws:acm:ListCertificates", "aws:acm:DescribeCertificate", "tls:probe:443 (unauthenticated, read-only)"},
		OutOfScope:        "If the domain is fronted by a TLS-terminating CDN/proxy (such as Cloudflare orange-cloud), public port 443 presents the proxy's edge certificate rather than ACM directly; probe the AWS origin hostname directly via --tls-host.",
	}
}

func (acmLiveCertMatchContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	domain := t.Domain()
	probeHost := strings.TrimSpace(t.Get("tls-host"))
	if probeHost == "" {
		probeHost = domain
	}
	scope := awsScopeFromTarget(t)

	ap, err := p.aws(ctx)
	if err != nil {
		return ContractResult{Contract: ContractACMLiveCertMatch, Status: StatusUnknown, Reason: err.Error()}
	}
	acmSt, acmErr := ap.Cert(ctx, scope, domain)

	var tlsSt TLSProbeState
	var tlsErr error
	if acmErr == nil && acmSt.Found && strings.EqualFold(acmSt.Status, "ISSUED") && strings.TrimSpace(acmSt.Serial) != "" {
		tlsSt, tlsErr = probeTLS(ctx, p, probeHost)
	}

	return judgeACMLiveCertMatch(domain, probeHost, acmSt, acmErr, tlsSt, tlsErr, nil)
}

func judgeACMLiveCertMatch(domain, probeHost string, acmSt AWSState, acmErr error, tlsSt TLSProbeState, tlsErr error, roots *x509.CertPool) ContractResult {
	cr := ContractResult{Contract: ContractACMLiveCertMatch}
	switch {
	case acmErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read AWS ACM: " + acmErr.Error()
		return cr
	case !acmSt.Found:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("no ACM certificate found for %q", domain)
		return cr
	case !strings.EqualFold(acmSt.Status, "ISSUED"):
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("ACM certificate for %s has status %q (not ISSUED yet — cannot compare against live TLS)", domain, orDash(acmSt.Status))
		return cr
	}

	acmSerial := normalizeCertSerial(acmSt.Serial)
	if acmSerial == "" {
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("ACM certificate %s did not report a serial number", acmSt.CertificateARN)
		return cr
	}

	if tlsErr != nil {
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("could not complete live TLS probe for %s: %s", probeHost, tlsErr.Error())
		return cr
	}

	now := tlsSt.ObservedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	// First verify the live TLS presentation itself is valid/trusted/non-expired.
	tlsRes, _ := TLSPresentationContract(tlsSt, 0, now, roots)
	if tlsRes.Status == StatusFail {
		cr.Status = StatusFail
		cr.FailureMode = tlsRes.FailureMode
		cr.Expected = tlsRes.Expected
		cr.Observed = tlsRes.Observed
		cr.Context = map[string]string{
			"domain":     domain,
			"probe_host": probeHost,
			"acm_serial": acmSerial,
		}
		return cr
	}
	if len(tlsSt.PeerCerts) == 0 {
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("live TLS probe on %s returned no peer certificates", probeHost)
		return cr
	}

	leaf := tlsSt.PeerCerts[0]
	liveSerial := normalizeCertSerial(leaf.SerialNumber.Text(16))
	liveIssuer := leaf.Issuer.CommonName
	if liveIssuer == "" {
		liveIssuer = leaf.Issuer.String()
	}

	cr.Context = map[string]string{
		"domain":      domain,
		"probe_host":  probeHost,
		"acm_serial":  acmSerial,
		"live_serial": liveSerial,
		"acm_arn":     acmSt.CertificateARN,
	}
	if !acmSt.NotAfter.IsZero() {
		cr.Context["acm_not_after"] = acmSt.NotAfter.Format(time.RFC3339)
	}
	cr.Context["live_not_after"] = leaf.NotAfter.UTC().Format(time.RFC3339)

	expected := fmt.Sprintf("live TLS:443 on %s presents the active ACM certificate (serial %s)", probeHost, acmSerial)
	if acmSerial == liveSerial {
		cr.Status = StatusPass
		cr.Expected = expected
		cr.Observed = fmt.Sprintf("live TLS:443 on %s presents ACM certificate serial %s (expires %s)",
			probeHost, liveSerial, leaf.NotAfter.UTC().Format("2006-01-02"))
		return cr
	}

	// Distinguish a stale pre-renewal cert (same CA/issuer and live expires
	// strictly before ACM's renewed cert) from a different CA / CDN edge cert.
	sameIssuer := acmSt.Issuer == "" || strings.Contains(strings.ToLower(liveIssuer), strings.ToLower(strings.Fields(acmSt.Issuer)[0]))
	if sameIssuer && !acmSt.NotAfter.IsZero() && leaf.NotAfter.UTC().Before(acmSt.NotAfter.UTC()) {
		cr.Status = StatusFail
		cr.FailureMode = FailureStaleCertServing
		cr.Expected = expected
		cr.Observed = fmt.Sprintf("ACM holds a newer certificate (serial %s, expires %s), but live TLS:443 on %s is still serving an older certificate (serial %s, expires %s, issuer %q)",
			acmSerial, acmSt.NotAfter.UTC().Format("2006-01-02"),
			probeHost, liveSerial, leaf.NotAfter.UTC().Format("2006-01-02"), liveIssuer)
		return cr
	}

	cr.Status = StatusFail
	cr.FailureMode = FailureLiveCertMismatch
	cr.Expected = expected
	cr.Observed = fmt.Sprintf("live TLS:443 on %s serves certificate serial %s (issuer %q, expires %s) instead of ACM certificate serial %s (issuer %q)",
		probeHost, liveSerial, liveIssuer, leaf.NotAfter.UTC().Format("2006-01-02"), acmSerial, orDash(acmSt.Issuer))
	return cr
}

// normalizeCertSerial strips colons, spaces, 0x prefixes, and leading zeros so
// AWS ACM colon-hex serials compare cleanly against x509 big.Int hex serials.
func normalizeCertSerial(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "0x")
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, " ", "")
	s = strings.TrimLeft(s, "0")
	return s
}
