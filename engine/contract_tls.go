package engine

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ContractTLSPresentation is the machine-readable name of the live TLS
// certificate presentation contract.
const ContractTLSPresentation = "TLS_LIVE_PRESENTATION"

// DefaultTLSMinDays is the default minimum remaining validity window (days)
// before a validated TLS certificate chain triggers cert-expiring-soon.
const DefaultTLSMinDays = 14

// tlsPresentationContract probes host:443 with SNI=host and evaluates the
// successfully validated x509 certificate chain for hostname match, trust,
// validity, and impending expiration.
type tlsPresentationContract struct{}

func (tlsPresentationContract) Name() string          { return ContractTLSPresentation }
func (tlsPresentationContract) Providers() []string   { return []string{"tls"} }
func (tlsPresentationContract) RequiredKeys() []string { return []string{"tls-host"} }
func (tlsPresentationContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractTLSPresentation,
		Kind:              KindBehavioral,
		ObservationMethod: ObservationProbe,
		Providers:         []string{"tls"},
		RequiredKeys:      []string{"tls-host"},
		OptionalKeys:      []string{"tls-min-days"},
		Summary:           "Live HTTPS endpoint presents a valid, trusted TLS certificate chain matching the hostname and not expiring soon",
		Permissions:       []string{"tls:probe:443 (unauthenticated, read-only)"},
		OutOfScope:        "Verifies public TLS presentation from the caller's network against the OS trust store; does not check OCSP stapling, custom internal trust stores, or cipher suite compliance.",
	}
}

func (tlsPresentationContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	host := t.Get("tls-host")
	minDays := DefaultTLSMinDays
	if t.Has("tls-min-days") {
		n, err := strconv.Atoi(strings.TrimSpace(t.Get("tls-min-days")))
		if err != nil || n < 0 {
			return ContractResult{
				Contract: ContractTLSPresentation,
				Status:   StatusUnknown,
				Reason:   fmt.Sprintf("invalid --tls-min-days %q: must be a non-negative integer", t.Get("tls-min-days")),
			}
		}
		minDays = n
	}

	st, err := probeTLS(ctx, p, host)
	return judgeTLSPresentation(host, minDays, st, err, nil)
}

func judgeTLSPresentation(host string, minDays int, st TLSProbeState, err error, roots *x509.CertPool) ContractResult {
	cr := ContractResult{Contract: ContractTLSPresentation}
	if err != nil {
		cr.Status = StatusUnknown
		cr.Reason = "could not complete TLS probe: " + err.Error()
		return cr
	}

	now := st.ObservedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	res, ctxMeta := TLSPresentationContract(st, minDays, now, roots)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = ctxMeta
	return cr
}

// TLSPresentationContract is the pure evaluation of a probed TLS handshake.
// Passing roots=nil uses the host OS trust store (standard production path);
// unit tests pass a custom root pool so real x509.Certificate.Verify runs
// hermetically with zero network.
//
// Crucially, expiry is evaluated ONLY on the best successfully validated
// certificate chain (not arbitrary extra/unverified certs sent by the server).
func TLSPresentationContract(st TLSProbeState, minDays int, now time.Time, roots *x509.CertPool) (Result, map[string]string) {
	host := st.Host
	expected := fmt.Sprintf("https://%s serves a trusted TLS certificate valid for %s with >= %d days remaining", host, host, minDays)
	meta := map[string]string{"host": host}

	if st.HandshakeErr != "" {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureHandshakeFailed,
			Expected:    expected,
			Observed:    fmt.Sprintf("TLS handshake on %s:443 failed: %s", host, st.HandshakeErr),
		}, meta
	}
	if len(st.PeerCerts) == 0 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureHandshakeFailed,
			Expected:    expected,
			Observed:    fmt.Sprintf("server at %s:443 presented no TLS certificates", host),
		}, meta
	}

	leaf := st.PeerCerts[0]
	meta["subject"] = leaf.Subject.CommonName
	meta["issuer"] = leaf.Issuer.CommonName
	meta["not_after"] = leaf.NotAfter.UTC().Format(time.RFC3339)

	intermediates := x509.NewCertPool()
	for _, c := range st.PeerCerts[1:] {
		intermediates.AddCert(c)
	}

	chains, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return classifyTLSVerifyErr(host, expected, leaf, err), meta
	}

	// Select the best successfully validated chain (the validated path whose
	// soonest-expiring cert lasts the longest — handles cross-signed chains
	// honestly, e.g. when a server offers both an expiring cross-sign and a
	// fresh root).
	bestChain, earliestCert := pickBestValidatedChain(chains)
	meta["validated_chain_len"] = strconv.Itoa(len(bestChain))
	meta["chain_earliest_expiry"] = earliestCert.NotAfter.UTC().Format(time.RFC3339)

	remaining := earliestCert.NotAfter.Sub(now)
	daysLeft := int(remaining.Hours() / 24)
	meta["days_remaining"] = strconv.Itoa(daysLeft)

	if minDays > 0 && remaining < time.Duration(minDays)*24*time.Hour {
		role := "leaf certificate"
		if earliestCert != leaf {
			role = fmt.Sprintf("chain certificate %q", earliestCert.Subject.CommonName)
		}
		return Result{
			Status:      StatusFail,
			FailureMode: FailureCertExpiringSoon,
			Expected:    expected,
			Observed:    fmt.Sprintf("%s expires in %d day(s) on %s (threshold: %d days)", role, daysLeft, earliestCert.NotAfter.UTC().Format("2006-01-02"), minDays),
		}, meta
	}

	return Result{
		Status:   StatusPass,
		Expected: expected,
		Observed: fmt.Sprintf("trusted TLS chain (%d cert(s), issuer %q); valid for %d more day(s) until %s",
			len(bestChain), orDash(leaf.Issuer.CommonName), daysLeft, earliestCert.NotAfter.UTC().Format("2006-01-02")),
	}, meta
}

func classifyTLSVerifyErr(host, expected string, leaf *x509.Certificate, err error) Result {
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureHostnameMismatch,
			Expected:    expected,
			Observed:    fmt.Sprintf("certificate for %q (SANs: %s) does not match %s", leaf.Subject.CommonName, orDash(strings.Join(leaf.DNSNames, ", ")), host),
		}
	}
	var invErr x509.CertificateInvalidError
	if errors.As(err, &invErr) && invErr.Reason == x509.Expired {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureCertExpired,
			Expected:    expected,
			Observed:    fmt.Sprintf("certificate expired or not yet valid (leaf NotBefore=%s, NotAfter=%s): %v", leaf.NotBefore.UTC().Format("2006-01-02"), leaf.NotAfter.UTC().Format("2006-01-02"), err),
		}
	}
	var unkErr x509.UnknownAuthorityError
	if errors.As(err, &unkErr) {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureUntrustedChain,
			Expected:    expected,
			Observed:    fmt.Sprintf("certificate chain not trusted (unknown authority; issuer %q)", orDash(leaf.Issuer.CommonName)),
		}
	}
	return Result{
		Status:      StatusFail,
		FailureMode: FailureUntrustedChain,
		Expected:    expected,
		Observed:    fmt.Sprintf("certificate chain verification failed: %v", err),
	}
}

// pickBestValidatedChain chooses the validated chain with the latest earliest-
// expiry across its certificates, and returns that chain plus its soonest-
// expiring cert.
func pickBestValidatedChain(chains [][]*x509.Certificate) ([]*x509.Certificate, *x509.Certificate) {
	bestChain := chains[0]
	bestEarliest := earliestExpiryCert(chains[0])
	for _, ch := range chains[1:] {
		cand := earliestExpiryCert(ch)
		if cand.NotAfter.After(bestEarliest.NotAfter) {
			bestChain = ch
			bestEarliest = cand
		}
	}
	return bestChain, bestEarliest
}

func earliestExpiryCert(chain []*x509.Certificate) *x509.Certificate {
	earliest := chain[0]
	for _, c := range chain[1:] {
		if c.NotAfter.Before(earliest.NotAfter) {
			earliest = c
		}
	}
	return earliest
}

func probeTLS(ctx context.Context, p *Providers, host string) (TLSProbeState, error) {
	tp, err := p.tls(ctx)
	if err != nil {
		return TLSProbeState{}, err
	}
	return tp.Probe(ctx, host)
}
