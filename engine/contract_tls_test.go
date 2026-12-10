package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"
)

func makeTestCA(t *testing.T, cn string, notBefore, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func makeTestLeaf(t *testing.T, cn string, sans []string, notBefore, notAfter time.Time, issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     sans,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestTLSPresentationContract_ValidatedChainAndModes(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	ca, caKey := makeTestCA(t, "Test Root CA", now.Add(-365*24*time.Hour), now.Add(365*24*time.Hour))
	roots := x509.NewCertPool()
	roots.AddCert(ca)

	// Unrelated/expired extra cert that a misconfigured server might also send
	// in PeerCerts, which is NOT part of the successfully validated chain.
	unrelatedExpiredCA, _ := makeTestCA(t, "Unused Expired Cert", now.Add(-400*24*time.Hour), now.Add(-10*24*time.Hour))

	validLeaf := makeTestLeaf(t, "api.example.com", []string{"api.example.com"}, now.Add(-24*time.Hour), now.Add(60*24*time.Hour), ca, caKey)
	expiringSoonLeaf := makeTestLeaf(t, "api.example.com", []string{"api.example.com"}, now.Add(-24*time.Hour), now.Add(5*24*time.Hour), ca, caKey)
	expiredLeaf := makeTestLeaf(t, "api.example.com", []string{"api.example.com"}, now.Add(-60*24*time.Hour), now.Add(-2*24*time.Hour), ca, caKey)
	wrongHostLeaf := makeTestLeaf(t, "other.example.com", []string{"other.example.com"}, now.Add(-24*time.Hour), now.Add(60*24*time.Hour), ca, caKey)

	untrustedCA, untrustedKey := makeTestCA(t, "Untrusted CA", now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
	untrustedLeaf := makeTestLeaf(t, "api.example.com", []string{"api.example.com"}, now.Add(-24*time.Hour), now.Add(60*24*time.Hour), untrustedCA, untrustedKey)

	tests := []struct {
		desc     string
		st       TLSProbeState
		wantSt   Status
		wantMode FailureMode
	}{
		{
			desc:     "valid chain + extra unvalidated expired cert => PASS (evaluates validated chain only)",
			st:       TLSProbeState{Host: "api.example.com", PeerCerts: []*x509.Certificate{validLeaf, unrelatedExpiredCA}, ObservedAt: now},
			wantSt:   StatusPass,
			wantMode: FailureNone,
		},
		{
			desc:     "valid chain expiring in 5d (< 14d threshold) => FAIL cert-expiring-soon",
			st:       TLSProbeState{Host: "api.example.com", PeerCerts: []*x509.Certificate{expiringSoonLeaf}, ObservedAt: now},
			wantSt:   StatusFail,
			wantMode: FailureCertExpiringSoon,
		},
		{
			desc:     "expired leaf => FAIL cert-expired",
			st:       TLSProbeState{Host: "api.example.com", PeerCerts: []*x509.Certificate{expiredLeaf}, ObservedAt: now},
			wantSt:   StatusFail,
			wantMode: FailureCertExpired,
		},
		{
			desc:     "hostname mismatch => FAIL hostname-mismatch",
			st:       TLSProbeState{Host: "api.example.com", PeerCerts: []*x509.Certificate{wrongHostLeaf}, ObservedAt: now},
			wantSt:   StatusFail,
			wantMode: FailureHostnameMismatch,
		},
		{
			desc:     "untrusted CA => FAIL untrusted-chain",
			st:       TLSProbeState{Host: "api.example.com", PeerCerts: []*x509.Certificate{untrustedLeaf}, ObservedAt: now},
			wantSt:   StatusFail,
			wantMode: FailureUntrustedChain,
		},
		{
			desc:     "definitive TLS handshake error => FAIL handshake-failed",
			st:       TLSProbeState{Host: "api.example.com", HandshakeErr: "tls: first record does not look like a TLS handshake", ObservedAt: now},
			wantSt:   StatusFail,
			wantMode: FailureHandshakeFailed,
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			res, _ := TLSPresentationContract(tt.st, 14, now, roots)
			if res.Status != tt.wantSt || res.FailureMode != tt.wantMode {
				t.Errorf("got %s/%s (%s), want %s/%s", res.Status, res.FailureMode, res.Observed, tt.wantSt, tt.wantMode)
			}
		})
	}
}

func TestJudgeTLSPresentation_NetworkErrIsUnknown(t *testing.T) {
	cr := judgeTLSPresentation("api.example.com", 14, TLSProbeState{}, errors.New("tcp dial failed: no such host"), nil)
	if cr.Status != StatusUnknown {
		t.Errorf("inconclusive network error must be UNKNOWN, got %s (%s)", cr.Status, cr.Reason)
	}
	if !isInconclusiveNetErr(context.Background(), context.DeadlineExceeded) {
		t.Error("DeadlineExceeded must be classified as inconclusive network error")
	}
}
