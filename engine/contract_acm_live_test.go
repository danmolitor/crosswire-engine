package engine

import (
	"crypto/x509"
	"errors"
	"testing"
	"time"
)

func TestJudgeACMLiveCertMatch(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ca, caKey := makeTestCA(t, "ACM Live Test CA", now.Add(-365*24*time.Hour), now.Add(365*24*time.Hour))
	roots := x509.NewCertPool()
	roots.AddCert(ca)

	leaf := makeTestLeaf(t, "app.example.com", []string{"app.example.com"}, now.Add(-24*time.Hour), now.Add(60*24*time.Hour), ca, caKey)
	leafSerial := leaf.SerialNumber.Text(16)
	tlsSt := TLSProbeState{Host: "app.example.com", PeerCerts: []*x509.Certificate{leaf}, ObservedAt: now}

	t.Run("matching serial (colon-formatted ACM hex vs x509 big.Int) => PASS", func(t *testing.T) {
		acmSt := AWSState{
			Domain:         "app.example.com",
			Found:          true,
			CertificateARN: "arn:aws:acm:us-east-1:123:certificate/abc",
			Status:         "ISSUED",
			Serial:         "00:" + leafSerial,
			NotAfter:       leaf.NotAfter,
		}
		cr := judgeACMLiveCertMatch("app.example.com", "app.example.com", acmSt, nil, tlsSt, nil, roots)
		if cr.Status != StatusPass {
			t.Fatalf("got %s/%s (%s %s), want PASS", cr.Status, cr.FailureMode, cr.Observed, cr.Reason)
		}
	})

	t.Run("GoCardless failure: ACM renewed cert (newer expiry) while live serves older cert => FAIL stale-cert-serving", func(t *testing.T) {
		acmSt := AWSState{
			Domain:         "app.example.com",
			Found:          true,
			CertificateARN: "arn:aws:acm:us-east-1:123:certificate/renewed",
			Status:         "ISSUED",
			Serial:         "aa:bb:cc:dd:ee:ff",
			NotAfter:       now.Add(365 * 24 * time.Hour), // renewed cert expires much later than live leaf (60d)
		}
		cr := judgeACMLiveCertMatch("app.example.com", "app.example.com", acmSt, nil, tlsSt, nil, roots)
		if cr.Status != StatusFail || cr.FailureMode != FailureStaleCertServing {
			t.Fatalf("got %s/%s, want FAIL/stale-cert-serving", cr.Status, cr.FailureMode)
		}
	})

	t.Run("different cert with non-newer ACM expiry => FAIL live-cert-mismatch", func(t *testing.T) {
		acmSt := AWSState{
			Domain:         "app.example.com",
			Found:          true,
			CertificateARN: "arn:aws:acm:us-east-1:123:certificate/other",
			Status:         "ISSUED",
			Serial:         "11:22:33:44",
			Issuer:         "Amazon",
			NotAfter:       now.Add(30 * 24 * time.Hour),
		}
		cr := judgeACMLiveCertMatch("app.example.com", "app.example.com", acmSt, nil, tlsSt, nil, roots)
		if cr.Status != StatusFail || cr.FailureMode != FailureLiveCertMismatch {
			t.Fatalf("got %s/%s, want FAIL/live-cert-mismatch", cr.Status, cr.FailureMode)
		}
	})

	t.Run("PENDING_VALIDATION cert or network error => UNKNOWN", func(t *testing.T) {
		pending := AWSState{Found: true, Status: "PENDING_VALIDATION"}
		if cr := judgeACMLiveCertMatch("app.example.com", "app.example.com", pending, nil, tlsSt, nil, roots); cr.Status != StatusUnknown {
			t.Errorf("pending cert must be UNKNOWN, got %+v", cr)
		}
		issued := AWSState{Found: true, Status: "ISSUED", Serial: "aa:bb"}
		if cr := judgeACMLiveCertMatch("app.example.com", "app.example.com", issued, nil, TLSProbeState{}, errors.New("dial timeout"), roots); cr.Status != StatusUnknown {
			t.Errorf("dial error must be UNKNOWN, got %+v", cr)
		}
	})
}
