package engine

import (
	"errors"
	"testing"
)

const (
	sniCertARN  = "arn:aws:acm:us-east-1:111:certificate/mycert"
	sniOtherARN = "arn:aws:acm:us-east-1:111:certificate/othercert"
)

func TestSNIAttachmentContract_States(t *testing.T) {
	cert := AWSState{Found: true, Status: "ISSUED", CertificateARN: sniCertARN}

	tests := []struct {
		desc       string
		alb        ALBState
		wantStatus Status
		wantMode   FailureMode
	}{
		{
			desc:       "cert on listener => PASS",
			alb:        ALBState{Name: "web", Found: true, HTTPSListener: true, ListenerCertARNs: []string{sniCertARN, sniOtherARN}, DefaultCertARN: sniCertARN},
			wantStatus: StatusPass,
			wantMode:   FailureNone,
		},
		{
			desc:       "no HTTPS listener => FAIL listener-missing",
			alb:        ALBState{Name: "web", Found: true, HTTPSListener: false},
			wantStatus: StatusFail,
			wantMode:   FailureListenerMissing,
		},
		{
			desc:       "different cert serving => FAIL wrong-cert-serving",
			alb:        ALBState{Name: "web", Found: true, HTTPSListener: true, ListenerCertARNs: []string{sniOtherARN}, DefaultCertARN: sniOtherARN},
			wantStatus: StatusFail,
			wantMode:   FailureWrongCert,
		},
		{
			desc:       "https listener, no certs => FAIL not-attached",
			alb:        ALBState{Name: "web", Found: true, HTTPSListener: true, ListenerCertARNs: nil},
			wantStatus: StatusFail,
			wantMode:   FailureNotAttached,
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := SNIAttachmentContract(cert, tt.alb)
			if got.Status != tt.wantStatus {
				t.Errorf("Status = %q, want %q", got.Status, tt.wantStatus)
			}
			if got.FailureMode != tt.wantMode {
				t.Errorf("FailureMode = %q, want %q", got.FailureMode, tt.wantMode)
			}
			if got.Expected == "" || got.Observed == "" {
				t.Errorf("Expected/Observed must be populated; got %q / %q", got.Expected, got.Observed)
			}
		})
	}
}

// The three FAIL modes must have distinct messages — different remediations.
func TestSNIAttachmentContract_FailuresAreDistinct(t *testing.T) {
	cert := AWSState{Found: true, CertificateARN: sniCertARN}
	fails := map[string]Result{
		"listener-missing": SNIAttachmentContract(cert, ALBState{Name: "w", Found: true, HTTPSListener: false}),
		"wrong-cert":       SNIAttachmentContract(cert, ALBState{Name: "w", Found: true, HTTPSListener: true, ListenerCertARNs: []string{sniOtherARN}, DefaultCertARN: sniOtherARN}),
		"not-attached":     SNIAttachmentContract(cert, ALBState{Name: "w", Found: true, HTTPSListener: true}),
	}
	seen := map[string]string{}
	for name, r := range fails {
		if r.Status != StatusFail {
			t.Errorf("%s must fail, got %q", name, r.Status)
		}
		if other, dup := seen[r.Observed]; dup {
			t.Errorf("%s and %s share Observed %q", name, other, r.Observed)
		}
		seen[r.Observed] = name
	}
}

// An unreadable provider or unmet precondition must yield UNKNOWN with a reason,
// never PASS.
func TestJudgeSNI_UnknownNeverPass(t *testing.T) {
	goodCert := AWSState{Found: true, Status: "ISSUED", CertificateARN: sniCertARN}
	goodALB := ALBState{Name: "web", Found: true, HTTPSListener: true, ListenerCertARNs: []string{sniCertARN}, DefaultCertARN: sniCertARN}

	tests := []struct {
		desc    string
		cert    AWSState
		certErr error
		alb     ALBState
		albErr  error
		reason  string
	}{
		{"acm unreadable", AWSState{}, errors.New("boom"), goodALB, nil, "could not read AWS"},
		{"cert not found", AWSState{Found: false}, nil, goodALB, nil, "no ACM certificate found"},
		{"alb unreadable", goodCert, nil, ALBState{}, errors.New("api down"), "could not read load balancer"},
		{"alb not found", goodCert, nil, ALBState{Found: false}, nil, "not found"},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			cr := judgeSNI("example.com", "web", tt.cert, tt.certErr, tt.alb, tt.albErr)
			if cr.Status != StatusUnknown {
				t.Fatalf("Status = %q, want UNKNOWN", cr.Status)
			}
			if cr.Reason == "" || !containsStr(cr.Reason, tt.reason) {
				t.Errorf("Reason = %q, want it to mention %q", cr.Reason, tt.reason)
			}
		})
	}

	if cr := judgeSNI("example.com", "web", goodCert, nil, goodALB, nil); cr.Status != StatusPass {
		t.Errorf("readable+valid should evaluate to PASS; got %q (%s)", cr.Status, cr.Reason)
	}
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return len(sub) == 0
}
