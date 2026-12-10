package engine

import (
	"errors"
	"testing"
)

func TestEmailAuthDNSContract(t *testing.T) {
	tests := []struct {
		desc     string
		st       EmailDNSState
		wantSt   Status
		wantMode FailureMode
	}{
		{
			desc: "valid SPF + DMARC => PASS",
			st: EmailDNSState{
				Domain:       "example.com",
				MXRecords:    []string{"mail.example.com"},
				SPFRecords:   []string{"v=spf1 include:_spf.google.com ~all"},
				DMARCRecords: []string{"v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"},
			},
			wantSt:   StatusPass,
			wantMode: FailureNone,
		},
		{
			desc: "duplicate SPF => FAIL duplicate-spf",
			st: EmailDNSState{
				Domain:       "example.com",
				SPFRecords:   []string{"v=spf1 include:_spf.google.com ~all", "v=spf1 include:amazonses.com ~all"},
				DMARCRecords: []string{"v=DMARC1; p=reject"},
			},
			wantSt:   StatusFail,
			wantMode: FailureDuplicateSPF,
		},
		{
			desc: "duplicate DMARC => FAIL duplicate-dmarc",
			st: EmailDNSState{
				Domain:       "example.com",
				SPFRecords:   []string{"v=spf1 -all"},
				DMARCRecords: []string{"v=DMARC1; p=none", "v=DMARC1; p=reject"},
			},
			wantSt:   StatusFail,
			wantMode: FailureDuplicateDMARC,
		},
		{
			desc: "permissive +all SPF => FAIL permissive-spf",
			st: EmailDNSState{
				Domain:       "example.com",
				SPFRecords:   []string{"v=spf1 include:resend.com +all"},
				DMARCRecords: []string{"v=DMARC1; p=none"},
			},
			wantSt:   StatusFail,
			wantMode: FailurePermissiveSPF,
		},
		{
			desc: "MX present, missing SPF => FAIL missing-spf",
			st: EmailDNSState{
				Domain:       "example.com",
				MXRecords:    []string{"aspmx.l.google.com"},
				DMARCRecords: []string{"v=DMARC1; p=none"},
			},
			wantSt:   StatusFail,
			wantMode: FailureMissingSPF,
		},
		{
			desc: "SPF present, missing DMARC => FAIL missing-dmarc",
			st: EmailDNSState{
				Domain:     "example.com",
				SPFRecords: []string{"v=spf1 include:amazonses.com ~all"},
			},
			wantSt:   StatusFail,
			wantMode: FailureMissingDMARC,
		},
		{
			desc: "DMARC missing valid p= policy => FAIL invalid-dmarc",
			st: EmailDNSState{
				Domain:       "example.com",
				SPFRecords:   []string{"v=spf1 -all"},
				DMARCRecords: []string{"v=DMARC1; p=bogus"},
			},
			wantSt:   StatusFail,
			wantMode: FailureInvalidDMARC,
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := EmailAuthDNSContract(tt.st)
			if got.Status != tt.wantSt || got.FailureMode != tt.wantMode {
				t.Errorf("got %s/%s (%s), want %s/%s", got.Status, got.FailureMode, got.Observed, tt.wantSt, tt.wantMode)
			}
		})
	}
}

func TestJudgeEmailAuthDNS_UnknownOnError(t *testing.T) {
	if cr := judgeEmailAuthDNS("example.com", EmailDNSState{}, errors.New("cf error")); cr.Status != StatusUnknown {
		t.Errorf("cf error must be UNKNOWN, got %+v", cr)
	}
}
