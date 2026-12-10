package engine

import (
	"errors"
	"strings"
	"testing"
)

const (
	testName  = "_abc123.example.com"
	testValue = "_xyz.acm-validations.aws"
)

// The states the contract must distinguish. Three fail (each with its own
// failure mode, message and remediation), one passes.
func TestACMDNSValidationContract_States(t *testing.T) {
	tests := []struct {
		desc         string
		aws          AWSState
		cf           CFState
		wantStatus   Status
		wantMode     FailureMode
		wantExpected string
		wantObserved string
	}{
		{
			desc:         "proxied record => FAIL",
			aws:          AWSState{Status: "PENDING_VALIDATION", ValidationName: testName, ValidationValue: testValue},
			cf:           CFState{Zone: "example.com", Found: true, Proxied: true, Content: testValue},
			wantStatus:   StatusFail,
			wantMode:     FailureProxied,
			wantExpected: "_abc123.example.com → _xyz.acm-validations.aws (direct, unproxied)",
			wantObserved: "Cloudflare proxy = enabled on this record",
		},
		{
			desc:         "missing record => FAIL",
			aws:          AWSState{Status: "PENDING_VALIDATION", ValidationName: testName, ValidationValue: testValue},
			cf:           CFState{Zone: "example.com", Found: false},
			wantStatus:   StatusFail,
			wantMode:     FailureMissing,
			wantExpected: "_abc123.example.com exists in Cloudflare zone, unproxied",
			wantObserved: "no matching record found in zone",
		},
		{
			desc:         "unproxied but wrong value => FAIL (shows real value)",
			aws:          AWSState{Status: "PENDING_VALIDATION", ValidationName: testName, ValidationValue: testValue},
			cf:           CFState{Zone: "example.com", Found: true, Proxied: false, Content: testValue + "-broken"},
			wantStatus:   StatusFail,
			wantMode:     FailureMismatch,
			wantExpected: "_abc123.example.com → _xyz.acm-validations.aws",
			wantObserved: "_abc123.example.com → _xyz.acm-validations.aws-broken",
		},
		{
			desc:         "present and unproxied => PASS",
			aws:          AWSState{Status: "PENDING_VALIDATION", ValidationName: testName, ValidationValue: testValue},
			cf:           CFState{Zone: "example.com", Found: true, Proxied: false, Content: testValue},
			wantStatus:   StatusPass,
			wantMode:     FailureNone,
			wantExpected: "_abc123.example.com → _xyz.acm-validations.aws (direct, unproxied)",
			wantObserved: "Cloudflare proxy = disabled; CNAME → _xyz.acm-validations.aws",
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ACMDNSValidationContract(tt.aws, tt.cf)
			if got.Status != tt.wantStatus {
				t.Errorf("Status = %q, want %q", got.Status, tt.wantStatus)
			}
			if got.FailureMode != tt.wantMode {
				t.Errorf("FailureMode = %q, want %q", got.FailureMode, tt.wantMode)
			}
			if got.Expected != tt.wantExpected {
				t.Errorf("Expected = %q, want %q", got.Expected, tt.wantExpected)
			}
			if got.Observed != tt.wantObserved {
				t.Errorf("Observed = %q, want %q", got.Observed, tt.wantObserved)
			}
		})
	}
}

// The three failure modes must not collapse into one — each needs a distinct
// mode, message, and remediation.
func TestACMDNSValidationContract_FailuresAreDistinct(t *testing.T) {
	aws := AWSState{Status: "PENDING_VALIDATION", ValidationName: testName, ValidationValue: testValue}

	fails := map[string]Result{
		"proxied":  ACMDNSValidationContract(aws, CFState{Zone: "example.com", Found: true, Proxied: true, Content: testValue}),
		"missing":  ACMDNSValidationContract(aws, CFState{Zone: "example.com", Found: false}),
		"mismatch": ACMDNSValidationContract(aws, CFState{Zone: "example.com", Found: true, Proxied: false, Content: testValue + "-broken"}),
	}

	seenObserved := map[string]string{}
	seenMode := map[FailureMode]string{}
	for name, r := range fails {
		if r.Status != StatusFail {
			t.Errorf("%s must fail, got %q", name, r.Status)
		}
		if other, dup := seenObserved[r.Observed]; dup {
			t.Errorf("%s and %s share Observed %q", name, other, r.Observed)
		}
		if other, dup := seenMode[r.FailureMode]; dup {
			t.Errorf("%s and %s share FailureMode %q", name, other, r.FailureMode)
		}
		seenObserved[r.Observed] = name
		seenMode[r.FailureMode] = name
	}
}

// An ISSUED cert still relies on its DNS validation CNAME for automatic
// renewal: missing, proxied, or mismatched records must FAIL rather than
// silently passing, while a valid unproxied matching CNAME passes.
func TestACMDNSValidationContract_IssuedChecksRenewalRecord(t *testing.T) {
	aws := AWSState{Status: "ISSUED", ValidationName: testName, ValidationValue: testValue}
	tests := []struct {
		desc       string
		cf         CFState
		wantStatus Status
		wantMode   FailureMode
	}{
		{"missing => FAIL (renewal at risk)", CFState{Zone: "example.com", Found: false}, StatusFail, FailureMissing},
		{"proxied => FAIL (renewal at risk)", CFState{Zone: "example.com", Found: true, Proxied: true, Content: testValue}, StatusFail, FailureProxied},
		{"mismatch => FAIL (renewal at risk)", CFState{Zone: "example.com", Found: true, Proxied: false, Content: testValue + "-broken"}, StatusFail, FailureMismatch},
		{"present and unproxied => PASS", CFState{Zone: "example.com", Found: true, Proxied: false, Content: testValue}, StatusPass, FailureNone},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ACMDNSValidationContract(aws, tt.cf)
			if got.Status != tt.wantStatus || got.FailureMode != tt.wantMode {
				t.Errorf("got %s/%s, want %s/%s (observed %q)", got.Status, got.FailureMode, tt.wantStatus, tt.wantMode, got.Observed)
			}
			if tt.wantStatus == StatusFail && !strings.Contains(got.Observed, "auto-renewal") {
				t.Errorf("ISSUED failure should note auto-renewal impact, got Observed=%q", got.Observed)
			}
		})
	}
}

func TestOverall(t *testing.T) {
	res := func(s Status) ContractResult { return ContractResult{Status: s} }
	tests := []struct {
		desc string
		in   []ContractResult
		want Status
	}{
		{"empty => unknown", nil, StatusUnknown},
		{"all pass => pass", []ContractResult{res(StatusPass), res(StatusPass)}, StatusPass},
		{"any fail => fail", []ContractResult{res(StatusPass), res(StatusFail), res(StatusUnknown)}, StatusFail},
		{"unknown but no fail => unknown", []ContractResult{res(StatusPass), res(StatusUnknown)}, StatusUnknown},
	}
	for _, tt := range tests {
		if got := overall(tt.in); got != tt.want {
			t.Errorf("%s: overall = %q, want %q", tt.desc, got, tt.want)
		}
	}
}

// An unreadable provider or unmet precondition must yield Unknown with a
// reason — never Pass, never a silent skip.
func TestEvalACMDNS_UnknownNeverPass(t *testing.T) {
	good := AWSState{Found: true, Status: "PENDING_VALIDATION", ValidationName: testName, ValidationValue: testValue}
	cfGood := CFState{Found: true, Proxied: false, Content: testValue}

	tests := []struct {
		desc   string
		aws    AWSState
		awsErr error
		cf     CFState
		cfErr  error
		reason string
	}{
		{"aws unreadable", AWSState{}, errors.New("boom"), cfGood, nil, "could not read AWS"},
		{"cert not found", AWSState{Found: false}, nil, cfGood, nil, "no ACM certificate found"},
		{"no validation record name", AWSState{Found: true, ValidationName: "", ValidationValue: testValue}, nil, cfGood, nil, "no DNS validation record"},
		{"no validation record value", AWSState{Found: true, ValidationName: testName, ValidationValue: ""}, nil, cfGood, nil, "no DNS validation record"},
		{"cloudflare unreadable", good, nil, CFState{}, errors.New("token bad"), "could not read Cloudflare"},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			cr := judgeACMDNS("example.com", tt.aws, tt.awsErr, tt.cf, tt.cfErr)
			if cr.Status != StatusUnknown {
				t.Fatalf("Status = %q, want UNKNOWN", cr.Status)
			}
			if cr.Reason == "" {
				t.Errorf("Unknown result must carry a reason")
			}
			if !strings.Contains(cr.Reason, tt.reason) {
				t.Errorf("Reason = %q, want it to mention %q", cr.Reason, tt.reason)
			}
		})
	}

	// Sanity: with everything readable and valid, it evaluates to a real verdict.
	if cr := judgeACMDNS("example.com", good, nil, cfGood, nil); cr.Status != StatusPass {
		t.Errorf("readable+valid should evaluate; got %q (%s)", cr.Status, cr.Reason)
	}

	// ISSUED cert with missing renewal record sets impact=renewal-at-risk.
	issued := AWSState{Found: true, Status: "ISSUED", ValidationName: testName, ValidationValue: testValue}
	if cr := judgeACMDNS("example.com", issued, nil, CFState{Zone: "example.com", Found: false}, nil); cr.Status != StatusFail || cr.Context["impact"] != "renewal-at-risk" {
		t.Errorf("ISSUED missing renewal record: got status=%q context=%v", cr.Status, cr.Context)
	}
}

func TestACMDNSValidationContract_CAA(t *testing.T) {
	baseAWS := AWSState{Domain: "api.example.com", Status: "PENDING_VALIDATION", ValidationName: testName, ValidationValue: testValue}
	baseCF := func(label string, recs ...CAARecord) CFState {
		return CFState{
			Zone: "example.com", Found: true, Proxied: false, Content: testValue,
			CAAChecked: true, CAALabel: label, CAARecords: recs,
		}
	}

	tests := []struct {
		desc       string
		aws        AWSState
		cf         CFState
		wantStatus Status
		wantMode   FailureMode
	}{
		{"no CAA records => PASS", baseAWS, baseCF(""), StatusPass, FailureNone},
		{"iodef only => PASS", baseAWS, baseCF("example.com", CAARecord{Tag: "iodef", Value: "mailto:sec@example.com"}), StatusPass, FailureNone},
		{"amazon.com allowed => PASS", baseAWS, baseCF("example.com", CAARecord{Tag: "issue", Value: "letsencrypt.org"}, CAARecord{Tag: "issue", Value: "amazon.com"}), StatusPass, FailureNone},
		{"amazontrust.com with params => PASS", baseAWS, baseCF("example.com", CAARecord{Tag: "issue", Value: "amazontrust.com; validationmethods=dns-01"}), StatusPass, FailureNone},
		{"only letsencrypt.org => FAIL caa-blocked", baseAWS, baseCF("example.com", CAARecord{Tag: "issue", Value: "letsencrypt.org"}), StatusFail, FailureCAABlocked},
		{"deny all semicolon => FAIL caa-blocked", baseAWS, baseCF("example.com", CAARecord{Tag: "issue", Value: ";"}), StatusFail, FailureCAABlocked},
		{"wildcard governed by issuewild (blocks amazon) => FAIL caa-blocked",
			AWSState{Domain: "*.example.com", Status: "PENDING_VALIDATION", ValidationName: testName, ValidationValue: testValue},
			baseCF("example.com", CAARecord{Tag: "issue", Value: "amazon.com"}, CAARecord{Tag: "issuewild", Value: "letsencrypt.org"}),
			StatusFail, FailureCAABlocked},
		{"wildcard governed by issuewild (allows amazonaws.com) => PASS",
			AWSState{Domain: "*.example.com", Status: "PENDING_VALIDATION", ValidationName: testName, ValidationValue: testValue},
			baseCF("example.com", CAARecord{Tag: "issue", Value: "letsencrypt.org"}, CAARecord{Tag: "issuewild", Value: "amazonaws.com"}),
			StatusPass, FailureNone},
		{"ISSUED cert blocked by CAA => FAIL caa-blocked (renewal)",
			AWSState{Domain: "api.example.com", Status: "ISSUED", ValidationName: testName, ValidationValue: testValue},
			baseCF("example.com", CAARecord{Tag: "issue", Value: "digicert.com"}),
			StatusFail, FailureCAABlocked},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ACMDNSValidationContract(tt.aws, tt.cf)
			if got.Status != tt.wantStatus || got.FailureMode != tt.wantMode {
				t.Errorf("got %s/%s, want %s/%s (observed %q)", got.Status, got.FailureMode, tt.wantStatus, tt.wantMode, got.Observed)
			}
		})
	}
}
