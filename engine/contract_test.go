package engine

import "testing"

const (
	testName  = "_abc123.example.com"
	testValue = "_xyz.acm-validations.aws"
)

// The three states the contract must distinguish. Two fail (with different
// messages and remediations), one passes.
func TestACMDNSValidationContract_ThreeStates(t *testing.T) {
	tests := []struct {
		desc         string
		aws          AWSState
		cf           CFState
		wantPassed   bool
		wantExpected string
		wantObserved string
	}{
		{
			desc:         "proxied record => FAIL",
			aws:          AWSState{Status: "PENDING_VALIDATION", ValidationName: testName, ValidationValue: testValue},
			cf:           CFState{Zone: "example.com", Found: true, Proxied: true, Content: testValue},
			wantPassed:   false,
			wantExpected: "_abc123.example.com → _xyz.acm-validations.aws (direct, unproxied)",
			wantObserved: "Cloudflare proxy = enabled on this record",
		},
		{
			desc:         "missing record => FAIL (distinct message)",
			aws:          AWSState{Status: "PENDING_VALIDATION", ValidationName: testName, ValidationValue: testValue},
			cf:           CFState{Zone: "example.com", Found: false},
			wantPassed:   false,
			wantExpected: "_abc123.example.com exists in Cloudflare zone, unproxied",
			wantObserved: "no matching record found in zone",
		},
		{
			desc:         "present and unproxied => PASS (ACM still validating, not blocked)",
			aws:          AWSState{Status: "PENDING_VALIDATION", ValidationName: testName, ValidationValue: testValue},
			cf:           CFState{Zone: "example.com", Found: true, Proxied: false, Content: testValue},
			wantPassed:   true,
			wantExpected: "_abc123.example.com → _xyz.acm-validations.aws (direct, unproxied)",
			wantObserved: "Cloudflare proxy = disabled; CNAME → _xyz.acm-validations.aws",
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ACMDNSValidationContract(tt.aws, tt.cf)
			if got.Passed != tt.wantPassed {
				t.Errorf("Passed = %v, want %v", got.Passed, tt.wantPassed)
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

// The two failure modes must not collapse into one message — a missing record
// and a proxied record need different remediations.
func TestACMDNSValidationContract_FailuresAreDistinct(t *testing.T) {
	aws := AWSState{Status: "PENDING_VALIDATION", ValidationName: testName, ValidationValue: testValue}

	proxied := ACMDNSValidationContract(aws, CFState{Zone: "example.com", Found: true, Proxied: true, Content: testValue})
	missing := ACMDNSValidationContract(aws, CFState{Zone: "example.com", Found: false})

	if proxied.Passed || missing.Passed {
		t.Fatal("both proxied and missing must fail")
	}
	if proxied.Observed == missing.Observed {
		t.Errorf("failure messages must differ, both were %q", proxied.Observed)
	}
	if proxied.Expected == missing.Expected {
		t.Errorf("expected lines must differ, both were %q", proxied.Expected)
	}
}

// An ISSUED cert is already validated, so neither a proxied nor an absent
// validation record is a problem anymore.
func TestACMDNSValidationContract_IssuedAlwaysPasses(t *testing.T) {
	aws := AWSState{Status: "ISSUED", ValidationName: testName, ValidationValue: testValue}
	for _, cf := range []CFState{
		{Found: true, Proxied: true, Content: testValue},
		{Found: false},
		{Found: true, Proxied: false, Content: testValue},
	} {
		if got := ACMDNSValidationContract(aws, cf); !got.Passed {
			t.Errorf("ISSUED should pass, failed with cf=%+v", cf)
		}
	}
}
