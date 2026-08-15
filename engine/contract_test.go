package engine

import "testing"

const (
	testName  = "_abc123.example.com"
	testValue = "_xyz.acm-validations.aws"
)

// The states the contract must distinguish. Three fail (each with its own
// message and remediation), one passes.
func TestACMDNSValidationContract_States(t *testing.T) {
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
			desc:         "unproxied but wrong value => FAIL (distinct message, shows real value)",
			aws:          AWSState{Status: "PENDING_VALIDATION", ValidationName: testName, ValidationValue: testValue},
			cf:           CFState{Zone: "example.com", Found: true, Proxied: false, Content: testValue + "-broken"},
			wantPassed:   false,
			wantExpected: "_abc123.example.com → _xyz.acm-validations.aws",
			wantObserved: "_abc123.example.com → _xyz.acm-validations.aws-broken",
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

// The three failure modes must not collapse into one message — missing,
// proxied, and wrong-value each need different remediations.
func TestACMDNSValidationContract_FailuresAreDistinct(t *testing.T) {
	aws := AWSState{Status: "PENDING_VALIDATION", ValidationName: testName, ValidationValue: testValue}

	fails := map[string]Result{
		"proxied":  ACMDNSValidationContract(aws, CFState{Zone: "example.com", Found: true, Proxied: true, Content: testValue}),
		"missing":  ACMDNSValidationContract(aws, CFState{Zone: "example.com", Found: false}),
		"mismatch": ACMDNSValidationContract(aws, CFState{Zone: "example.com", Found: true, Proxied: false, Content: testValue + "-broken"}),
	}

	seenObserved := map[string]string{}
	seenExpected := map[string]string{}
	for name, r := range fails {
		if r.Passed {
			t.Errorf("%s must fail", name)
		}
		if other, dup := seenObserved[r.Observed]; dup {
			t.Errorf("%s and %s share Observed %q", name, other, r.Observed)
		}
		if other, dup := seenExpected[r.Expected]; dup {
			t.Errorf("%s and %s share Expected %q", name, other, r.Expected)
		}
		seenObserved[r.Observed] = name
		seenExpected[r.Expected] = name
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
