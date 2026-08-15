package engine

import "testing"

func TestACMDNSValidationContract(t *testing.T) {
	const (
		name  = "_abc123.example.com"
		value = "_xyz.acm-validations.aws"
	)

	tests := []struct {
		desc       string
		aws        AWSState
		cf         CFState
		wantPassed bool
	}{
		{
			desc:       "pending + proxied => FAIL (the whole point)",
			aws:        AWSState{Status: "PENDING_VALIDATION", ValidationName: name, ValidationValue: value},
			cf:         CFState{Found: true, Proxied: true, Content: value},
			wantPassed: false,
		},
		{
			desc:       "pending + unproxied => pass (DNS correct, ACM catching up)",
			aws:        AWSState{Status: "PENDING_VALIDATION", ValidationName: name, ValidationValue: value},
			cf:         CFState{Found: true, Proxied: false, Content: value},
			wantPassed: true,
		},
		{
			desc:       "issued + proxied => pass (already validated; proxy no longer blocks)",
			aws:        AWSState{Status: "ISSUED", ValidationName: name, ValidationValue: value},
			cf:         CFState{Found: true, Proxied: true, Content: value},
			wantPassed: true,
		},
		{
			desc:       "pending + record missing => pass per strict contract (proxy is the only fail condition)",
			aws:        AWSState{Status: "PENDING_VALIDATION", ValidationName: name, ValidationValue: value},
			cf:         CFState{Found: false},
			wantPassed: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ACMDNSValidationContract(tt.aws, tt.cf)
			if got.Passed != tt.wantPassed {
				t.Errorf("Passed = %v, want %v (observed: %q)", got.Passed, tt.wantPassed, got.Observed)
			}
			if got.Expected == "" || got.Observed == "" {
				t.Errorf("Expected/Observed must always be populated; got Expected=%q Observed=%q", got.Expected, got.Observed)
			}
		})
	}
}

func TestContractObservedMatchesSpecShape(t *testing.T) {
	aws := AWSState{Status: "PENDING_VALIDATION", ValidationName: "_abc123.example.com", ValidationValue: "_xyz.acm-validations.aws"}
	cf := CFState{Zone: "example.com", Found: true, Proxied: true, Content: "_xyz.acm-validations.aws"}

	got := ACMDNSValidationContract(aws, cf)
	wantExpected := "_abc123.example.com → _xyz.acm-validations.aws (direct, unproxied)"
	wantObserved := "Cloudflare proxy = enabled on this record"
	if got.Expected != wantExpected {
		t.Errorf("Expected = %q, want %q", got.Expected, wantExpected)
	}
	if got.Observed != wantObserved {
		t.Errorf("Observed = %q, want %q", got.Observed, wantObserved)
	}
}
