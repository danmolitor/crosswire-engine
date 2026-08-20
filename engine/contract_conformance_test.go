package engine

import (
	"errors"
	"testing"
)

// --- SECURITY_GROUP_PORTS ---

func TestSecurityGroupPortsContract(t *testing.T) {
	sg := func(ports []int, ranges []string, wide bool) SGState {
		return SGState{Found: true, ID: "sg-1", Name: "web", InboundPorts: ports, InboundRanges: ranges, WideOpen: wide}
	}
	tests := []struct {
		desc     string
		sg       SGState
		intended []int
		st       Status
		mode     FailureMode
	}{
		{"exact match => PASS", sg([]int{22, 443}, nil, false), []int{22, 443}, StatusPass, FailureNone},
		{"extra port => FAIL unexpected", sg([]int{22, 443, 3306}, nil, false), []int{22, 443}, StatusFail, FailureUnexpectedPort},
		{"wide open => FAIL unexpected", sg([]int{443}, nil, true), []int{443}, StatusFail, FailureUnexpectedPort},
		{"range present => FAIL unexpected", sg([]int{443}, []string{"8000-9000"}, false), []int{443}, StatusFail, FailureUnexpectedPort},
		{"missing intended port => FAIL missing", sg([]int{22}, nil, false), []int{22, 443}, StatusFail, FailureMissingPort},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := SecurityGroupPortsContract(tt.sg, tt.intended)
			if got.Status != tt.st || got.FailureMode != tt.mode {
				t.Errorf("got %s/%s, want %s/%s (observed %q)", got.Status, got.FailureMode, tt.st, tt.mode, got.Observed)
			}
		})
	}
}

func TestJudgeSecurityGroup_UnknownNeverPass(t *testing.T) {
	if cr := judgeSecurityGroup("web", []int{22}, SGState{}, errors.New("x")); cr.Status != StatusUnknown || cr.Reason == "" {
		t.Errorf("unreadable SG must be UNKNOWN, got %s/%q", cr.Status, cr.Reason)
	}
	if cr := judgeSecurityGroup("web", []int{22}, SGState{Found: false}, nil); cr.Status != StatusUnknown {
		t.Errorf("missing SG must be UNKNOWN, got %s", cr.Status)
	}
}

func TestParsePorts(t *testing.T) {
	got, err := parsePorts(" 443, 22 ,80 ")
	if err != nil || len(got) != 3 || got[0] != 22 || got[2] != 443 {
		t.Errorf("parsePorts sorted+trimmed = %v, err %v", got, err)
	}
	if _, err := parsePorts("nope"); err == nil {
		t.Error("non-numeric must error")
	}
}

// --- SSM_PARAMETER (value redaction) ---

func TestSSMEnvContract(t *testing.T) {
	tests := []struct {
		desc string
		st   SSMParamState
		want string
		s    Status
		mode FailureMode
	}{
		{"match => PASS", SSMParamState{Name: "/app/x", Found: true, Value: "secret"}, "secret", StatusPass, FailureNone},
		{"missing => FAIL", SSMParamState{Name: "/app/x", Found: false}, "secret", StatusFail, FailureMissingParameter},
		{"mismatch => FAIL", SSMParamState{Name: "/app/x", Found: true, Value: "other"}, "secret", StatusFail, FailureValueMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := SSMEnvContract(tt.st, tt.want)
			if got.Status != tt.s || got.FailureMode != tt.mode {
				t.Errorf("got %s/%s, want %s/%s", got.Status, got.FailureMode, tt.s, tt.mode)
			}
		})
	}
}

// The mismatch message must never contain either secret value.
func TestSSMEnvContract_RedactsValues(t *testing.T) {
	got := SSMEnvContract(SSMParamState{Name: "/app/x", Found: true, Value: "actual-secret-value"}, "asserted-secret-value")
	if containsStr(got.Observed, "actual-secret-value") || containsStr(got.Observed, "asserted-secret-value") {
		t.Errorf("Observed leaks a value: %q", got.Observed)
	}
}
