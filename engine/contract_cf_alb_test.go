package engine

import (
	"errors"
	"strings"
	"testing"
)

func TestCloudflareALBOriginContract(t *testing.T) {
	activeALB := ALBState{
		Name:    "prod-alb",
		Found:   true,
		DNSName: "prod-alb-123456.us-east-2.elb.amazonaws.com",
		State:   "active",
	}
	failedALB := ALBState{
		Name:    "prod-alb",
		Found:   true,
		DNSName: "prod-alb-123456.us-east-2.elb.amazonaws.com",
		State:   "failed",
	}

	tests := []struct {
		desc     string
		alb      ALBState
		cf       CFState
		wantSt   Status
		wantMode FailureMode
	}{
		{
			desc:     "exact ALB DNS match => PASS",
			alb:      activeALB,
			cf:       CFState{Zone: "example.com", RecordName: "api.example.com", Found: true, Proxied: true, Content: "prod-alb-123456.us-east-2.elb.amazonaws.com"},
			wantSt:   StatusPass,
			wantMode: FailureNone,
		},
		{
			desc:     "dualstack ALB DNS match => PASS",
			alb:      activeALB,
			cf:       CFState{Zone: "example.com", RecordName: "api.example.com", Found: true, Content: "dualstack.prod-alb-123456.us-east-2.elb.amazonaws.com"},
			wantSt:   StatusPass,
			wantMode: FailureNone,
		},
		{
			desc:     "missing CNAME => FAIL missing",
			alb:      activeALB,
			cf:       CFState{Zone: "example.com", RecordName: "api.example.com", Found: false},
			wantSt:   StatusFail,
			wantMode: FailureMissing,
		},
		{
			desc:     "stale/different ALB target => FAIL wrong-origin",
			alb:      activeALB,
			cf:       CFState{Zone: "example.com", RecordName: "api.example.com", Found: true, Content: "old-alb-999999.us-east-2.elb.amazonaws.com"},
			wantSt:   StatusFail,
			wantMode: FailureWrongOrigin,
		},
		{
			desc:     "matching CNAME but ALB not active => FAIL alb-not-active",
			alb:      failedALB,
			cf:       CFState{Zone: "example.com", RecordName: "api.example.com", Found: true, Content: "prod-alb-123456.us-east-2.elb.amazonaws.com"},
			wantSt:   StatusFail,
			wantMode: FailureALBNotActive,
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := CloudflareALBOriginContract(tt.alb, tt.cf)
			if got.Status != tt.wantSt || got.FailureMode != tt.wantMode {
				t.Errorf("got %s/%s (%s), want %s/%s", got.Status, got.FailureMode, got.Observed, tt.wantSt, tt.wantMode)
			}
		})
	}
}

func TestJudgeCFALBOrigin_NotFoundIsUnknownNeverDanglingFail(t *testing.T) {
	// Safeguard: ALB absent from scanned account/region must be UNKNOWN, not FAIL.
	cr := judgeCFALBOrigin("api.example.com", "other-acct-alb", "us-east-2", ALBState{Found: false}, nil, CFState{}, nil)
	if cr.Status != StatusUnknown || !strings.Contains(cr.Reason, "another account or region") {
		t.Errorf("absent ALB must be UNKNOWN noting cross-account/region, got %+v", cr)
	}
	if cr := judgeCFALBOrigin("api.example.com", "prod-alb", "us-east-2", ALBState{}, errors.New("denied"), CFState{}, nil); cr.Status != StatusUnknown {
		t.Errorf("AWS error must be UNKNOWN, got %+v", cr)
	}
	activeALB := ALBState{Name: "prod-alb", Found: true, DNSName: "prod-alb-1.us-east-2.elb.amazonaws.com", State: "active"}
	if cr := judgeCFALBOrigin("api.example.com", "prod-alb", "us-east-2", activeALB, nil, CFState{}, errors.New("cf err")); cr.Status != StatusUnknown {
		t.Errorf("CF error must be UNKNOWN, got %+v", cr)
	}
}
