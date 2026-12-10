package engine

import (
	"errors"
	"testing"
)

func TestDNSDelegationContract(t *testing.T) {
	cfActive := CFZoneState{
		Zone:        "example.com",
		Found:       true,
		Status:      "active",
		NameServers: []string{"bob.ns.cloudflare.com", "alice.ns.cloudflare.com"},
	}
	cfPending := CFZoneState{
		Zone:        "example.com",
		Found:       true,
		Status:      "pending",
		NameServers: []string{"alice.ns.cloudflare.com", "bob.ns.cloudflare.com"},
	}

	tests := []struct {
		desc     string
		cf       CFZoneState
		pub      PublicNSState
		wantSt   Status
		wantMode FailureMode
	}{
		{
			desc:     "active and NS sets match (order/case/dot insensitive) => PASS",
			cf:       cfActive,
			pub:      PublicNSState{Zone: "example.com", Nameservers: []string{"ALICE.NS.CLOUDFLARE.COM.", "bob.ns.cloudflare.com"}},
			wantSt:   StatusPass,
			wantMode: FailureNone,
		},
		{
			desc:     "no public NS => FAIL missing-ns",
			cf:       cfActive,
			pub:      PublicNSState{Zone: "example.com", Nameservers: nil},
			wantSt:   StatusFail,
			wantMode: FailureMissingNS,
		},
		{
			desc:     "registrar still points to Route53 => FAIL ns-mismatch",
			cf:       cfActive,
			pub:      PublicNSState{Zone: "example.com", Nameservers: []string{"ns-1.awsdns-01.com", "ns-2.awsdns-02.net"}},
			wantSt:   StatusFail,
			wantMode: FailureNSMismatch,
		},
		{
			desc:     "partial NS match => FAIL ns-mismatch",
			cf:       cfActive,
			pub:      PublicNSState{Zone: "example.com", Nameservers: []string{"alice.ns.cloudflare.com"}},
			wantSt:   StatusFail,
			wantMode: FailureNSMismatch,
		},
		{
			desc:     "NS matches but Cloudflare zone still pending => FAIL zone-not-active",
			cf:       cfPending,
			pub:      PublicNSState{Zone: "example.com", Nameservers: []string{"alice.ns.cloudflare.com", "bob.ns.cloudflare.com"}},
			wantSt:   StatusFail,
			wantMode: FailureZoneNotActive,
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := DNSDelegationContract(tt.cf, tt.pub)
			if got.Status != tt.wantSt || got.FailureMode != tt.wantMode {
				t.Errorf("got %s/%s (%s), want %s/%s", got.Status, got.FailureMode, got.Observed, tt.wantSt, tt.wantMode)
			}
		})
	}
}

func TestJudgeDNSDelegation_UnknownNeverPass(t *testing.T) {
	cfOK := CFZoneState{Zone: "example.com", Found: true, Status: "active", NameServers: []string{"a.ns.cloudflare.com"}}
	if cr := judgeDNSDelegation("example.com", CFZoneState{}, errors.New("cf err"), PublicNSState{}, nil); cr.Status != StatusUnknown {
		t.Errorf("cf err must be UNKNOWN, got %+v", cr)
	}
	if cr := judgeDNSDelegation("example.com", CFZoneState{Found: false}, nil, PublicNSState{}, nil); cr.Status != StatusUnknown {
		t.Errorf("zone not found must be UNKNOWN, got %+v", cr)
	}
	if cr := judgeDNSDelegation("example.com", cfOK, nil, PublicNSState{}, errors.New("offline")); cr.Status != StatusUnknown {
		t.Errorf("DNS resolver err must be UNKNOWN, got %+v", cr)
	}
}
