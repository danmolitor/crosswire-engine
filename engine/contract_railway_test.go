package engine

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRailwayDNSContract(t *testing.T) {
	rd := RailwayDomainState{
		Domain:            "api.example.com",
		Found:             true,
		ProjectName:       "backend",
		ServiceName:       "api",
		CertificateStatus: "CERTIFICATE_STATUS_TYPE_VALID",
		DNSRecords: []RailwayDNSRecord{
			{Hostlabel: "api", RequiredValue: "abc123.up.railway.app", RecordType: "DNS_RECORD_TYPE_CNAME", Status: "PROPAGATED"},
		},
	}

	goodObs := map[string][]CFRecordInfo{
		resendRecordKey("CNAME", "api.example.com"): {{Type: "CNAME", Name: "api.example.com", Content: "abc123.up.railway.app", Proxied: false}},
	}

	t.Run("matches and cert valid => PASS", func(t *testing.T) {
		got := RailwayDNSContract(rd, "example.com", goodObs)
		if got.Status != StatusPass {
			t.Fatalf("got %s/%s (%s), want PASS", got.Status, got.FailureMode, got.Observed)
		}
	})

	t.Run("proxied CNAME while cert valid => PASS (no false positive)", func(t *testing.T) {
		obs := map[string][]CFRecordInfo{
			resendRecordKey("CNAME", "api.example.com"): {{Type: "CNAME", Name: "api.example.com", Content: "abc123.up.railway.app", Proxied: true}},
		}
		got := RailwayDNSContract(rd, "example.com", obs)
		if got.Status != StatusPass {
			t.Errorf("got %s/%s, want PASS", got.Status, got.FailureMode)
		}
	})

	t.Run("missing CNAME => FAIL missing", func(t *testing.T) {
		got := RailwayDNSContract(rd, "example.com", map[string][]CFRecordInfo{})
		if got.Status != StatusFail || got.FailureMode != FailureMissing {
			t.Errorf("got %s/%s, want FAIL/missing", got.Status, got.FailureMode)
		}
	})

	t.Run("wrong target => FAIL mismatch", func(t *testing.T) {
		obs := map[string][]CFRecordInfo{
			resendRecordKey("CNAME", "api.example.com"): {{Type: "CNAME", Name: "api.example.com", Content: "old999.up.railway.app", Proxied: false}},
		}
		got := RailwayDNSContract(rd, "example.com", obs)
		if got.Status != StatusFail || got.FailureMode != FailureMismatch {
			t.Errorf("got %s/%s, want FAIL/mismatch", got.Status, got.FailureMode)
		}
	})

	t.Run("proxied while Railway validating => FAIL proxied", func(t *testing.T) {
		validating := rd
		validating.CertificateStatus = "CERTIFICATE_STATUS_TYPE_VALIDATING_OWNERSHIP"
		obs := map[string][]CFRecordInfo{
			resendRecordKey("CNAME", "api.example.com"): {{Type: "CNAME", Name: "api.example.com", Content: "abc123.up.railway.app", Proxied: true}},
		}
		got := RailwayDNSContract(validating, "example.com", obs)
		if got.Status != StatusFail || got.FailureMode != FailureProxied {
			t.Errorf("got %s/%s, want FAIL/proxied", got.Status, got.FailureMode)
		}
	})

	t.Run("unproxied matching but cert issuing => FAIL not-verified", func(t *testing.T) {
		issuing := rd
		issuing.CertificateStatus = "CERTIFICATE_STATUS_TYPE_ISSUING"
		got := RailwayDNSContract(issuing, "example.com", goodObs)
		if got.Status != StatusFail || got.FailureMode != FailureNotVerified {
			t.Errorf("got %s/%s, want FAIL/not-verified", got.Status, got.FailureMode)
		}
	})
}

func TestJudgeRailwayDNS_UnknownNeverPass(t *testing.T) {
	rd := RailwayDomainState{Domain: "api.example.com", Found: true, DNSRecords: []RailwayDNSRecord{{Hostlabel: "api", RequiredValue: "x"}}}
	if cr := judgeRailwayDNS("api.example.com", "example.com", RailwayDomainState{}, errors.New("401"), nil, nil); cr.Status != StatusUnknown {
		t.Errorf("railway err must be UNKNOWN, got %+v", cr)
	}
	if cr := judgeRailwayDNS("api.example.com", "example.com", RailwayDomainState{Found: false}, nil, nil, nil); cr.Status != StatusUnknown {
		t.Errorf("not found must be UNKNOWN, got %+v", cr)
	}
	if cr := judgeRailwayDNS("api.example.com", "example.com", rd, nil, nil, errors.New("cf err")); cr.Status != StatusUnknown {
		t.Errorf("cf err must be UNKNOWN, got %+v", cr)
	}
}

func TestReadRailwayCLIToken(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, []byte(`{"user":{"token":"rw_test_tok"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readRailwayCLIToken(p); got != "rw_test_tok" {
		t.Errorf("readRailwayCLIToken (legacy token) = %q, want rw_test_tok", got)
	}

	p2 := filepath.Join(dir, "oauth.json")
	if err := os.WriteFile(p2, []byte(`{"user":{"accessToken":"rw_oauth_tok","token":null}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readRailwayCLIToken(p2); got != "rw_oauth_tok" {
		t.Errorf("readRailwayCLIToken (OAuth accessToken) = %q, want rw_oauth_tok", got)
	}
}
