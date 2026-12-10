package engine

import (
	"errors"
	"testing"
)

func TestResendDNSContract(t *testing.T) {
	dom := ResendDomainState{
		Found:  true,
		ID:     "d-1",
		Name:   "example.com",
		Status: "verified",
		Records: []ResendDNSRecord{
			{Record: "SPF", Name: "send", Type: "MX", Value: "feedback-smtp.us-east-1.amazonses.com"},
			{Record: "SPF", Name: "send", Type: "TXT", Value: `"v=spf1 include:amazonses.com ~all"`},
			{Record: "DKIM", Name: "resend._domainkey", Type: "TXT", Value: "p=MIGfMA0GCSqGSIb3DQEBAQ"},
		},
	}

	goodObs := map[string][]CFRecordInfo{
		resendRecordKey("MX", "send.example.com"):              {{Type: "MX", Name: "send.example.com", Content: "feedback-smtp.us-east-1.amazonses.com."}},
		resendRecordKey("TXT", "send.example.com"):             {{Type: "TXT", Name: "send.example.com", Content: "v=spf1 include:amazonses.com ~all"}},
		resendRecordKey("TXT", "resend._domainkey.example.com"): {{Type: "TXT", Name: "resend._domainkey.example.com", Content: `"p=MIGfMA0GCSqGSIb3DQEBAQ"`}},
	}

	t.Run("all match and verified => PASS", func(t *testing.T) {
		got := ResendDNSContract(dom, goodObs)
		if got.Status != StatusPass {
			t.Fatalf("got %s/%s (%s), want PASS", got.Status, got.FailureMode, got.Observed)
		}
	})

	t.Run("missing DKIM => FAIL missing", func(t *testing.T) {
		obs := map[string][]CFRecordInfo{
			resendRecordKey("MX", "send.example.com"):  goodObs[resendRecordKey("MX", "send.example.com")],
			resendRecordKey("TXT", "send.example.com"): goodObs[resendRecordKey("TXT", "send.example.com")],
		}
		got := ResendDNSContract(dom, obs)
		if got.Status != StatusFail || got.FailureMode != FailureMissing {
			t.Errorf("got %s/%s, want FAIL/missing", got.Status, got.FailureMode)
		}
	})

	t.Run("wrong DKIM key => FAIL mismatch", func(t *testing.T) {
		obs := map[string][]CFRecordInfo{
			resendRecordKey("MX", "send.example.com"):              goodObs[resendRecordKey("MX", "send.example.com")],
			resendRecordKey("TXT", "send.example.com"):             goodObs[resendRecordKey("TXT", "send.example.com")],
			resendRecordKey("TXT", "resend._domainkey.example.com"): {{Type: "TXT", Name: "resend._domainkey.example.com", Content: "p=WRONGKEY"}},
		}
		got := ResendDNSContract(dom, obs)
		if got.Status != StatusFail || got.FailureMode != FailureMismatch {
			t.Errorf("got %s/%s, want FAIL/mismatch", got.Status, got.FailureMode)
		}
	})

	t.Run("DNS matches but Resend not verified => FAIL not-verified", func(t *testing.T) {
		unverified := dom
		unverified.Status = "pending"
		got := ResendDNSContract(unverified, goodObs)
		if got.Status != StatusFail || got.FailureMode != FailureNotVerified {
			t.Errorf("got %s/%s, want FAIL/not-verified", got.Status, got.FailureMode)
		}
	})

	t.Run("proxied CNAME => FAIL proxied", func(t *testing.T) {
		cnameDom := ResendDomainState{
			Found:   true,
			Name:    "example.com",
			Status:  "verified",
			Records: []ResendDNSRecord{{Record: "Tracking", Name: "links", Type: "CNAME", Value: "links.resend.com"}},
		}
		obs := map[string][]CFRecordInfo{
			resendRecordKey("CNAME", "links.example.com"): {{Type: "CNAME", Name: "links.example.com", Content: "links.resend.com", Proxied: true}},
		}
		got := ResendDNSContract(cnameDom, obs)
		if got.Status != StatusFail || got.FailureMode != FailureProxied {
			t.Errorf("got %s/%s, want FAIL/proxied", got.Status, got.FailureMode)
		}
	})
}

func TestJudgeResendDNS_UnknownNeverPass(t *testing.T) {
	dom := ResendDomainState{Found: true, Name: "example.com", Records: []ResendDNSRecord{{Name: "send", Type: "TXT", Value: "x"}}}
	if cr := judgeResendDNS("example.com", ResendDomainState{}, errors.New("401"), nil, nil); cr.Status != StatusUnknown {
		t.Errorf("resend err must be UNKNOWN, got %+v", cr)
	}
	if cr := judgeResendDNS("example.com", ResendDomainState{Found: false}, nil, nil, nil); cr.Status != StatusUnknown {
		t.Errorf("missing domain must be UNKNOWN, got %+v", cr)
	}
	if cr := judgeResendDNS("example.com", dom, nil, nil, errors.New("cf err")); cr.Status != StatusUnknown {
		t.Errorf("cf err must be UNKNOWN, got %+v", cr)
	}
}
