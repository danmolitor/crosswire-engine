package engine

import "testing"

func TestDNSCnameContract(t *testing.T) {
	rec := func(found bool, content string, proxied bool) CFState {
		return CFState{Zone: "example.com", RecordName: "app.example.com", Found: found, Content: content, Proxied: proxied}
	}
	boolp := func(b bool) *bool { return &b }

	tests := []struct {
		desc         string
		cf           CFState
		wantTarget   string
		wantProxied  *bool
		st           Status
		mode         FailureMode
	}{
		{"correct, no proxy assert => PASS", rec(true, "x.herokudns.com", false), "x.herokudns.com", nil, StatusPass, FailureNone},
		{"correct + proxy assert matches => PASS", rec(true, "x.herokudns.com", true), "x.herokudns.com", boolp(true), StatusPass, FailureNone},
		{"missing => FAIL", rec(false, "", false), "x.herokudns.com", nil, StatusFail, FailureMissing},
		{"wrong target => FAIL", rec(true, "old.herokudns.com", false), "x.herokudns.com", nil, StatusFail, FailureWrongTarget},
		{"proxy mismatch => FAIL", rec(true, "x.herokudns.com", false), "x.herokudns.com", boolp(true), StatusFail, FailureProxyMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := DNSCnameContract(tt.cf, tt.wantTarget, tt.wantProxied)
			if got.Status != tt.st || got.FailureMode != tt.mode {
				t.Errorf("got %s/%s, want %s/%s", got.Status, got.FailureMode, tt.st, tt.mode)
			}
		})
	}
}

func TestJudgeDNSCname_UnknownOnUnreadable(t *testing.T) {
	if cr := judgeDNSCname("app.example.com", "x", nil, CFState{}, errAny()); cr.Status != StatusUnknown || cr.Reason == "" {
		t.Errorf("unreadable Cloudflare must be UNKNOWN with reason, got %s/%q", cr.Status, cr.Reason)
	}
}

func errAny() error { return &simpleErr{"api down"} }

type simpleErr struct{ s string }

func (e *simpleErr) Error() string { return e.s }
