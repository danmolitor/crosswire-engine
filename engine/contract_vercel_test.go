package engine

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestVercelDNSContract(t *testing.T) {
	baseVD := VercelDomainState{
		Domain:            "app.example.com",
		Found:             true,
		ProjectName:       "my-app",
		Verified:          true,
		Misconfigured:     false,
		RecommendedCNAMEs: []string{"cname.vercel-dns.com"},
		RecommendedIPv4s:  []string{"76.76.21.21"},
	}

	tests := []struct {
		desc     string
		vd       VercelDomainState
		recs     []CFRecordInfo
		wantSt   Status
		wantMode FailureMode
	}{
		{
			desc:     "matching CNAME and verified => PASS",
			vd:       baseVD,
			recs:     []CFRecordInfo{{Type: "CNAME", Name: "app.example.com", Content: "cname.vercel-dns.com", Proxied: false}},
			wantSt:   StatusPass,
			wantMode: FailureNone,
		},
		{
			desc:     "matching A record proxied but Vercel verified & configured => PASS (no false positive)",
			vd:       baseVD,
			recs:     []CFRecordInfo{{Type: "A", Name: "app.example.com", Content: "76.76.21.21", Proxied: true}},
			wantSt:   StatusPass,
			wantMode: FailureNone,
		},
		{
			desc:     "modern Vercel 216.198.79.1 apex A record => PASS (even if config recommends 76.76.21.21)",
			vd:       baseVD,
			recs:     []CFRecordInfo{{Type: "A", Name: "app.example.com", Content: "216.198.79.1", Proxied: false}},
			wantSt:   StatusPass,
			wantMode: FailureNone,
		},
		{
			desc:     "missing CF record => FAIL missing",
			vd:       baseVD,
			recs:     nil,
			wantSt:   StatusFail,
			wantMode: FailureMissing,
		},
		{
			desc:     "CF points elsewhere => FAIL wrong-target",
			vd:       baseVD,
			recs:     []CFRecordInfo{{Type: "CNAME", Name: "app.example.com", Content: "old.herokuapp.com", Proxied: false}},
			wantSt:   StatusFail,
			wantMode: FailureWrongTarget,
		},
		{
			desc:     "proxied while Vercel misconfigured => FAIL proxied",
			vd:       VercelDomainState{Domain: "app.example.com", Found: true, Verified: true, Misconfigured: true, RecommendedCNAMEs: []string{"cname.vercel-dns.com"}},
			recs:     []CFRecordInfo{{Type: "CNAME", Name: "app.example.com", Content: "cname.vercel-dns.com", Proxied: true}},
			wantSt:   StatusFail,
			wantMode: FailureProxied,
		},
		{
			desc:     "unproxied and matching but Vercel unverified => FAIL not-verified",
			vd:       VercelDomainState{Domain: "app.example.com", Found: true, Verified: false, Misconfigured: false, RecommendedCNAMEs: []string{"cname.vercel-dns.com"}},
			recs:     []CFRecordInfo{{Type: "CNAME", Name: "app.example.com", Content: "cname.vercel-dns.com", Proxied: false}},
			wantSt:   StatusFail,
			wantMode: FailureNotVerified,
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := VercelDNSContract(tt.vd, tt.recs)
			if got.Status != tt.wantSt || got.FailureMode != tt.wantMode {
				t.Errorf("got %s/%s (%s), want %s/%s", got.Status, got.FailureMode, got.Observed, tt.wantSt, tt.wantMode)
			}
		})
	}
}

func TestJudgeVercelDNS_UnknownNeverPass(t *testing.T) {
	vd := VercelDomainState{Domain: "app.example.com", Found: true}
	if cr := judgeVercelDNS("app.example.com", VercelDomainState{}, errors.New("401"), nil, nil); cr.Status != StatusUnknown {
		t.Errorf("vercel err must be UNKNOWN, got %+v", cr)
	}
	if cr := judgeVercelDNS("app.example.com", VercelDomainState{Found: false}, nil, nil, nil); cr.Status != StatusUnknown {
		t.Errorf("not found must be UNKNOWN, got %+v", cr)
	}
	if cr := judgeVercelDNS("app.example.com", vd, nil, nil, errors.New("cf err")); cr.Status != StatusUnknown {
		t.Errorf("cf err must be UNKNOWN, got %+v", cr)
	}
}

func TestReadVercelCLIToken(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(p, []byte(`{"token":"vc_test_tok"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readVercelCLIToken([]string{filepath.Join(dir, "missing.json"), p}); got != "vc_test_tok" {
		t.Errorf("readVercelCLIToken = %q, want vc_test_tok", got)
	}
}
