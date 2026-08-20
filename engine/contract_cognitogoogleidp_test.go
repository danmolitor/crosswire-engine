package engine

import (
	"errors"
	"testing"
)

const cgURL = "https://us-east-23lkange0a.auth.us-east-2.amazoncognito.com/oauth2/idpresponse"

func TestCognitoGoogleIDPContract(t *testing.T) {
	tests := []struct {
		desc string
		cog  CognitoState
		st   Status
		mode FailureMode
	}{
		{
			"domain + google idp => PASS",
			CognitoState{Found: true, IdpResponseURL: cgURL, GoogleIdPConfigured: true},
			StatusPass, FailureNone,
		},
		{
			"no hosted domain => FAIL",
			CognitoState{Found: true, IdpResponseURL: "", GoogleIdPConfigured: true},
			StatusFail, FailureNoHostedDomain,
		},
		{
			"no google idp => FAIL",
			CognitoState{Found: true, IdpResponseURL: cgURL, GoogleIdPConfigured: false},
			StatusFail, FailureNoGoogleIdP,
		},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := CognitoGoogleIDPContract(tt.cog)
			if got.Status != tt.st || got.FailureMode != tt.mode {
				t.Errorf("got %s/%s, want %s/%s", got.Status, got.FailureMode, tt.st, tt.mode)
			}
		})
	}
}

// A PASS must never imply the Google side is verified — it hands the URL over
// for manual confirmation and says the Google side isn't auto-checked.
func TestCognitoGoogleIDP_PassIsHonestAboutGoogle(t *testing.T) {
	cr := judgeCognitoGoogleIDP("us-east-2_X", CognitoState{Found: true, IdpResponseURL: cgURL, GoogleIdPConfigured: true}, nil)
	if cr.Status != StatusPass {
		t.Fatalf("want PASS, got %s", cr.Status)
	}
	if !containsStr(cr.Observed, "BY HAND") && !containsStr(cr.Observed, "by hand") {
		t.Errorf("PASS Observed must flag manual Google confirmation: %q", cr.Observed)
	}
	if cr.Context["google_side"] == "" {
		t.Errorf("PASS must carry the manual-Google note in context")
	}
}

func TestJudgeCognitoGoogleIDP_UnknownNeverPass(t *testing.T) {
	if cr := judgeCognitoGoogleIDP("p", CognitoState{}, errors.New("boom")); cr.Status != StatusUnknown || cr.Reason == "" {
		t.Errorf("unreadable pool => UNKNOWN with reason, got %s/%q", cr.Status, cr.Reason)
	}
	if cr := judgeCognitoGoogleIDP("p", CognitoState{Found: false}, nil); cr.Status != StatusUnknown {
		t.Errorf("missing pool => UNKNOWN, got %s", cr.Status)
	}
}
