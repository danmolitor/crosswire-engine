package engine

import (
	"context"
	"errors"
	"os"
	"testing"
)

const (
	cbURL    = "https://us-east-23lkange0a.auth.us-east-2.amazoncognito.com/oauth2/idpresponse"
	cbClient = "1029279293160-akve.apps.googleusercontent.com"
)

func cbCog() CognitoState {
	return CognitoState{Found: true, IdpResponseURL: cbURL, GoogleClientID: cbClient, GoogleIdPConfigured: true}
}

func TestCallbackRegisteredContract(t *testing.T) {
	if got := CallbackRegisteredContract(cbCog(), GoogleProbeState{Registered: true}); got.Status != StatusPass {
		t.Errorf("registered probe => PASS, got %s", got.Status)
	}
	got := CallbackRegisteredContract(cbCog(), GoogleProbeState{NotRegistered: true})
	if got.Status != StatusFail || got.FailureMode != FailureNotRegistered {
		t.Errorf("not-registered probe => FAIL not-registered, got %s/%s", got.Status, got.FailureMode)
	}
}

// Every non-conclusive path must be UNKNOWN with a reason — never PASS.
func TestJudgeCallbackRegistered_UnknownNeverPass(t *testing.T) {
	okProbe := GoogleProbeState{Registered: true}
	tests := []struct {
		desc    string
		cog     CognitoState
		cogErr  error
		probe   GoogleProbeState
		probeErr error
		reason  string
	}{
		{"cognito unreadable", CognitoState{}, errors.New("boom"), okProbe, nil, "pool-domain-unreadable"},
		{"pool not found", CognitoState{Found: false}, nil, okProbe, nil, "pool-domain-unreadable"},
		{"no hosted domain", CognitoState{Found: true, IdpResponseURL: ""}, nil, okProbe, nil, "pool-domain-unreadable"},
		{"no google idp", CognitoState{Found: true, IdpResponseURL: cbURL, GoogleClientID: ""}, nil, okProbe, nil, "no-google-idp"},
		{"probe request failed", cbCog(), nil, GoogleProbeState{}, errors.New("timeout"), "request-failed"},
		{"probe inconclusive", cbCog(), nil, GoogleProbeState{Inconclusive: true, Marker: "weird page"}, nil, "probe-inconclusive"},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			cr := judgeCallbackRegistered("us-east-2_X", tt.cog, tt.cogErr, tt.probe, tt.probeErr)
			if cr.Status != StatusUnknown || cr.Reason == "" {
				t.Fatalf("want UNKNOWN with reason, got %s/%q", cr.Status, cr.Reason)
			}
			if !containsStr(cr.Reason, tt.reason) {
				t.Errorf("reason %q should mention %q", cr.Reason, tt.reason)
			}
		})
	}

	if cr := judgeCallbackRegistered("p", cbCog(), nil, GoogleProbeState{Registered: true}, nil); cr.Status != StatusPass {
		t.Errorf("registered => PASS, got %s (%s)", cr.Status, cr.Reason)
	}
}

// Live probe against Google — guarded so normal `go test` never hits the
// network. Run with CROSSWIRE_LIVE_PROBE=1 and the real client id below.
func TestProbeGoogleRedirect_Live(t *testing.T) {
	if os.Getenv("CROSSWIRE_LIVE_PROBE") == "" {
		t.Skip("set CROSSWIRE_LIVE_PROBE=1 to run the live Google probe")
	}
	const clientID = "1029279293160-akve1agor33hcnug67g9idal1t9u5rps.apps.googleusercontent.com"
	const good = "https://us-east-23lkange0a.auth.us-east-2.amazoncognito.com/oauth2/idpresponse"

	ok, err := ProbeGoogleRedirect(context.Background(), clientID, good)
	if err != nil {
		t.Fatalf("correct probe errored: %v", err)
	}
	t.Logf("correct: registered=%v not=%v inconclusive=%v marker=%q final=%s", ok.Registered, ok.NotRegistered, ok.Inconclusive, ok.Marker, ok.FinalURL)
	if !ok.Registered {
		t.Errorf("correct redirect_uri should classify as registered")
	}

	bad, err := ProbeGoogleRedirect(context.Background(), clientID, good+"-broken")
	if err != nil {
		t.Fatalf("broken probe errored: %v", err)
	}
	t.Logf("broken:  registered=%v not=%v inconclusive=%v marker=%q final=%s", bad.Registered, bad.NotRegistered, bad.Inconclusive, bad.Marker, bad.FinalURL)
	if !bad.NotRegistered {
		t.Errorf("broken redirect_uri should classify as not-registered")
	}
}
