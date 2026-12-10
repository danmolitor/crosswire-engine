package engine

import (
	"context"
	"fmt"
)

// ContractCallbackRegistered is the machine-readable name of the Cognito ↔
// Google callback contract.
const ContractCallbackRegistered = "CALLBACK_REGISTERED"

// callbackRegisteredContract verifies the full Google → Cognito → app chain's
// linchpin: that Cognito's hosted-domain "/oauth2/idpresponse" URL is actually
// registered as an authorized redirect URI on the Google OAuth client wired
// into the pool.
//
// The Cognito half is read normally (AWS APIs). The Google half is a PROBE, not
// a read API — Google exposes no way to read a client's registered redirect
// URIs, so this replays the anonymous authorize request Cognito's "Sign in with
// Google" makes and reads whether Google accepts or rejects the redirect_uri.
// (See ProbeGoogleRedirect.)
//
// KNOWN FRAGILITY — read before relying on this:
//   - Every verify makes a LIVE, unauthenticated network request to Google.
//     Still read-only (nothing is created/modified/authenticated on either
//     side), but it's a probe against a human-facing webpage, not a versioned
//     API — it is the ONLY contract whose correctness depends on Google's
//     response FORMAT staying stable. If Google changes its sign-in / error
//     pages, this degrades to `probe-inconclusive` (UNKNOWN), never a false
//     PASS/FAIL.
//   - Repeated calls (e.g. under future continuous monitoring) risk tripping
//     Google's bot/abuse detection in a way an official API wouldn't. Fine for
//     on-demand use; revisit before making this an always-on check.
type callbackRegisteredContract struct{}

func (callbackRegisteredContract) Name() string        { return ContractCallbackRegistered }
func (callbackRegisteredContract) Providers() []string { return []string{"aws", "google"} }
func (callbackRegisteredContract) RequiredKeys() []string { return []string{"cognito-pool"} }
func (callbackRegisteredContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractCallbackRegistered,
		Kind:              KindRelational,
		ObservationMethod: ObservationProbe,
		Providers:         []string{"aws", "google"},
		RequiredKeys:      []string{"cognito-pool"},
		OptionalKeys:      []string{"aws-region", "aws-profile"},
		Summary:           "Cognito hosted-domain /oauth2/idpresponse URL is accepted as a registered redirect URI on the pool's Google OAuth client",
		Permissions:       []string{"aws:cognito-idp:DescribeUserPool", "aws:cognito-idp:DescribeIdentityProvider"},
		OutOfScope:        "Verifies Google accepts the Cognito idpresponse URI via an unauthenticated authorize-endpoint probe; does not verify Google OAuth consent screen publishing status or Cognito App Client callbacks.",
	}
}

func (callbackRegisteredContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	poolID := t.Get("cognito-pool")
	cog, cogErr := readCognito(ctx, p, t, poolID)

	// Only probe Google once Cognito has given us something to probe with.
	var probe GoogleProbeState
	var probeErr error
	if cogErr == nil && cog.Found && cog.IdpResponseURL != "" && cog.GoogleClientID != "" {
		probe, probeErr = probeGoogle(ctx, p, cog.GoogleClientID, cog.IdpResponseURL)
	}
	return judgeCallbackRegistered(poolID, cog, cogErr, probe, probeErr)
}

func judgeCallbackRegistered(poolID string, cog CognitoState, cogErr error, probe GoogleProbeState, probeErr error) ContractResult {
	cr := ContractResult{Contract: ContractCallbackRegistered}
	switch {
	case cogErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "pool-domain-unreadable: " + cogErr.Error()
		return cr
	case !cog.Found:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("pool-domain-unreadable: Cognito user pool %s not found", poolID)
		return cr
	case cog.IdpResponseURL == "":
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("pool-domain-unreadable: user pool %s has no hosted domain configured", poolID)
		return cr
	case cog.GoogleClientID == "":
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("no-google-idp: user pool %s has no Google identity provider to probe with", poolID)
		return cr
	case probeErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "request-failed: " + probeErr.Error()
		return cr
	case probe.Inconclusive:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("probe-inconclusive: %s (final URL %s)", probe.Marker, probe.FinalURL)
		return cr
	}

	res := CallbackRegisteredContract(cog, probe)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = map[string]string{
		"idpresponse_url":  cog.IdpResponseURL,
		"google_client_id": cog.GoogleClientID,
		"probe_final_url":  probe.FinalURL,
		"note":             "Google side checked by live unauthenticated probe of accounts.google.com (webpage, not a versioned API — see contract docs)",
	}
	return cr
}

// CallbackRegisteredContract maps a conclusive probe result to a verdict.
// Assumes the caller has already handled the unreadable/inconclusive cases, so
// the probe is either Registered or NotRegistered.
//
// Failure mode: not-registered (Google rejected the redirect_uri with
// redirect_uri_mismatch).
func CallbackRegisteredContract(cog CognitoState, probe GoogleProbeState) Result {
	expected := fmt.Sprintf("%s registered as an authorized redirect URI on Google client %s", cog.IdpResponseURL, cog.GoogleClientID)

	if probe.Registered {
		return Result{
			Status:   StatusPass,
			Expected: expected,
			Observed: "Google accepted the redirect_uri (served its real sign-in page) — it is registered",
		}
	}
	return Result{
		Status:      StatusFail,
		FailureMode: FailureNotRegistered,
		Expected:    expected,
		Observed:    "Google rejected the redirect_uri with redirect_uri_mismatch — it is NOT registered for this client",
	}
}

func probeGoogle(ctx context.Context, p *Providers, clientID, redirectURI string) (GoogleProbeState, error) {
	gp, err := p.google(ctx)
	if err != nil {
		return GoogleProbeState{}, err
	}
	return gp.Probe(ctx, clientID, redirectURI)
}

func readCognito(ctx context.Context, p *Providers, t Target, poolID string) (CognitoState, error) {
	ap, err := p.aws(ctx)
	if err != nil {
		return CognitoState{}, err
	}
	return ap.Cognito(ctx, awsScopeFromTarget(t), poolID)
}
