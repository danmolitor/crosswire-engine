package engine

import (
	"context"
	"errors"
	"fmt"
)

// ContractCognitoGoogleIDP is the machine-readable name of the Cognito
// Google-federation readiness contract.
const ContractCognitoGoogleIDP = "COGNITO_GOOGLE_IDP"

// manualGoogleNote is stated on every result: the Google side of this
// integration cannot be verified automatically.
const manualGoogleNote = "Google exposes no API to read a client's registered redirect URIs — the Google side must be confirmed by eye in the console. This contract verifies only Cognito's half."

// cognitoGoogleIDPContract verifies the half of the Google→Cognito→app chain
// that is actually checkable: that Cognito is internally set up to federate
// Google — it has a hosted domain (so a callback URL exists) and a Google
// identity provider configured — and it surfaces the exact idpresponse URL a
// human must confirm is registered in Google.
//
// It deliberately does NOT claim the Google side is correct: unlike Okta,
// Google offers no API, endpoint, or file that reports a client's registered
// redirect URIs, so that half is unautomatable and is documented as such
// (alongside the Google consent-screen status). AWS-only.
type cognitoGoogleIDPContract struct{}

func (cognitoGoogleIDPContract) Name() string        { return ContractCognitoGoogleIDP }
func (cognitoGoogleIDPContract) Providers() []string { return []string{"aws"} }
func (cognitoGoogleIDPContract) AppliesTo(t Target) bool {
	return t.Has("cognito-pool")
}

func (cognitoGoogleIDPContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	poolID := t.Get("cognito-pool")
	cog, err := readCognito(ctx, p, poolID)
	return judgeCognitoGoogleIDP(poolID, cog, err)
}

func judgeCognitoGoogleIDP(poolID string, cog CognitoState, err error) ContractResult {
	cr := ContractResult{Contract: ContractCognitoGoogleIDP}
	switch {
	case err != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read Cognito user pool: " + err.Error()
		return cr
	case !cog.Found:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("Cognito user pool %s not found", poolID)
		return cr
	}

	res := CognitoGoogleIDPContract(cog)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = map[string]string{
		"idpresponse_url": cog.IdpResponseURL,
		"google_side":     manualGoogleNote,
	}
	return cr
}

// CognitoGoogleIDPContract is the pure check of Cognito's federation readiness.
// Assumes the pool was found.
//
// Failure modes: no-hosted-domain (no hosted-UI domain, so no callback URL can
// exist) · no-google-idp (no Google identity provider on the pool).
//
// A PASS means only that Cognito's half is correct — NOT that Google has the
// callback URL registered. Observed says so explicitly and hands over the URL
// to confirm manually.
func CognitoGoogleIDPContract(cog CognitoState) Result {
	if cog.IdpResponseURL == "" {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureNoHostedDomain,
			Expected:    "Cognito pool has a hosted domain (so a Google callback URL exists)",
			Observed:    "no hosted-UI domain configured on the pool — there is no idpresponse URL to register",
		}
	}
	if !cog.GoogleIdPConfigured {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureNoGoogleIdP,
			Expected:    "Cognito pool has a Google identity provider configured",
			Observed:    fmt.Sprintf("no Google identity provider on the pool (callback URL would be %s)", cog.IdpResponseURL),
		}
	}
	return Result{
		Status:   StatusPass,
		Expected: "Cognito is set up to federate Google (hosted domain + Google IdP)",
		Observed: fmt.Sprintf("Cognito ready; confirm this callback URL is registered in Google BY HAND (no API to check it): %s", cog.IdpResponseURL),
	}
}

func readCognito(ctx context.Context, p *Providers, poolID string) (CognitoState, error) {
	if p.AWS == nil {
		return CognitoState{}, errors.New("AWS provider not initialized")
	}
	return p.AWS.Cognito(ctx, poolID)
}
