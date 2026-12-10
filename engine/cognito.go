package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	cip "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
)

// CognitoState is what the AWS reader observes about a Cognito user pool's
// hosted domain and its Google identity provider. Read-only.
type CognitoState struct {
	PoolID       string `json:"pool_id"`
	Found        bool   `json:"found"`
	Region       string `json:"region"`
	Domain       string `json:"domain"`        // default hosted-UI domain prefix
	CustomDomain string `json:"custom_domain"` // custom domain, if configured instead
	// IdpResponseURL is the constructed Google→Cognito callback URL that must be
	// registered on Google's side. The "/oauth2/idpresponse" suffix is a fixed
	// constant, not read from any API field.
	IdpResponseURL string `json:"idpresponse_url"`
	// GoogleIdPConfigured is true if the pool has a "Google" identity provider.
	GoogleIdPConfigured bool `json:"google_idp_configured"`
	// GoogleClientID is the OAuth client id configured on that Google IdP, if
	// any. Empty if no Google IdP.
	GoogleClientID string `json:"google_client_id"`
}

// CognitoPoolInfo is minimal identifying info for a user pool (for setup's
// picker).
type CognitoPoolInfo struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

// ListCognitoPools lists user pools in the region. Uses cognito-idp:ListUserPools
// — which the contract readers do NOT use (they use DescribeUserPool). Setup
// treats this as optional (falls back to prompting for a pool id if it's not
// granted), so it never becomes a required permission.
func ListCognitoPools(ctx context.Context, cli *cip.Client) ([]CognitoPoolInfo, error) {
	var out []CognitoPoolInfo
	var next *string
	for {
		page, err := cli.ListUserPools(ctx, &cip.ListUserPoolsInput{MaxResults: aws.Int32(60), NextToken: next})
		if err != nil {
			return out, err
		}
		for _, p := range page.UserPools {
			out = append(out, CognitoPoolInfo{Name: aws.ToString(p.Name), ID: aws.ToString(p.Id)})
		}
		if page.NextToken == nil {
			return out, nil
		}
		next = page.NextToken
	}
}

// ReadCognito reads a user pool's hosted domain and constructs the Google→Cognito
// idpresponse URL, plus (best-effort) the Google IdP's client id. Read-only:
// cognito-idp:DescribeUserPool, cognito-idp:DescribeIdentityProvider. A missing
// pool is not an error.
func ReadCognito(ctx context.Context, cli *cip.Client, region, poolID string) (CognitoState, error) {
	st := CognitoState{PoolID: poolID, Region: region}

	out, err := cli.DescribeUserPool(ctx, &cip.DescribeUserPoolInput{UserPoolId: aws.String(poolID)})
	if err != nil {
		if strings.Contains(err.Error(), "ResourceNotFoundException") {
			return st, nil // not found
		}
		return st, fmt.Errorf("cognito-idp:DescribeUserPool: %w", err)
	}
	st.Found = true
	if out.UserPool != nil {
		st.Domain = aws.ToString(out.UserPool.Domain)
		st.CustomDomain = aws.ToString(out.UserPool.CustomDomain)
	}

	// Construct the idpresponse URL from whatever domain the pool reports.
	switch {
	case st.CustomDomain != "":
		st.IdpResponseURL = "https://" + st.CustomDomain + "/oauth2/idpresponse"
	case st.Domain != "":
		st.IdpResponseURL = fmt.Sprintf("https://%s.auth.%s.amazoncognito.com/oauth2/idpresponse", st.Domain, region)
	}

	// Is a Google identity provider configured on this pool?
	idp, err := cli.DescribeIdentityProvider(ctx, &cip.DescribeIdentityProviderInput{
		UserPoolId:   aws.String(poolID),
		ProviderName: aws.String("Google"),
	})
	if err != nil {
		if strings.Contains(err.Error(), "ResourceNotFoundException") {
			return st, nil // no Google IdP configured — not a read error
		}
		return st, fmt.Errorf("cognito-idp:DescribeIdentityProvider: %w", err)
	}
	if idp.IdentityProvider != nil {
		st.GoogleIdPConfigured = true
		st.GoogleClientID = idp.IdentityProvider.ProviderDetails["client_id"]
	}

	return st, nil
}
