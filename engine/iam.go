package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// RoleState is what the AWS reader observes about an IAM role's trust policy.
// Read-only.
type RoleState struct {
	Name  string `json:"name"`
	Found bool   `json:"found"`
	ARN   string `json:"arn"`
	// GitHubSubs are the GitHub-OIDC `sub` claim patterns the trust policy
	// allows (from StringLike/StringEquals conditions on
	// token.actions.githubusercontent.com:sub). Empty if the role has no
	// GitHub OIDC trust at all.
	GitHubSubs []string `json:"github_subs"`
	// GitHubOIDC is true if any statement federates the GitHub OIDC provider,
	// regardless of whether a sub condition was found.
	GitHubOIDC bool `json:"github_oidc"`
}

// ReadRole fetches an IAM role and parses its trust policy for GitHub-OIDC
// access. Read-only: iam:GetRole. A missing role is not an error.
func ReadRole(ctx context.Context, cli *iam.Client, name string) (RoleState, error) {
	st := RoleState{Name: name}
	out, err := cli.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)})
	if err != nil {
		var nf *iamtypes.NoSuchEntityException
		if ok := asNoSuchEntity(err, &nf); ok {
			return st, nil
		}
		return st, fmt.Errorf("iam:GetRole: %w", err)
	}
	st.Found = true
	st.ARN = aws.ToString(out.Role.Arn)

	doc := aws.ToString(out.Role.AssumeRolePolicyDocument)
	if doc == "" {
		return st, nil
	}
	decoded, err := url.QueryUnescape(doc)
	if err != nil {
		decoded = doc // some responses are already decoded
	}
	oidc, subs := parseGitHubTrust(decoded)
	st.GitHubOIDC = oidc
	st.GitHubSubs = subs
	return st, nil
}

func asNoSuchEntity(err error, target **iamtypes.NoSuchEntityException) bool {
	// errors.As without importing errors here keeps the file focused.
	if e, ok := err.(interface{ ErrorCode() string }); ok && e.ErrorCode() == "NoSuchEntity" {
		return true
	}
	_ = target
	return false
}

// trustPolicy is the subset of an IAM trust policy we read. Several fields are
// string-or-array in IAM JSON, so they're decoded as flexible values.
type trustPolicy struct {
	Statement []trustStatement `json:"Statement"`
}

type trustStatement struct {
	Effect    string          `json:"Effect"`
	Principal trustPrincipal  `json:"Principal"`
	Action    stringOrSlice   `json:"Action"`
	Condition map[string]map[string]stringOrSlice `json:"Condition"`
}

type trustPrincipal struct {
	Federated stringOrSlice `json:"Federated"`
}

// parseGitHubTrust returns whether any statement federates the GitHub OIDC
// provider, and the set of allowed `sub` patterns across those statements.
func parseGitHubTrust(doc string) (oidc bool, subs []string) {
	var tp trustPolicy
	if err := json.Unmarshal([]byte(doc), &tp); err != nil {
		return false, nil
	}
	const ghHost = "token.actions.githubusercontent.com"
	for _, s := range tp.Statement {
		federatesGitHub := false
		for _, f := range s.Principal.Federated {
			if contains(f, ghHost) {
				federatesGitHub = true
			}
		}
		if !federatesGitHub {
			continue
		}
		oidc = true
		for _, byOp := range s.Condition {
			for key, vals := range byOp {
				if contains(key, ghHost+":sub") {
					subs = append(subs, vals...)
				}
			}
		}
	}
	return oidc, subs
}

// stringOrSlice decodes a JSON value that may be a single string or an array of
// strings.
type stringOrSlice []string

func (s *stringOrSlice) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '[' {
		var arr []string
		if err := json.Unmarshal(b, &arr); err != nil {
			return err
		}
		*s = arr
		return nil
	}
	var one string
	if err := json.Unmarshal(b, &one); err != nil {
		return err
	}
	*s = []string{one}
	return nil
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return len(sub) == 0
}
