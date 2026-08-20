package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

// SSMParamState is what the AWS reader observes about an SSM Parameter Store
// parameter. Read-only. Value is held only long enough to compare — it is never
// printed (parameters may be secrets).
type SSMParamState struct {
	Name  string `json:"name"`
	Found bool   `json:"found"`
	Value string `json:"-"` // deliberately not serialized
}

// ReadSSMParameter fetches a parameter (with decryption for SecureString).
// Read-only: ssm:GetParameter (+ kms:Decrypt for SecureString). A missing
// parameter is not an error.
func ReadSSMParameter(ctx context.Context, cli *ssm.Client, name string) (SSMParamState, error) {
	st := SSMParamState{Name: name}
	out, err := cli.GetParameter(ctx, &ssm.GetParameterInput{
		Name:           aws.String(name),
		WithDecryption: aws.Bool(true),
	})
	if err != nil {
		if strings.Contains(err.Error(), "ParameterNotFound") {
			return st, nil
		}
		return st, fmt.Errorf("ssm:GetParameter: %w", err)
	}
	st.Found = true
	if out.Parameter != nil {
		st.Value = aws.ToString(out.Parameter.Value)
	}
	return st, nil
}
