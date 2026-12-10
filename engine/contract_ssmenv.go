package engine

import (
	"context"
	"fmt"
)

// ContractSSMParameter is the machine-readable name of the SSM Parameter Store
// value contract.
const ContractSSMParameter = "SSM_PARAMETER"

// ssmEnvContract checks that a Parameter Store value matches what the app
// expects. AWS-only. Intent (the expected value) is asserted inline.
//
// Values are treated as potentially secret: this contract never prints the
// actual or asserted value — only whether they match, and their lengths.
type ssmEnvContract struct{}

func (ssmEnvContract) Name() string        { return ContractSSMParameter }
func (ssmEnvContract) Providers() []string { return []string{"aws"} }
func (ssmEnvContract) RequiredKeys() []string { return []string{"ssm-param", "expect-value"} }
func (ssmEnvContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractSSMParameter,
		Kind:              KindAssertion,
		ObservationMethod: ObservationAPI,
		Providers:         []string{"aws"},
		RequiredKeys:      []string{"ssm-param", "expect-value"},
		OptionalKeys:      []string{"aws-region", "aws-profile"},
		Summary:           "SSM Parameter Store parameter exists and matches the caller-asserted value (redacted in output)",
		Permissions:       []string{"aws:ssm:GetParameter", "aws:kms:Decrypt"},
		OutOfScope:        "Compares against a caller-supplied value (redacted in output); does not verify the running application actually loads this parameter.",
	}
}

func (ssmEnvContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	name, want := t.Get("ssm-param"), t.Get("expect-value")
	st, err := readSSMParameter(ctx, p, t, name)
	return judgeSSMEnv(name, want, st, err)
}

func judgeSSMEnv(name, want string, st SSMParamState, err error) ContractResult {
	cr := ContractResult{Contract: ContractSSMParameter}
	switch {
	case err != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read SSM parameter: " + err.Error()
		return cr
	}

	res := SSMEnvContract(st, want)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = map[string]string{"parameter": name}
	return cr
}

// SSMEnvContract is the pure comparison of a parameter's value to the asserted
// value. Never exposes either value.
//
// Failure modes: missing-parameter (not in Parameter Store) · value-mismatch
// (present but differs).
func SSMEnvContract(st SSMParamState, want string) Result {
	expected := fmt.Sprintf("parameter %s matches the asserted value", st.Name)

	if !st.Found {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureMissingParameter,
			Expected:    expected,
			Observed:    fmt.Sprintf("parameter %s not found in Parameter Store", st.Name),
		}
	}
	if st.Value != want {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureValueMismatch,
			Expected:    expected,
			// Redacted: never print secret values, only lengths.
			Observed: fmt.Sprintf("value does not match (asserted len %d, actual len %d)", len(want), len(st.Value)),
		}
	}
	return Result{
		Status:   StatusPass,
		Expected: expected,
		Observed: "value matches the asserted value",
	}
}

func readSSMParameter(ctx context.Context, p *Providers, t Target, name string) (SSMParamState, error) {
	ap, err := p.aws(ctx)
	if err != nil {
		return SSMParamState{}, err
	}
	return ap.SSMParameter(ctx, awsScopeFromTarget(t), name)
}
