package engine

import (
	"context"
	"errors"
	"fmt"
)

// ContractHasInstanceProfile is the machine-readable name of the EC2 ↔ IAM
// instance-profile contract.
const ContractHasInstanceProfile = "EC2_INSTANCE_PROFILE"

// hasInstanceProfileContract checks that an EC2 instance actually has the
// intended IAM instance profile attached. AWS-only. Keyed on ec2 + the intended
// profile name (not a domain).
type hasInstanceProfileContract struct{}

func (hasInstanceProfileContract) Name() string        { return ContractHasInstanceProfile }
func (hasInstanceProfileContract) Providers() []string { return []string{"aws"} }
func (hasInstanceProfileContract) AppliesTo(t Target) bool {
	return t.Has("ec2") && t.Has("instance-profile")
}

func (hasInstanceProfileContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	ref, want := t.Get("ec2"), t.Get("instance-profile")
	inst, instErr := readInstance(ctx, p, ref)
	return judgeInstanceProfile(ref, want, inst, instErr)
}

func judgeInstanceProfile(ref, want string, inst EC2State, instErr error) ContractResult {
	cr := ContractResult{Contract: ContractHasInstanceProfile}
	switch {
	case instErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read EC2: " + instErr.Error()
		return cr
	case !inst.Found:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("EC2 instance %q not found", ref)
		return cr
	}

	res := HasInstanceProfileContract(inst, want)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = map[string]string{"instance_id": inst.ID, "instance_state": inst.State}
	return cr
}

// HasInstanceProfileContract is the pure comparison: is the intended instance
// profile the one actually attached? Assumes the instance was found.
//
// Failure modes: none-attached (no profile at all) · wrong-profile-attached
// (a different profile is attached).
func HasInstanceProfileContract(inst EC2State, want string) Result {
	got := profileName(inst.InstanceProfileARN)
	expected := fmt.Sprintf("instance %s has instance profile %s attached", orDash(inst.ID), want)

	if inst.InstanceProfileARN == "" {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureNoneAttached,
			Expected:    expected,
			Observed:    fmt.Sprintf("instance %s has no instance profile attached", orDash(inst.ID)),
		}
	}
	if got != want {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureWrongProfile,
			Expected:    expected,
			Observed:    fmt.Sprintf("instance %s has profile %s attached", orDash(inst.ID), got),
		}
	}
	return Result{
		Status:   StatusPass,
		Expected: expected,
		Observed: fmt.Sprintf("instance %s has profile %s attached", orDash(inst.ID), got),
	}
}

func readInstance(ctx context.Context, p *Providers, ref string) (EC2State, error) {
	if p.AWS == nil {
		return EC2State{}, errors.New("AWS provider not initialized")
	}
	return p.AWS.Instance(ctx, ref)
}
