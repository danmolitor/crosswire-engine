package engine

import (
	"context"
	"fmt"
	"slices"
)

// ContractRoutesTo is the machine-readable name of the ALB ↔ target-group
// routing contract.
const ContractRoutesTo = "ALB_ROUTES_TO_TG"

// routesToContract checks that an ALB actually forwards to the intended target
// group. AWS-only. Keyed on alb + target-group.
type routesToContract struct{}

func (routesToContract) Name() string        { return ContractRoutesTo }
func (routesToContract) Providers() []string { return []string{"aws"} }
func (routesToContract) RequiredKeys() []string { return []string{"alb", "target-group"} }
func (routesToContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractRoutesTo,
		Kind:              KindRelational,
		ObservationMethod: ObservationAPI,
		Providers:         []string{"aws"},
		RequiredKeys:      []string{"alb", "target-group"},
		OptionalKeys:      []string{"aws-region", "aws-profile"},
		Summary:           "ALB listener rules forward traffic to the intended target group",
		Permissions:       []string{"aws:elasticloadbalancing:DescribeLoadBalancers", "aws:elasticloadbalancing:DescribeListeners", "aws:elasticloadbalancing:DescribeRules", "aws:elasticloadbalancing:DescribeTargetGroups"},
		OutOfScope:        "Does not verify target group health checks, registered target health, or host/path rule precedence.",
	}
}

func (routesToContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	albName, tgName := t.Get("alb"), t.Get("target-group")

	routing, rErr := readRouting(ctx, p, t, albName)
	tg, tgErr := readTargetGroup(ctx, p, t, tgName)
	return judgeRoutesTo(albName, tgName, routing, rErr, tg, tgErr)
}

func judgeRoutesTo(albName, tgName string, routing RoutingState, rErr error, tg TargetGroupState, tgErr error) ContractResult {
	cr := ContractResult{Contract: ContractRoutesTo}
	switch {
	case rErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("could not read load balancer %q: %s", albName, rErr.Error())
		return cr
	case !routing.ALBFound:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("load balancer %q not found", albName)
		return cr
	case tgErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("could not read target group %q: %s", tgName, tgErr.Error())
		return cr
	case !tg.Found:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("target group %q not found", tgName)
		return cr
	}

	res := RoutesToContract(routing, tg)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = map[string]string{"alb": albName, "target_group": tgName}
	return cr
}

// RoutesToContract is the pure comparison: does the ALB forward to the intended
// target group? Assumes both were found.
//
// Failure modes: no-rule-match (the ALB forwards nowhere) · wrong-target-group
// (it forwards, but to other group(s), not this one).
func RoutesToContract(routing RoutingState, tg TargetGroupState) Result {
	expected := fmt.Sprintf("%s forwards to target group %s", routing.ALBName, tg.Name)

	if slices.Contains(routing.ForwardedTGARN, tg.ARN) {
		return Result{
			Status:   StatusPass,
			Expected: expected,
			Observed: fmt.Sprintf("%s forwards to %s", routing.ALBName, tg.Name),
		}
	}
	if len(routing.ForwardedTGARN) == 0 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureNoRuleMatch,
			Expected:    expected,
			Observed:    fmt.Sprintf("%s has no listener rule forwarding to any target group", routing.ALBName),
		}
	}
	return Result{
		Status:      StatusFail,
		FailureMode: FailureWrongTargetGrp,
		Expected:    expected,
		Observed:    fmt.Sprintf("%s forwards to %d other target group(s), not %s", routing.ALBName, len(routing.ForwardedTGARN), tg.Name),
	}
}

func readRouting(ctx context.Context, p *Providers, t Target, albName string) (RoutingState, error) {
	ap, err := p.aws(ctx)
	if err != nil {
		return RoutingState{}, err
	}
	return ap.Routing(ctx, awsScopeFromTarget(t), albName)
}

func readTargetGroup(ctx context.Context, p *Providers, t Target, name string) (TargetGroupState, error) {
	ap, err := p.aws(ctx)
	if err != nil {
		return TargetGroupState{}, err
	}
	return ap.TargetGroup(ctx, awsScopeFromTarget(t), name)
}
