package engine

import (
	"context"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
)

// TargetGroupState is what the AWS reader observes about a target group.
// Read-only.
type TargetGroupState struct {
	Name  string `json:"name"`
	Found bool   `json:"found"`
	ARN   string `json:"arn"`
}

// RoutingState is the set of target-group ARNs an ALB forwards to, collected
// across its listeners' default actions and rules. Read-only.
type RoutingState struct {
	ALBName        string   `json:"alb_name"`
	ALBFound       bool     `json:"alb_found"`
	ForwardedTGARN []string `json:"forwarded_target_group_arns"`
}

// ReadTargetGroup resolves a target group by name. Read-only:
// elasticloadbalancing:DescribeTargetGroups. A missing group is not an error.
func ReadTargetGroup(ctx context.Context, cli *elbv2.Client, name string) (TargetGroupState, error) {
	st := TargetGroupState{Name: name}
	out, err := cli.DescribeTargetGroups(ctx, &elbv2.DescribeTargetGroupsInput{
		Names: []string{name},
	})
	if err != nil {
		var nf *elbv2types.TargetGroupNotFoundException
		if errors.As(err, &nf) {
			return st, nil
		}
		return st, fmt.Errorf("elasticloadbalancing:DescribeTargetGroups: %w", err)
	}
	if len(out.TargetGroups) == 0 {
		return st, nil
	}
	st.Found = true
	st.ARN = aws.ToString(out.TargetGroups[0].TargetGroupArn)
	return st, nil
}

// ReadALBRouting collects every target-group ARN the ALB forwards to, across
// all listeners' default actions and their rules. Read-only:
// DescribeLoadBalancers, DescribeListeners, DescribeRules.
func ReadALBRouting(ctx context.Context, cli *elbv2.Client, albName string) (RoutingState, error) {
	st := RoutingState{ALBName: albName}

	out, err := cli.DescribeLoadBalancers(ctx, &elbv2.DescribeLoadBalancersInput{Names: []string{albName}})
	if err != nil {
		var nf *elbv2types.LoadBalancerNotFoundException
		if errors.As(err, &nf) {
			return st, nil
		}
		return st, fmt.Errorf("elasticloadbalancing:DescribeLoadBalancers: %w", err)
	}
	if len(out.LoadBalancers) == 0 {
		return st, nil
	}
	st.ALBFound = true
	lbArn := out.LoadBalancers[0].LoadBalancerArn

	seen := map[string]bool{}
	add := func(actions []elbv2types.Action) {
		for _, a := range actions {
			collectForwardTGs(a, seen)
		}
	}

	var listenerMarker *string
	for {
		lout, err := cli.DescribeListeners(ctx, &elbv2.DescribeListenersInput{
			LoadBalancerArn: lbArn,
			Marker:          listenerMarker,
		})
		if err != nil {
			return st, fmt.Errorf("elasticloadbalancing:DescribeListeners: %w", err)
		}
		for _, l := range lout.Listeners {
			add(l.DefaultActions)
			var ruleMarker *string
			for {
				rout, err := cli.DescribeRules(ctx, &elbv2.DescribeRulesInput{
					ListenerArn: l.ListenerArn,
					Marker:      ruleMarker,
				})
				if err != nil {
					return st, fmt.Errorf("elasticloadbalancing:DescribeRules: %w", err)
				}
				for _, r := range rout.Rules {
					add(r.Actions)
				}
				if rout.NextMarker == nil || *rout.NextMarker == "" {
					break
				}
				ruleMarker = rout.NextMarker
			}
		}
		if lout.NextMarker == nil || *lout.NextMarker == "" {
			break
		}
		listenerMarker = lout.NextMarker
	}
	for arn := range seen {
		st.ForwardedTGARN = append(st.ForwardedTGARN, arn)
	}
	return st, nil
}

func collectForwardTGs(a elbv2types.Action, seen map[string]bool) {
	if a.Type != elbv2types.ActionTypeEnumForward {
		return
	}
	if a.TargetGroupArn != nil {
		seen[aws.ToString(a.TargetGroupArn)] = true
	}
	if a.ForwardConfig != nil {
		for _, tg := range a.ForwardConfig.TargetGroups {
			if tg.TargetGroupArn != nil {
				seen[aws.ToString(tg.TargetGroupArn)] = true
			}
		}
	}
}
