package engine

import (
	"context"
	"fmt"
	"strings"
)

// ContractCloudflareALBOrigin is the machine-readable name of the Cloudflare
// CNAME ↔ AWS ALB origin contract.
const ContractCloudflareALBOrigin = "CLOUDFLARE_ALB_ORIGIN"

// cfALBOriginContract checks that a Cloudflare CNAME record actually points to
// the live DNS name of an active AWS Application Load Balancer.
//
// Epistemic safeguard: if the ALB is not found in the scanned AWS account or
// region, this contract returns UNKNOWN (not FAIL), because absence in one
// account/region does not prove the origin is dangling.
type cfALBOriginContract struct{}

func (cfALBOriginContract) Name() string          { return ContractCloudflareALBOrigin }
func (cfALBOriginContract) Providers() []string   { return []string{"aws", "cloudflare"} }
func (cfALBOriginContract) RequiredKeys() []string { return []string{"cf-record", "alb"} }
func (cfALBOriginContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractCloudflareALBOrigin,
		Kind:              KindRelational,
		ObservationMethod: ObservationAPI,
		Providers:         []string{"aws", "cloudflare"},
		RequiredKeys:      []string{"cf-record", "alb"},
		OptionalKeys:      []string{"aws-region", "aws-profile", "cf-zone"},
		Summary:           "Cloudflare CNAME record points to the live DNS name of an active AWS Application Load Balancer",
		Permissions:       []string{"aws:elasticloadbalancing:DescribeLoadBalancers", "aws:elasticloadbalancing:DescribeListeners", "aws:elasticloadbalancing:DescribeListenerCertificates", "cloudflare:zone:read", "cloudflare:dns:read"},
		OutOfScope:        "Does not verify ALB target group health, HTTP responses, or whether Cloudflare proxy mode should be enabled; an ALB absent from the scanned account/region yields UNKNOWN rather than assuming a dangling origin.",
	}
}

func (cfALBOriginContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	recordName := t.Get("cf-record")
	albName := t.Get("alb")
	region := t.Get("aws-region")

	alb, albErr := readALB(ctx, p, t, albName)

	var cf CFState
	var cfErr error
	if albErr == nil && alb.Found {
		if zone, zErr := resolveZone(ctx, p, t, recordName); zErr != nil {
			cfErr = zErr
		} else {
			cf, cfErr = readRecord(ctx, p, zone, recordName)
		}
	}
	return judgeCFALBOrigin(recordName, albName, region, alb, albErr, cf, cfErr)
}

func judgeCFALBOrigin(recordName, albName, region string, alb ALBState, albErr error, cf CFState, cfErr error) ContractResult {
	cr := ContractResult{Contract: ContractCloudflareALBOrigin}
	switch {
	case albErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("could not read load balancer %q: %s", albName, albErr.Error())
		return cr
	case !alb.Found:
		loc := "the scanned AWS account/region"
		if region != "" {
			loc = fmt.Sprintf("AWS region %s (may exist in another account or region)", region)
		}
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("load balancer %q not found in %s", albName, loc)
		return cr
	case alb.DNSName == "":
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("load balancer %q reported no DNS name", albName)
		return cr
	case cfErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read Cloudflare: " + cfErr.Error()
		return cr
	}

	res := CloudflareALBOriginContract(alb, cf)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = map[string]string{
		"alb":       alb.Name,
		"alb_dns":   alb.DNSName,
		"alb_state": alb.State,
		"cf_record": recordName,
	}
	return cr
}

// CloudflareALBOriginContract is the pure comparison between an active AWS ALB
// and a Cloudflare CNAME record. Accepts both `<dns>` and `dualstack.<dns>`.
func CloudflareALBOriginContract(alb ALBState, cf CFState) Result {
	expected := fmt.Sprintf("%s → %s (active ALB %s)", orDash(cf.RecordName), alb.DNSName, alb.Name)

	if !cf.Found {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureMissing,
			Expected:    expected,
			Observed:    fmt.Sprintf("no CNAME record %s found in Cloudflare zone %s", orDash(cf.RecordName), orDash(cf.Zone)),
		}
	}

	got := normalizeDomain(cf.Content)
	want := normalizeDomain(alb.DNSName)
	if got != want && got != "dualstack."+want {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureWrongOrigin,
			Expected:    expected,
			Observed:    fmt.Sprintf("%s → %s (does not match ALB %s DNS name %s)", orDash(cf.RecordName), orDash(cf.Content), alb.Name, alb.DNSName),
		}
	}

	if alb.State != "" && !strings.EqualFold(alb.State, "active") {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureALBNotActive,
			Expected:    expected,
			Observed:    fmt.Sprintf("%s → %s, but ALB %s state is %q (not active)", orDash(cf.RecordName), cf.Content, alb.Name, alb.State),
		}
	}

	return Result{
		Status:   StatusPass,
		Expected: expected,
		Observed: fmt.Sprintf("%s → %s (proxied=%v, ALB state=%s)", orDash(cf.RecordName), cf.Content, cf.Proxied, orDash(alb.State)),
	}
}
