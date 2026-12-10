package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
)

// ALBState is what the AWS reader observes about an Application Load Balancer
// and its HTTPS listener. Read-only.
type ALBState struct {
	Name          string `json:"name"`
	Found         bool   `json:"found"`
	ARN           string `json:"arn"`
	DNSName       string `json:"dns_name"`
	State         string `json:"state"`
	HTTPSListener bool   `json:"https_listener"`
	ListenerARN   string `json:"listener_arn"`
	// ListenerCertARNs is every certificate ARN on the HTTPS listener (default
	// + SNI). DefaultCertARN is the one serving non-SNI traffic.
	ListenerCertARNs []string `json:"listener_cert_arns"`
	DefaultCertARN   string   `json:"default_cert_arn"`
}

// ReadALB looks up an ALB by name and returns its state plus the certificates
// on its HTTPS listener. Read-only: DescribeLoadBalancers, DescribeListeners,
// DescribeListenerCertificates.
//
// A returned error means the read could not complete (bad creds, API failure).
// An ALB that simply doesn't exist is not an error — it comes back as
// ALBState{Found:false}.
func ReadALB(ctx context.Context, cli *elbv2.Client, name string) (ALBState, error) {
	st := ALBState{Name: name}

	out, err := cli.DescribeLoadBalancers(ctx, &elbv2.DescribeLoadBalancersInput{
		Names: []string{name},
	})
	if err != nil {
		var nf *elbv2types.LoadBalancerNotFoundException
		if errors.As(err, &nf) {
			return st, nil // not found — not an error
		}
		return st, fmt.Errorf("elasticloadbalancing:DescribeLoadBalancers: %w", err)
	}
	if len(out.LoadBalancers) == 0 {
		return st, nil
	}
	lb := out.LoadBalancers[0]
	st.Found = true
	st.ARN = aws.ToString(lb.LoadBalancerArn)
	st.DNSName = aws.ToString(lb.DNSName)
	if lb.State != nil {
		st.State = string(lb.State.Code)
	}

	var httpsListenerARNs []string
	var listenerMarker *string
	for {
		lout, err := cli.DescribeListeners(ctx, &elbv2.DescribeListenersInput{
			LoadBalancerArn: lb.LoadBalancerArn,
			Marker:          listenerMarker,
		})
		if err != nil {
			return st, fmt.Errorf("elasticloadbalancing:DescribeListeners: %w", err)
		}
		for _, l := range lout.Listeners {
			if l.Protocol != elbv2types.ProtocolEnumHttps {
				continue
			}
			lARN := aws.ToString(l.ListenerArn)
			httpsListenerARNs = append(httpsListenerARNs, lARN)
			if st.ListenerARN == "" {
				st.ListenerARN = lARN
			}
			// The listener's own Certificates field carries the default cert.
			for _, c := range l.Certificates {
				if c.CertificateArn == nil {
					continue
				}
				arn := aws.ToString(c.CertificateArn)
				if !slices.Contains(st.ListenerCertARNs, arn) {
					st.ListenerCertARNs = append(st.ListenerCertARNs, arn)
				}
				if c.IsDefault != nil && *c.IsDefault && st.DefaultCertARN == "" {
					st.DefaultCertARN = arn
				}
			}
		}
		if lout.NextMarker == nil || *lout.NextMarker == "" {
			break
		}
		listenerMarker = lout.NextMarker
	}
	if len(httpsListenerARNs) == 0 {
		return st, nil // no HTTPS listener
	}
	st.HTTPSListener = true

	// Additional (SNI) certificates across all HTTPS listeners (paginated).
	for _, lARN := range httpsListenerARNs {
		var certMarker *string
		for {
			cout, err := cli.DescribeListenerCertificates(ctx, &elbv2.DescribeListenerCertificatesInput{
				ListenerArn: aws.String(lARN),
				Marker:      certMarker,
			})
			if err != nil {
				return st, fmt.Errorf("elasticloadbalancing:DescribeListenerCertificates: %w", err)
			}
			for _, c := range cout.Certificates {
				if c.CertificateArn == nil {
					continue
				}
				arn := aws.ToString(c.CertificateArn)
				if !slices.Contains(st.ListenerCertARNs, arn) {
					st.ListenerCertARNs = append(st.ListenerCertARNs, arn)
				}
				if c.IsDefault != nil && *c.IsDefault && st.DefaultCertARN == "" {
					st.DefaultCertARN = arn
				}
			}
			if cout.NextMarker == nil || *cout.NextMarker == "" {
				break
			}
			certMarker = cout.NextMarker
		}
	}
	return st, nil
}
