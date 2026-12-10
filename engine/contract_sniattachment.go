package engine

import (
	"context"
	"fmt"
	"slices"
)

// ContractSNIAttachment is the machine-readable name of the ACM ↔ ALB
// SNI-attachment contract.
const ContractSNIAttachment = "ACM_SNI_ATTACHMENT"

// sniAttachmentContract checks that a certificate isn't just valid, but is
// actually the one attached to an ALB's HTTPS listener. A cert can be perfectly
// ISSUED while not serving any traffic — a different failure category
// (attachment) than dns-validation's (agreement). AWS-only.
type sniAttachmentContract struct{}

func (sniAttachmentContract) Name() string        { return ContractSNIAttachment }
func (sniAttachmentContract) Providers() []string { return []string{"aws"} }
func (sniAttachmentContract) RequiredKeys() []string { return []string{"domain", "alb"} }
func (sniAttachmentContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractSNIAttachment,
		Kind:              KindRelational,
		ObservationMethod: ObservationAPI,
		Providers:         []string{"aws"},
		RequiredKeys:      []string{"domain", "alb"},
		OptionalKeys:      []string{"aws-region", "aws-profile"},
		Summary:           "ACM certificate ARN for the domain is attached to an HTTPS listener on the target ALB",
		Permissions:       []string{"aws:acm:ListCertificates", "aws:acm:DescribeCertificate", "aws:elasticloadbalancing:DescribeLoadBalancers", "aws:elasticloadbalancing:DescribeListeners", "aws:elasticloadbalancing:DescribeListenerCertificates"},
		OutOfScope:        "Does not perform a live TLS handshake against the ALB endpoint or verify certificate expiry.",
	}
}

func (sniAttachmentContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	domain, albName := t.Domain(), t.Get("alb")

	// Cert read is shared (memoized) with dns-validation when both run.
	cert, certErr := readCert(ctx, p, t, domain)
	alb, albErr := readALB(ctx, p, t, albName)
	return judgeSNI(domain, albName, cert, certErr, alb, albErr)
}

// judgeSNI gates on readability/preconditions (UNKNOWN with a reason) before
// calling the pure contract. Kept pure for unit testing.
func judgeSNI(domain, albName string, cert AWSState, certErr error, alb ALBState, albErr error) ContractResult {
	cr := ContractResult{Contract: ContractSNIAttachment}
	switch {
	case certErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read AWS (ACM): " + certErr.Error()
		return cr
	case !cert.Found:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("no ACM certificate found for %s", domain)
		return cr
	case albErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("could not read load balancer %q: %s", albName, albErr.Error())
		return cr
	case !alb.Found:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("load balancer %q not found", albName)
		return cr
	}

	res := SNIAttachmentContract(cert, alb)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = map[string]string{
		"acm_status": cert.Status,
		"cert_arn":   cert.CertificateARN,
		"alb":        alb.Name,
	}
	return cr
}

// SNIAttachmentContract is the pure comparison: is the cert's ARN actually on
// the ALB's HTTPS listener? Assumes the caller has already confirmed both the
// cert and the ALB were found.
//
// Failure modes:
//   - listener-missing: the ALB has no HTTPS listener at all.
//   - not-attached: an HTTPS listener exists but carries no certificates.
//   - wrong-cert-serving: the listener has certificate(s), but not this one —
//     a different cert is serving instead.
func SNIAttachmentContract(cert AWSState, alb ALBState) Result {
	arn := cert.CertificateARN
	expected := fmt.Sprintf("cert %s attached to %s HTTPS listener", orDash(arn), alb.Name)

	if !alb.HTTPSListener {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureListenerMissing,
			Expected:    fmt.Sprintf("%s has an HTTPS listener serving cert %s", alb.Name, orDash(arn)),
			Observed:    fmt.Sprintf("no HTTPS listener found on %s", alb.Name),
		}
	}
	if arn != "" && slices.Contains(alb.ListenerCertARNs, arn) {
		return Result{
			Status:   StatusPass,
			Expected: expected,
			Observed: fmt.Sprintf("cert present on HTTPS listener (default=%v)", alb.DefaultCertARN == arn),
		}
	}
	if len(alb.ListenerCertARNs) > 0 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureWrongCert,
			Expected:    expected,
			Observed:    fmt.Sprintf("cert not attached; a different cert is serving (default %s)", orDash(alb.DefaultCertARN)),
		}
	}
	return Result{
		Status:      StatusFail,
		FailureMode: FailureNotAttached,
		Expected:    expected,
		Observed:    fmt.Sprintf("HTTPS listener on %s has no certificates attached", alb.Name),
	}
}
