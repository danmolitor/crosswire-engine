package engine

import (
	"context"
	"fmt"
	"strings"
)

// ContractEmailSenderAlignment is the machine-readable name of the
// application email sender configuration <-> Resend verified domain contract.
const ContractEmailSenderAlignment = "EMAIL_SENDER_ALIGNMENT"

// emailSenderAlignmentContract verifies that the email sending domain(s)
// configured on a deployment (e.g. EMAIL_FROM / FROM_EMAIL / RESEND_FROM)
// are registered and verified in Resend.
type emailSenderAlignmentContract struct{}

func (emailSenderAlignmentContract) Name() string          { return ContractEmailSenderAlignment }
func (emailSenderAlignmentContract) Providers() []string   { return []string{"deployments", "resend"} }
func (emailSenderAlignmentContract) RequiredKeys() []string { return []string{"deployment"} }
func (emailSenderAlignmentContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractEmailSenderAlignment,
		Kind:              KindRelational,
		ObservationMethod: ObservationAPI,
		Providers:         []string{"deployments", "resend"},
		RequiredKeys:      []string{"deployment"},
		OptionalKeys:      []string{"sender-domain"},
		Summary:           "Application's configured email sender domain is registered and verified in Resend",
		Permissions:       []string{"vercel:projects:read", "vercel:env:read", "railway:graphql:read", "resend:domains:read"},
		OutOfScope:        "Checks configured sender variables (EMAIL_FROM, FROM_EMAIL, RESEND_FROM, etc.) against Resend domain verification status; does not inspect hardcoded sender strings in application source code or send test emails.",
	}
}

func (emailSenderAlignmentContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	depID := t.Get("deployment")
	explicitDomain := normalizeDomain(t.Get("sender-domain"))

	dp, err := getDeploymentsProvider(ctx, p)
	if err != nil {
		return ContractResult{Contract: ContractEmailSenderAlignment, Status: StatusUnknown, Reason: err.Error()}
	}
	src, srcErr := dp.Deployment(ctx, depID)
	if srcErr != nil {
		return ContractResult{Contract: ContractEmailSenderAlignment, Status: StatusUnknown, Reason: "could not read deployment config: " + srcErr.Error()}
	}
	if !src.Found {
		return ContractResult{Contract: ContractEmailSenderAlignment, Status: StatusUnknown, Reason: fmt.Sprintf("deployment %q not found", depID)}
	}

	senders := src.EmailSenders
	if explicitDomain != "" {
		senders = []EmailSenderRef{{VarName: "--sender-domain", Domain: explicitDomain}}
	}
	if len(senders) == 0 {
		return ContractResult{
			Contract: ContractEmailSenderAlignment,
			Status:   StatusUnknown,
			Reason:   fmt.Sprintf("deployment %s has no readable email sender variable configured (EMAIL_FROM / FROM_EMAIL / RESEND_FROM)", src.ID),
		}
	}

	// Read Resend status for each unique sender domain.
	states := make([]ResendDomainState, len(senders))
	for i, s := range senders {
		st, rErr := readResendDomain(ctx, p, s.Domain)
		if rErr != nil {
			return ContractResult{
				Contract: ContractEmailSenderAlignment,
				Status:   StatusUnknown,
				Reason:   "could not read Resend domains: " + rErr.Error(),
			}
		}
		states[i] = st
	}

	return judgeEmailSenderAlignment(src, senders, states)
}

func judgeEmailSenderAlignment(src DeploymentConfig, senders []EmailSenderRef, states []ResendDomainState) ContractResult {
	cr := ContractResult{
		Contract: ContractEmailSenderAlignment,
		Context:  deploymentContext(src),
	}

	var domainList, varList []string
	for _, s := range senders {
		domainList = append(domainList, s.Domain)
		varList = append(varList, s.VarName)
	}
	cr.Context["sender_domains"] = strings.Join(domainList, ",")
	cr.Context["sender_vars"] = strings.Join(varList, ",")

	for i, s := range senders {
		st := states[i]
		expected := fmt.Sprintf("%s sender domain %s (%s) is registered and verified in Resend", src.ID, s.Domain, s.VarName)
		if !st.Found {
			cr.Status = StatusFail
			cr.FailureMode = FailureSenderDomainNotInResend
			cr.Expected = expected
			cr.Observed = fmt.Sprintf("%s configures %s with sender domain %q, which is not registered in Resend%s", src.ID, s.VarName, s.Domain, freshnessNote(src))
			return cr
		}
		if !strings.EqualFold(st.Status, "verified") {
			cr.Status = StatusFail
			cr.FailureMode = FailureSenderDomainUnverified
			cr.Expected = expected
			cr.Observed = fmt.Sprintf("%s configures %s with sender domain %q, but Resend domain status is %q (not verified)%s", src.ID, s.VarName, s.Domain, orDash(st.Status), freshnessNote(src))
			return cr
		}
	}

	cr.Status = StatusPass
	cr.Expected = fmt.Sprintf("%s configured email sender domain(s) [%s] are verified in Resend", src.ID, strings.Join(domainList, ", "))
	cr.Observed = fmt.Sprintf("%s sender domain(s) [%s] (from %s) are registered and verified in Resend%s",
		src.ID, strings.Join(domainList, ", "), strings.Join(varList, ", "), freshnessNote(src))
	return cr
}
