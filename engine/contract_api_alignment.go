package engine

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"time"
)

// ContractAPIEndpointAlignment is the machine-readable name of the
// frontend/application <-> backend API environment alignment contract.
const ContractAPIEndpointAlignment = "API_ENDPOINT_ALIGNMENT"

// apiEndpointAlignmentContract verifies that a deployment's configured backend
// API URL(s) do not target loopback/insecure endpoints in production, present
// valid TLS, and align with the target backend deployment's authoritative
// environment class (never inferred from hostname substrings alone).
type apiEndpointAlignmentContract struct{}

func (apiEndpointAlignmentContract) Name() string          { return ContractAPIEndpointAlignment }
func (apiEndpointAlignmentContract) Providers() []string   { return []string{"deployments", "tls"} }
func (apiEndpointAlignmentContract) RequiredKeys() []string { return []string{"deployment"} }
func (apiEndpointAlignmentContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractAPIEndpointAlignment,
		Kind:              KindRelational,
		ObservationMethod: ObservationAPI,
		Providers:         []string{"deployments", "tls"},
		RequiredKeys:      []string{"deployment"},
		OptionalKeys:      []string{"api-var", "target-deployment"},
		Summary:           "Deployment's configured backend API URL uses HTTPS, avoids loopback in production, serves valid TLS, and matches the target deployment's authoritative environment class",
		Permissions:       []string{"vercel:projects:read", "vercel:env:read", "railway:graphql:read", "tls:probe:443 (unauthenticated, read-only)"},
		OutOfScope:        "Inspects project/service-level configured environment variables and compares timestamps against the latest active deployment; does not unpack compiled frontend JS bundles or verify runtime API auth/payloads.",
	}
}

func (apiEndpointAlignmentContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	depID := t.Get("deployment")
	varFilter := strings.TrimSpace(t.Get("api-var"))
	explicitTarget := strings.TrimSpace(t.Get("target-deployment"))

	dp, err := getDeploymentsProvider(ctx, p)
	if err != nil {
		return ContractResult{Contract: ContractAPIEndpointAlignment, Status: StatusUnknown, Reason: err.Error()}
	}
	src, srcErr := dp.Deployment(ctx, depID)
	if srcErr != nil {
		return ContractResult{Contract: ContractAPIEndpointAlignment, Status: StatusUnknown, Reason: "could not read deployment config: " + srcErr.Error()}
	}
	if !src.Found {
		return ContractResult{Contract: ContractAPIEndpointAlignment, Status: StatusUnknown, Reason: fmt.Sprintf("deployment %q not found", depID)}
	}

	var endpoints []APIEndpointRef
	for _, ep := range src.APIEndpoints {
		if varFilter == "" || strings.EqualFold(ep.VarName, varFilter) {
			endpoints = append(endpoints, ep)
		}
	}
	if len(endpoints) == 0 {
		reason := fmt.Sprintf("deployment %s has no readable API endpoint variable configured", src.ID)
		if varFilter != "" {
			reason = fmt.Sprintf("deployment %s does not define readable API endpoint variable %s", src.ID, varFilter)
		}
		return ContractResult{Contract: ContractAPIEndpointAlignment, Status: StatusUnknown, Reason: reason}
	}

	// Evaluate the first (or explicitly selected) API endpoint binding.
	ep := endpoints[0]
	var dst *DeploymentConfig
	if explicitTarget != "" {
		d, dErr := dp.Deployment(ctx, explicitTarget)
		if dErr != nil {
			return ContractResult{Contract: ContractAPIEndpointAlignment, Status: StatusUnknown, Reason: "could not read target deployment: " + dErr.Error()}
		}
		if d.Found {
			dst = &d
		}
	} else if !isLoopbackOrLocalHost(ep.Host) {
		if d, ok := dp.FindByDomain(ctx, ep.Host); ok {
			dst = &d
		}
	}

	var tlsSt TLSProbeState
	var tlsErr error
	if ep.Scheme == "https" && !isLoopbackOrLocalHost(ep.Host) {
		tlsSt, tlsErr = probeTLS(ctx, p, ep.Host)
	}

	return judgeAPIEndpointAlignment(src, ep, dst, tlsSt, tlsErr, nil)
}

func judgeAPIEndpointAlignment(src DeploymentConfig, ep APIEndpointRef, dst *DeploymentConfig, tlsSt TLSProbeState, tlsErr error, roots *x509.CertPool) ContractResult {
	cr := ContractResult{
		Contract: ContractAPIEndpointAlignment,
		Context:  deploymentContext(src),
	}
	cr.Context["api_var"] = ep.VarName
	cr.Context["api_url"] = ep.URL
	if dst != nil {
		cr.Context["target_deployment"] = dst.ID
		cr.Context["target_env_class"] = string(dst.EnvClass)
	}

	expected := fmt.Sprintf("%s (%s) %s points to a valid HTTPS backend in a matching environment", src.ID, src.EnvClass, ep.VarName)

	// 1. Production must never target localhost / loopback / .local.
	if src.EnvClass == EnvProduction && isLoopbackOrLocalHost(ep.Host) {
		cr.Status = StatusFail
		cr.FailureMode = FailureLocalTargetInProd
		cr.Expected = expected
		cr.Observed = fmt.Sprintf("%s=%s targets loopback/local host %q from a production deployment%s", ep.VarName, ep.URL, ep.Host, freshnessNote(src))
		return cr
	}

	// 2. Production API URLs must use https://.
	if src.EnvClass == EnvProduction && ep.Scheme != "https" {
		cr.Status = StatusFail
		cr.FailureMode = FailureInsecureAPIURL
		cr.Expected = expected
		cr.Observed = fmt.Sprintf("%s=%s uses %s:// instead of https:// in production%s", ep.VarName, ep.URL, ep.Scheme, freshnessNote(src))
		return cr
	}

	// 3. Authoritative cross-environment check (Safeguard #3: only using provider
	//    environment metadata, never hostname heuristics).
	if dst != nil {
		aligned, decisive := CheckEnvAlignment(src.EnvClass, dst.EnvClass)
		if decisive && !aligned {
			cr.Status = StatusFail
			cr.FailureMode = FailureCrossEnvTarget
			cr.Expected = fmt.Sprintf("%s (%s) %s targets a %s backend", src.ID, src.EnvClass, ep.VarName, src.EnvClass)
			cr.Observed = fmt.Sprintf("%s=%s resolves to %s whose authoritative environment is %q (%s), conflicting with %q (%s)%s",
				ep.VarName, ep.URL, dst.ID, dst.Environment, dst.EnvClass, src.Environment, src.EnvClass, freshnessNote(src))
			return cr
		}
	}

	// 4. Verify live TLS on the configured HTTPS API endpoint.
	if ep.Scheme == "https" && !isLoopbackOrLocalHost(ep.Host) {
		if tlsErr != nil {
			cr.Status = StatusUnknown
			cr.Reason = fmt.Sprintf("could not complete TLS probe for %s (%s): %s", ep.Host, ep.VarName, tlsErr.Error())
			return cr
		}
		now := tlsSt.ObservedAt
		if now.IsZero() {
			now = time.Now().UTC()
		}
		tlsRes, _ := TLSPresentationContract(tlsSt, DefaultTLSMinDays, now, roots)
		if tlsRes.Status == StatusFail {
			cr.Status = StatusFail
			cr.FailureMode = tlsRes.FailureMode
			cr.Expected = tlsRes.Expected
			cr.Observed = fmt.Sprintf("%s=%s: %s", ep.VarName, ep.URL, tlsRes.Observed)
			return cr
		}
	}

	// 5. Epistemic honesty (Safeguard #3): only PASS when both sides' authoritative
	//    environment classes are known and aligned. Never guess from hostnames!
	if src.EnvClass == EnvUnknown {
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("deployment %s environment label %q could not be authoritatively classified (production/staging/development) — cannot verify environment alignment", src.ID, src.Environment)
		return cr
	}
	if dst == nil {
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("%s=%s has valid TLS, but host %q does not match any scanned Vercel/Railway deployment — cannot authoritatively establish backend environment class", ep.VarName, ep.URL, ep.Host)
		return cr
	}
	if dst.EnvClass == EnvUnknown {
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("%s=%s maps to %s, but its provider environment label %q could not be authoritatively classified", ep.VarName, ep.URL, dst.ID, dst.Environment)
		return cr
	}

	cr.Status = StatusPass
	cr.Expected = expected
	cr.Observed = fmt.Sprintf("%s (%s) %s=%s aligns with %s (%s) with valid TLS%s",
		src.ID, src.EnvClass, ep.VarName, ep.URL, dst.ID, dst.EnvClass, freshnessNote(src))
	return cr
}

func deploymentContext(d DeploymentConfig) map[string]string {
	ctx := map[string]string{
		"deployment":   d.ID,
		"provider":     d.Provider,
		"environment":  d.Environment,
		"env_class":    string(d.EnvClass),
		"config_scope": string(d.ConfigScope),
	}
	if d.ActiveDeployID != "" {
		ctx["active_deploy_id"] = d.ActiveDeployID
	}
	if d.EnvUpdatedAfter {
		ctx["env_updated_after_deploy"] = "true"
	}
	return ctx
}

func freshnessNote(d DeploymentConfig) string {
	if d.EnvUpdatedAfter {
		return " [note: project env var updated after latest active deployment — redeploy may be pending]"
	}
	return ""
}
