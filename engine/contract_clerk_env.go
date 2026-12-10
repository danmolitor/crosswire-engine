package engine

import (
	"context"
	"crypto/x509"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ContractClerkEnvAlignment is the machine-readable name of the Clerk
// authentication mode, tenant, and Frontend API JWKS alignment contract.
const ContractClerkEnvAlignment = "CLERK_ENVIRONMENT_ALIGNMENT"

// clerkEnvAlignmentContract verifies that Clerk keys configured on a deployment
// (and optionally a linked peer deployment, such as frontend <-> backend):
//  1. Match the deployment's authoritative environment class (live in production,
//     test in non-production),
//  2. Agree in mode (and decoded Frontend API tenant when both publishable keys
//     are present) across linked frontend/backend deployments, and
//  3. When a public Frontend API hostname is decoded from pk_live_/pk_test_
//     (e.g. clerk.formepdf.com), serves valid TLS and a live /.well-known/jwks.json.
//
// Raw Clerk secret keys are classified in memory at the provider adapter
// boundary and never stored or logged.
type clerkEnvAlignmentContract struct{}

func (clerkEnvAlignmentContract) Name() string          { return ContractClerkEnvAlignment }
func (clerkEnvAlignmentContract) Providers() []string   { return []string{"deployments", "tls", "http"} }
func (clerkEnvAlignmentContract) RequiredKeys() []string { return []string{"deployment"} }
func (clerkEnvAlignmentContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractClerkEnvAlignment,
		Kind:              KindRelational,
		ObservationMethod: ObservationAPI,
		Providers:         []string{"deployments", "tls", "http"},
		RequiredKeys:      []string{"deployment"},
		OptionalKeys:      []string{"peer-deployment"},
		Summary:           "Deployed Clerk keys match the deployment environment (live in production, test in non-production), agree across linked frontend/backend services, and resolve to a live TLS + JWKS Frontend API",
		Permissions:       []string{"vercel:projects:read", "vercel:env:read", "railway:graphql:read", "tls:probe:443 (unauthenticated, read-only)", "http:GET /.well-known/jwks.json (unauthenticated, read-only)"},
		OutOfScope:        "Classifies Clerk key prefixes in memory without retaining raw secret keys; when only a secret key (sk_*) is present on the backend without a publishable key, matching live/test mode does not prove frontend and backend belong to the exact same Clerk instance.",
	}
}

func (clerkEnvAlignmentContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	depID := t.Get("deployment")
	peerID := strings.TrimSpace(t.Get("peer-deployment"))

	dp, err := getDeploymentsProvider(ctx, p)
	if err != nil {
		return ContractResult{Contract: ContractClerkEnvAlignment, Status: StatusUnknown, Reason: err.Error()}
	}
	src, srcErr := dp.Deployment(ctx, depID)
	if srcErr != nil {
		return ContractResult{Contract: ContractClerkEnvAlignment, Status: StatusUnknown, Reason: "could not read deployment config: " + srcErr.Error()}
	}
	if !src.Found {
		return ContractResult{Contract: ContractClerkEnvAlignment, Status: StatusUnknown, Reason: fmt.Sprintf("deployment %q not found", depID)}
	}

	var peer *DeploymentConfig
	if peerID != "" {
		pd, pErr := dp.Deployment(ctx, peerID)
		if pErr != nil {
			return ContractResult{Contract: ContractClerkEnvAlignment, Status: StatusUnknown, Reason: "could not read peer deployment config: " + pErr.Error()}
		}
		if !pd.Found {
			return ContractResult{Contract: ContractClerkEnvAlignment, Status: StatusUnknown, Reason: fmt.Sprintf("peer deployment %q not found", peerID)}
		}
		peer = &pd
	}

	// Collect unique Frontend API hosts decoded from public publishable keys.
	feHosts := uniqueClerkFrontendHosts(src, peer)
	tlsByHost := map[string]TLSProbeState{}
	tlsErrByHost := map[string]error{}
	jwksByHost := map[string]JWKSProbeState{}
	jwksErrByHost := map[string]error{}

	// Probe TLS + /.well-known/jwks.json only when all mode/env checks could
	// pass (short-circuit probes on obvious mode/env failures isn't required,
	// and probing only when a single consistent host exists avoids wasted calls).
	if len(feHosts) == 1 {
		h := feHosts[0]
		ts, tErr := probeTLS(ctx, p, h)
		tlsByHost[h] = ts
		tlsErrByHost[h] = tErr
		if tErr == nil && ts.HandshakeErr == "" {
			if hp, hErr := getHTTPProbeProvider(ctx, p); hErr == nil {
				js, jErr := hp.JWKS(ctx, h)
				jwksByHost[h] = js
				jwksErrByHost[h] = jErr
			}
		}
	}

	return judgeClerkEnvAlignment(src, peer, tlsByHost, tlsErrByHost, jwksByHost, jwksErrByHost, nil)
}

func uniqueClerkFrontendHosts(src DeploymentConfig, peer *DeploymentConfig) []string {
	seen := map[string]bool{}
	var out []string
	add := func(keys []ClerkKeyRef) {
		for _, k := range keys {
			if k.FrontendAPIHost != "" && !seen[k.FrontendAPIHost] {
				seen[k.FrontendAPIHost] = true
				out = append(out, k.FrontendAPIHost)
			}
		}
	}
	add(src.ClerkKeys)
	if peer != nil {
		add(peer.ClerkKeys)
	}
	return out
}

func judgeClerkEnvAlignment(
	src DeploymentConfig,
	peer *DeploymentConfig,
	tlsByHost map[string]TLSProbeState,
	tlsErrByHost map[string]error,
	jwksByHost map[string]JWKSProbeState,
	jwksErrByHost map[string]error,
	roots *x509.CertPool,
) ContractResult {
	cr := ContractResult{
		Contract: ContractClerkEnvAlignment,
		Context:  deploymentContext(src),
	}
	if peer != nil {
		cr.Context["peer_deployment"] = peer.ID
		cr.Context["peer_env_class"] = string(peer.EnvClass)
	}

	if len(src.ClerkKeys) == 0 && (peer == nil || len(peer.ClerkKeys) == 0) {
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("no Clerk key variables observed on %s", src.ID)
		return cr
	}

	summarize := func(keys []ClerkKeyRef) (liveVars, testVars, hiddenVars, unknownVars []string) {
		for _, k := range keys {
			switch k.Mode {
			case ClerkModeLive:
				liveVars = append(liveVars, fmt.Sprintf("%s (%s:live)", k.VarName, k.KeyKind))
			case ClerkModeTest:
				testVars = append(testVars, fmt.Sprintf("%s (%s:test)", k.VarName, k.KeyKind))
			case ClerkModeHidden:
				hiddenVars = append(hiddenVars, k.VarName)
			default:
				unknownVars = append(unknownVars, k.VarName)
			}
		}
		return
	}

	srcLive, srcTest, srcHidden, srcUnknown := summarize(src.ClerkKeys)
	var peerLive, peerTest, peerHidden, peerUnknown []string
	if peer != nil {
		peerLive, peerTest, peerHidden, peerUnknown = summarize(peer.ClerkKeys)
	}

	// 1. Internal mixed live/test keys within one deployment.
	if len(srcLive) > 0 && len(srcTest) > 0 {
		cr.Status = StatusFail
		cr.FailureMode = FailureClerkModeMismatch
		cr.Expected = fmt.Sprintf("%s uses a consistent Clerk mode across all Clerk keys", src.ID)
		cr.Observed = fmt.Sprintf("%s mixes live [%s] and test [%s] Clerk keys%s", src.ID, strings.Join(srcLive, ", "), strings.Join(srcTest, ", "), freshnessNote(src))
		return cr
	}
	if peer != nil && len(peerLive) > 0 && len(peerTest) > 0 {
		cr.Status = StatusFail
		cr.FailureMode = FailureClerkModeMismatch
		cr.Expected = fmt.Sprintf("%s uses a consistent Clerk mode across all Clerk keys", peer.ID)
		cr.Observed = fmt.Sprintf("%s mixes live [%s] and test [%s] Clerk keys%s", peer.ID, strings.Join(peerLive, ", "), strings.Join(peerTest, ", "), freshnessNote(*peer))
		return cr
	}

	// 2. Cross-deployment frontend <-> backend mode mismatch.
	if peer != nil {
		srcMode := singleMode(srcLive, srcTest)
		peerMode := singleMode(peerLive, peerTest)
		if srcMode != "" && peerMode != "" && srcMode != peerMode {
			cr.Status = StatusFail
			cr.FailureMode = FailureClerkModeMismatch
			cr.Expected = fmt.Sprintf("linked deployments %s and %s use the same Clerk mode", src.ID, peer.ID)
			cr.Observed = fmt.Sprintf("%s uses %s mode [%s], while linked %s uses %s mode [%s]%s",
				src.ID, srcMode, strings.Join(append(srcLive, srcTest...), ", "),
				peer.ID, peerMode, strings.Join(append(peerLive, peerTest...), ", "),
				freshnessNote(src))
			return cr
		}
	}

	// 3. Cross-deployment / multi-key Clerk tenant (Frontend API host) mismatch.
	feHosts := uniqueClerkFrontendHosts(src, peer)
	if len(feHosts) > 1 {
		cr.Status = StatusFail
		cr.FailureMode = FailureClerkInstanceMismatch
		cr.Expected = "linked Clerk publishable keys reference the same Clerk Frontend API instance"
		cr.Observed = fmt.Sprintf("configured Clerk publishable keys decode to different Clerk Frontend API hosts: %s", strings.Join(feHosts, " vs "))
		cr.Context["clerk_frontend_apis"] = strings.Join(feHosts, ",")
		return cr
	}

	// 4. Authoritative deployment environment vs Clerk mode.
	checkOne := func(d DeploymentConfig, liveVars, testVars []string) *ContractResult {
		if d.EnvClass == EnvProduction && len(testVars) > 0 {
			return &ContractResult{
				Contract:    ContractClerkEnvAlignment,
				Status:      StatusFail,
				FailureMode: FailureClerkTestKeyInProd,
				Expected:    fmt.Sprintf("production deployment %s uses Clerk live-mode keys", d.ID),
				Observed:    fmt.Sprintf("production deployment %s configures Clerk test/dev key(s): %s%s", d.ID, strings.Join(testVars, ", "), freshnessNote(d)),
				Context:     cr.Context,
			}
		}
		if (d.EnvClass == EnvStaging || d.EnvClass == EnvDevelopment) && len(liveVars) > 0 {
			return &ContractResult{
				Contract:    ContractClerkEnvAlignment,
				Status:      StatusFail,
				FailureMode: FailureClerkLiveKeyInNonProd,
				Expected:    fmt.Sprintf("%s deployment %s uses Clerk test-mode keys", d.EnvClass, d.ID),
				Observed:    fmt.Sprintf("%s deployment %s configures Clerk live-mode key(s): %s%s", d.EnvClass, d.ID, strings.Join(liveVars, ", "), freshnessNote(d)),
				Context:     cr.Context,
			}
		}
		return nil
	}
	if fail := checkOne(src, srcLive, srcTest); fail != nil {
		return *fail
	}
	if peer != nil {
		if fail := checkOne(*peer, peerLive, peerTest); fail != nil {
			return *fail
		}
	}

	// 5. Honesty checks: hidden sensitive vars or unknown EnvClass.
	allLive := append(append([]string(nil), srcLive...), peerLive...)
	allTest := append(append([]string(nil), srcTest...), peerTest...)
	allHidden := append(append([]string(nil), srcHidden...), peerHidden...)
	allUnknown := append(append([]string(nil), srcUnknown...), peerUnknown...)

	if len(allLive) == 0 && len(allTest) == 0 {
		if len(allHidden) > 0 {
			cr.Status = StatusUnknown
			cr.Reason = fmt.Sprintf("Clerk key variable(s) [%s] are marked sensitive/hidden by the provider — cannot inspect live/test mode", strings.Join(allHidden, ", "))
			return cr
		}
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("Clerk key variable(s) [%s] did not match a recognized pk_/sk_ live/test prefix", strings.Join(allUnknown, ", "))
		return cr
	}

	if src.EnvClass == EnvUnknown {
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("deployment %s environment label %q could not be authoritatively classified as production or non-production", src.ID, src.Environment)
		return cr
	}
	if peer != nil && peer.EnvClass == EnvUnknown {
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("peer deployment %s environment label %q could not be authoritatively classified as production or non-production", peer.ID, peer.Environment)
		return cr
	}

	// 6. When a public Clerk Frontend API host was decoded from pk_live_/pk_test_,
	//    verify live TLS + /.well-known/jwks.json availability.
	var jwksSummary string
	if len(feHosts) == 1 {
		h := feHosts[0]
		cr.Context["clerk_frontend_api"] = h
		if tErr := tlsErrByHost[h]; tErr != nil {
			cr.Status = StatusUnknown
			cr.Reason = fmt.Sprintf("Clerk keys aligned, but TLS probe to Frontend API %s failed: %s", h, tErr.Error())
			return cr
		}
		if ts, ok := tlsByHost[h]; ok {
			now := ts.ObservedAt
			if now.IsZero() {
				now = time.Now().UTC()
			}
			tlsRes, _ := TLSPresentationContract(ts, DefaultTLSMinDays, now, roots)
			if tlsRes.Status == StatusFail {
				cr.Status = StatusFail
				cr.FailureMode = tlsRes.FailureMode
				cr.Expected = tlsRes.Expected
				cr.Observed = fmt.Sprintf("Clerk Frontend API %s: %s", h, tlsRes.Observed)
				return cr
			}
		}
		if jErr := jwksErrByHost[h]; jErr != nil {
			cr.Status = StatusUnknown
			cr.Reason = fmt.Sprintf("Clerk Frontend API %s TLS is valid, but /.well-known/jwks.json probe failed: %s", h, jErr.Error())
			return cr
		}
		if js, ok := jwksByHost[h]; ok {
			cr.Context["jwks_status"] = strconv.Itoa(js.StatusCode)
			cr.Context["jwks_keys"] = strconv.Itoa(js.KeyCount)
			if js.StatusCode != 200 || !js.ValidJSON || js.KeyCount == 0 {
				cr.Status = StatusFail
				cr.FailureMode = FailureClerkJWKSUnavailable
				cr.Expected = fmt.Sprintf("Clerk Frontend API https://%s/.well-known/jwks.json returns HTTP 200 with a non-empty JWK set", h)
				cr.Observed = fmt.Sprintf("GET https://%s/.well-known/jwks.json returned HTTP %d (valid_json=%v, keys=%d)", h, js.StatusCode, js.ValidJSON, js.KeyCount)
				return cr
			}
			jwksSummary = fmt.Sprintf("; Frontend API %s serves valid TLS + %d JWKS key(s)", h, js.KeyCount)
		}
	}

	mode := "live"
	observedKeys := allLive
	if len(allTest) > 0 {
		mode = "test"
		observedKeys = allTest
	}
	cr.Context["clerk_mode"] = mode

	note := freshnessNote(src)
	if len(allHidden) > 0 {
		note += fmt.Sprintf(" (sensitive var(s) not inspectable: %s)", strings.Join(allHidden, ", "))
	}

	if peer != nil {
		cr.Status = StatusPass
		cr.Expected = fmt.Sprintf("%s (%s) and %s (%s) use aligned Clerk %s-mode keys", src.ID, src.EnvClass, peer.ID, peer.EnvClass, mode)
		cr.Observed = fmt.Sprintf("observed %s-mode Clerk key(s) [%s] aligned with %s environment%s%s",
			mode, strings.Join(observedKeys, ", "), src.EnvClass, jwksSummary, note)
		return cr
	}

	cr.Status = StatusPass
	cr.Expected = fmt.Sprintf("%s (%s) uses Clerk %s-mode keys", src.ID, src.EnvClass, mode)
	cr.Observed = fmt.Sprintf("%s (%s) configures Clerk %s-mode key(s): %s%s%s",
		src.ID, src.EnvClass, mode, strings.Join(observedKeys, ", "), jwksSummary, note)
	return cr
}
