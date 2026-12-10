package engine

import (
	"context"
	"fmt"
	"strings"
)

// ContractStripeEnvAlignment is the machine-readable name of the Stripe
// live/test mode <-> deployment environment alignment contract.
const ContractStripeEnvAlignment = "STRIPE_ENVIRONMENT_ALIGNMENT"

// stripeEnvAlignmentContract verifies that Stripe API keys configured on a
// deployment (and optionally a linked peer deployment, such as frontend <->
// backend) match the deployment's authoritative environment class (production
// uses live mode; staging/development uses test mode) and agree with each
// other. Raw key values are never stored or logged.
type stripeEnvAlignmentContract struct{}

func (stripeEnvAlignmentContract) Name() string          { return ContractStripeEnvAlignment }
func (stripeEnvAlignmentContract) Providers() []string   { return []string{"deployments"} }
func (stripeEnvAlignmentContract) RequiredKeys() []string { return []string{"deployment"} }
func (stripeEnvAlignmentContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractStripeEnvAlignment,
		Kind:              KindRelational,
		ObservationMethod: ObservationAPI,
		Providers:         []string{"deployments"},
		RequiredKeys:      []string{"deployment"},
		OptionalKeys:      []string{"peer-deployment"},
		Summary:           "Deployed Stripe keys match the deployment's authoritative environment class (live in production, test in non-production) and agree across linked frontend/backend deployments",
		Permissions:       []string{"vercel:projects:read", "vercel:env:read", "railway:graphql:read"},
		OutOfScope:        "Classifies Stripe key prefixes (live vs test) in memory without reading raw values out of the adapter; does not verify that frontend and backend keys belong to the same Stripe account or inspect sensitive/unreadable provider variables.",
	}
}

func (stripeEnvAlignmentContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	depID := t.Get("deployment")
	peerID := strings.TrimSpace(t.Get("peer-deployment"))

	dp, err := getDeploymentsProvider(ctx, p)
	if err != nil {
		return ContractResult{Contract: ContractStripeEnvAlignment, Status: StatusUnknown, Reason: err.Error()}
	}
	src, srcErr := dp.Deployment(ctx, depID)
	if srcErr != nil {
		return ContractResult{Contract: ContractStripeEnvAlignment, Status: StatusUnknown, Reason: "could not read deployment config: " + srcErr.Error()}
	}
	if !src.Found {
		return ContractResult{Contract: ContractStripeEnvAlignment, Status: StatusUnknown, Reason: fmt.Sprintf("deployment %q not found", depID)}
	}

	var peer *DeploymentConfig
	if peerID != "" {
		pd, pErr := dp.Deployment(ctx, peerID)
		if pErr != nil {
			return ContractResult{Contract: ContractStripeEnvAlignment, Status: StatusUnknown, Reason: "could not read peer deployment config: " + pErr.Error()}
		}
		if !pd.Found {
			return ContractResult{Contract: ContractStripeEnvAlignment, Status: StatusUnknown, Reason: fmt.Sprintf("peer deployment %q not found", peerID)}
		}
		peer = &pd
	}

	return judgeStripeEnvAlignment(src, peer)
}

func judgeStripeEnvAlignment(src DeploymentConfig, peer *DeploymentConfig) ContractResult {
	cr := ContractResult{
		Contract: ContractStripeEnvAlignment,
		Context:  deploymentContext(src),
	}
	if peer != nil {
		cr.Context["peer_deployment"] = peer.ID
		cr.Context["peer_env_class"] = string(peer.EnvClass)
	}

	if len(src.StripeKeys) == 0 && (peer == nil || len(peer.StripeKeys) == 0) {
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("no Stripe key variables observed on %s", src.ID)
		return cr
	}

	summarizeKeys := func(keys []StripeKeyRef) (liveVars, testVars, hiddenVars, unknownVars []string) {
		for _, k := range keys {
			switch k.Mode {
			case StripeModeLive:
				liveVars = append(liveVars, fmt.Sprintf("%s (%s:live)", k.VarName, k.KeyKind))
			case StripeModeTest:
				testVars = append(testVars, fmt.Sprintf("%s (%s:test)", k.VarName, k.KeyKind))
			case StripeModeHidden:
				hiddenVars = append(hiddenVars, k.VarName)
			default:
				unknownVars = append(unknownVars, k.VarName)
			}
		}
		return
	}

	srcLive, srcTest, srcHidden, srcUnknown := summarizeKeys(src.StripeKeys)
	var peerLive, peerTest, peerHidden, peerUnknown []string
	if peer != nil {
		peerLive, peerTest, peerHidden, peerUnknown = summarizeKeys(peer.StripeKeys)
	}

	// 1. Internal mixed live/test keys within one deployment.
	if len(srcLive) > 0 && len(srcTest) > 0 {
		cr.Status = StatusFail
		cr.FailureMode = FailureStripeModeMismatch
		cr.Expected = fmt.Sprintf("%s uses a consistent Stripe mode across all Stripe keys", src.ID)
		cr.Observed = fmt.Sprintf("%s mixes live [%s] and test [%s] Stripe keys%s", src.ID, strings.Join(srcLive, ", "), strings.Join(srcTest, ", "), freshnessNote(src))
		return cr
	}
	if peer != nil && len(peerLive) > 0 && len(peerTest) > 0 {
		cr.Status = StatusFail
		cr.FailureMode = FailureStripeModeMismatch
		cr.Expected = fmt.Sprintf("%s uses a consistent Stripe mode across all Stripe keys", peer.ID)
		cr.Observed = fmt.Sprintf("%s mixes live [%s] and test [%s] Stripe keys%s", peer.ID, strings.Join(peerLive, ", "), strings.Join(peerTest, ", "), freshnessNote(*peer))
		return cr
	}

	// 2. Cross-deployment frontend <-> backend mode mismatch.
	if peer != nil {
		srcMode := singleMode(srcLive, srcTest)
		peerMode := singleMode(peerLive, peerTest)
		if srcMode != "" && peerMode != "" && srcMode != peerMode {
			cr.Status = StatusFail
			cr.FailureMode = FailureStripeModeMismatch
			cr.Expected = fmt.Sprintf("linked deployments %s and %s use the same Stripe mode", src.ID, peer.ID)
			cr.Observed = fmt.Sprintf("%s uses %s mode [%s], while linked %s uses %s mode [%s]%s",
				src.ID, srcMode, strings.Join(append(srcLive, srcTest...), ", "),
				peer.ID, peerMode, strings.Join(append(peerLive, peerTest...), ", "),
				freshnessNote(src))
			return cr
		}
	}

	// 3. Deployment environment vs Stripe mode (authoritative EnvClass only).
	checkOne := func(d DeploymentConfig, liveVars, testVars []string) *ContractResult {
		if d.EnvClass == EnvProduction && len(testVars) > 0 {
			return &ContractResult{
				Contract:    ContractStripeEnvAlignment,
				Status:      StatusFail,
				FailureMode: FailureTestKeyInProd,
				Expected:    fmt.Sprintf("production deployment %s uses Stripe live-mode keys", d.ID),
				Observed:    fmt.Sprintf("production deployment %s configures Stripe test-mode key(s): %s%s", d.ID, strings.Join(testVars, ", "), freshnessNote(d)),
				Context:     cr.Context,
			}
		}
		if (d.EnvClass == EnvStaging || d.EnvClass == EnvDevelopment) && len(liveVars) > 0 {
			return &ContractResult{
				Contract:    ContractStripeEnvAlignment,
				Status:      StatusFail,
				FailureMode: FailureLiveKeyInNonProd,
				Expected:    fmt.Sprintf("%s deployment %s uses Stripe test-mode keys", d.EnvClass, d.ID),
				Observed:    fmt.Sprintf("%s deployment %s configures Stripe live-mode key(s): %s%s", d.EnvClass, d.ID, strings.Join(liveVars, ", "), freshnessNote(d)),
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

	// 4. Honesty checks: hidden sensitive variables or unknown EnvClass.
	allLive := append(append([]string(nil), srcLive...), peerLive...)
	allTest := append(append([]string(nil), srcTest...), peerTest...)
	allHidden := append(append([]string(nil), srcHidden...), peerHidden...)
	allUnknown := append(append([]string(nil), srcUnknown...), peerUnknown...)

	if len(allLive) == 0 && len(allTest) == 0 {
		if len(allHidden) > 0 {
			cr.Status = StatusUnknown
			cr.Reason = fmt.Sprintf("Stripe key variable(s) [%s] are marked sensitive/hidden by the provider — cannot inspect live/test mode without readable key metadata", strings.Join(allHidden, ", "))
			return cr
		}
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("Stripe key variable(s) [%s] did not match a recognized pk_/sk_/rk_ live/test prefix", strings.Join(allUnknown, ", "))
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

	mode := "live"
	observedKeys := allLive
	if len(allTest) > 0 {
		mode = "test"
		observedKeys = allTest
	}
	cr.Context["stripe_mode"] = mode

	if peer != nil {
		cr.Status = StatusPass
		cr.Expected = fmt.Sprintf("%s (%s) and %s (%s) use aligned Stripe %s-mode keys", src.ID, src.EnvClass, peer.ID, peer.EnvClass, mode)
		note := freshnessNote(src)
		if len(allHidden) > 0 {
			note += fmt.Sprintf(" (sensitive var(s) not inspectable: %s)", strings.Join(allHidden, ", "))
		}
		cr.Observed = fmt.Sprintf("observed %s-mode Stripe key(s) [%s] aligned with %s environment%s", mode, strings.Join(observedKeys, ", "), src.EnvClass, note)
		return cr
	}

	cr.Status = StatusPass
	cr.Expected = fmt.Sprintf("%s (%s) uses Stripe %s-mode keys", src.ID, src.EnvClass, mode)
	note := freshnessNote(src)
	if len(allHidden) > 0 {
		note += fmt.Sprintf(" (sensitive var(s) not inspectable: %s)", strings.Join(allHidden, ", "))
	}
	cr.Observed = fmt.Sprintf("%s (%s) configures Stripe %s-mode key(s): %s%s", src.ID, src.EnvClass, mode, strings.Join(observedKeys, ", "), note)
	return cr
}

func singleMode(liveVars, testVars []string) string {
	if len(liveVars) > 0 && len(testVars) == 0 {
		return "live"
	}
	if len(testVars) > 0 && len(liveVars) == 0 {
		return "test"
	}
	return ""
}
