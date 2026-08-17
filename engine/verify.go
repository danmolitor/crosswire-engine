package engine

import (
	"context"
	"time"
)

// Verify is the one function that does the real work. The CLI, the MCP tool,
// and any future CI action or dashboard all call this and nothing else — there
// is no second copy of this logic anywhere.
//
// It selects every registered contract applicable to the target, reads each
// provider those contracts need exactly once (shared, read-only), evaluates the
// contracts against that shared state, and returns a Report with an overall
// status plus each contract's individual outcome and each provider's read-state.
//
// Credentials come from the ambient environment, read-only:
//   - AWS: the default credential chain (~/.aws profile, AWS_PROFILE,
//     AWS_REGION, env vars). Region falls back to us-east-1 if unset.
//   - Cloudflare: CLOUDFLARE_API_TOKEN. The zone is auto-resolved from the
//     token's visible zones, or pinned with CROSSWIRE_CF_ZONE.
//
// Verify does not return an error for an unreadable provider or a misconfigured
// resource — those are recorded as UNKNOWN/FAIL in the Report, never coerced to
// PASS. An empty target simply yields an UNKNOWN report (no applicable
// contracts).
func Verify(t Target) (Report, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	rep := Report{Domain: t.Domain(), CheckedAt: time.Now().UTC()}

	// Select applicable contracts and the union of providers they need.
	var applicable []Contract
	needed := map[string]bool{}
	for _, c := range registry {
		if c.AppliesTo(t) {
			applicable = append(applicable, c)
			for _, prov := range c.Providers() {
				needed[prov] = true
			}
		}
	}
	if len(applicable) == 0 {
		rep.OverallStatus = StatusUnknown
		return rep, nil
	}

	// One read per provider, shared across contracts via memoization.
	p := newProviders(ctx, needed)
	for _, c := range applicable {
		rep.Results = append(rep.Results, c.Evaluate(ctx, t, p))
	}
	rep.Providers = p.health(needed)
	rep.OverallStatus = overall(rep.Results)
	return rep, nil
}
