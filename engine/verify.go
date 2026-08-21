package engine

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Verify is the one function that does the real work. The CLI, the MCP tool,
// and any future CI action or dashboard all call this (or VerifyOnly) and
// nothing else — there is no second copy of this logic anywhere.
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
	return verify(t, nil), nil
}

// VerifyOnly runs only the named contracts (still respecting each contract's
// applicability). Names are matched case-insensitively with '-' and '_'
// interchangeable, so "acm-dns-validation" selects "ACM_DNS_VALIDATION". A
// selected contract whose addressing isn't present in the target yields an
// UNKNOWN result explaining what's missing — never a silent no-op. An unknown
// contract name is a caller error (returns an error).
func VerifyOnly(t Target, names []string) (Report, error) {
	valid := map[string]bool{}
	for _, c := range registry {
		valid[c.Name()] = true
	}
	only := map[string]bool{}
	for _, n := range names {
		nn := normalizeContractName(n)
		if !valid[nn] {
			return Report{}, fmt.Errorf("unknown contract %q (known: %s)", n, strings.Join(ContractNames(), ", "))
		}
		only[nn] = true
	}
	if len(only) == 0 {
		return verify(t, nil), nil
	}
	return verify(t, only), nil
}

// ContractNames returns the names of all registered contracts.
func ContractNames() []string {
	out := make([]string, 0, len(registry))
	for _, c := range registry {
		out = append(out, c.Name())
	}
	return out
}

func normalizeContractName(s string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), "-", "_"))
}

// missingKeys returns the contract's required Target keys that aren't present.
func missingKeys(c Contract, t Target) []string {
	var missing []string
	for _, k := range c.RequiredKeys() {
		if !t.Has(k) {
			missing = append(missing, k)
		}
	}
	return missing
}

// flagHints renders missing keys as the flags that supply them (--key ...).
func flagHints(keys []string) string {
	flags := make([]string, len(keys))
	for i, k := range keys {
		flags[i] = "--" + k
	}
	return strings.Join(flags, " ")
}

func verify(t Target, only map[string]bool) Report {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	rep := Report{Domain: t.Domain(), CheckedAt: time.Now().UTC()}

	// Select contracts: those applicable to the target, restricted to `only`
	// when a selection was given.
	var applicable []Contract
	needed := map[string]bool{}
	for _, c := range registry {
		if only != nil && !only[c.Name()] {
			continue
		}
		missing := missingKeys(c, t)
		switch {
		case len(missing) == 0:
			applicable = append(applicable, c)
			for _, prov := range c.Providers() {
				needed[prov] = true
			}
		case only != nil:
			// Explicitly selected but the target lacks a required key — name it.
			rep.Results = append(rep.Results, ContractResult{
				Contract: c.Name(),
				Status:   StatusUnknown,
				Reason: fmt.Sprintf("missing required target(s): %s — pass %s (or set in crosswire.yaml where supported)",
					strings.Join(missing, ", "), flagHints(missing)),
			})
		}
	}

	if len(applicable) > 0 {
		p := newProviders(ctx, needed)
		for _, c := range applicable {
			rep.Results = append(rep.Results, c.Evaluate(ctx, t, p))
		}
		rep.Providers = p.health(needed)
	}
	rep.OverallStatus = overall(rep.Results)
	return rep
}
