package engine

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Verify is the single-target entrypoint using ambient credentials and defaults.
// For explicit per-run settings, context control, or multi-environment runs,
// see VerifyWithConfig and VerifyBatch.
func Verify(t Target) (Report, error) {
	return VerifyWithConfig(context.Background(), t, RunConfig{}, nil)
}

// VerifyOnly runs only the named contracts on a single target using ambient
// defaults. Names are matched case-insensitively with '-' and '_'
// interchangeable, so "acm-dns-validation" selects "ACM_DNS_VALIDATION".
func VerifyOnly(t Target, names []string) (Report, error) {
	return VerifyWithConfig(context.Background(), t, RunConfig{}, names)
}

// VerifyWithConfig runs applicable (or explicitly selected) contracts against a
// single target with explicit per-run configuration and context.
func VerifyWithConfig(ctx context.Context, t Target, cfg RunConfig, names []string) (Report, error) {
	return VerifyBatch(ctx, []TargetRun{{Target: t, Config: cfg}}, cfg, names)
}

// VerifyBatch evaluates one or more TargetRuns (potentially spanning multiple
// environments, AWS regions, profiles, and resource instances) using one shared
// memoized provider set and bounded concurrency.
//
// An unknown contract name in names is a caller error (returns an error).
// Provider read failures and missing preconditions never return a Go error —
// they are recorded as UNKNOWN results with explicit reasons.
func VerifyBatch(ctx context.Context, runs []TargetRun, baseCfg RunConfig, names []string) (Report, error) {
	only, err := parseContractSelection(names)
	if err != nil {
		return Report{}, err
	}

	timeout := baseCfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rep := Report{CheckedAt: time.Now().UTC()}
	if len(runs) == 1 {
		rep.Domain = runs[0].Target.Domain()
	}

	// Collect unique environments in input order.
	envSeen := map[string]bool{}
	for _, r := range runs {
		if r.Env != "" && !envSeen[r.Env] {
			envSeen[r.Env] = true
			rep.Environments = append(rep.Environments, r.Env)
		}
	}

	type job struct {
		idx      int
		env      string
		target   Target
		contract Contract
	}

	var jobs []job
	var results []ContractResult
	needed := map[string]bool{}

	for _, run := range runs {
		effCfg := run.Config.MergeOver(baseCfg)
		t := withScopeKeys(run.Target, effCfg)

		var runOnly map[string]bool
		if len(run.Contracts) > 0 {
			var rErr error
			runOnly, rErr = parseContractSelection(run.Contracts)
			if rErr != nil {
				return Report{}, rErr
			}
		}

		for _, c := range registry {
			if only != nil && !only[c.Name()] {
				continue
			}
			if runOnly != nil && !runOnly[c.Name()] {
				continue
			}
			missing := missingKeys(c, t)
			switch {
			case len(missing) == 0:
				idx := len(results)
				results = append(results, ContractResult{})
				jobs = append(jobs, job{idx: idx, env: run.Env, target: t, contract: c})
				for _, prov := range c.Providers() {
					needed[prov] = true
				}
			case only != nil || runOnly != nil:
				meta := c.Meta()
				results = append(results, ContractResult{
					Env:               run.Env,
					Contract:          c.Name(),
					Kind:              meta.Kind,
					ObservationMethod: meta.ObservationMethod,
					Status:            StatusUnknown,
					Reason: fmt.Sprintf("missing required target(s): %s — pass %s (or set in crosswire.yaml where supported)",
						strings.Join(missing, ", "), flagHints(missing)),
				})
			}
		}
	}

	if len(jobs) > 0 {
		p := newProviders(runCtx, baseCfg, needed)

		limit := baseCfg.MaxConcurrency
		if limit <= 0 {
			limit = DefaultMaxConcurrency
		}
		if limit > len(jobs) {
			limit = len(jobs)
		}

		sem := make(chan struct{}, limit)
		var wg sync.WaitGroup
		for _, j := range jobs {
			wg.Add(1)
			go func(j job) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				cr := j.contract.Evaluate(runCtx, j.target, p)
				meta := j.contract.Meta()
				cr.Env = j.env
				if cr.Kind == "" {
					cr.Kind = meta.Kind
				}
				if cr.ObservationMethod == "" {
					cr.ObservationMethod = meta.ObservationMethod
				}
				results[j.idx] = cr
			}(j)
		}
		wg.Wait()
		rep.Providers = p.health(needed)
	}

	rep.Results = results
	rep.OverallStatus = overall(rep.Results)
	return rep, nil
}

func withScopeKeys(t Target, cfg RunConfig) Target {
	out := make(Target, len(t)+3)
	for k, v := range t {
		out[k] = v
	}
	if !out.Has("aws-profile") && cfg.AWSProfile != "" {
		out["aws-profile"] = cfg.AWSProfile
	}
	if !out.Has("aws-region") && cfg.AWSRegion != "" {
		out["aws-region"] = cfg.AWSRegion
	}
	if !out.Has("cf-zone") && cfg.CloudflareZone != "" {
		out["cf-zone"] = cfg.CloudflareZone
	}
	return out
}

func parseContractSelection(names []string) (map[string]bool, error) {
	if len(names) == 0 {
		return nil, nil
	}
	valid := map[string]bool{}
	for _, c := range registry {
		valid[c.Name()] = true
	}
	only := map[string]bool{}
	for _, n := range names {
		nn := normalizeContractName(n)
		if !valid[nn] {
			return nil, fmt.Errorf("unknown contract %q (known: %s)", n, strings.Join(ContractNames(), ", "))
		}
		only[nn] = true
	}
	return only, nil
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
