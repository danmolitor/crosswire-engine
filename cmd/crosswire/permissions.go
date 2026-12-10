package main

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"crosswire/engine"
	"crosswire/internal/config"
)

// printPermissions outputs the minimum read-only AWS IAM policy JSON and
// third-party token scopes required by the selected (or configured, or all)
// contracts.
func printPermissions(w io.Writer, cfg *config.File, envFilter, contractFilter []string) error {
	metas, err := selectContractMetas(cfg, envFilter, contractFilter)
	if err != nil {
		return err
	}

	awsSet := map[string]bool{}
	cfSet := map[string]bool{}
	hasGoogle := false
	hasTLS := false
	hasDNS := false
	names := make([]string, 0, len(metas))

	for _, m := range metas {
		names = append(names, m.Name)
		for _, perm := range m.Permissions {
			switch {
			case strings.HasPrefix(perm, "aws:"):
				awsSet[strings.TrimPrefix(perm, "aws:")] = true
			case strings.HasPrefix(perm, "cloudflare:"):
				cfSet[strings.TrimPrefix(perm, "cloudflare:")] = true
			}
		}
		for _, p := range m.Providers {
			if p == "google" {
				hasGoogle = true
			}
			if p == "tls" {
				hasTLS = true
			}
			if p == "dns" {
				hasDNS = true
			}
		}
	}

	fmt.Fprintf(w, "Minimum read-only permissions for %d contract(s):\n  %s\n\n", len(names), strings.Join(names, ", "))

	if len(awsSet) > 0 {
		actions := make([]string, 0, len(awsSet))
		for a := range awsSet {
			actions = append(actions, a)
		}
		sort.Strings(actions)

		policy := map[string]any{
			"Version": "2012-10-17",
			"Statement": []map[string]any{
				{
					"Sid":      "CrosswireReadOnly",
					"Effect":   "Allow",
					"Action":   actions,
					"Resource": "*",
				},
			},
		}
		b, _ := json.MarshalIndent(policy, "", "  ")
		fmt.Fprintf(w, "AWS IAM Policy (read-only):\n%s\n\n", b)
	}

	if len(cfSet) > 0 {
		scopes := make([]string, 0, len(cfSet))
		for s := range cfSet {
			scopes = append(scopes, s)
		}
		sort.Strings(scopes)
		fmt.Fprintf(w, "Cloudflare API Token (CLOUDFLARE_API_TOKEN):\n  Read-only scopes: %s\n\n", strings.Join(scopes, ", "))
	}

	if hasGoogle {
		fmt.Fprintln(w, "Google:")
		fmt.Fprintln(w, "  No credentials required (unauthenticated read-only authorize-endpoint probe).")
		fmt.Fprintln(w)
	}

	if hasTLS {
		fmt.Fprintln(w, "TLS:")
		fmt.Fprintln(w, "  No credentials required (unauthenticated read-only TLS:443 probe).")
		fmt.Fprintln(w)
	}

	if hasDNS {
		fmt.Fprintln(w, "Public DNS:")
		fmt.Fprintln(w, "  No credentials required (unauthenticated read-only NS lookup).")
		fmt.Fprintln(w)
	}

	return nil
}

func selectContractMetas(cfg *config.File, envFilter, contractFilter []string) ([]engine.ContractMeta, error) {
	if len(contractFilter) > 0 {
		var out []engine.ContractMeta
		seen := map[string]bool{}
		for _, name := range contractFilter {
			m, ok := engine.ContractMetaByName(name)
			if !ok {
				return nil, fmt.Errorf("unknown contract %q (known: %s)", name, strings.Join(engine.ContractNames(), ", "))
			}
			if !seen[m.Name] {
				seen[m.Name] = true
				out = append(out, m)
			}
		}
		return out, nil
	}

	if cfg != nil && len(cfg.Environments) > 0 {
		runs, err := cfg.BuildRuns(envFilter, config.Overrides{}, true)
		if err != nil {
			return nil, err
		}
		applicable := map[string]bool{}
		for _, m := range engine.ContractMetas() {
			for _, r := range runs {
				// Include any contract whose addressing resource exists in this config
				// (even if a call-time assertion flag wasn't passed).
				if configAddressesContract(r.Target, m) {
					applicable[m.Name] = true
					break
				}
			}
		}
		if len(applicable) > 0 {
			var out []engine.ContractMeta
			for _, m := range engine.ContractMetas() {
				if applicable[m.Name] {
					out = append(out, m)
				}
			}
			return out, nil
		}
	}

	return engine.ContractMetas(), nil
}

// configAddressesContract reports whether target carries the primary addressing
// key(s) for m (ignoring call-time assertion flags).
func configAddressesContract(t engine.Target, m engine.ContractMeta) bool {
	callTimeKeys := map[string]bool{
		"target-group":      true,
		"instance-profile":  true,
		"expect-ports":      true,
		"expect-value":      true,
		"cf-expect-target":  true,
		"cf-expect-proxied": true,
	}
	hasAny := false
	for _, k := range m.RequiredKeys {
		if callTimeKeys[k] {
			continue
		}
		if !t.Has(k) {
			return false
		}
		hasAny = true
	}
	return hasAny
}
