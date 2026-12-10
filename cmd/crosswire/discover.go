package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"crosswire/engine"
	"crosswire/internal/config"
	"crosswire/internal/discover"
)

type discoverJSONOutput struct {
	ProvidersScanned []string                `json:"providers_scanned"`
	Verified         bool                    `json:"verified"`
	OverallStatus    engine.Status           `json:"overall_status,omitempty"`
	Summary          *discoverCounts         `json:"summary,omitempty"`
	Bindings         []discoverBindingOutput `json:"bindings"`
	Providers        []engine.ProviderRead   `json:"providers,omitempty"`
	CoverageGaps     []discover.CoverageGap  `json:"coverage_gaps"`
	WrittenConfig    string                  `json:"written_config,omitempty"`
}

type discoverCounts struct {
	Passed  int `json:"passed"`
	Failed  int `json:"failed"`
	Unknown int `json:"unknown"`
}

type discoverBindingOutput struct {
	Contract   string                 `json:"contract"`
	Provenance discover.Provenance    `json:"provenance"`
	Subject    string                 `json:"subject"`
	Basis      string                 `json:"basis"`
	Result     *engine.ContractResult `json:"result,omitempty"`
}

func runDiscoverCLI(args []string) {
	fs := flag.NewFlagSet("discover", flag.ExitOnError)
	regionsFlag := fs.String("regions", "", "comma-separated AWS regions to scan (default: AWS_REGION / ~/.aws / us-east-1)")
	profileFlag := fs.String("profile", "", "AWS profile to scan (default: AWS_PROFILE / default chain)")
	domainFlag := fs.String("domain", "", "comma-separated domain(s) to scope discovery (matches exact domain, subdomains, and linked backend deployments)")
	noVerify := fs.Bool("no-verify", false, "discover candidate relationships without evaluating their contracts")
	writePath := fs.String("write", "", "persist discovered bindings to a secret-free v2 YAML file (confirms before overwriting)")
	force := fs.Bool("force", false, "overwrite existing --write file without prompting")
	jsonOut := fs.Bool("json", false, "output discovery (and verification) results as JSON")
	_ = fs.Parse(args)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if !*jsonOut {
		fmt.Fprintln(os.Stderr, "Discovering infrastructure relationships (read-only)...")
	}

	snap := discover.Scan(ctx, discover.Options{
		AWSProfile: *profileFlag,
		AWSRegions: splitList(*regionsFlag),
		Domains:    splitList(*domainFlag),
		RepoDir:    ".",
	})
	disc := discover.Derive(snap)

	var rep engine.Report
	verified := !*noVerify
	if verified && len(disc.Bindings) > 0 {
		runs := make([]engine.TargetRun, len(disc.Bindings))
		for i, b := range disc.Bindings {
			runs[i] = b.Run
		}
		var err error
		rep, err = engine.VerifyBatch(ctx, runs, engine.RunConfig{
			AWSProfile: *profileFlag,
			Timeout:    45 * time.Second,
		}, nil)
		if err != nil {
			fatal("verify: %v", err)
		}
	}

	written := ""
	if *writePath != "" {
		ok, err := writeDiscoveredConfig(*writePath, disc.Config, *force, os.Stdin, os.Stderr)
		if err != nil {
			fatal("write %s: %v", *writePath, err)
		}
		if ok {
			written = *writePath
		}
	}

	if *jsonOut {
		out := buildDiscoverJSON(disc, verified, rep, written)
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
	} else {
		printDiscoverOutput(os.Stdout, disc, verified, rep, written)
	}

	if verified && len(disc.Bindings) > 0 {
		os.Exit(exitCode(rep.OverallStatus))
	}
}

func writeDiscoveredConfig(path string, cfg *config.File, force bool, in io.Reader, promptOut io.Writer) (bool, error) {
	if _, err := os.Stat(path); err == nil && !force {
		r := bufio.NewReader(in)
		if !askYesNoTo(r, promptOut, fmt.Sprintf("%s already exists — overwrite?", path), false) {
			fmt.Fprintf(promptOut, "Skipped writing %s.\n", path)
			return false, nil
		}
	}
	if err := config.Save(path, cfg); err != nil {
		return false, err
	}
	return true, nil
}

func buildDiscoverJSON(disc discover.Result, verified bool, rep engine.Report, written string) discoverJSONOutput {
	out := discoverJSONOutput{
		ProvidersScanned: disc.ProvidersScanned,
		Verified:         verified,
		CoverageGaps:     disc.Gaps,
		WrittenConfig:    written,
	}
	if verified {
		out.OverallStatus = rep.OverallStatus
		out.Providers = rep.Providers
		var c discoverCounts
		for _, r := range rep.Results {
			switch r.Status {
			case engine.StatusPass:
				c.Passed++
			case engine.StatusFail:
				c.Failed++
			default:
				c.Unknown++
			}
		}
		out.Summary = &c
	}
	for i, b := range disc.Bindings {
		bo := discoverBindingOutput{
			Contract:   b.Contract,
			Provenance: b.Provenance,
			Subject:    b.Subject,
			Basis:      b.Basis,
		}
		if verified && i < len(rep.Results) {
			r := rep.Results[i]
			bo.Result = &r
		}
		out.Bindings = append(out.Bindings, bo)
	}
	return out
}

func printDiscoverOutput(w io.Writer, disc discover.Result, verified bool, rep engine.Report, written string) {
	providers := disc.ProvidersScanned
	if verified && len(rep.Providers) > 0 {
		providers = make([]string, 0, len(rep.Providers))
		for _, p := range rep.Providers {
			providers = append(providers, p.Provider)
		}
	}
	fmt.Fprintf(w, "Crosswire — %d discovered contract(s) across %d provider(s) (%s)\n\n",
		len(disc.Bindings), len(providers), strings.Join(providers, ", "))

	if len(disc.Bindings) == 0 {
		fmt.Fprintln(w, "No verifiable relationships discovered with the current credentials/regions.")
	} else if !verified {
		for _, b := range disc.Bindings {
			provTag := fmt.Sprintf("[%s]", b.Provenance)
			fmt.Fprintf(w, "  • %-28s %-11s %s\n", b.Contract, provTag, b.Subject)
			fmt.Fprintf(w, "    %s\n", b.Basis)
		}
	} else {
		var passed, failed, unknown []int
		for i := range disc.Bindings {
			if i >= len(rep.Results) {
				unknown = append(unknown, i)
				continue
			}
			switch rep.Results[i].Status {
			case engine.StatusPass:
				passed = append(passed, i)
			case engine.StatusFail:
				failed = append(failed, i)
			default:
				unknown = append(unknown, i)
			}
		}

		fmt.Fprintf(w, "  %d PASSED  ·  %d FAILED  ·  %d UNKNOWN\n\n", len(passed), len(failed), len(unknown))

		if len(failed) > 0 {
			fmt.Fprintln(w, "Failures:")
			for _, i := range failed {
				b := disc.Bindings[i]
				r := rep.Results[i]
				fmt.Fprintf(w, "  ✗ %s (%s) [%s] — %s\n", r.Contract, r.FailureMode, b.Provenance, b.Subject)
				fmt.Fprintf(w, "    Expected: %s\n", r.Expected)
				fmt.Fprintf(w, "    Observed: %s\n\n", r.Observed)
			}
		}

		if len(unknown) > 0 {
			fmt.Fprintln(w, "Unknown:")
			for _, i := range unknown {
				b := disc.Bindings[i]
				r := rep.Results[i]
				fmt.Fprintf(w, "  ? %s [%s] — %s\n", r.Contract, b.Provenance, b.Subject)
				fmt.Fprintf(w, "    Reason:   %s\n\n", r.Reason)
			}
		}

		if len(passed) > 0 {
			fmt.Fprintf(w, "Passed (%d):\n", len(passed))
			for _, i := range passed {
				b := disc.Bindings[i]
				r := rep.Results[i]
				provTag := fmt.Sprintf("[%s]", b.Provenance)
				fmt.Fprintf(w, "  ✓ %-28s %-11s %s\n", r.Contract, provTag, b.Subject)
			}
			fmt.Fprintln(w)
		}
	}

	if len(disc.Gaps) > 0 {
		fmt.Fprintf(w, "Coverage gaps (%d item(s) seen, not auto-verified):\n", len(disc.Gaps))
		for _, g := range disc.Gaps {
			fmt.Fprintf(w, "  • %s (%s): %s\n", g.Area, g.Item, g.Reason)
		}
		fmt.Fprintln(w)
	}

	if written != "" {
		fmt.Fprintf(w, "Wrote secret-free bindings to %s.\n", written)
	}
}
