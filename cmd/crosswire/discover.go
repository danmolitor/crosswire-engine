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
	"crosswire/internal/baseline"
	"crosswire/internal/config"
	"crosswire/internal/discover"
)

type discoverJSONOutput struct {
	ProvidersScanned []string                `json:"providers_scanned"`
	ScopeNote        string                  `json:"scope_note,omitempty"`
	Verified         bool                    `json:"verified"`
	OverallStatus    engine.Status           `json:"overall_status,omitempty"`
	Summary          *discoverCounts         `json:"summary,omitempty"`
	Bindings         []discoverBindingOutput `json:"bindings"`
	Providers        []engine.ProviderRead   `json:"providers,omitempty"`
	CoverageGaps     []discover.CoverageGap  `json:"coverage_gaps"`
	BaselineDiff     *baseline.DiffResult    `json:"baseline_diff,omitempty"`
	WrittenConfig    string                  `json:"written_config,omitempty"`
	WrittenBaseline  string                  `json:"written_baseline,omitempty"`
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
	allFlag := fs.Bool("all", false, "scan every project across all connected accounts (bypass repo-linked project auto-scoping)")
	noVerify := fs.Bool("no-verify", false, "discover candidate relationships without evaluating their contracts")
	writePath := fs.String("write", "", "persist discovered bindings to a secret-free v2 YAML file (confirms before overwriting)")
	baselinePath := fs.String("baseline", "", "compare live verification results against a saved secret-free baseline JSON (fails on regressions or disappeared contracts)")
	saveBaselinePath := fs.String("save-baseline", "", "write current verification results as a secret-free baseline JSON (confirms before overwriting)")
	force := fs.Bool("force", false, "overwrite existing --write / --save-baseline file without prompting")
	jsonOut := fs.Bool("json", false, "output discovery (and verification) results as JSON")
	_ = fs.Parse(args)

	if *noVerify && (*baselinePath != "" || *saveBaselinePath != "") {
		fatal("--baseline and --save-baseline require verification (cannot combine with --no-verify)")
	}

	var loadedBaseline *baseline.File
	if *baselinePath != "" {
		bf, err := baseline.Load(*baselinePath)
		if err != nil {
			fatal("baseline: %v", err)
		}
		loadedBaseline = &bf
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if !*jsonOut {
		fmt.Fprintln(os.Stderr, "Discovering infrastructure relationships (read-only)...")
	}

	snap := discover.Scan(ctx, discover.Options{
		AWSProfile: *profileFlag,
		AWSRegions: splitList(*regionsFlag),
		Domains:    splitList(*domainFlag),
		All:        *allFlag,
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

	var diffRes *baseline.DiffResult
	currentEntries := discoverBaselineEntries(disc, rep)
	if verified && loadedBaseline != nil {
		d := baseline.Diff(*loadedBaseline, currentEntries)
		diffRes = &d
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

	writtenBaseline := ""
	if *saveBaselinePath != "" {
		bf := baseline.NewFile(currentEntries, disc.EffectiveDomains, time.Now().UTC())
		ok, err := writeBaselineFile(*saveBaselinePath, bf, *force, os.Stdin, os.Stderr)
		if err != nil {
			fatal("save-baseline %s: %v", *saveBaselinePath, err)
		}
		if ok {
			writtenBaseline = *saveBaselinePath
		}
	}

	if *jsonOut {
		out := buildDiscoverJSON(disc, verified, rep, diffRes, written, writtenBaseline)
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
	} else {
		printDiscoverOutput(os.Stdout, disc, verified, rep, diffRes, written, writtenBaseline)
	}

	if verified {
		if diffRes != nil && diffRes.HasBreakingChange() {
			os.Exit(1)
		}
		if len(disc.Bindings) > 0 {
			os.Exit(exitCode(rep.OverallStatus))
		}
	}
}

func discoverBaselineEntries(disc discover.Result, rep engine.Report) []baseline.Entry {
	out := make([]baseline.Entry, 0, len(disc.Bindings))
	for i, b := range disc.Bindings {
		e := baseline.Entry{
			Key:        baseline.MakeKey("", b.Contract, b.Subject),
			Contract:   b.Contract,
			Subject:    b.Subject,
			Provenance: string(b.Provenance),
			Status:     engine.StatusUnknown,
		}
		if i < len(rep.Results) {
			r := rep.Results[i]
			e.Status = r.Status
			e.FailureMode = r.FailureMode
			e.Observed = r.Observed
			e.Reason = r.Reason
		}
		out = append(out, e)
	}
	return out
}

func writeBaselineFile(path string, bf baseline.File, force bool, in io.Reader, promptOut io.Writer) (bool, error) {
	if _, err := os.Stat(path); err == nil && !force {
		r := bufio.NewReader(in)
		if !askYesNoTo(r, promptOut, fmt.Sprintf("%s already exists — overwrite?", path), false) {
			fmt.Fprintf(promptOut, "Skipped writing %s.\n", path)
			return false, nil
		}
	}
	if err := baseline.Save(path, bf); err != nil {
		return false, err
	}
	return true, nil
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

func buildDiscoverJSON(disc discover.Result, verified bool, rep engine.Report, diff *baseline.DiffResult, written, writtenBaseline string) discoverJSONOutput {
	out := discoverJSONOutput{
		ProvidersScanned: disc.ProvidersScanned,
		ScopeNote:        disc.ScopeNote,
		Verified:         verified,
		CoverageGaps:     disc.Gaps,
		BaselineDiff:     diff,
		WrittenConfig:    written,
		WrittenBaseline:  writtenBaseline,
	}
	if verified {
		out.OverallStatus = rep.OverallStatus
		if diff != nil && diff.HasBreakingChange() {
			out.OverallStatus = engine.StatusFail
		}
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

func printDiscoverOutput(w io.Writer, disc discover.Result, verified bool, rep engine.Report, diff *baseline.DiffResult, written, writtenBaseline string) {
	if disc.ScopeNote != "" {
		fmt.Fprintf(w, "Scope: %s\n", disc.ScopeNote)
	}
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

	if diff != nil {
		printBaselineDiff(w, *diff)
	}

	if written != "" {
		fmt.Fprintf(w, "Wrote secret-free bindings to %s.\n", written)
	}
	if writtenBaseline != "" {
		fmt.Fprintf(w, "Saved secret-free baseline to %s.\n", writtenBaseline)
	}
}

func printBaselineDiff(w io.Writer, d baseline.DiffResult) {
	fmt.Fprintf(w, "Baseline comparison (previous: %d/%d passed · current: %d/%d passed):\n",
		d.BaselineCounts.Passed, d.BaselineCounts.Total, d.CurrentCounts.Passed, d.CurrentCounts.Total)
	fmt.Fprintf(w, "  %s\n\n", d.SummaryLine())

	if len(d.Regressions) > 0 {
		fmt.Fprintln(w, "  Regressions:")
		for _, reg := range d.Regressions {
			mode := ""
			if reg.Entry.FailureMode != "" {
				mode = fmt.Sprintf(" (%s)", reg.Entry.FailureMode)
			}
			fmt.Fprintf(w, "    ✗ %s%s — %s (%s → %s)\n", reg.Entry.Contract, mode, reg.Entry.Subject, reg.PrevStatus, reg.Entry.Status)
		}
		fmt.Fprintln(w)
	}
	if len(d.Disappeared) > 0 {
		fmt.Fprintln(w, "  Disappeared contracts (present in baseline, missing now):")
		for _, e := range d.Disappeared {
			fmt.Fprintf(w, "    ! %s — %s (was %s)\n", e.Contract, e.Subject, e.Status)
		}
		fmt.Fprintln(w)
	}
	if len(d.Fixed) > 0 {
		fmt.Fprintln(w, "  Fixed since baseline:")
		for _, e := range d.Fixed {
			fmt.Fprintf(w, "    ✓ %s — %s\n", e.Contract, e.Subject)
		}
		fmt.Fprintln(w)
	}
	if len(d.Added) > 0 {
		fmt.Fprintln(w, "  New contracts (not in baseline yet):")
		for _, e := range d.Added {
			fmt.Fprintf(w, "    + %s [%s] — %s\n", e.Contract, e.Status, e.Subject)
		}
		fmt.Fprintln(w)
	}
}
