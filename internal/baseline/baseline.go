// Package baseline persists secret-free Crosswire verification baselines and
// computes deterministic diffs to detect contract regressions (PASS -> FAIL /
// UNKNOWN) and silent contract disappearances (an obligation previously
// verified in the baseline that vanished from the current run).
package baseline

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"crosswire/engine"
)

const SchemaVersion = 1

// Entry is one secret-free verified contract record in a baseline or run.
type Entry struct {
	Key         string             `json:"key"` // canonical identity: contract|subject (or env|contract|subject)
	Env         string             `json:"env,omitempty"`
	Contract    string             `json:"contract"`
	Subject     string             `json:"subject"`
	Provenance  string             `json:"provenance,omitempty"`
	Status      engine.Status      `json:"status"`
	FailureMode engine.FailureMode `json:"failure_mode,omitempty"`
	Observed    string             `json:"-"` // current-run prose, never persisted in baseline file
	Reason      string             `json:"-"` // current-run UNKNOWN reason, never persisted
}

// File is the committed, secret-free baseline JSON format.
type File struct {
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	Domains   []string  `json:"domains,omitempty"`
	Summary   Counts    `json:"summary"`
	Entries   []Entry   `json:"entries"`
}

// Counts summarizes PASS/FAIL/UNKNOWN totals.
type Counts struct {
	Total   int `json:"total"`
	Passed  int `json:"passed"`
	Failed  int `json:"failed"`
	Unknown int `json:"unknown"`
}

// Regression captures a contract whose status worsened relative to baseline.
type Regression struct {
	Entry      Entry              `json:"entry"`
	PrevStatus engine.Status      `json:"prev_status"`
	PrevMode   engine.FailureMode `json:"prev_failure_mode,omitempty"`
}

// DiffResult is the deterministic comparison between a saved baseline and a
// live verification run.
type DiffResult struct {
	BaselineCounts Counts       `json:"baseline_counts"`
	CurrentCounts  Counts       `json:"current_counts"`
	Unchanged      []Entry      `json:"unchanged,omitempty"`
	Fixed          []Entry      `json:"fixed,omitempty"`
	Regressions    []Regression `json:"regressions,omitempty"`
	Disappeared    []Entry      `json:"disappeared,omitempty"`
	Added          []Entry      `json:"added,omitempty"`
}

// HasBreakingChange reports true if any baseline contract regressed or
// disappeared from the current run.
func (d DiffResult) HasBreakingChange() bool {
	return len(d.Regressions) > 0 || len(d.Disappeared) > 0
}

// SummaryLine formats a concise one-line diff summary.
func (d DiffResult) SummaryLine() string {
	return fmt.Sprintf("%d unchanged · %d regression(s) · %d disappeared · %d fixed · %d new",
		len(d.Unchanged), len(d.Regressions), len(d.Disappeared), len(d.Fixed), len(d.Added))
}

// MakeKey constructs a stable, normalized identity key for a contract entry.
func MakeKey(env, contract, subject string) string {
	parts := []string{
		strings.ToLower(strings.TrimSpace(env)),
		strings.ToUpper(strings.TrimSpace(contract)),
		strings.ToLower(strings.TrimSpace(subject)),
	}
	return strings.Join(parts, "|")
}

// NewFile constructs a sorted, secret-free baseline File from entries.
func NewFile(entries []Entry, domains []string, now time.Time) File {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	clean := make([]Entry, len(entries))
	for i, e := range entries {
		if e.Key == "" {
			e.Key = MakeKey(e.Env, e.Contract, e.Subject)
		}
		// Never persist prose observations/reasons in baseline files.
		e.Observed = ""
		e.Reason = ""
		clean[i] = e
	}
	sort.Slice(clean, func(i, j int) bool { return clean[i].Key < clean[j].Key })

	doms := append([]string(nil), domains...)
	sort.Strings(doms)

	return File{
		Version:   SchemaVersion,
		CreatedAt: now.UTC(),
		Domains:   doms,
		Summary:   countEntries(clean),
		Entries:   clean,
	}
}

// Save writes a secret-free baseline JSON file to path.
func Save(path string, f File) error {
	f.Version = SchemaVersion
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// Load reads and validates a baseline JSON file from path.
func Load(path string) (File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return File{}, err
	}
	var f File
	if err := json.Unmarshal(b, &f); err != nil {
		return File{}, fmt.Errorf("parse baseline %s: %w", path, err)
	}
	if f.Version != SchemaVersion {
		return File{}, fmt.Errorf("baseline %s: unsupported schema version %d (expected %d)", path, f.Version, SchemaVersion)
	}
	for i := range f.Entries {
		if f.Entries[i].Key == "" {
			f.Entries[i].Key = MakeKey(f.Entries[i].Env, f.Entries[i].Contract, f.Entries[i].Subject)
		}
	}
	if f.Summary.Total == 0 && len(f.Entries) > 0 {
		f.Summary = countEntries(f.Entries)
	}
	return f, nil
}

// Diff compares current run entries against a saved baseline File.
//   - PASS -> FAIL or PASS -> UNKNOWN: Regression
//   - UNKNOWN -> FAIL: Regression
//   - FAIL/UNKNOWN -> PASS: Fixed
//   - In baseline, absent from current: Disappeared (caught so deleted env vars
//     or domains cannot silently make a run appear green)
//   - Not in baseline, present in current: Added
func Diff(base File, current []Entry) DiffResult {
	res := DiffResult{
		BaselineCounts: countEntries(base.Entries),
		CurrentCounts:  countEntries(current),
	}

	baseByKey := make(map[string]Entry, len(base.Entries))
	for _, b := range base.Entries {
		k := b.Key
		if k == "" {
			k = MakeKey(b.Env, b.Contract, b.Subject)
			b.Key = k
		}
		baseByKey[k] = b
	}

	seen := make(map[string]bool, len(current))
	for _, cur := range current {
		k := cur.Key
		if k == "" {
			k = MakeKey(cur.Env, cur.Contract, cur.Subject)
			cur.Key = k
		}
		seen[k] = true

		prev, existed := baseByKey[k]
		if !existed {
			res.Added = append(res.Added, cur)
			continue
		}

		switch {
		case prev.Status == cur.Status && prev.FailureMode == cur.FailureMode:
			res.Unchanged = append(res.Unchanged, cur)
		case isRegression(prev.Status, cur.Status):
			res.Regressions = append(res.Regressions, Regression{
				Entry:      cur,
				PrevStatus: prev.Status,
				PrevMode:   prev.FailureMode,
			})
		case cur.Status == engine.StatusPass && prev.Status != engine.StatusPass:
			res.Fixed = append(res.Fixed, cur)
		default:
			// e.g. FAIL with a different failure mode, or FAIL -> UNKNOWN
			if cur.Status == engine.StatusFail {
				res.Regressions = append(res.Regressions, Regression{
					Entry:      cur,
					PrevStatus: prev.Status,
					PrevMode:   prev.FailureMode,
				})
			} else {
				res.Unchanged = append(res.Unchanged, cur)
			}
		}
	}

	for _, b := range base.Entries {
		k := b.Key
		if k == "" {
			k = MakeKey(b.Env, b.Contract, b.Subject)
		}
		if !seen[k] {
			res.Disappeared = append(res.Disappeared, b)
		}
	}

	sort.Slice(res.Regressions, func(i, j int) bool { return res.Regressions[i].Entry.Key < res.Regressions[j].Entry.Key })
	sort.Slice(res.Disappeared, func(i, j int) bool { return res.Disappeared[i].Key < res.Disappeared[j].Key })
	sort.Slice(res.Fixed, func(i, j int) bool { return res.Fixed[i].Key < res.Fixed[j].Key })
	sort.Slice(res.Added, func(i, j int) bool { return res.Added[i].Key < res.Added[j].Key })
	sort.Slice(res.Unchanged, func(i, j int) bool { return res.Unchanged[i].Key < res.Unchanged[j].Key })

	return res
}

func isRegression(prev, cur engine.Status) bool {
	if prev == engine.StatusPass && (cur == engine.StatusFail || cur == engine.StatusUnknown) {
		return true
	}
	if prev == engine.StatusUnknown && cur == engine.StatusFail {
		return true
	}
	return false
}

func countEntries(entries []Entry) Counts {
	c := Counts{Total: len(entries)}
	for _, e := range entries {
		switch e.Status {
		case engine.StatusPass:
			c.Passed++
		case engine.StatusFail:
			c.Failed++
		default:
			c.Unknown++
		}
	}
	return c
}

// SubjectFromResult derives a stable subject label for a ContractResult from
// `crosswire verify` (where discover's explicit Binding.Subject is absent).
func SubjectFromResult(r engine.ContractResult) string {
	for _, k := range []string{
		"deployment", "frontend_origin", "domain", "webhook_id", "zone",
		"email_domain", "resend_domain", "host", "alb", "role", "pool_id",
		"record", "instance", "security_group", "parameter",
	} {
		if v := strings.TrimSpace(r.Context[k]); v != "" {
			if k == "frontend_origin" && r.Context["api_url"] != "" {
				return v + " → " + r.Context["api_url"]
			}
			if k == "deployment" && r.Context["peer_deployment"] != "" {
				return v + " ↔ " + r.Context["peer_deployment"]
			}
			if k == "deployment" && r.Context["target_deployment"] != "" {
				return v + " → " + r.Context["target_deployment"]
			}
			return v
		}
	}
	return r.Contract
}
