package baseline

import (
	"path/filepath"
	"testing"
	"time"

	"crosswire/engine"
)

func TestDiff_RegressionsDisappearedFixedAdded(t *testing.T) {
	base := NewFile([]Entry{
		{Contract: "DNS_DELEGATION_HEALTH", Subject: "formepdf.com", Status: engine.StatusPass},
		{Contract: "FRONTEND_API_CORS", Subject: "https://app.formepdf.com → https://api.formepdf.com", Status: engine.StatusPass},
		{Contract: "API_ENDPOINT_ALIGNMENT", Subject: "dashboard → api", Status: engine.StatusPass},
		{Contract: "EMAIL_AUTH_DNS", Subject: "anomica.ai", Status: engine.StatusFail, FailureMode: engine.FailureMissingSPF},
	}, []string{"formepdf.com"}, time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))

	current := []Entry{
		// Unchanged PASS
		{Contract: "DNS_DELEGATION_HEALTH", Subject: "formepdf.com", Status: engine.StatusPass},
		// Regression: PASS -> FAIL
		{Contract: "FRONTEND_API_CORS", Subject: "https://app.formepdf.com → https://api.formepdf.com", Status: engine.StatusFail, FailureMode: engine.FailureCORSOriginRejected},
		// API_ENDPOINT_ALIGNMENT disappeared! (e.g. NEXT_PUBLIC_API_URL wiped)
		// Fixed: FAIL -> PASS
		{Contract: "EMAIL_AUTH_DNS", Subject: "anomica.ai", Status: engine.StatusPass},
		// Newly discovered contract
		{Contract: "CLERK_ENVIRONMENT_ALIGNMENT", Subject: "dashboard ↔ api", Status: engine.StatusPass},
	}

	diff := Diff(base, current)
	if !diff.HasBreakingChange() {
		t.Fatal("expected HasBreakingChange()=true")
	}
	if len(diff.Unchanged) != 1 || diff.Unchanged[0].Contract != "DNS_DELEGATION_HEALTH" {
		t.Errorf("unexpected Unchanged: %+v", diff.Unchanged)
	}
	if len(diff.Regressions) != 1 || diff.Regressions[0].Entry.FailureMode != engine.FailureCORSOriginRejected {
		t.Errorf("unexpected Regressions: %+v", diff.Regressions)
	}
	if len(diff.Disappeared) != 1 || diff.Disappeared[0].Contract != "API_ENDPOINT_ALIGNMENT" {
		t.Errorf("unexpected Disappeared: %+v", diff.Disappeared)
	}
	if len(diff.Fixed) != 1 || diff.Fixed[0].Contract != "EMAIL_AUTH_DNS" {
		t.Errorf("unexpected Fixed: %+v", diff.Fixed)
	}
	if len(diff.Added) != 1 || diff.Added[0].Contract != "CLERK_ENVIRONMENT_ALIGNMENT" {
		t.Errorf("unexpected Added: %+v", diff.Added)
	}
}

func TestSaveAndLoadRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "crosswire.baseline.json")
	orig := NewFile([]Entry{
		{Contract: "RESEND_DNS_VERIFICATION", Subject: "formepdf.com", Status: engine.StatusPass, Observed: "should not persist"},
	}, []string{"formepdf.com"}, time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))

	if err := Save(p, orig); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Version != SchemaVersion || len(loaded.Entries) != 1 || loaded.Summary.Passed != 1 {
		t.Fatalf("unexpected loaded baseline: %+v", loaded)
	}
	if loaded.Entries[0].Observed != "" {
		t.Errorf("Observed prose should not persist in baseline file")
	}
}
