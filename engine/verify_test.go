package engine

import (
	"context"
	"strings"
	"testing"
)

// Every registered contract must declare complete metadata per CHARTER.md.
func TestContractMetas_Complete(t *testing.T) {
	metas := ContractMetas()
	if len(metas) != 23 {
		t.Fatalf("expected 23 registered contracts, got %d", len(metas))
	}
	for _, m := range metas {
		if m.Name == "" {
			t.Errorf("contract missing Name")
		}
		switch m.Kind {
		case KindRelational, KindBehavioral, KindAssertion:
		default:
			t.Errorf("%s: invalid Kind %q", m.Name, m.Kind)
		}
		switch m.ObservationMethod {
		case ObservationAPI, ObservationProbe:
		default:
			t.Errorf("%s: invalid ObservationMethod %q", m.Name, m.ObservationMethod)
		}
		if len(m.Providers) == 0 {
			t.Errorf("%s: missing Providers", m.Name)
		}
		if len(m.RequiredKeys) == 0 {
			t.Errorf("%s: missing RequiredKeys", m.Name)
		}
		if m.Summary == "" {
			t.Errorf("%s: missing Summary", m.Name)
		}
		if len(m.Permissions) == 0 {
			t.Errorf("%s: missing Permissions", m.Name)
		}
		if m.OutOfScope == "" {
			t.Errorf("%s: missing OutOfScope", m.Name)
		}

		// Round-trip lookup via normalized name.
		dashName := strings.ToLower(strings.ReplaceAll(m.Name, "_", "-"))
		if got, ok := ContractMetaByName(dashName); !ok || got.Name != m.Name {
			t.Errorf("ContractMetaByName(%q) = (%v, %v)", dashName, got, ok)
		}
	}
}

func TestVerifyBatch_MultiEnvMissingKeysAndUnknownContract(t *testing.T) {
	if _, err := VerifyBatch(context.Background(), nil, RunConfig{}, []string{"no-such-contract"}); err == nil {
		t.Fatal("unknown contract name must return error")
	}

	runs := []TargetRun{
		{Env: "prod", Target: Target{"alb": "prod-alb"}},
		{Env: "staging", Target: Target{"alb": "staging-alb"}},
	}
	rep, err := VerifyBatch(context.Background(), runs, RunConfig{}, []string{"alb-routes-to-tg"})
	if err != nil {
		t.Fatalf("VerifyBatch error: %v", err)
	}
	if rep.OverallStatus != StatusUnknown {
		t.Fatalf("OverallStatus = %q, want UNKNOWN", rep.OverallStatus)
	}
	if len(rep.Environments) != 2 || rep.Environments[0] != "prod" || rep.Environments[1] != "staging" {
		t.Errorf("Environments = %v, want [prod staging]", rep.Environments)
	}
	if len(rep.Results) != 2 {
		t.Fatalf("len(Results) = %d, want 2", len(rep.Results))
	}
	if rep.Results[0].Env != "prod" || rep.Results[1].Env != "staging" {
		t.Errorf("result env order not preserved: %q, %q", rep.Results[0].Env, rep.Results[1].Env)
	}
	for _, r := range rep.Results {
		if r.Status != StatusUnknown || !strings.Contains(r.Reason, "--target-group") {
			t.Errorf("expected UNKNOWN naming --target-group, got %+v", r)
		}
		if r.Kind != KindRelational || r.ObservationMethod != ObservationAPI {
			t.Errorf("expected metadata populated on UNKNOWN result, got %+v", r)
		}
	}
}
