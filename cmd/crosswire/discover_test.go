package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crosswire/engine"
	"crosswire/internal/config"
	"crosswire/internal/discover"
)

func TestWriteDiscoveredConfig_ConfirmBeforeOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "crosswire.yaml")
	if err := os.WriteFile(path, []byte("original-content"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.File{
		Version: config.SchemaVersion,
		Environments: map[string]config.Environment{
			"discovered": {TLSHosts: []config.TLSHostTarget{{Host: "example.com"}}},
		},
	}

	// Answer "n" -> must NOT overwrite.
	var promptOut bytes.Buffer
	ok, err := writeDiscoveredConfig(path, cfg, false, strings.NewReader("n\n"), &promptOut)
	if err != nil || ok {
		t.Fatalf("expected skip on 'n', got (ok=%v, err=%v)", ok, err)
	}
	raw, _ := os.ReadFile(path)
	if string(raw) != "original-content" {
		t.Fatalf("file was overwritten despite 'n': %q", raw)
	}

	// Answer "y" -> overwrites cleanly with v2 YAML.
	promptOut.Reset()
	ok, err = writeDiscoveredConfig(path, cfg, false, strings.NewReader("y\n"), &promptOut)
	if err != nil || !ok {
		t.Fatalf("expected overwrite on 'y', got (ok=%v, err=%v)", ok, err)
	}
	loaded, err := config.Load(path, true)
	if err != nil || len(loaded.Environments["discovered"].TLSHosts) != 1 {
		t.Fatalf("unexpected saved config: (%+v, %v)", loaded, err)
	}
}

func TestPrintDiscoverOutput_ShowsProvenanceAndGaps(t *testing.T) {
	disc := discover.Result{
		ProvidersScanned: []string{"aws", "cloudflare", "tls"},
		Bindings: []discover.Binding{
			{Contract: engine.ContractACMDNSValidation, Provenance: discover.ProvenanceConfirmed, Subject: "anomica.ai", Basis: "zone match"},
			{Contract: engine.ContractSNIAttachment, Provenance: discover.ProvenanceInferred, Subject: "staging.anomica.ai → crosswire-alb", Basis: "observed on listener"},
		},
		Gaps: []discover.CoverageGap{
			{Area: "EC2_INSTANCE_PROFILE", Item: "2 EC2 instance(s)", Reason: "needs --instance-profile"},
		},
	}
	rep := engine.Report{
		OverallStatus: engine.StatusFail,
		Results: []engine.ContractResult{
			{Contract: engine.ContractACMDNSValidation, Status: engine.StatusFail, FailureMode: engine.FailureCAABlocked, Expected: "CAA permits Amazon", Observed: "CAA restricts to letsencrypt"},
			{Contract: engine.ContractSNIAttachment, Status: engine.StatusPass, Observed: "cert present"},
		},
	}

	var buf bytes.Buffer
	printDiscoverOutput(&buf, disc, true, rep, nil, "", "")
	out := buf.String()
	for _, want := range []string{
		"1 PASSED  ·  1 FAILED  ·  0 UNKNOWN",
		"ACM_DNS_VALIDATION (caa-blocked) [confirmed]",
		"ACM_SNI_ATTACHMENT",
		"[inferred]",
		"Coverage gaps (1 item(s)",
		"2 EC2 instance(s)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in output:\n%s", want, out)
		}
	}
}
