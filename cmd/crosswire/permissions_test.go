package main

import (
	"bytes"
	"strings"
	"testing"

	"crosswire/internal/config"
)

func TestPrintPermissions_SelectedAndConfigured(t *testing.T) {
	var buf bytes.Buffer
	if err := printPermissions(&buf, nil, nil, []string{"acm-dns-validation"}); err != nil {
		t.Fatalf("printPermissions error: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"acm:ListCertificates", "acm:DescribeCertificate", "zone:read", "dns:read"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in output:\n%s", want, out)
		}
	}

	// Config-driven filtering only prints permissions for configured resources.
	cfg := &config.File{
		Version: config.SchemaVersion,
		Environments: map[string]config.Environment{
			"prod": {
				CognitoPools: []config.CognitoTarget{{PoolID: "us-east-2_abc"}},
			},
		},
	}
	buf.Reset()
	if err := printPermissions(&buf, cfg, nil, nil); err != nil {
		t.Fatalf("printPermissions(cfg) error: %v", err)
	}
	out = buf.String()
	if !strings.Contains(out, "cognito-idp:DescribeUserPool") || strings.Contains(out, "acm:ListCertificates") {
		t.Errorf("expected only Cognito permissions for Cognito-only config:\n%s", out)
	}
}
