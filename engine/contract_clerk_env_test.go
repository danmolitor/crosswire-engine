package engine

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestClassifyClerkEnvVars_SecretsNeverLeak(t *testing.T) {
	pubLive := "pk_live_" + base64.StdEncoding.EncodeToString([]byte("clerk.formepdf.com$"))
	secLive := "sk_live_CLERK_SUPER_SECRET_NEVER_LEAK_9999"

	classified := ClassifyEnvVars([]RawEnvVar{
		{Key: "VITE_CLERK_PUBLISHABLE_KEY", Value: pubLive},
		{Key: "CLERK_SECRET_KEY", Value: secLive},
		{Key: "CLERK_WEBHOOK_SECRET", Value: "whsec_ignore_me"},
	}, 0)

	if len(classified.ClerkKeys) != 2 {
		t.Fatalf("expected 2 Clerk keys, got %+v", classified.ClerkKeys)
	}
	var gotHost string
	for _, k := range classified.ClerkKeys {
		if k.KeyKind == "publishable" {
			gotHost = k.FrontendAPIHost
		}
		if k.Mode != ClerkModeLive {
			t.Errorf("expected ClerkModeLive for %+v", k)
		}
	}
	if gotHost != "clerk.formepdf.com" {
		t.Errorf("decoded FrontendAPIHost = %q, want clerk.formepdf.com", gotHost)
	}

	b, _ := json.Marshal(classified.ClerkKeys)
	if strings.Contains(string(b), "CLERK_SUPER_SECRET") || strings.Contains(string(b), secLive) {
		t.Fatalf("Clerk secret leaked into JSON: %s", string(b))
	}
}

func TestJudgeClerkEnvAlignment(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ca, caKey := makeTestCA(t, "Clerk Test CA", now.Add(-365*24*time.Hour), now.Add(365*24*time.Hour))
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	leaf := makeTestLeaf(t, "clerk.formepdf.com", []string{"clerk.formepdf.com"}, now.Add(-24*time.Hour), now.Add(60*24*time.Hour), ca, caKey)

	goodTLS := map[string]TLSProbeState{"clerk.formepdf.com": {Host: "clerk.formepdf.com", PeerCerts: []*x509.Certificate{leaf}, ObservedAt: now}}
	goodJWKS := map[string]JWKSProbeState{"clerk.formepdf.com": {Host: "clerk.formepdf.com", StatusCode: 200, ValidJSON: true, KeyCount: 1}}

	front := DeploymentConfig{
		ID: "railway:forme/production/dashboard", EnvClass: EnvProduction, Environment: "production",
		ClerkKeys: []ClerkKeyRef{{VarName: "VITE_CLERK_PUBLISHABLE_KEY", KeyKind: "publishable", Mode: ClerkModeLive, FrontendAPIHost: "clerk.formepdf.com"}},
	}
	back := DeploymentConfig{
		ID: "railway:forme/production/api", EnvClass: EnvProduction, Environment: "production",
		ClerkKeys: []ClerkKeyRef{{VarName: "CLERK_SECRET_KEY", KeyKind: "secret", Mode: ClerkModeLive}},
	}

	t.Run("linked prod live frontend + backend with valid TLS + JWKS => PASS", func(t *testing.T) {
		cr := judgeClerkEnvAlignment(front, &back, goodTLS, nil, goodJWKS, nil, roots)
		if cr.Status != StatusPass {
			t.Fatalf("got %s/%s (%s %s), want PASS", cr.Status, cr.FailureMode, cr.Observed, cr.Reason)
		}
	})

	t.Run("prod with Clerk test key => FAIL clerk-test-key-in-production", func(t *testing.T) {
		bad := DeploymentConfig{
			ID: "railway:forme/production/api", EnvClass: EnvProduction, Environment: "production",
			ClerkKeys: []ClerkKeyRef{{VarName: "CLERK_SECRET_KEY", KeyKind: "secret", Mode: ClerkModeTest}},
		}
		cr := judgeClerkEnvAlignment(bad, nil, nil, nil, nil, nil, roots)
		if cr.Status != StatusFail || cr.FailureMode != FailureClerkTestKeyInProd {
			t.Fatalf("got %s/%s, want FAIL/clerk-test-key-in-production", cr.Status, cr.FailureMode)
		}
	})

	t.Run("frontend live + backend test => FAIL clerk-mode-mismatch", func(t *testing.T) {
		badBack := back
		badBack.ClerkKeys = []ClerkKeyRef{{VarName: "CLERK_SECRET_KEY", KeyKind: "secret", Mode: ClerkModeTest}}
		cr := judgeClerkEnvAlignment(front, &badBack, nil, nil, nil, nil, roots)
		if cr.Status != StatusFail || cr.FailureMode != FailureClerkModeMismatch {
			t.Fatalf("got %s/%s, want FAIL/clerk-mode-mismatch", cr.Status, cr.FailureMode)
		}
	})

	t.Run("different decoded Clerk Frontend API tenants => FAIL clerk-instance-mismatch", func(t *testing.T) {
		otherBack := back
		otherBack.ClerkKeys = []ClerkKeyRef{{VarName: "CLERK_PUBLISHABLE_KEY", KeyKind: "publishable", Mode: ClerkModeLive, FrontendAPIHost: "clerk.otherapp.com"}}
		cr := judgeClerkEnvAlignment(front, &otherBack, nil, nil, nil, nil, roots)
		if cr.Status != StatusFail || cr.FailureMode != FailureClerkInstanceMismatch {
			t.Fatalf("got %s/%s, want FAIL/clerk-instance-mismatch", cr.Status, cr.FailureMode)
		}
	})

	t.Run("broken Clerk JWKS endpoint => FAIL clerk-jwks-unavailable", func(t *testing.T) {
		badJWKS := map[string]JWKSProbeState{"clerk.formepdf.com": {Host: "clerk.formepdf.com", StatusCode: 404, ValidJSON: false, KeyCount: 0}}
		cr := judgeClerkEnvAlignment(front, &back, goodTLS, nil, badJWKS, nil, roots)
		if cr.Status != StatusFail || cr.FailureMode != FailureClerkJWKSUnavailable {
			t.Fatalf("got %s/%s, want FAIL/clerk-jwks-unavailable", cr.Status, cr.FailureMode)
		}
	})
}
