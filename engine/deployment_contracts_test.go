package engine

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestClassifyEnvVars_SecretsNeverLeak(t *testing.T) {
	secretVal := "sk_live_SUPER_SECRET_SHOULD_NEVER_APPEAR_1234567890"
	pubVal := "pk_test_SHOULD_ALSO_NOT_APPEAR_987654321"
	classified := ClassifyEnvVars([]RawEnvVar{
		{Key: "NEXT_PUBLIC_API_URL", Value: "https://user:pass@api.formepdf.com/v1/?token=secret#frag", UpdatedAt: 2000},
		{Key: "STRIPE_SECRET_KEY", Value: secretVal, UpdatedAt: 1500},
		{Key: "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY", Value: pubVal, UpdatedAt: 1000},
		{Key: "STRIPE_WEBHOOK_SECRET", Value: "whsec_ignore_me", UpdatedAt: 1000},
		{Key: "STRIPE_RESTRICTED_KEY", Hidden: true, UpdatedAt: 1000},
		{Key: "EMAIL_FROM", Value: "Forme <noreply@formepdf.com>", UpdatedAt: 1000},
		{Key: "DATABASE_URL", Value: "postgres://admin:supersecret@db.internal/prod", UpdatedAt: 3000},
	}, 1800)

	if !classified.EnvUpdatedAfter {
		t.Error("expected EnvUpdatedAfter=true because NEXT_PUBLIC_API_URL updatedAt (2000) > activeDeployAt (1800)")
	}
	if len(classified.APIEndpoints) != 1 || classified.APIEndpoints[0].URL != "https://api.formepdf.com/v1" {
		t.Fatalf("unexpected APIEndpoints: %+v", classified.APIEndpoints)
	}
	if len(classified.EmailSenders) != 1 || classified.EmailSenders[0].Domain != "formepdf.com" {
		t.Fatalf("unexpected EmailSenders: %+v", classified.EmailSenders)
	}
	if len(classified.StripeKeys) != 3 {
		t.Fatalf("expected 3 Stripe keys (webhook secret excluded), got %+v", classified.StripeKeys)
	}

	// Marshal entire DeploymentConfig and assert NO raw secret substrings appear.
	dc := DeploymentConfig{
		ID:           "vercel:forme:production",
		APIEndpoints: classified.APIEndpoints,
		StripeKeys:   classified.StripeKeys,
		EmailSenders: classified.EmailSenders,
	}
	b, _ := json.Marshal(dc)
	serialized := string(b)
	for _, forbidden := range []string{secretVal, pubVal, "SUPER_SECRET", "SHOULD_ALSO_NOT", "user:pass", "token=secret", "supersecret", "whsec_"} {
		if strings.Contains(serialized, forbidden) {
			t.Errorf("secret substring %q leaked into DeploymentConfig JSON: %s", forbidden, serialized)
		}
	}
}

func TestClassifyProviderEnvAndAlignment(t *testing.T) {
	if got := ClassifyProviderEnv("vercel", "production"); got != EnvProduction {
		t.Errorf("vercel production => %s", got)
	}
	if got := ClassifyProviderEnv("vercel", "preview"); got != EnvStaging {
		t.Errorf("vercel preview => %s", got)
	}
	if got := ClassifyProviderEnv("railway", "custom-blue"); got != EnvUnknown {
		t.Errorf("railway arbitrary env name must be EnvUnknown, got %s", got)
	}

	if aligned, dec := CheckEnvAlignment(EnvProduction, EnvProduction); !dec || !aligned {
		t.Errorf("prod/prod => (%v,%v), want (true,true)", aligned, dec)
	}
	if aligned, dec := CheckEnvAlignment(EnvProduction, EnvStaging); !dec || aligned {
		t.Errorf("prod/staging => (%v,%v), want (false,true)", aligned, dec)
	}
	if _, dec := CheckEnvAlignment(EnvProduction, EnvUnknown); dec {
		t.Errorf("prod/unknown must not be decisive")
	}
}

func TestJudgeAPIEndpointAlignment(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ca, caKey := makeTestCA(t, "API Test CA", now.Add(-365*24*time.Hour), now.Add(365*24*time.Hour))
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	validLeaf := makeTestLeaf(t, "api.formepdf.com", []string{"api.formepdf.com"}, now.Add(-24*time.Hour), now.Add(60*24*time.Hour), ca, caKey)
	goodTLS := TLSProbeState{Host: "api.formepdf.com", PeerCerts: []*x509.Certificate{validLeaf}, ObservedAt: now}

	prodFront := DeploymentConfig{ID: "vercel:forme:production", Provider: "vercel", Environment: "production", EnvClass: EnvProduction, ConfigScope: ConfigScopeProjectConfig, Found: true}
	prodAPI := DeploymentConfig{ID: "railway:forme/production/api", Provider: "railway", Environment: "production", EnvClass: EnvProduction, Domains: []string{"api.formepdf.com"}, Found: true}
	stagingAPI := DeploymentConfig{ID: "railway:forme/staging/api", Provider: "railway", Environment: "staging", EnvClass: EnvStaging, Domains: []string{"api.formepdf.com"}, Found: true}
	ep := APIEndpointRef{VarName: "NEXT_PUBLIC_API_URL", URL: "https://api.formepdf.com", Scheme: "https", Host: "api.formepdf.com"}

	t.Run("prod -> prod with valid TLS => PASS", func(t *testing.T) {
		cr := judgeAPIEndpointAlignment(prodFront, ep, &prodAPI, goodTLS, nil, roots)
		if cr.Status != StatusPass {
			t.Fatalf("got %s/%s (%s %s), want PASS", cr.Status, cr.FailureMode, cr.Observed, cr.Reason)
		}
	})

	t.Run("prod -> staging backend => FAIL cross-env-target", func(t *testing.T) {
		cr := judgeAPIEndpointAlignment(prodFront, ep, &stagingAPI, goodTLS, nil, roots)
		if cr.Status != StatusFail || cr.FailureMode != FailureCrossEnvTarget {
			t.Fatalf("got %s/%s, want FAIL/cross-env-target", cr.Status, cr.FailureMode)
		}
	})

	t.Run("prod -> localhost => FAIL local-target-in-prod", func(t *testing.T) {
		localEP := APIEndpointRef{VarName: "NEXT_PUBLIC_API_URL", URL: "http://localhost:3001", Scheme: "http", Host: "localhost"}
		cr := judgeAPIEndpointAlignment(prodFront, localEP, nil, TLSProbeState{}, nil, roots)
		if cr.Status != StatusFail || cr.FailureMode != FailureLocalTargetInProd {
			t.Fatalf("got %s/%s, want FAIL/local-target-in-prod", cr.Status, cr.FailureMode)
		}
	})

	t.Run("prod -> http:// remote => FAIL insecure-api-url", func(t *testing.T) {
		httpEP := APIEndpointRef{VarName: "NEXT_PUBLIC_API_URL", URL: "http://api.formepdf.com", Scheme: "http", Host: "api.formepdf.com"}
		cr := judgeAPIEndpointAlignment(prodFront, httpEP, &prodAPI, TLSProbeState{}, nil, roots)
		if cr.Status != StatusFail || cr.FailureMode != FailureInsecureAPIURL {
			t.Fatalf("got %s/%s, want FAIL/insecure-api-url", cr.Status, cr.FailureMode)
		}
	})

	t.Run("external unmanaged host (even with 'staging' in name) => UNKNOWN (never guess from hostname)", func(t *testing.T) {
		extLeaf := makeTestLeaf(t, "staging.external.io", []string{"staging.external.io"}, now.Add(-24*time.Hour), now.Add(60*24*time.Hour), ca, caKey)
		extTLS := TLSProbeState{Host: "staging.external.io", PeerCerts: []*x509.Certificate{extLeaf}, ObservedAt: now}
		extEP := APIEndpointRef{VarName: "NEXT_PUBLIC_API_URL", URL: "https://staging.external.io", Scheme: "https", Host: "staging.external.io"}
		cr := judgeAPIEndpointAlignment(prodFront, extEP, nil, extTLS, nil, roots)
		if cr.Status != StatusUnknown {
			t.Fatalf("unmanaged host must be UNKNOWN (never guess env from hostname), got %s/%s", cr.Status, cr.FailureMode)
		}
	})
}

func TestJudgeFrontendAPICORS(t *testing.T) {
	base := CORSPreflightState{
		APIURL:           "https://api.formepdf.com",
		Origin:           "https://app.formepdf.com",
		RequestedMethod:  "POST",
		RequestedHeaders: "authorization,content-type",
		StatusCode:       204,
		AllowOrigin:      "https://app.formepdf.com",
		AllowMethods:     "GET,POST,OPTIONS",
		AllowHeaders:     "Authorization, Content-Type",
		AllowCredentials: "true",
	}

	t.Run("exact origin + methods + headers => PASS", func(t *testing.T) {
		cr := judgeFrontendAPICORS(base, nil, true)
		if cr.Status != StatusPass {
			t.Fatalf("got %s/%s (%s), want PASS", cr.Status, cr.FailureMode, cr.Observed)
		}
	})

	t.Run("missing ACAO on 204 => FAIL cors-origin-rejected", func(t *testing.T) {
		st := base
		st.AllowOrigin = ""
		cr := judgeFrontendAPICORS(st, nil, false)
		if cr.Status != StatusFail || cr.FailureMode != FailureCORSOriginRejected {
			t.Fatalf("got %s/%s, want FAIL/cors-origin-rejected", cr.Status, cr.FailureMode)
		}
	})

	t.Run("bare 404 on root path with zero CORS headers => UNKNOWN (avoid false positive)", func(t *testing.T) {
		st := CORSPreflightState{APIURL: "https://api.formepdf.com", Origin: "https://app.formepdf.com", RequestedMethod: "POST", StatusCode: 404}
		cr := judgeFrontendAPICORS(st, nil, false)
		if cr.Status != StatusUnknown {
			t.Fatalf("got %s/%s, want UNKNOWN", cr.Status, cr.FailureMode)
		}
	})

	t.Run("404 on root with Vary: Origin (CORS middleware ran and rejected) => FAIL cors-origin-rejected", func(t *testing.T) {
		st := CORSPreflightState{APIURL: "https://api.formepdf.com", Origin: "https://app.formepdf.com", RequestedMethod: "POST", StatusCode: 404, Vary: "Origin"}
		cr := judgeFrontendAPICORS(st, nil, false)
		if cr.Status != StatusFail || cr.FailureMode != FailureCORSOriginRejected {
			t.Fatalf("got %s/%s, want FAIL/cors-origin-rejected", cr.Status, cr.FailureMode)
		}
	})

	t.Run("different ACAO => FAIL cors-origin-mismatch", func(t *testing.T) {
		st := base
		st.AllowOrigin = "https://staging.formepdf.com"
		cr := judgeFrontendAPICORS(st, nil, false)
		if cr.Status != StatusFail || cr.FailureMode != FailureCORSOriginMismatch {
			t.Fatalf("got %s/%s, want FAIL/cors-origin-mismatch", cr.Status, cr.FailureMode)
		}
	})

	t.Run("ACAO * with ACAC true => FAIL cors-wildcard-with-creds", func(t *testing.T) {
		st := base
		st.AllowOrigin = "*"
		st.AllowCredentials = "true"
		cr := judgeFrontendAPICORS(st, nil, false)
		if cr.Status != StatusFail || cr.FailureMode != FailureCORSWildcardWithCreds {
			t.Fatalf("got %s/%s, want FAIL/cors-wildcard-with-creds", cr.Status, cr.FailureMode)
		}
	})

	t.Run("missing requested header => FAIL cors-headers-not-allowed", func(t *testing.T) {
		st := base
		st.AllowHeaders = "Content-Type"
		cr := judgeFrontendAPICORS(st, nil, false)
		if cr.Status != StatusFail || cr.FailureMode != FailureCORSHeadersNotAllowed {
			t.Fatalf("got %s/%s, want FAIL/cors-headers-not-allowed", cr.Status, cr.FailureMode)
		}
	})

	t.Run("network error => UNKNOWN", func(t *testing.T) {
		cr := judgeFrontendAPICORS(base, errors.New("dial timeout"), false)
		if cr.Status != StatusUnknown {
			t.Fatalf("got %s, want UNKNOWN", cr.Status)
		}
	})
}

func TestJudgeStripeEnvAlignment(t *testing.T) {
	t.Run("prod live + peer prod live => PASS", func(t *testing.T) {
		front := DeploymentConfig{ID: "vercel:web:production", EnvClass: EnvProduction, Environment: "production", StripeKeys: []StripeKeyRef{{VarName: "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY", KeyKind: "publishable", Mode: StripeModeLive}}}
		back := DeploymentConfig{ID: "railway:app/production/api", EnvClass: EnvProduction, Environment: "production", StripeKeys: []StripeKeyRef{{VarName: "STRIPE_SECRET_KEY", KeyKind: "secret", Mode: StripeModeLive}}}
		cr := judgeStripeEnvAlignment(front, &back)
		if cr.Status != StatusPass {
			t.Fatalf("got %s/%s (%s), want PASS", cr.Status, cr.FailureMode, cr.Reason)
		}
	})

	t.Run("prod with test key => FAIL test-key-in-production", func(t *testing.T) {
		prod := DeploymentConfig{ID: "railway:app/production/api", EnvClass: EnvProduction, Environment: "production", StripeKeys: []StripeKeyRef{{VarName: "STRIPE_SECRET_KEY", KeyKind: "secret", Mode: StripeModeTest}}}
		cr := judgeStripeEnvAlignment(prod, nil)
		if cr.Status != StatusFail || cr.FailureMode != FailureTestKeyInProd {
			t.Fatalf("got %s/%s, want FAIL/test-key-in-production", cr.Status, cr.FailureMode)
		}
	})

	t.Run("staging with live key => FAIL live-key-in-nonprod", func(t *testing.T) {
		stg := DeploymentConfig{ID: "railway:app/staging/api", EnvClass: EnvStaging, Environment: "staging", StripeKeys: []StripeKeyRef{{VarName: "STRIPE_SECRET_KEY", KeyKind: "secret", Mode: StripeModeLive}}}
		cr := judgeStripeEnvAlignment(stg, nil)
		if cr.Status != StatusFail || cr.FailureMode != FailureLiveKeyInNonProd {
			t.Fatalf("got %s/%s, want FAIL/live-key-in-nonprod", cr.Status, cr.FailureMode)
		}
	})

	t.Run("frontend live + backend test => FAIL stripe-mode-mismatch", func(t *testing.T) {
		front := DeploymentConfig{ID: "vercel:web:production", EnvClass: EnvProduction, Environment: "production", StripeKeys: []StripeKeyRef{{VarName: "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY", KeyKind: "publishable", Mode: StripeModeLive}}}
		back := DeploymentConfig{ID: "railway:app/production/api", EnvClass: EnvProduction, Environment: "production", StripeKeys: []StripeKeyRef{{VarName: "STRIPE_SECRET_KEY", KeyKind: "secret", Mode: StripeModeTest}}}
		cr := judgeStripeEnvAlignment(front, &back)
		if cr.Status != StatusFail || cr.FailureMode != FailureStripeModeMismatch {
			t.Fatalf("got %s/%s, want FAIL/stripe-mode-mismatch", cr.Status, cr.FailureMode)
		}
	})

	t.Run("hidden sensitive var => UNKNOWN", func(t *testing.T) {
		prod := DeploymentConfig{ID: "vercel:web:production", EnvClass: EnvProduction, Environment: "production", StripeKeys: []StripeKeyRef{{VarName: "STRIPE_SECRET_KEY", KeyKind: "secret", Mode: StripeModeHidden, Hidden: true}}}
		cr := judgeStripeEnvAlignment(prod, nil)
		if cr.Status != StatusUnknown {
			t.Fatalf("hidden sensitive var must be UNKNOWN, got %s/%s", cr.Status, cr.FailureMode)
		}
	})
}

func TestJudgeEmailSenderAlignment(t *testing.T) {
	dep := DeploymentConfig{ID: "railway:forme/production/api", EnvClass: EnvProduction, Environment: "production", ConfigScope: ConfigScopeProjectConfig}
	senders := []EmailSenderRef{{VarName: "EMAIL_FROM", Domain: "formepdf.com"}}

	t.Run("verified domain => PASS", func(t *testing.T) {
		cr := judgeEmailSenderAlignment(dep, senders, []ResendDomainState{{Found: true, Name: "formepdf.com", Status: "verified"}})
		if cr.Status != StatusPass {
			t.Fatalf("got %s/%s, want PASS", cr.Status, cr.FailureMode)
		}
	})

	t.Run("missing domain => FAIL sender-domain-not-in-resend", func(t *testing.T) {
		cr := judgeEmailSenderAlignment(dep, senders, []ResendDomainState{{Found: false}})
		if cr.Status != StatusFail || cr.FailureMode != FailureSenderDomainNotInResend {
			t.Fatalf("got %s/%s, want FAIL/sender-domain-not-in-resend", cr.Status, cr.FailureMode)
		}
	})

	t.Run("unverified domain => FAIL sender-domain-unverified", func(t *testing.T) {
		cr := judgeEmailSenderAlignment(dep, senders, []ResendDomainState{{Found: true, Name: "formepdf.com", Status: "pending"}})
		if cr.Status != StatusFail || cr.FailureMode != FailureSenderDomainUnverified {
			t.Fatalf("got %s/%s, want FAIL/sender-domain-unverified", cr.Status, cr.FailureMode)
		}
	})
}
