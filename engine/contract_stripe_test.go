package engine

import (
	"crypto/x509"
	"errors"
	"testing"
	"time"
)

func TestJudgeStripeWebhook(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ca, caKey := makeTestCA(t, "Stripe Test CA", now.Add(-365*24*time.Hour), now.Add(365*24*time.Hour))
	roots := x509.NewCertPool()
	roots.AddCert(ca)

	validLeaf := makeTestLeaf(t, "api.example.com", []string{"api.example.com"}, now.Add(-24*time.Hour), now.Add(60*24*time.Hour), ca, caKey)
	expiredLeaf := makeTestLeaf(t, "api.example.com", []string{"api.example.com"}, now.Add(-60*24*time.Hour), now.Add(-1*24*time.Hour), ca, caKey)

	goodWH := StripeWebhookState{Found: true, ID: "we_123", URL: "https://api.example.com/webhooks/stripe", Status: "enabled"}
	goodTLS := TLSProbeState{Host: "api.example.com", PeerCerts: []*x509.Certificate{validLeaf}, ObservedAt: now}

	t.Run("enabled + valid TLS + HEAD 405 Method Not Allowed => PASS", func(t *testing.T) {
		cr := judgeStripeWebhook("we_123", 14, goodWH, nil, goodTLS, nil, WebhookHTTPProbeState{HeadStatus: 405}, nil, roots)
		if cr.Status != StatusPass {
			t.Errorf("got %s/%s (%s), want PASS", cr.Status, cr.FailureMode, cr.Observed)
		}
	})

	t.Run("enabled + valid TLS + HEAD 404 + OPTIONS 200 Allow: POST (Express POST-only) => PASS", func(t *testing.T) {
		probe := WebhookHTTPProbeState{HeadStatus: 404, OptionsStatus: 200, OptionsAllow: "POST"}
		cr := judgeStripeWebhook("we_123", 14, goodWH, nil, goodTLS, nil, probe, nil, roots)
		if cr.Status != StatusPass {
			t.Errorf("Express POST-only route with Allow: POST must PASS, got %s/%s (%s)", cr.Status, cr.FailureMode, cr.Reason)
		}
	})

	t.Run("enabled + valid TLS + HEAD 404 + OPTIONS 404 (nonexistent route) => FAIL webhook-route-not-found", func(t *testing.T) {
		probe := WebhookHTTPProbeState{HeadStatus: 404, OptionsStatus: 404}
		cr := judgeStripeWebhook("we_123", 14, goodWH, nil, goodTLS, nil, probe, nil, roots)
		if cr.Status != StatusFail || cr.FailureMode != FailureWebhookRouteNotFound {
			t.Errorf("got %s/%s, want FAIL/webhook-route-not-found", cr.Status, cr.FailureMode)
		}
	})

	t.Run("enabled + valid TLS + HEAD 404 + OPTIONS 204 without Allow: POST (ambiguous CORS) => UNKNOWN", func(t *testing.T) {
		probe := WebhookHTTPProbeState{HeadStatus: 404, OptionsStatus: 204}
		cr := judgeStripeWebhook("we_123", 14, goodWH, nil, goodTLS, nil, probe, nil, roots)
		if cr.Status != StatusUnknown {
			t.Errorf("ambiguous HEAD 404 + OPTIONS 204 without Allow: POST must be UNKNOWN (never false PASS), got %s/%s", cr.Status, cr.FailureMode)
		}
	})

	t.Run("disabled webhook => FAIL webhook-disabled", func(t *testing.T) {
		disabled := goodWH
		disabled.Status = "disabled"
		cr := judgeStripeWebhook("we_123", 14, disabled, nil, TLSProbeState{}, nil, WebhookHTTPProbeState{}, nil, roots)
		if cr.Status != StatusFail || cr.FailureMode != FailureWebhookDisabled {
			t.Errorf("got %s/%s, want FAIL/webhook-disabled", cr.Status, cr.FailureMode)
		}
	})

	t.Run("http URL => FAIL insecure-url", func(t *testing.T) {
		insec := goodWH
		insec.URL = "http://api.example.com/webhooks/stripe"
		cr := judgeStripeWebhook("we_123", 14, insec, nil, TLSProbeState{}, nil, WebhookHTTPProbeState{}, nil, roots)
		if cr.Status != StatusFail || cr.FailureMode != FailureInsecureURL {
			t.Errorf("got %s/%s, want FAIL/insecure-url", cr.Status, cr.FailureMode)
		}
	})

	t.Run("expired TLS cert => FAIL cert-expired", func(t *testing.T) {
		badTLS := TLSProbeState{Host: "api.example.com", PeerCerts: []*x509.Certificate{expiredLeaf}, ObservedAt: now}
		cr := judgeStripeWebhook("we_123", 14, goodWH, nil, badTLS, nil, WebhookHTTPProbeState{HeadStatus: 200}, nil, roots)
		if cr.Status != StatusFail || cr.FailureMode != FailureCertExpired {
			t.Errorf("got %s/%s, want FAIL/cert-expired", cr.Status, cr.FailureMode)
		}
	})

	t.Run("HTTP 522 Cloudflare origin error => FAIL endpoint-5xx", func(t *testing.T) {
		cr := judgeStripeWebhook("we_123", 14, goodWH, nil, goodTLS, nil, WebhookHTTPProbeState{HeadStatus: 522}, nil, roots)
		if cr.Status != StatusFail || cr.FailureMode != FailureEndpoint5xx {
			t.Errorf("got %s/%s, want FAIL/endpoint-5xx", cr.Status, cr.FailureMode)
		}
	})

	t.Run("permanent 301 apex->www redirect => FAIL webhook-redirect", func(t *testing.T) {
		probe := WebhookHTTPProbeState{HeadStatus: 301, HeadLocation: "https://www.example.com/webhooks/stripe"}
		cr := judgeStripeWebhook("we_123", 14, goodWH, nil, goodTLS, nil, probe, nil, roots)
		if cr.Status != StatusFail || cr.FailureMode != FailureWebhookRedirect {
			t.Errorf("got %s/%s, want FAIL/webhook-redirect", cr.Status, cr.FailureMode)
		}
	})

	t.Run("same-host 302 auth redirect on HEAD => PASS with honest caveat", func(t *testing.T) {
		probe := WebhookHTTPProbeState{HeadStatus: 302, HeadLocation: "/"}
		cr := judgeStripeWebhook("we_123", 14, goodWH, nil, goodTLS, nil, probe, nil, roots)
		if cr.Status != StatusPass {
			t.Errorf("got %s/%s, want PASS", cr.Status, cr.FailureMode)
		}
	})

	t.Run("network/API errors => UNKNOWN", func(t *testing.T) {
		if cr := judgeStripeWebhook("we_123", 14, StripeWebhookState{}, errors.New("401"), TLSProbeState{}, nil, WebhookHTTPProbeState{}, nil, roots); cr.Status != StatusUnknown {
			t.Errorf("stripe error must be UNKNOWN, got %+v", cr)
		}
		if cr := judgeStripeWebhook("we_123", 14, goodWH, nil, TLSProbeState{}, errors.New("dial timeout"), WebhookHTTPProbeState{}, nil, roots); cr.Status != StatusUnknown {
			t.Errorf("tls dial error must be UNKNOWN, got %+v", cr)
		}
		if cr := judgeStripeWebhook("we_123", 14, goodWH, nil, goodTLS, nil, WebhookHTTPProbeState{}, errors.New("eof"), roots); cr.Status != StatusUnknown {
			t.Errorf("head error must be UNKNOWN, got %+v", cr)
		}
	})
}

func TestResolveStripeKey_RejectsFullSecretKeys(t *testing.T) {
	t.Setenv("CROSSWIRE_STRIPE_KEY", "")
	t.Setenv("STRIPE_API_KEY", "")

	if _, err := ResolveStripeKey("sk_live_123456"); err == nil {
		t.Fatal("expected error refusing sk_live_ full-access key")
	}
	if _, err := ResolveStripeKey("sk_test_123456"); err == nil {
		t.Fatal("expected error refusing sk_test_ full-access key")
	}

	t.Setenv("STRIPE_API_KEY", "rk_live_fallback")
	t.Setenv("CROSSWIRE_STRIPE_KEY", "rk_live_preferred")
	got, err := ResolveStripeKey("")
	if err != nil || got != "rk_live_preferred" {
		t.Fatalf("got (%q, %v), want (rk_live_preferred, nil)", got, err)
	}
}
