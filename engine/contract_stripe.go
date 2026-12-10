package engine

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ContractStripeWebhook is the machine-readable name of the Stripe webhook
// destination ↔ live TLS/reachability contract.
const ContractStripeWebhook = "STRIPE_WEBHOOK_REACHABILITY"

// stripeWebhookContract verifies that a registered Stripe webhook endpoint is
// enabled, uses HTTPS, serves a valid/trusted/non-expiring TLS certificate
// chain, and does not return HTTP 5xx (e.g. 502/503/Cloudflare 52x origin
// errors) to a read-only HEAD probe.
type stripeWebhookContract struct{}

func (stripeWebhookContract) Name() string          { return ContractStripeWebhook }
func (stripeWebhookContract) Providers() []string   { return []string{"stripe", "tls"} }
func (stripeWebhookContract) RequiredKeys() []string { return []string{"stripe-webhook"} }
func (stripeWebhookContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractStripeWebhook,
		Kind:              KindRelational,
		ObservationMethod: ObservationProbe,
		Providers:         []string{"stripe", "tls"},
		RequiredKeys:      []string{"stripe-webhook"},
		OptionalKeys:      []string{"tls-min-days"},
		Summary:           "Stripe webhook endpoint is enabled, uses HTTPS, presents a valid TLS chain, and does not fail with HTTP 5xx",
		Permissions:       []string{"stripe:webhook_endpoints:read", "tls:probe:443 (unauthenticated, read-only)", "http:HEAD (unauthenticated, read-only)"},
		OutOfScope:        "Does not POST signed Stripe events or verify 404 vs 405 route handlers (POST-only handlers such as Express return 404 to HEAD); never reads or prints webhook signing secrets.",
	}
}

func (stripeWebhookContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	ref := t.Get("stripe-webhook")
	minDays := DefaultTLSMinDays
	if t.Has("tls-min-days") {
		n, err := strconv.Atoi(strings.TrimSpace(t.Get("tls-min-days")))
		if err != nil || n < 0 {
			return ContractResult{
				Contract: ContractStripeWebhook,
				Status:   StatusUnknown,
				Reason:   fmt.Sprintf("invalid --tls-min-days %q: must be a non-negative integer", t.Get("tls-min-days")),
			}
		}
		minDays = n
	}

	sp, spErr := getStripeProvider(ctx, p)
	if spErr != nil {
		return ContractResult{Contract: ContractStripeWebhook, Status: StatusUnknown, Reason: spErr.Error()}
	}
	wh, whErr := sp.Webhook(ctx, ref)

	var tlsSt TLSProbeState
	var tlsErr error
	var headCode int
	var headErr error

	if whErr == nil && wh.Found && strings.EqualFold(wh.Status, "enabled") {
		if u, err := url.Parse(wh.URL); err == nil && strings.EqualFold(u.Scheme, "https") && u.Hostname() != "" {
			tlsSt, tlsErr = probeTLS(ctx, p, u.Hostname())
			if tlsErr == nil && tlsSt.HandshakeErr == "" {
				headCode, headErr = sp.HeadStatus(ctx, wh.URL)
			}
		}
	}

	return judgeStripeWebhook(ref, minDays, wh, whErr, tlsSt, tlsErr, headCode, headErr, nil)
}

func judgeStripeWebhook(ref string, minDays int, wh StripeWebhookState, whErr error, tlsSt TLSProbeState, tlsErr error, headCode int, headErr error, roots *x509.CertPool) ContractResult {
	cr := ContractResult{Contract: ContractStripeWebhook}
	switch {
	case whErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read Stripe webhook endpoints: " + whErr.Error()
		return cr
	case !wh.Found:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("Stripe webhook endpoint %q not found", ref)
		return cr
	}

	// Short-circuit definitive Stripe-side failures before checking probe errors.
	if !strings.EqualFold(wh.Status, "enabled") {
		cr.Status = StatusFail
		cr.FailureMode = FailureWebhookDisabled
		cr.Expected = fmt.Sprintf("Stripe webhook %s (%s) is enabled and reachable over HTTPS", wh.ID, wh.URL)
		cr.Observed = fmt.Sprintf("Stripe webhook %s status is %q (disabled — events are not being delivered)", wh.ID, orDash(wh.Status))
		cr.Context = map[string]string{"webhook_id": wh.ID, "url": wh.URL, "status": wh.Status}
		return cr
	}

	u, parseErr := url.Parse(wh.URL)
	if parseErr != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" {
		cr.Status = StatusFail
		cr.FailureMode = FailureInsecureURL
		cr.Expected = fmt.Sprintf("Stripe webhook %s uses a valid https:// URL", wh.ID)
		cr.Observed = fmt.Sprintf("Stripe webhook %s URL is %q (not https://)", wh.ID, wh.URL)
		cr.Context = map[string]string{"webhook_id": wh.ID, "url": wh.URL}
		return cr
	}

	if tlsErr != nil {
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("could not complete TLS probe for %s: %s", u.Hostname(), tlsErr.Error())
		return cr
	}

	now := tlsSt.ObservedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tlsRes, _ := TLSPresentationContract(tlsSt, minDays, now, roots)
	if tlsRes.Status == StatusFail {
		cr.Status = StatusFail
		cr.FailureMode = tlsRes.FailureMode
		cr.Expected = tlsRes.Expected
		cr.Observed = fmt.Sprintf("webhook %s (%s): %s", wh.ID, wh.URL, tlsRes.Observed)
		cr.Context = map[string]string{"webhook_id": wh.ID, "url": wh.URL}
		return cr
	}

	if headErr != nil {
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("TLS valid on %s, but HTTP HEAD probe failed: %s", u.Hostname(), headErr.Error())
		return cr
	}

	res := StripeWebhookHTTPContract(wh, headCode)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = map[string]string{
		"webhook_id":  wh.ID,
		"url":         wh.URL,
		"http_status": strconv.Itoa(headCode),
	}
	return cr
}

// StripeWebhookHTTPContract evaluates the HTTP status code returned by a
// read-only HEAD probe after Stripe status and TLS validation succeeded.
// Any 2xx/3xx/4xx (including 404/405 for POST-only webhook routes) passes;
// 5xx indicates a live origin/gateway outage.
func StripeWebhookHTTPContract(wh StripeWebhookState, headStatus int) Result {
	expected := fmt.Sprintf("Stripe webhook %s (%s) enabled, valid TLS, and not returning HTTP 5xx", wh.ID, wh.URL)
	if headStatus >= 500 && headStatus <= 599 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureEndpoint5xx,
			Expected:    expected,
			Observed:    fmt.Sprintf("HTTP HEAD %s returned %d (origin/gateway error)", wh.URL, headStatus),
		}
	}
	return Result{
		Status:   StatusPass,
		Expected: expected,
		Observed: fmt.Sprintf("webhook %s enabled; valid TLS; HTTP HEAD returned %d (reachable)", wh.ID, headStatus),
	}
}
