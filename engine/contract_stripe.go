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
		Summary:           "Stripe webhook endpoint is enabled, uses HTTPS, presents a valid TLS chain, and acknowledges a route without returning HTTP 5xx or 404 on HEAD+OPTIONS",
		Permissions:       []string{"stripe:webhook_endpoints:read", "tls:probe:443 (unauthenticated, read-only)", "http:HEAD/OPTIONS (unauthenticated, read-only)"},
		OutOfScope:        "Does not POST signed Stripe events, verify webhook signing secrets, or prove runtime event processing. When HEAD returns 404 and OPTIONS does not return Allow: POST (e.g. global CORS middleware), returns UNKNOWN rather than assuming the handler exists.",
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
	var httpProbe WebhookHTTPProbeState
	var httpErr error

	if whErr == nil && wh.Found && strings.EqualFold(wh.Status, "enabled") {
		if u, err := url.Parse(wh.URL); err == nil && strings.EqualFold(u.Scheme, "https") && u.Hostname() != "" {
			tlsSt, tlsErr = probeTLS(ctx, p, u.Hostname())
			if tlsErr == nil && tlsSt.HandshakeErr == "" {
				httpProbe, httpErr = sp.ProbeHTTP(ctx, wh.URL)
			}
		}
	}

	return judgeStripeWebhook(ref, minDays, wh, whErr, tlsSt, tlsErr, httpProbe, httpErr, nil)
}

func judgeStripeWebhook(ref string, minDays int, wh StripeWebhookState, whErr error, tlsSt TLSProbeState, tlsErr error, httpProbe WebhookHTTPProbeState, httpErr error, roots *x509.CertPool) ContractResult {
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

	if httpErr != nil {
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("TLS valid on %s, but HTTP HEAD probe failed: %s", u.Hostname(), httpErr.Error())
		return cr
	}

	res, unknownReason := StripeWebhookHTTPContract(wh, httpProbe)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Reason = unknownReason
	cr.Context = map[string]string{
		"webhook_id":  wh.ID,
		"url":         wh.URL,
		"http_status": strconv.Itoa(httpProbe.HeadStatus),
	}
	if httpProbe.HeadLocation != "" {
		cr.Context["head_location"] = httpProbe.HeadLocation
	}
	if httpProbe.OptionsStatus > 0 {
		cr.Context["options_status"] = strconv.Itoa(httpProbe.OptionsStatus)
	}
	if httpProbe.OptionsAllow != "" {
		cr.Context["options_allow"] = httpProbe.OptionsAllow
	}
	return cr
}

// StripeWebhookHTTPContract evaluates read-only HEAD (and follow-up OPTIONS on
// HEAD 404) observations after Stripe status and TLS validation succeeded:
//   - 5xx (HEAD or OPTIONS) -> FAIL (endpoint-5xx)
//   - HEAD 404 + OPTIONS 404 -> FAIL (webhook-route-not-found)
//   - HEAD 404 + OPTIONS with Allow: POST -> PASS (POST-only route acknowledged)
//   - HEAD 404 + ambiguous OPTIONS (no Allow: POST, or OPTIONS error) -> UNKNOWN
//   - HEAD 405 / 2xx / 3xx / 401 / 403 -> PASS (route/endpoint acknowledged)
func StripeWebhookHTTPContract(wh StripeWebhookState, probe WebhookHTTPProbeState) (Result, string) {
	expected := fmt.Sprintf("Stripe webhook %s (%s) enabled, valid TLS, and route acknowledged without HTTP 5xx/404", wh.ID, wh.URL)
	if probe.HeadStatus >= 500 && probe.HeadStatus <= 599 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureEndpoint5xx,
			Expected:    expected,
			Observed:    fmt.Sprintf("HTTP HEAD %s returned %d (origin/gateway error)", wh.URL, probe.HeadStatus),
		}, ""
	}
	if probe.OptionsStatus >= 500 && probe.OptionsStatus <= 599 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureEndpoint5xx,
			Expected:    expected,
			Observed:    fmt.Sprintf("HTTP OPTIONS %s returned %d (origin/gateway error)", wh.URL, probe.OptionsStatus),
		}, ""
	}

	if probe.HeadStatus == 404 {
		if probe.OptionsErr != "" {
			return Result{Status: StatusUnknown}, fmt.Sprintf(
				"TLS valid on %s, HEAD returned 404, and follow-up OPTIONS probe failed (%s) — cannot distinguish missing route from POST-only handler",
				wh.URL, probe.OptionsErr)
		}
		if probe.OptionsStatus == 404 {
			return Result{
				Status:      StatusFail,
				FailureMode: FailureWebhookRouteNotFound,
				Expected:    expected,
				Observed:    fmt.Sprintf("HTTP HEAD %s returned 404 and OPTIONS returned 404 (no route matched at webhook path)", wh.URL),
			}, ""
		}
		if csvTokenAllowed(probe.OptionsAllow, "POST") {
			return Result{
				Status:   StatusPass,
				Expected: expected,
				Observed: fmt.Sprintf("webhook %s enabled; valid TLS; OPTIONS returned %d with Allow: %s (POST-only route acknowledged)", wh.ID, probe.OptionsStatus, probe.OptionsAllow),
			}, ""
		}
		return Result{Status: StatusUnknown}, fmt.Sprintf(
			"DNS, TLS, and host are reachable for %s, but HEAD returned 404 and OPTIONS returned %d without Allow: POST — cannot confirm webhook handler exists without sending a POST request (out of scope for read-only verification)",
			wh.URL, probe.OptionsStatus)
	}

	// 3xx redirects: Stripe does NOT follow redirects on webhook delivery.
	// Permanent redirects (301/308) or cross-host redirects (e.g. apex -> www)
	// are definitive webhook configuration bugs. A same-host 302/303/307 (e.g.
	// auth middleware redirecting unauthenticated HEAD to "/") is reported
	// honestly without claiming the POST handler itself was verified.
	if probe.HeadStatus >= 300 && probe.HeadStatus <= 399 {
		if probe.HeadStatus == 301 || probe.HeadStatus == 308 || isCrossHostRedirect(wh.URL, probe.HeadLocation) {
			return Result{
				Status:      StatusFail,
				FailureMode: FailureWebhookRedirect,
				Expected:    fmt.Sprintf("Stripe webhook %s (%s) does not redirect (Stripe treats 3xx as failed delivery)", wh.ID, wh.URL),
				Observed:    fmt.Sprintf("HTTP HEAD %s returned %d redirect to %q (Stripe does not follow redirects)", wh.URL, probe.HeadStatus, orDash(probe.HeadLocation)),
			}, ""
		}
		return Result{
			Status:   StatusPass,
			Expected: expected,
			Observed: fmt.Sprintf("webhook %s enabled; valid TLS; host reachable (HEAD returned %d -> %q, typical when auth middleware intercepts HEAD on a POST-only route; POST handler and signature verification not probed)",
				wh.ID, probe.HeadStatus, orDash(probe.HeadLocation)),
		}, ""
	}

	return Result{
		Status:   StatusPass,
		Expected: expected,
		Observed: fmt.Sprintf("webhook %s enabled; valid TLS; HTTP HEAD returned %d (endpoint/route acknowledged; signature verification not probed)", wh.ID, probe.HeadStatus),
	}, ""
}

func isCrossHostRedirect(origURL, location string) bool {
	if location == "" {
		return false
	}
	orig, err := url.Parse(origURL)
	if err != nil {
		return false
	}
	loc, err := url.Parse(location)
	if err != nil {
		return false
	}
	if loc.Host == "" {
		return false // relative same-host redirect (e.g. "/" or "/login")
	}
	return !strings.EqualFold(orig.Hostname(), loc.Hostname())
}
