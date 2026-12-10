package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ContractFrontendAPICORS is the machine-readable name of the behavioral
// frontend origin <-> API CORS preflight contract.
const ContractFrontendAPICORS = "FRONTEND_API_CORS"

var corsHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// CORSPreflightState is what the read-only HTTP OPTIONS preflight probe observes.
type CORSPreflightState struct {
	APIURL                   string `json:"api_url"`
	Origin                   string `json:"origin"`
	RequestedMethod          string `json:"requested_method"`
	RequestedHeaders         string `json:"requested_headers,omitempty"`
	StatusCode               int    `json:"status_code"`
	AllowOrigin              string `json:"allow_origin,omitempty"`
	AllowMethods             string `json:"allow_methods,omitempty"`
	AllowHeaders             string `json:"allow_headers,omitempty"`
	AllowCredentials         string `json:"allow_credentials,omitempty"`
	Vary                     string `json:"vary,omitempty"`
}

// ProbeCORSPreflight sends an unauthenticated, strictly read-only HTTP OPTIONS
// CORS preflight request and returns the observed CORS response headers.
func ProbeCORSPreflight(ctx context.Context, apiURL, origin, method, headers string) (CORSPreflightState, error) {
	st := CORSPreflightState{
		APIURL:           apiURL,
		Origin:           origin,
		RequestedMethod:  method,
		RequestedHeaders: headers,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodOptions, apiURL, nil)
	if err != nil {
		return st, err
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Access-Control-Request-Method", method)
	if headers != "" {
		req.Header.Set("Access-Control-Request-Headers", headers)
	}
	req.Header.Set("User-Agent", "Crosswire-Verifier/1.0 (read-only)")

	resp, err := corsHTTPClient.Do(req)
	if err != nil {
		return st, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	st.StatusCode = resp.StatusCode
	st.AllowOrigin = strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Origin"))
	st.AllowMethods = strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Methods"))
	st.AllowHeaders = strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Headers"))
	st.AllowCredentials = strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials"))
	st.Vary = strings.Join(resp.Header.Values("Vary"), ", ")
	return st, nil
}

// JWKSProbeState captures a read-only GET https://<host>/.well-known/jwks.json
// observation used to verify that a Clerk Frontend API domain serves live JWT
// signing keys.
type JWKSProbeState struct {
	Host       string `json:"host"`
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	KeyCount   int    `json:"key_count"`
	ValidJSON  bool   `json:"valid_json"`
}

// ProbeJWKS issues a strictly read-only, unauthenticated GET to
// https://<host>/.well-known/jwks.json and verifies whether a valid JSON Web Key
// Set with at least one key is returned.
func ProbeJWKS(ctx context.Context, host string) (JWKSProbeState, error) {
	h := normalizeDomain(host)
	u := "https://" + h + "/.well-known/jwks.json"
	st := JWKSProbeState{Host: h, URL: u}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return st, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Crosswire-Verifier/1.0 (read-only)")

	resp, err := corsHTTPClient.Do(req)
	if err != nil {
		return st, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return st, err
	}
	st.StatusCode = resp.StatusCode
	if resp.StatusCode == http.StatusOK {
		var doc struct {
			Keys []json.RawMessage `json:"keys"`
		}
		if err := json.Unmarshal(body, &doc); err == nil {
			st.ValidJSON = true
			st.KeyCount = len(doc.Keys)
		}
	}
	return st, nil
}

// --- Built-in read-only HTTP probe provider ---

func init() {
	RegisterProvider("http", func(ctx context.Context, cfg RunConfig) Provider {
		return newHTTPProbeProvider()
	})
}

type HTTPProbeProvider struct {
	mu      sync.Mutex
	cors    map[string]corsProbeMemo
	jwks    map[string]jwksProbeMemo
	readErr error
}

type corsProbeMemo struct {
	st  CORSPreflightState
	err error
}

type jwksProbeMemo struct {
	st  JWKSProbeState
	err error
}

func newHTTPProbeProvider() *HTTPProbeProvider {
	return &HTTPProbeProvider{
		cors: map[string]corsProbeMemo{},
		jwks: map[string]jwksProbeMemo{},
	}
}

func (p *HTTPProbeProvider) Name() string { return "http" }

func (p *HTTPProbeProvider) Preflight(ctx context.Context, apiURL, origin, method, headers string) (CORSPreflightState, error) {
	key := apiURL + "|" + origin + "|" + method + "|" + headers
	p.mu.Lock()
	if m, ok := p.cors[key]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ProbeCORSPreflight(ctx, apiURL, origin, method, headers)
	p.mu.Lock()
	p.cors[key] = corsProbeMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

func (p *HTTPProbeProvider) JWKS(ctx context.Context, host string) (JWKSProbeState, error) {
	key := normalizeDomain(host)
	p.mu.Lock()
	if m, ok := p.jwks[key]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ProbeJWKS(ctx, host)
	p.mu.Lock()
	p.jwks[key] = jwksProbeMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

func (p *HTTPProbeProvider) Health() ProviderRead {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.readErr != nil {
		return ProviderRead{Provider: "http", Readable: false, Detail: p.readErr.Error()}
	}
	return ProviderRead{Provider: "http", Readable: true, Detail: "live HTTP OPTIONS preflight probe (unauthenticated, read-only)"}
}

func getHTTPProbeProvider(ctx context.Context, p *Providers) (*HTTPProbeProvider, error) {
	inst, err := p.Get(ctx, "http")
	if err != nil {
		return nil, err
	}
	hp, ok := inst.(*HTTPProbeProvider)
	if !ok {
		return nil, errors.New("registered http provider has unexpected type")
	}
	return hp, nil
}

// --- FRONTEND_API_CORS contract ---

type frontendAPICORSContract struct{}

func (frontendAPICORSContract) Name() string          { return ContractFrontendAPICORS }
func (frontendAPICORSContract) Providers() []string   { return []string{"http"} }
func (frontendAPICORSContract) RequiredKeys() []string { return []string{"frontend-origin", "api-url"} }
func (frontendAPICORSContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractFrontendAPICORS,
		Kind:              KindBehavioral,
		ObservationMethod: ObservationProbe,
		Providers:         []string{"http"},
		RequiredKeys:      []string{"frontend-origin", "api-url"},
		OptionalKeys:      []string{"cors-method", "cors-headers", "cors-credentials", "frontend-deployment", "api-deployment"},
		Summary:           "API accepts CORS preflight (OPTIONS) from the deployed frontend origin for the requested method and headers",
		Permissions:       []string{"http:OPTIONS (unauthenticated, read-only CORS preflight)"},
		OutOfScope:        "Verifies CORS preflight headers for the probed URL, method, and headers only; does not prove authenticated route execution, response payloads, or per-route CORS overrides on other paths.",
	}
}

func (frontendAPICORSContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	origin, ok := normalizeOrigin(t.Get("frontend-origin"))
	if !ok {
		return ContractResult{
			Contract: ContractFrontendAPICORS,
			Status:   StatusUnknown,
			Reason:   fmt.Sprintf("invalid --frontend-origin %q: expected http(s)://host[:port]", t.Get("frontend-origin")),
		}
	}
	apiURL := strings.TrimSpace(t.Get("api-url"))
	if _, err := url.ParseRequestURI(apiURL); err != nil {
		return ContractResult{
			Contract: ContractFrontendAPICORS,
			Status:   StatusUnknown,
			Reason:   fmt.Sprintf("invalid --api-url %q: %v", apiURL, err),
		}
	}
	method := strings.ToUpper(strings.TrimSpace(t.Get("cors-method")))
	if method == "" {
		method = http.MethodPost
	}
	headers := strings.TrimSpace(t.Get("cors-headers"))
	if headers == "" {
		headers = "authorization,content-type"
	}
	requireCreds := strings.EqualFold(strings.TrimSpace(t.Get("cors-credentials")), "true")

	hp, err := getHTTPProbeProvider(ctx, p)
	if err != nil {
		return ContractResult{Contract: ContractFrontendAPICORS, Status: StatusUnknown, Reason: err.Error()}
	}
	st, probeErr := hp.Preflight(ctx, apiURL, origin, method, headers)
	cr := judgeFrontendAPICORS(st, probeErr, requireCreds)
	if cr.Context == nil {
		cr.Context = map[string]string{}
	}
	if fd := t.Get("frontend-deployment"); fd != "" {
		cr.Context["frontend_deployment"] = fd
	}
	if ad := t.Get("api-deployment"); ad != "" {
		cr.Context["api_deployment"] = ad
	}
	return cr
}

func judgeFrontendAPICORS(st CORSPreflightState, probeErr error, requireCreds bool) ContractResult {
	cr := ContractResult{
		Contract: ContractFrontendAPICORS,
		Context: map[string]string{
			"frontend_origin":  st.Origin,
			"api_url":          st.APIURL,
			"requested_method": st.RequestedMethod,
		},
	}
	if probeErr != nil {
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("could not complete CORS preflight OPTIONS %s: %s", st.APIURL, probeErr.Error())
		return cr
	}

	cr.Context["http_status"] = strconv.Itoa(st.StatusCode)
	if st.AllowOrigin != "" {
		cr.Context["allow_origin"] = st.AllowOrigin
	}
	if st.AllowMethods != "" {
		cr.Context["allow_methods"] = st.AllowMethods
	}
	if st.AllowCredentials != "" {
		cr.Context["allow_credentials"] = st.AllowCredentials
	}

	expected := fmt.Sprintf("OPTIONS %s allows Origin %s for %s", st.APIURL, st.Origin, st.RequestedMethod)
	if st.RequestedHeaders != "" {
		expected += fmt.Sprintf(" (headers: %s)", st.RequestedHeaders)
	}

	// 1. 5xx indicates live origin/gateway error.
	if st.StatusCode >= 500 && st.StatusCode <= 599 {
		cr.Status = StatusFail
		cr.FailureMode = FailureEndpoint5xx
		cr.Expected = expected
		cr.Observed = fmt.Sprintf("OPTIONS %s returned HTTP %d (origin/gateway error)", st.APIURL, st.StatusCode)
		return cr
	}

	// 2. Missing Access-Control-Allow-Origin.
	if st.AllowOrigin == "" {
		// If we probed a bare base URL (path empty or "/") and got 404/405 with
		// zero CORS headers (no Vary: Origin, no ACAM), the server may mount CORS
		// only on specific API routes rather than "/". Be honest: return UNKNOWN.
		if (st.StatusCode == http.StatusNotFound || st.StatusCode == http.StatusMethodNotAllowed) &&
			isRootURLPath(st.APIURL) &&
			st.AllowMethods == "" &&
			!varyMentionsOrigin(st.Vary) {
			cr.Status = StatusUnknown
			cr.Reason = fmt.Sprintf("OPTIONS %s returned HTTP %d with no CORS headers on root path — cannot establish whether CORS is configured on specific API routes (probe an explicit route path with --api-url)", st.APIURL, st.StatusCode)
			return cr
		}
		cr.Status = StatusFail
		cr.FailureMode = FailureCORSOriginRejected
		cr.Expected = expected
		cr.Observed = fmt.Sprintf("OPTIONS %s returned HTTP %d with no Access-Control-Allow-Origin header for Origin %s", st.APIURL, st.StatusCode, st.Origin)
		return cr
	}

	// 3. Invalid Fetch combination: ACAO: * with Access-Control-Allow-Credentials: true.
	credsAllowed := strings.EqualFold(st.AllowCredentials, "true")
	if st.AllowOrigin == "*" && credsAllowed {
		cr.Status = StatusFail
		cr.FailureMode = FailureCORSWildcardWithCreds
		cr.Expected = expected + " without wildcard ACAO + credentials"
		cr.Observed = fmt.Sprintf("OPTIONS %s returned Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true (browsers reject this combination)", st.APIURL)
		return cr
	}

	// 4. Origin mismatch.
	if st.AllowOrigin != "*" && !strings.EqualFold(st.AllowOrigin, st.Origin) {
		cr.Status = StatusFail
		cr.FailureMode = FailureCORSOriginMismatch
		cr.Expected = expected
		cr.Observed = fmt.Sprintf("OPTIONS %s returned Access-Control-Allow-Origin: %q instead of %q", st.APIURL, st.AllowOrigin, st.Origin)
		return cr
	}

	// 5. Credentials explicitly required.
	if requireCreds && (!credsAllowed || st.AllowOrigin == "*") {
		cr.Status = StatusFail
		cr.FailureMode = FailureCORSCredentialsDenied
		cr.Expected = expected + " with Access-Control-Allow-Credentials: true and explicit origin"
		cr.Observed = fmt.Sprintf("OPTIONS %s returned ACAO=%q, ACAC=%q (credentialed browser requests will be blocked)", st.APIURL, st.AllowOrigin, orDash(st.AllowCredentials))
		return cr
	}

	// 6. Requested method allowed (when server publishes Access-Control-Allow-Methods).
	if st.AllowMethods != "" && !csvTokenAllowed(st.AllowMethods, st.RequestedMethod) {
		cr.Status = StatusFail
		cr.FailureMode = FailureCORSMethodNotAllowed
		cr.Expected = expected
		cr.Observed = fmt.Sprintf("OPTIONS %s allows methods [%s], which excludes %s", st.APIURL, st.AllowMethods, st.RequestedMethod)
		return cr
	}

	// 7. Requested headers allowed (when server publishes Access-Control-Allow-Headers).
	if st.RequestedHeaders != "" && st.AllowHeaders != "" {
		var missing []string
		for _, h := range strings.Split(st.RequestedHeaders, ",") {
			h = strings.TrimSpace(h)
			if h == "" {
				continue
			}
			if !csvTokenAllowed(st.AllowHeaders, h) {
				missing = append(missing, h)
			}
		}
		if len(missing) > 0 {
			cr.Status = StatusFail
			cr.FailureMode = FailureCORSHeadersNotAllowed
			cr.Expected = expected
			cr.Observed = fmt.Sprintf("OPTIONS %s Access-Control-Allow-Headers [%s] excludes requested header(s): %s", st.APIURL, st.AllowHeaders, strings.Join(missing, ", "))
			return cr
		}
	}

	cr.Status = StatusPass
	cr.Expected = expected
	cr.Observed = fmt.Sprintf("OPTIONS %s returned HTTP %d with Access-Control-Allow-Origin: %s (methods: %s)",
		st.APIURL, st.StatusCode, st.AllowOrigin, orDash(st.AllowMethods))
	return cr
}

func normalizeOrigin(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return "", false
	}
	return scheme + "://" + strings.ToLower(u.Host), true
}

func isRootURLPath(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return u.Path == "" || u.Path == "/"
}

func varyMentionsOrigin(vary string) bool {
	for _, tok := range strings.Split(vary, ",") {
		t := strings.TrimSpace(tok)
		if strings.EqualFold(t, "origin") || t == "*" {
			return true
		}
	}
	return false
}

func csvTokenAllowed(headerVal, want string) bool {
	for _, part := range strings.Split(headerVal, ",") {
		p := strings.TrimSpace(part)
		if p == "*" || strings.EqualFold(p, want) {
			return true
		}
	}
	return false
}
