package engine

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"sort"
	"strings"
	"sync"
)

// EnvClass is the authoritative deployment environment class derived strictly
// from provider deployment/environment metadata or explicit bindings — never
// inferred from domain hostnames alone.
type EnvClass string

const (
	EnvProduction  EnvClass = "production"
	EnvStaging     EnvClass = "staging"
	EnvDevelopment EnvClass = "development"
	EnvUnknown     EnvClass = "unknown"
)

// ConfigScope distinguishes active-deployment evidence from project/service-level
// configured variables (which may have been edited after the latest deploy).
type ConfigScope string

const (
	ConfigScopeActiveDeployment ConfigScope = "active-deployment"
	ConfigScopeProjectConfig    ConfigScope = "project-config"
)

// StripeMode is a secret-free classification derived at the provider boundary.
// Raw key strings are never stored or returned.
type StripeMode string

const (
	StripeModeLive    StripeMode = "live"
	StripeModeTest    StripeMode = "test"
	StripeModeHidden  StripeMode = "hidden"  // provider hides sensitive value (e.g. Vercel type=sensitive)
	StripeModeUnknown StripeMode = "unknown" // present but unrecognized prefix
)

// APIEndpointRef records a non-secret backend API URL configured on a deployment.
// Userinfo, query parameters, and fragments are stripped at classification time.
type APIEndpointRef struct {
	VarName string `json:"var_name"`
	URL     string `json:"url"`
	Scheme  string `json:"scheme"`
	Host    string `json:"host"`
}

// StripeKeyRef records derived metadata for one Stripe key env var.
// Raw secret values are NEVER stored.
type StripeKeyRef struct {
	VarName string     `json:"var_name"`
	KeyKind string     `json:"key_kind"` // "publishable", "secret", "restricted", "unknown"
	Mode    StripeMode `json:"mode"`
	Hidden  bool       `json:"hidden,omitempty"`
}

// ClerkMode is a secret-free classification derived at the provider boundary.
// Raw Clerk secret keys are never stored or returned.
type ClerkMode string

const (
	ClerkModeLive    ClerkMode = "live"
	ClerkModeTest    ClerkMode = "test"
	ClerkModeHidden  ClerkMode = "hidden"
	ClerkModeUnknown ClerkMode = "unknown"
)

// ClerkKeyRef records derived metadata for one Clerk key env var.
// For public publishable keys (pk_live_/pk_test_), FrontendAPIHost holds the
// decoded public Clerk Frontend API hostname (e.g. "clerk.formepdf.com").
// Raw secret values are NEVER stored.
type ClerkKeyRef struct {
	VarName         string    `json:"var_name"`
	KeyKind         string    `json:"key_kind"` // "publishable", "secret", "unknown"
	Mode            ClerkMode `json:"mode"`
	FrontendAPIHost string    `json:"frontend_api_host,omitempty"`
	Hidden          bool      `json:"hidden,omitempty"`
}

// EmailSenderRef records only the sending domain extracted from an email sender
// configuration variable (e.g. "Forme <noreply@formepdf.com>" -> "formepdf.com").
type EmailSenderRef struct {
	VarName string `json:"var_name"`
	Domain  string `json:"domain"`
}

// DeploymentConfig is the secret-free, provider-normalized identity and derived
// configuration metadata for one deployed application unit.
//
// Safeguards:
//   - Secret handling at boundary: raw env var values never exist on this struct.
//   - Deployed vs configured: ConfigScope, ActiveDeployID, and EnvUpdatedAfter
//     distinguish project-level env config from the currently running deploy.
//   - Authoritative environment: EnvClass comes solely from provider environment
//     metadata, never hostname substrings.
type DeploymentConfig struct {
	ID              string           `json:"id"` // e.g. "vercel:<project>:production" or "railway:<project>/<env>/<service>"
	Provider        string           `json:"provider"`
	ProjectID       string           `json:"project_id,omitempty"`
	Project         string           `json:"project"`
	Service         string           `json:"service,omitempty"`
	Environment     string           `json:"environment"` // raw provider env label
	EnvClass        EnvClass         `json:"env_class"`   // authoritative normalized class
	Domains         []string         `json:"domains,omitempty"`
	ServiceDomains  []string         `json:"service_domains,omitempty"` // provider-assigned hostnames (*.up.railway.app, *.vercel.app)
	ConfigScope     ConfigScope      `json:"config_scope"`
	ActiveDeployID  string           `json:"active_deploy_id,omitempty"`
	ActiveDeployAt  int64            `json:"active_deploy_at,omitempty"` // unix ms when known
	EnvUpdatedAfter bool             `json:"env_updated_after,omitempty"`
	APIEndpoints    []APIEndpointRef `json:"api_endpoints,omitempty"`
	StripeKeys      []StripeKeyRef   `json:"stripe_keys,omitempty"`
	ClerkKeys       []ClerkKeyRef    `json:"clerk_keys,omitempty"`
	EmailSenders    []EmailSenderRef `json:"email_senders,omitempty"`
	HiddenVarNames  []string         `json:"hidden_var_names,omitempty"`
	Found           bool             `json:"found"`
}

// RawEnvVar is an adapter-local representation passed into ClassifyEnvVars inside
// a provider adapter. Callers outside provider adapters should never hold raw values.
type RawEnvVar struct {
	Key       string
	Value     string
	Hidden    bool  // true when provider marks the var sensitive/unreadable
	UpdatedAt int64 // unix ms; 0 if unknown
}

// ClassifiedEnv holds only secret-free derived metadata produced by ClassifyEnvVars.
type ClassifiedEnv struct {
	APIEndpoints    []APIEndpointRef
	StripeKeys      []StripeKeyRef
	ClerkKeys       []ClerkKeyRef
	EmailSenders    []EmailSenderRef
	HiddenVarNames  []string
	EnvUpdatedAfter bool
}

// ClassifyProviderEnv maps an authoritative provider environment name to an
// EnvClass. Returns EnvUnknown for arbitrary/custom names rather than guessing.
func ClassifyProviderEnv(provider, envName string) EnvClass {
	norm := strings.ToLower(strings.TrimSpace(envName))
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "vercel":
		switch norm {
		case "production":
			return EnvProduction
		case "preview":
			return EnvStaging
		case "development":
			return EnvDevelopment
		default:
			return EnvUnknown
		}
	default:
		switch norm {
		case "production", "prod":
			return EnvProduction
		case "staging", "stage", "preview", "qa", "preprod", "pre-prod":
			return EnvStaging
		case "development", "dev", "local":
			return EnvDevelopment
		default:
			return EnvUnknown
		}
	}
}

// CheckEnvAlignment is a reusable verification primitive that evaluates whether
// two authoritative environment classes agree. When either side is EnvUnknown,
// decisive is false so callers return UNKNOWN rather than guessing.
func CheckEnvAlignment(source, target EnvClass) (aligned bool, decisive bool) {
	if source == EnvUnknown || source == "" || target == EnvUnknown || target == "" {
		return false, false
	}
	return source == target, true
}

// ClassifyEnvVars inspects raw provider variables at the adapter boundary and
// emits only secret-free derived metadata (sanitized API URLs, Stripe key modes,
// email sender domains). Raw values are never retained.
func ClassifyEnvVars(vars []RawEnvVar, activeDeployAt int64) ClassifiedEnv {
	var out ClassifiedEnv
	sorted := append([]RawEnvVar(nil), vars...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Key < sorted[j].Key })

	seenAPI := map[string]bool{}
	seenStripe := map[string]bool{}
	seenClerk := map[string]bool{}
	seenEmail := map[string]bool{}
	seenHidden := map[string]bool{}

	noteFreshness := func(updatedAt int64) {
		if activeDeployAt > 0 && updatedAt > activeDeployAt {
			out.EnvUpdatedAfter = true
		}
	}

	for _, v := range sorted {
		key := strings.TrimSpace(v.Key)
		if key == "" {
			continue
		}
		upper := strings.ToUpper(key)
		val := strings.TrimSpace(v.Value)

		// 1. API endpoint URL variables (public/service base URLs).
		if isAPIEndpointVar(upper) {
			noteFreshness(v.UpdatedAt)
			if v.Hidden {
				if !seenHidden[key] {
					seenHidden[key] = true
					out.HiddenVarNames = append(out.HiddenVarNames, key)
				}
				continue
			}
			if ref, ok := sanitizeAPIEndpoint(key, val); ok {
				dedupe := key + "|" + ref.URL
				if !seenAPI[dedupe] {
					seenAPI[dedupe] = true
					out.APIEndpoints = append(out.APIEndpoints, ref)
				}
			}
			continue
		}

		// 2. Stripe API key variables (classified strictly into live/test/hidden/unknown).
		if kind, isStripe := classifyStripeVarName(upper); isStripe {
			noteFreshness(v.UpdatedAt)
			if seenStripe[key] {
				continue
			}
			seenStripe[key] = true
			if v.Hidden || val == "" {
				if v.Hidden {
					if !seenHidden[key] {
						seenHidden[key] = true
						out.HiddenVarNames = append(out.HiddenVarNames, key)
					}
					out.StripeKeys = append(out.StripeKeys, StripeKeyRef{
						VarName: key,
						KeyKind: kind,
						Mode:    StripeModeHidden,
						Hidden:  true,
					})
				}
				continue
			}
			// Skip unrendered provider template expressions like ${{shared.STRIPE_KEY}}.
			if strings.Contains(val, "${") {
				continue
			}
			detectedKind, mode := classifyStripeKeyPrefix(val)
			if detectedKind != "" {
				kind = detectedKind
			}
			out.StripeKeys = append(out.StripeKeys, StripeKeyRef{
				VarName: key,
				KeyKind: kind,
				Mode:    mode,
			})
			continue
		}

		// 2b. Clerk Auth key variables (classified strictly into live/test/hidden/unknown;
		//     public pk_live_/pk_test_ base64 payload also yields FrontendAPIHost).
		if kind, isClerk := classifyClerkVarName(upper); isClerk {
			noteFreshness(v.UpdatedAt)
			if seenClerk[key] {
				continue
			}
			seenClerk[key] = true
			if v.Hidden || val == "" {
				if v.Hidden {
					if !seenHidden[key] {
						seenHidden[key] = true
						out.HiddenVarNames = append(out.HiddenVarNames, key)
					}
					out.ClerkKeys = append(out.ClerkKeys, ClerkKeyRef{
						VarName: key,
						KeyKind: kind,
						Mode:    ClerkModeHidden,
						Hidden:  true,
					})
				}
				continue
			}
			if strings.Contains(val, "${") {
				continue
			}
			detectedKind, mode, feHost := classifyClerkKeyPrefix(val)
			if detectedKind != "" {
				kind = detectedKind
			}
			out.ClerkKeys = append(out.ClerkKeys, ClerkKeyRef{
				VarName:         key,
				KeyKind:         kind,
				Mode:            mode,
				FrontendAPIHost: feHost,
			})
			continue
		}

		// 3. Email sender address/domain variables.
		if isEmailSenderVar(upper) {
			noteFreshness(v.UpdatedAt)
			if v.Hidden {
				if !seenHidden[key] {
					seenHidden[key] = true
					out.HiddenVarNames = append(out.HiddenVarNames, key)
				}
				continue
			}
			if dom, ok := extractEmailDomain(val); ok {
				dedupe := key + "|" + dom
				if !seenEmail[dedupe] {
					seenEmail[dedupe] = true
					out.EmailSenders = append(out.EmailSenders, EmailSenderRef{
						VarName: key,
						Domain:  dom,
					})
				}
			}
		}
	}

	sort.Strings(out.HiddenVarNames)
	return out
}

func isAPIEndpointVar(upper string) bool {
	switch upper {
	case "NEXT_PUBLIC_API_URL",
		"NEXT_PUBLIC_API_BASE_URL",
		"NEXT_PUBLIC_BACKEND_URL",
		"NEXT_PUBLIC_SERVER_URL",
		"VITE_API_URL",
		"VITE_API_BASE_URL",
		"VITE_BACKEND_URL",
		"PUBLIC_API_URL",
		"PUBLIC_API_BASE_URL",
		"REACT_APP_API_URL",
		"REACT_APP_API_BASE_URL",
		"NUXT_PUBLIC_API_URL",
		"API_URL",
		"API_BASE_URL",
		"BACKEND_URL":
		return true
	default:
		return false
	}
}

func sanitizeAPIEndpoint(varName, raw string) (APIEndpointRef, bool) {
	if raw == "" || strings.Contains(raw, "${") {
		return APIEndpointRef{}, false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return APIEndpointRef{}, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return APIEndpointRef{}, false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return APIEndpointRef{}, false
	}
	// Strip userinfo, query params, and fragments so no embedded secret can leak.
	clean := &url.URL{
		Scheme: scheme,
		Host:   strings.ToLower(u.Host),
		Path:   strings.TrimRight(u.Path, "/"),
	}
	return APIEndpointRef{
		VarName: varName,
		URL:     clean.String(),
		Scheme:  scheme,
		Host:    host,
	}, true
}

func classifyStripeVarName(upper string) (kind string, ok bool) {
	if !strings.Contains(upper, "STRIPE") {
		return "", false
	}
	// Exclude non-API-key Stripe settings (webhook signing secrets don't encode
	// live vs test mode; price/product/portal IDs are not keys).
	for _, skip := range []string{"WEBHOOK", "SIGNING", "PRICE", "PRODUCT", "PORTAL", "CUSTOMER", "CLIENT_ID", "ACCOUNT_ID", "CONNECT", "CURRENCY", "TAX"} {
		if strings.Contains(upper, skip) {
			return "", false
		}
	}
	switch {
	case strings.Contains(upper, "PUBLISHABLE") || strings.HasSuffix(upper, "_PK") || strings.Contains(upper, "_PK_"):
		return "publishable", true
	case strings.Contains(upper, "RESTRICTED") || strings.HasSuffix(upper, "_RK") || strings.Contains(upper, "_RK_"):
		return "restricted", true
	case strings.Contains(upper, "SECRET") || strings.Contains(upper, "API_KEY") || strings.HasSuffix(upper, "_KEY") || strings.HasSuffix(upper, "_SK"):
		return "secret", true
	default:
		return "", false
	}
}

// classifyStripeKeyPrefix returns only the key kind and mode ("live"/"test"/"unknown").
// Never returns or copies any portion of the raw key.
func classifyStripeKeyPrefix(raw string) (kind string, mode StripeMode) {
	switch {
	case strings.HasPrefix(raw, "pk_live_"):
		return "publishable", StripeModeLive
	case strings.HasPrefix(raw, "pk_test_"):
		return "publishable", StripeModeTest
	case strings.HasPrefix(raw, "sk_live_"):
		return "secret", StripeModeLive
	case strings.HasPrefix(raw, "sk_test_"):
		return "secret", StripeModeTest
	case strings.HasPrefix(raw, "rk_live_"):
		return "restricted", StripeModeLive
	case strings.HasPrefix(raw, "rk_test_"):
		return "restricted", StripeModeTest
	default:
		return "", StripeModeUnknown
	}
}

func classifyClerkVarName(upper string) (kind string, ok bool) {
	if !strings.Contains(upper, "CLERK") {
		return "", false
	}
	for _, skip := range []string{"WEBHOOK", "SIGNING", "URL", "DOMAIN", "REDIRECT", "SIGN_IN", "SIGN_UP", "AFTER_", "PROXY", "JWKS", "ISSUER", "AUTHORIZED", "JWT"} {
		if strings.Contains(upper, skip) {
			return "", false
		}
	}
	switch {
	case strings.Contains(upper, "PUBLISHABLE") || strings.HasSuffix(upper, "_PK") || strings.Contains(upper, "_PK_"):
		return "publishable", true
	case strings.Contains(upper, "SECRET") || strings.Contains(upper, "API_KEY") || strings.HasSuffix(upper, "_KEY") || strings.HasSuffix(upper, "_SK"):
		return "secret", true
	default:
		return "", false
	}
}

// classifyClerkKeyPrefix extracts only (kind, mode, publicFrontendAPIHost).
// Raw secret keys are NEVER copied or retained. For public publishable keys
// (pk_live_<b64> / pk_test_<b64>), the base64 suffix encodes the public Clerk
// Frontend API domain (e.g. "clerk.formepdf.com$").
func classifyClerkKeyPrefix(raw string) (kind string, mode ClerkMode, feHost string) {
	switch {
	case strings.HasPrefix(raw, "pk_live_"):
		return "publishable", ClerkModeLive, decodeClerkPublishableHost(strings.TrimPrefix(raw, "pk_live_"))
	case strings.HasPrefix(raw, "pk_test_"):
		return "publishable", ClerkModeTest, decodeClerkPublishableHost(strings.TrimPrefix(raw, "pk_test_"))
	case strings.HasPrefix(raw, "sk_live_"):
		return "secret", ClerkModeLive, ""
	case strings.HasPrefix(raw, "sk_test_"):
		return "secret", ClerkModeTest, ""
	default:
		return "", ClerkModeUnknown, ""
	}
}

func decodeClerkPublishableHost(b64 string) string {
	b64 = strings.TrimSpace(b64)
	if b64 == "" {
		return ""
	}
	var decoded []byte
	var err error
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		decoded, err = enc.DecodeString(b64)
		if err == nil {
			break
		}
	}
	if err != nil {
		return ""
	}
	host := normalizeDomain(strings.TrimSuffix(strings.TrimSpace(string(decoded)), "$"))
	if host == "" || !strings.Contains(host, ".") || strings.ContainsAny(host, " /\t\r\n") {
		return ""
	}
	return host
}

func isEmailSenderVar(upper string) bool {
	switch upper {
	case "EMAIL_FROM",
		"FROM_EMAIL",
		"RESEND_FROM",
		"RESEND_FROM_EMAIL",
		"MAIL_FROM",
		"MAIL_FROM_ADDRESS",
		"SMTP_FROM",
		"SENDER_EMAIL",
		"DEFAULT_FROM_EMAIL":
		return true
	default:
		return false
	}
}

func extractEmailDomain(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.Contains(s, "${") {
		return "", false
	}
	if addr, err := mail.ParseAddress(s); err == nil && addr.Address != "" {
		s = addr.Address
	}
	at := strings.LastIndexByte(s, '@')
	if at <= 0 || at >= len(s)-1 {
		return "", false
	}
	dom := normalizeDomain(strings.Trim(s[at+1:], "> \"'"))
	if dom == "" || !strings.Contains(dom, ".") {
		return "", false
	}
	return dom, true
}

func isLoopbackOrLocalHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "0.0.0.0" {
		return true
	}
	return strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local")
}

// --- Deployments Provider (aggregates read-only Vercel & Railway deployments) ---

func init() {
	RegisterProvider("deployments", func(ctx context.Context, cfg RunConfig) Provider {
		return newDeploymentsProvider(cfg)
	})
}

type DeploymentsProvider struct {
	cfg RunConfig

	mu             sync.Mutex
	vercelLoaded   bool
	vercelDeploys  []DeploymentConfig
	vercelErr      error
	railwayLoaded  bool
	railwayDeploys []DeploymentConfig
	railwayErr     error
	consulted      map[string]bool
}

func newDeploymentsProvider(cfg RunConfig) *DeploymentsProvider {
	return &DeploymentsProvider{
		cfg:       cfg,
		consulted: map[string]bool{},
	}
}

func (p *DeploymentsProvider) Name() string { return "deployments" }

func (p *DeploymentsProvider) loadVercel(ctx context.Context) ([]DeploymentConfig, error) {
	p.mu.Lock()
	if p.vercelLoaded {
		ds, err := p.vercelDeploys, p.vercelErr
		p.mu.Unlock()
		return ds, err
	}
	p.mu.Unlock()

	tok := ResolveVercelToken(p.cfg.VercelToken)
	if tok == "" {
		err := errors.New("VERCEL_TOKEN not set (and no local vercel CLI auth.json found)")
		p.mu.Lock()
		p.vercelLoaded = true
		p.vercelErr = err
		p.consulted["vercel"] = true
		p.mu.Unlock()
		return nil, err
	}
	ds, err := ListVercelDeployments(ctx, tok, p.cfg.VercelTeamID)
	p.mu.Lock()
	if !p.vercelLoaded {
		p.vercelDeploys = ds
		p.vercelErr = err
		p.vercelLoaded = true
	}
	p.consulted["vercel"] = true
	ds, err = p.vercelDeploys, p.vercelErr
	p.mu.Unlock()
	return ds, err
}

func (p *DeploymentsProvider) loadRailway(ctx context.Context) ([]DeploymentConfig, error) {
	p.mu.Lock()
	if p.railwayLoaded {
		ds, err := p.railwayDeploys, p.railwayErr
		p.mu.Unlock()
		return ds, err
	}
	p.mu.Unlock()

	tok := ResolveRailwayToken(p.cfg.RailwayToken)
	if tok == "" {
		err := errors.New("RAILWAY_API_TOKEN (or RAILWAY_TOKEN) not set and no ~/.railway/config.json token found")
		p.mu.Lock()
		p.railwayLoaded = true
		p.railwayErr = err
		p.consulted["railway"] = true
		p.mu.Unlock()
		return nil, err
	}
	ds, err := ListRailwayDeployments(ctx, tok)
	p.mu.Lock()
	if !p.railwayLoaded {
		p.railwayDeploys = ds
		p.railwayErr = err
		p.railwayLoaded = true
	}
	p.consulted["railway"] = true
	ds, err = p.railwayDeploys, p.railwayErr
	p.mu.Unlock()
	return ds, err
}

// Deployment resolves a deployment ID ("vercel:<project>:<target>" or
// "railway:<project>/<env>/<service>") using only the required provider.
func (p *DeploymentsProvider) Deployment(ctx context.Context, id string) (DeploymentConfig, error) {
	want := strings.TrimSpace(id)
	low := strings.ToLower(want)
	var list []DeploymentConfig
	var err error
	switch {
	case strings.HasPrefix(low, "vercel:"):
		list, err = p.loadVercel(ctx)
	case strings.HasPrefix(low, "railway:"):
		list, err = p.loadRailway(ctx)
	default:
		// Search whichever providers have credentials configured.
		if ResolveVercelToken(p.cfg.VercelToken) != "" {
			if vd, vErr := p.loadVercel(ctx); vErr == nil {
				list = append(list, vd...)
			}
		}
		if ResolveRailwayToken(p.cfg.RailwayToken) != "" {
			if rd, rErr := p.loadRailway(ctx); rErr == nil {
				list = append(list, rd...)
			}
		}
		if len(list) == 0 {
			return DeploymentConfig{ID: want}, fmt.Errorf("unknown deployment ref %q (expected vercel:<project>:<target> or railway:<project>/<env>/<service>)", id)
		}
	}
	if err != nil {
		return DeploymentConfig{ID: want}, err
	}
	for _, d := range list {
		if strings.EqualFold(d.ID, want) {
			return d, nil
		}
	}
	return DeploymentConfig{ID: want, Found: false}, nil
}

// FindByDomain searches all available hosting providers (Vercel and Railway when
// credentials exist) for a deployment bound to host (custom or provider-assigned
// service domain such as *.up.railway.app).
func (p *DeploymentsProvider) FindByDomain(ctx context.Context, host string) (DeploymentConfig, bool) {
	want := normalizeDomain(host)
	if want == "" {
		return DeploymentConfig{}, false
	}
	matchesHost := func(d DeploymentConfig) bool {
		for _, dom := range d.Domains {
			if normalizeDomain(dom) == want {
				return true
			}
		}
		for _, dom := range d.ServiceDomains {
			if normalizeDomain(dom) == want {
				return true
			}
		}
		return false
	}
	if ResolveRailwayToken(p.cfg.RailwayToken) != "" {
		if rd, err := p.loadRailway(ctx); err == nil {
			for _, d := range rd {
				if matchesHost(d) {
					return d, true
				}
			}
		}
	}
	if ResolveVercelToken(p.cfg.VercelToken) != "" {
		if vd, err := p.loadVercel(ctx); err == nil {
			for _, d := range vd {
				if matchesHost(d) {
					return d, true
				}
			}
		}
	}
	return DeploymentConfig{}, false
}

func (p *DeploymentsProvider) Health() ProviderRead {
	p.mu.Lock()
	defer p.mu.Unlock()
	var okParts, errParts []string
	if p.consulted["vercel"] {
		if p.vercelErr != nil {
			errParts = append(errParts, "vercel: "+p.vercelErr.Error())
		} else {
			okParts = append(okParts, "vercel")
		}
	}
	if p.consulted["railway"] {
		if p.railwayErr != nil {
			errParts = append(errParts, "railway: "+p.railwayErr.Error())
		} else {
			okParts = append(okParts, "railway")
		}
	}
	if len(errParts) > 0 && len(okParts) == 0 {
		return ProviderRead{Provider: "deployments", Readable: false, Detail: strings.Join(errParts, "; ")}
	}
	if len(errParts) > 0 {
		return ProviderRead{Provider: "deployments", Readable: true, Detail: fmt.Sprintf("read %s (partial: %s)", strings.Join(okParts, ", "), strings.Join(errParts, "; "))}
	}
	if len(okParts) > 0 {
		return ProviderRead{Provider: "deployments", Readable: true, Detail: "read " + strings.Join(okParts, ", ")}
	}
	return ProviderRead{Provider: "deployments", Readable: true, Detail: "ready"}
}

func getDeploymentsProvider(ctx context.Context, p *Providers) (*DeploymentsProvider, error) {
	inst, err := p.Get(ctx, "deployments")
	if err != nil {
		return nil, err
	}
	dp, ok := inst.(*DeploymentsProvider)
	if !ok {
		return nil, errors.New("registered deployments provider has unexpected type")
	}
	return dp, nil
}
