package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	stripeAPIBase      = "https://api.stripe.com/v1"
	stripeHTTPClient   = http.DefaultClient
	webhookProbeClient = &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
)

// StripeWebhookState is what the Stripe reader observes about one registered
// webhook endpoint. Read-only. Signing secrets are deliberately NOT decoded.
type StripeWebhookState struct {
	Ref           string   `json:"ref"`
	Found         bool     `json:"found"`
	ID            string   `json:"id"`
	URL           string   `json:"url"`
	Status        string   `json:"status"` // "enabled" or "disabled"
	EnabledEvents []string `json:"enabled_events,omitempty"`
}

type stripeWebhookListResp struct {
	Data []struct {
		ID            string   `json:"id"`
		URL           string   `json:"url"`
		Status        string   `json:"status"`
		EnabledEvents []string `json:"enabled_events"`
	} `json:"data"`
	HasMore bool `json:"has_more"`
}

// ListStripeWebhooks lists all webhook endpoints visible to the Stripe key
// (paginated). Read-only: requires only `Webhook Endpoints: Read` on a
// restricted key (`rk_live_...` / `rk_test_...`).
func ListStripeWebhooks(ctx context.Context, apiKey string) ([]StripeWebhookState, error) {
	var all []StripeWebhookState
	startingAfter := ""
	for page := 0; page < 50; page++ {
		u := stripeAPIBase + "/webhook_endpoints?limit=100"
		if startingAfter != "" {
			u += "&starting_after=" + url.QueryEscape(startingAfter)
		}
		var resp stripeWebhookListResp
		if err := stripeGet(ctx, apiKey, u, &resp); err != nil {
			return nil, err
		}
		for _, item := range resp.Data {
			all = append(all, StripeWebhookState{
				Ref:           item.ID,
				Found:         true,
				ID:            item.ID,
				URL:           item.URL,
				Status:        item.Status,
				EnabledEvents: item.EnabledEvents,
			})
		}
		if !resp.HasMore || len(resp.Data) == 0 {
			break
		}
		startingAfter = resp.Data[len(resp.Data)-1].ID
	}
	return all, nil
}

func stripeGet(ctx context.Context, apiKey, endpoint string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := stripeHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("Stripe API %d: key rejected (needs Webhook Endpoints: Read)", resp.StatusCode)
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("Stripe API %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.Unmarshal(body, dst)
}

// WebhookHTTPProbeState captures strictly read-only HEAD (and when HEAD returns
// 404, OPTIONS) observations for a webhook URL. Separating HEAD 404 + OPTIONS 404
// from HEAD 405 / OPTIONS Allow: POST prevents a nonexistent webhook route from
// falsely passing.
type WebhookHTTPProbeState struct {
	HeadStatus    int    `json:"head_status"`
	HeadAllow     string `json:"head_allow,omitempty"`
	HeadLocation  string `json:"head_location,omitempty"`
	OptionsStatus int    `json:"options_status,omitempty"`
	OptionsAllow  string `json:"options_allow,omitempty"`
	OptionsErr    string `json:"options_err,omitempty"`
}

// ProbeWebhookHTTP issues a read-only HEAD request (no redirects). If HEAD
// returns 404, it also issues a read-only OPTIONS request to distinguish a
// truly missing route (OPTIONS 404) from a POST-only handler (OPTIONS with
// Allow: POST) or an ambiguous global OPTIONS responder (no Allow header).
func ProbeWebhookHTTP(ctx context.Context, rawURL string) (WebhookHTTPProbeState, error) {
	var st WebhookHTTPProbeState
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return st, err
	}
	req.Header.Set("User-Agent", "Crosswire-Verifier/1.0 (read-only)")

	resp, err := webhookProbeClient.Do(req)
	if err != nil {
		return st, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()

	st.HeadStatus = resp.StatusCode
	st.HeadAllow = strings.TrimSpace(resp.Header.Get("Allow"))
	st.HeadLocation = strings.TrimSpace(resp.Header.Get("Location"))

	if st.HeadStatus == http.StatusNotFound {
		optReq, oErr := http.NewRequestWithContext(ctx, http.MethodOptions, rawURL, nil)
		if oErr != nil {
			st.OptionsErr = oErr.Error()
			return st, nil
		}
		optReq.Header.Set("User-Agent", "Crosswire-Verifier/1.0 (read-only)")
		optResp, oErr := webhookProbeClient.Do(optReq)
		if oErr != nil {
			st.OptionsErr = oErr.Error()
			return st, nil
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(optResp.Body, 4096))
		optResp.Body.Close()
		st.OptionsStatus = optResp.StatusCode
		st.OptionsAllow = strings.TrimSpace(optResp.Header.Get("Allow"))
	}

	return st, nil
}

// --- Stripe Provider ---

func init() {
	RegisterProvider("stripe", func(ctx context.Context, cfg RunConfig) Provider {
		return newStripeProvider(cfg)
	})
}

type StripeProvider struct {
	apiKey  string
	initErr error

	mu         sync.Mutex
	loaded     bool
	webhooks   []StripeWebhookState
	loadErr    error
	httpProbes map[string]webhookProbeMemo
	readErr    error
}

type webhookProbeMemo struct {
	st  WebhookHTTPProbeState
	err error
}

// ResolveStripeKey returns the Stripe read-only API key using precedence:
// explicit RunConfig > CROSSWIRE_STRIPE_KEY > STRIPE_API_KEY.
// Deterministically refuses full-access root secret keys (sk_live_* / sk_test_*)
// so Crosswire enforces least privilege at the boundary.
func ResolveStripeKey(explicit string) (string, error) {
	key := strings.TrimSpace(explicit)
	if key == "" {
		key = strings.TrimSpace(os.Getenv("CROSSWIRE_STRIPE_KEY"))
	}
	if key == "" {
		key = strings.TrimSpace(os.Getenv("STRIPE_API_KEY"))
	}
	if key == "" {
		return "", nil
	}
	if strings.HasPrefix(key, "sk_live_") || strings.HasPrefix(key, "sk_test_") {
		return "", errors.New("refusing full-access Stripe secret key (sk_*) — create a read-only restricted key (rk_live_... with Webhook Endpoints: Read) and set CROSSWIRE_STRIPE_KEY")
	}
	return key, nil
}

func newStripeProvider(cfg RunConfig) *StripeProvider {
	p := &StripeProvider{httpProbes: map[string]webhookProbeMemo{}}
	key, err := ResolveStripeKey(cfg.StripeAPIKey)
	if err != nil {
		p.initErr = err
		return p
	}
	if key == "" {
		p.initErr = errors.New("CROSSWIRE_STRIPE_KEY (or STRIPE_API_KEY) not set")
		return p
	}
	p.apiKey = key
	return p
}

func (p *StripeProvider) Name() string { return "stripe" }

func (p *StripeProvider) Webhook(ctx context.Context, idOrURL string) (StripeWebhookState, error) {
	if p.initErr != nil {
		return StripeWebhookState{}, p.initErr
	}
	p.mu.Lock()
	if !p.loaded {
		p.mu.Unlock()
		list, err := ListStripeWebhooks(ctx, p.apiKey)
		p.mu.Lock()
		if !p.loaded {
			p.webhooks = list
			p.loadErr = err
			p.loaded = true
			if err != nil && p.readErr == nil {
				p.readErr = err
			}
		}
	}
	list := p.webhooks
	err := p.loadErr
	p.mu.Unlock()

	if err != nil {
		return StripeWebhookState{Ref: idOrURL}, err
	}
	want := strings.TrimSpace(idOrURL)
	for _, w := range list {
		if w.ID == want || strings.EqualFold(strings.TrimSuffix(w.URL, "/"), strings.TrimSuffix(want, "/")) {
			return w, nil
		}
	}
	return StripeWebhookState{Ref: idOrURL, Found: false}, nil
}

func (p *StripeProvider) ProbeHTTP(ctx context.Context, rawURL string) (WebhookHTTPProbeState, error) {
	p.mu.Lock()
	if m, ok := p.httpProbes[rawURL]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ProbeWebhookHTTP(ctx, rawURL)
	p.mu.Lock()
	p.httpProbes[rawURL] = webhookProbeMemo{st: st, err: err}
	p.mu.Unlock()
	return st, err
}

func (p *StripeProvider) Health() ProviderRead {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.initErr != nil:
		return ProviderRead{Provider: "stripe", Readable: false, Detail: p.initErr.Error()}
	case p.readErr != nil:
		return ProviderRead{Provider: "stripe", Readable: false, Detail: p.readErr.Error()}
	default:
		return ProviderRead{Provider: "stripe", Readable: true, Detail: "API key accepted (read-only)"}
	}
}

func getStripeProvider(ctx context.Context, p *Providers) (*StripeProvider, error) {
	inst, err := p.Get(ctx, "stripe")
	if err != nil {
		return nil, err
	}
	sp, ok := inst.(*StripeProvider)
	if !ok {
		return nil, errors.New("registered stripe provider has unexpected type")
	}
	return sp, nil
}
