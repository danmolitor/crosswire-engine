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
	stripeAPIBase    = "https://api.stripe.com/v1"
	stripeHTTPClient = http.DefaultClient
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

// ProbeHTTPHead issues a read-only, non-mutating HEAD request to rawURL without
// following redirects. Used to detect 5xx gateway/origin failures on webhook
// destinations without invoking POST handlers.
func ProbeHTTPHead(ctx context.Context, rawURL string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "Crosswire-Verifier/1.0 (read-only)")

	cli := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, nil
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
	headProbes map[string]headProbeMemo
	readErr    error
}

type headProbeMemo struct {
	status int
	err    error
}

func newStripeProvider(cfg RunConfig) *StripeProvider {
	p := &StripeProvider{headProbes: map[string]headProbeMemo{}}
	key := cfg.StripeAPIKey
	if key == "" {
		key = os.Getenv("STRIPE_API_KEY")
	}
	if key == "" {
		p.initErr = errors.New("STRIPE_API_KEY not set")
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

func (p *StripeProvider) HeadStatus(ctx context.Context, rawURL string) (int, error) {
	p.mu.Lock()
	if m, ok := p.headProbes[rawURL]; ok {
		p.mu.Unlock()
		return m.status, m.err
	}
	p.mu.Unlock()

	code, err := ProbeHTTPHead(ctx, rawURL)
	p.mu.Lock()
	p.headProbes[rawURL] = headProbeMemo{status: code, err: err}
	p.mu.Unlock()
	return code, err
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
