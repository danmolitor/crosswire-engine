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
)

var (
	resendAPIBase    = "https://api.resend.com"
	resendHTTPClient = http.DefaultClient
)

// ResendDomainInfo is minimal identifying info from GET /domains.
type ResendDomainInfo struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Region string `json:"region"`
}

// ResendDNSRecord is one DNS record Resend expects for domain verification
// (SPF MX/TXT, DKIM TXT/CNAME, etc.).
type ResendDNSRecord struct {
	Record   string `json:"record"` // e.g. "SPF", "DKIM"
	Name     string `json:"name"`   // relative label ("send", "resend._domainkey") or FQDN
	Type     string `json:"type"`   // "MX", "TXT", "CNAME"
	Value    string `json:"value"`
	Status   string `json:"status"`
	Priority int    `json:"priority,omitempty"`
}

// ResendDomainState is what the Resend reader observes for a single domain.
type ResendDomainState struct {
	Ref     string            `json:"ref"`
	Found   bool              `json:"found"`
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Status  string            `json:"status"`
	Region  string            `json:"region"`
	Records []ResendDNSRecord `json:"records"`
}

type resendDomainsResp struct {
	Data []ResendDomainInfo `json:"data"`
}

// ListResendDomains lists all sending domains in the Resend account.
// Read-only: GET /domains.
func ListResendDomains(ctx context.Context, apiKey string) ([]ResendDomainInfo, error) {
	var resp resendDomainsResp
	if err := resendGet(ctx, apiKey, resendAPIBase+"/domains", &resp); err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// ReadResendDomain looks up a Resend domain by domain name or domain ID and
// fetches its required DNS verification records via GET /domains/{id}.
// Read-only. Missing domain returns ResendDomainState{Found: false}, nil.
func ReadResendDomain(ctx context.Context, apiKey, domainOrID string) (ResendDomainState, error) {
	st := ResendDomainState{Ref: domainOrID}
	domains, err := ListResendDomains(ctx, apiKey)
	if err != nil {
		return st, err
	}
	want := normalizeDomain(domainOrID)
	var match *ResendDomainInfo
	for i := range domains {
		if domains[i].ID == domainOrID || normalizeDomain(domains[i].Name) == want {
			match = &domains[i]
			break
		}
	}
	if match == nil {
		return st, nil
	}
	return ReadResendDomainByID(ctx, apiKey, match.ID)
}

// ReadResendDomainByID fetches GET /domains/{id}. Read-only.
func ReadResendDomainByID(ctx context.Context, apiKey, id string) (ResendDomainState, error) {
	st := ResendDomainState{Ref: id}
	var raw struct {
		ID      string            `json:"id"`
		Name    string            `json:"name"`
		Status  string            `json:"status"`
		Region  string            `json:"region"`
		Records []ResendDNSRecord `json:"records"`
	}
	u := resendAPIBase + "/domains/" + url.PathEscape(id)
	if err := resendGet(ctx, apiKey, u, &raw); err != nil {
		return st, err
	}
	if raw.ID == "" && raw.Name == "" {
		return st, nil
	}
	st.Found = true
	st.ID = raw.ID
	st.Name = normalizeDomain(raw.Name)
	st.Status = raw.Status
	st.Region = raw.Region
	st.Records = raw.Records
	return st, nil
}

func resendGet(ctx context.Context, apiKey, endpoint string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := resendHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("Resend API %d: API key rejected (needs domain read access)", resp.StatusCode)
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("Resend API %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.Unmarshal(body, dst)
}

// --- Resend Provider (registered via RegisterProvider) ---

func init() {
	RegisterProvider("resend", func(ctx context.Context, cfg RunConfig) Provider {
		return newResendProvider(cfg)
	})
}

type ResendProvider struct {
	apiKey  string
	initErr error

	mu      sync.Mutex
	domains map[string]resendDomainMemo
	readErr error
}

type resendDomainMemo struct {
	st  ResendDomainState
	err error
}

func newResendProvider(cfg RunConfig) *ResendProvider {
	p := &ResendProvider{domains: map[string]resendDomainMemo{}}
	key := cfg.ResendAPIKey
	if key == "" {
		key = os.Getenv("RESEND_API_KEY")
	}
	if key == "" {
		p.initErr = errors.New("RESEND_API_KEY not set")
		return p
	}
	p.apiKey = key
	return p
}

func (p *ResendProvider) Name() string { return "resend" }

func (p *ResendProvider) Domain(ctx context.Context, domainOrID string) (ResendDomainState, error) {
	if p.initErr != nil {
		return ResendDomainState{}, p.initErr
	}
	key := normalizeDomain(domainOrID)
	p.mu.Lock()
	if m, ok := p.domains[key]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ReadResendDomain(ctx, p.apiKey, domainOrID)
	p.mu.Lock()
	p.domains[key] = resendDomainMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

func (p *ResendProvider) Health() ProviderRead {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.initErr != nil:
		return ProviderRead{Provider: "resend", Readable: false, Detail: p.initErr.Error()}
	case p.readErr != nil:
		return ProviderRead{Provider: "resend", Readable: false, Detail: p.readErr.Error()}
	default:
		return ProviderRead{Provider: "resend", Readable: true, Detail: "API key accepted"}
	}
}

func readResendDomain(ctx context.Context, p *Providers, domainOrID string) (ResendDomainState, error) {
	inst, err := p.Get(ctx, "resend")
	if err != nil {
		return ResendDomainState{}, err
	}
	rp, ok := inst.(*ResendProvider)
	if !ok {
		return ResendDomainState{}, errors.New("registered resend provider has unexpected type")
	}
	return rp.Domain(ctx, domainOrID)
}
