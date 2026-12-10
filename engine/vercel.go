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
	"path/filepath"
	"strings"
	"sync"
)

var (
	vercelAPIBase    = "https://api.vercel.com"
	vercelHTTPClient = http.DefaultClient
)

// VercelDomainState captures what Vercel reports about a custom domain across
// GET /v9/projects/{id}/domains and GET /v6/domains/{domain}/config. Read-only.
type VercelDomainState struct {
	Domain            string   `json:"domain"`
	Found             bool     `json:"found"`
	ProjectID         string   `json:"project_id,omitempty"`
	ProjectName       string   `json:"project_name,omitempty"`
	Verified          bool     `json:"verified"`
	Misconfigured     bool     `json:"misconfigured"`
	RecommendedCNAMEs []string `json:"recommended_cnames,omitempty"`
	RecommendedIPv4s  []string `json:"recommended_ipv4s,omitempty"`
}

type vercelProjectsResp struct {
	Projects []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"projects"`
	Pagination struct {
		Next *int64 `json:"next"`
	} `json:"pagination"`
}

type vercelProjectDomainsResp struct {
	Domains []struct {
		Name     string `json:"name"`
		Verified bool   `json:"verified"`
	} `json:"domains"`
}

type vercelDomainConfigResp struct {
	Misconfigured    bool `json:"misconfigured"`
	RecommendedCNAME []struct {
		Rank  int           `json:"rank"`
		Value stringOrSlice `json:"value"`
	} `json:"recommendedCNAME"`
	RecommendedIPv4 []struct {
		Rank  int           `json:"rank"`
		Value stringOrSlice `json:"value"`
	} `json:"recommendedIPv4"`
}

// ListVercelCustomDomains lists all non-*.vercel.app custom domains across all
// projects visible to token (and optional teamID). Read-only.
func ListVercelCustomDomains(ctx context.Context, token, teamID string) ([]VercelDomainState, error) {
	var all []VercelDomainState
	var until *int64
	for page := 0; page < 20; page++ {
		q := url.Values{"limit": {"100"}}
		if teamID != "" {
			q.Set("teamId", teamID)
		}
		if until != nil {
			q.Set("until", fmt.Sprintf("%d", *until))
		}
		var pr vercelProjectsResp
		if err := vercelGet(ctx, token, vercelAPIBase+"/v9/projects?"+q.Encode(), &pr); err != nil {
			return nil, err
		}
		for _, proj := range pr.Projects {
			dq := url.Values{"limit": {"100"}}
			if teamID != "" {
				dq.Set("teamId", teamID)
			}
			var dr vercelProjectDomainsResp
			u := fmt.Sprintf("%s/v9/projects/%s/domains?%s", vercelAPIBase, url.PathEscape(proj.ID), dq.Encode())
			if err := vercelGet(ctx, token, u, &dr); err != nil {
				return nil, err
			}
			for _, d := range dr.Domains {
				dn := normalizeDomain(d.Name)
				if dn == "" || strings.HasSuffix(dn, ".vercel.app") {
					continue
				}
				all = append(all, VercelDomainState{
					Domain:      dn,
					Found:       true,
					ProjectID:   proj.ID,
					ProjectName: proj.Name,
					Verified:    d.Verified,
				})
			}
		}
		if pr.Pagination.Next == nil || len(pr.Projects) == 0 {
			break
		}
		until = pr.Pagination.Next
	}
	return all, nil
}

// ReadVercelDomainConfig enriches a Vercel custom domain with GET
// /v6/domains/{domain}/config (misconfigured + recommended CNAME/IPv4 targets).
func ReadVercelDomainConfig(ctx context.Context, token, teamID string, base VercelDomainState) (VercelDomainState, error) {
	q := url.Values{}
	if teamID != "" {
		q.Set("teamId", teamID)
	}
	if base.ProjectID != "" {
		q.Set("projectIdOrName", base.ProjectID)
	}
	u := fmt.Sprintf("%s/v6/domains/%s/config", vercelAPIBase, url.PathEscape(base.Domain))
	if enc := q.Encode(); enc != "" {
		u += "?" + enc
	}
	var cfg vercelDomainConfigResp
	if err := vercelGet(ctx, token, u, &cfg); err != nil {
		return base, err
	}
	base.Misconfigured = cfg.Misconfigured
	for _, rc := range cfg.RecommendedCNAME {
		for _, v := range rc.Value {
			if n := normalizeDomain(v); n != "" {
				base.RecommendedCNAMEs = append(base.RecommendedCNAMEs, n)
			}
		}
	}
	for _, ri := range cfg.RecommendedIPv4 {
		for _, v := range ri.Value {
			if s := strings.TrimSpace(v); s != "" {
				base.RecommendedIPv4s = append(base.RecommendedIPv4s, s)
			}
		}
	}
	return base, nil
}

func vercelGet(ctx context.Context, token, endpoint string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	resp, err := vercelHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("Vercel API %d: token rejected (check VERCEL_TOKEN / VERCEL_TEAM_ID)", resp.StatusCode)
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("Vercel API %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.Unmarshal(body, dst)
}

// --- Vercel Provider ---

func init() {
	RegisterProvider("vercel", func(ctx context.Context, cfg RunConfig) Provider {
		return newVercelProvider(cfg)
	})
}

type VercelProvider struct {
	token   string
	teamID  string
	initErr error

	mu          sync.Mutex
	listed      bool
	listCache   []VercelDomainState
	listErr     error
	domainCache map[string]vercelDomainMemo
	readErr     error
}

type vercelDomainMemo struct {
	st  VercelDomainState
	err error
}

// ResolveVercelToken returns the Vercel token using standard precedence:
// explicit RunConfig > VERCEL_TOKEN env > local `vercel login` auth.json.
// Strictly read-only; never logs or persists tokens.
func ResolveVercelToken(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if tok := os.Getenv("VERCEL_TOKEN"); tok != "" {
		return tok
	}
	return readVercelCLIToken(vercelAuthPaths())
}

func vercelAuthPaths() []string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	var paths []string
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		paths = append(paths, filepath.Join(xdg, "com.vercel.cli", "auth.json"))
	}
	paths = append(paths,
		filepath.Join(home, "Library", "Application Support", "com.vercel.cli", "auth.json"),
		filepath.Join(home, ".local", "share", "com.vercel.cli", "auth.json"),
		filepath.Join(home, ".config", "vercel", "auth.json"),
	)
	return paths
}

func readVercelCLIToken(paths []string) string {
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var doc struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(b, &doc); err == nil && strings.TrimSpace(doc.Token) != "" {
			return strings.TrimSpace(doc.Token)
		}
	}
	return ""
}

func newVercelProvider(cfg RunConfig) *VercelProvider {
	p := &VercelProvider{domainCache: map[string]vercelDomainMemo{}}
	tok := ResolveVercelToken(cfg.VercelToken)
	if tok == "" {
		p.initErr = errors.New("VERCEL_TOKEN not set (and no local vercel CLI auth.json found)")
		return p
	}
	p.token = tok
	p.teamID = cfg.VercelTeamID
	if p.teamID == "" {
		p.teamID = os.Getenv("VERCEL_TEAM_ID")
	}
	return p
}

func (p *VercelProvider) Name() string { return "vercel" }

func (p *VercelProvider) Domain(ctx context.Context, domain string) (VercelDomainState, error) {
	if p.initErr != nil {
		return VercelDomainState{}, p.initErr
	}
	want := normalizeDomain(domain)

	p.mu.Lock()
	if m, ok := p.domainCache[want]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	if !p.listed {
		p.mu.Unlock()
		list, err := ListVercelCustomDomains(ctx, p.token, p.teamID)
		p.mu.Lock()
		if !p.listed {
			p.listCache = list
			p.listErr = err
			p.listed = true
			if err != nil && p.readErr == nil {
				p.readErr = err
			}
		}
	}
	list := p.listCache
	lErr := p.listErr
	p.mu.Unlock()

	if lErr != nil {
		return VercelDomainState{Domain: want}, lErr
	}

	var matched *VercelDomainState
	for i := range list {
		if list[i].Domain == want {
			c := list[i]
			matched = &c
			break
		}
	}
	if matched == nil {
		return VercelDomainState{Domain: want, Found: false}, nil
	}

	st, err := ReadVercelDomainConfig(ctx, p.token, p.teamID, *matched)
	p.mu.Lock()
	p.domainCache[want] = vercelDomainMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

func (p *VercelProvider) Health() ProviderRead {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.initErr != nil:
		return ProviderRead{Provider: "vercel", Readable: false, Detail: p.initErr.Error()}
	case p.readErr != nil:
		return ProviderRead{Provider: "vercel", Readable: false, Detail: p.readErr.Error()}
	default:
		return ProviderRead{Provider: "vercel", Readable: true, Detail: "token accepted"}
	}
}

func readVercelDomain(ctx context.Context, p *Providers, domain string) (VercelDomainState, error) {
	inst, err := p.Get(ctx, "vercel")
	if err != nil {
		return VercelDomainState{}, err
	}
	vp, ok := inst.(*VercelProvider)
	if !ok {
		return VercelDomainState{}, errors.New("registered vercel provider has unexpected type")
	}
	return vp.Domain(ctx, domain)
}
