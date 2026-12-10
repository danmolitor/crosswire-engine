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
		Name      string `json:"name"`
		Verified  bool   `json:"verified"`
		GitBranch string `json:"gitBranch"`
	} `json:"domains"`
}

type vercelProjectEnvsResp struct {
	Envs []struct {
		Key       string   `json:"key"`
		Value     string   `json:"value"`
		Type      string   `json:"type"`   // "plain", "encrypted", "sensitive", "system"
		Target    []string `json:"target"` // ["production"], ["preview"], ["development"]
		UpdatedAt int64    `json:"updatedAt"`
	} `json:"envs"`
}

type vercelDeploymentsResp struct {
	Deployments []struct {
		UID     string `json:"uid"`
		URL     string `json:"url"`
		Created int64  `json:"created"`
		Ready   int64  `json:"ready"`
		Target  string `json:"target"`
	} `json:"deployments"`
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

// ListVercelDeployments reads projects, custom domains, project environment
// metadata, and latest READY deployment timestamps from Vercel (read-only).
// Raw environment values are classified immediately at this adapter boundary
// via ClassifyEnvVars and never stored on DeploymentConfig.
func ListVercelDeployments(ctx context.Context, token, teamID string) ([]DeploymentConfig, error) {
	type projectInfo struct {
		ID   string
		Name string
	}
	var projects []projectInfo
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
			projects = append(projects, projectInfo{ID: proj.ID, Name: proj.Name})
		}
		if pr.Pagination.Next == nil || len(pr.Projects) == 0 {
			break
		}
		until = pr.Pagination.Next
	}
	if len(projects) == 0 {
		return nil, nil
	}

	results := make([][]DeploymentConfig, len(projects))
	errs := make([]error, len(projects))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, proj := range projects {
		wg.Add(1)
		go func(idx int, id, name string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ds, err := readVercelProjectDeployments(ctx, token, teamID, id, name)
			results[idx] = ds
			errs[idx] = err
		}(i, proj.ID, proj.Name)
	}
	wg.Wait()

	var all []DeploymentConfig
	for i := range results {
		if errs[i] != nil {
			if strings.Contains(errs[i].Error(), "401") || strings.Contains(errs[i].Error(), "403") {
				return nil, errs[i]
			}
			continue
		}
		all = append(all, results[i]...)
	}
	return all, nil
}

func readVercelProjectDeployments(ctx context.Context, token, teamID, projectID, projectName string) ([]DeploymentConfig, error) {
	q := url.Values{"limit": {"100"}}
	if teamID != "" {
		q.Set("teamId", teamID)
	}

	// 1. Custom domains bound to production (no gitBranch) vs preview (gitBranch set).
	var dr vercelProjectDomainsResp
	du := fmt.Sprintf("%s/v9/projects/%s/domains?%s", vercelAPIBase, url.PathEscape(projectID), q.Encode())
	if err := vercelGet(ctx, token, du, &dr); err != nil {
		return nil, err
	}
	prodDomains := []string{}
	previewDomains := []string{}
	for _, d := range dr.Domains {
		dn := normalizeDomain(d.Name)
		if dn == "" || strings.HasSuffix(dn, ".vercel.app") {
			continue
		}
		if strings.TrimSpace(d.GitBranch) == "" {
			prodDomains = append(prodDomains, dn)
		} else {
			previewDomains = append(previewDomains, dn)
		}
	}

	// 2. Project env vars — request decrypt=true so encrypted vars can be
	// classified in memory (sensitive vars are never returned by Vercel).
	// If decrypt=true is rejected on a narrower token, fall back to undecrypted.
	envQ := url.Values{"decrypt": {"true"}}
	if teamID != "" {
		envQ.Set("teamId", teamID)
	}
	var er vercelProjectEnvsResp
	eu := fmt.Sprintf("%s/v9/projects/%s/env?%s", vercelAPIBase, url.PathEscape(projectID), envQ.Encode())
	if err := vercelGet(ctx, token, eu, &er); err != nil {
		plainQ := url.Values{}
		if teamID != "" {
			plainQ.Set("teamId", teamID)
		}
		pu := fmt.Sprintf("%s/v9/projects/%s/env", vercelAPIBase, url.PathEscape(projectID))
		if enc := plainQ.Encode(); enc != "" {
			pu += "?" + enc
		}
		if err2 := vercelGet(ctx, token, pu, &er); err2 != nil {
			// Still emit domain-only deployment metadata if env read isn't permitted.
			er = vercelProjectEnvsResp{}
		}
	}

	rawByTarget := map[string][]RawEnvVar{}
	for _, ev := range er.Envs {
		hidden := strings.EqualFold(ev.Type, "sensitive") ||
			(strings.EqualFold(ev.Type, "encrypted") && strings.TrimSpace(ev.Value) == "")
		rv := RawEnvVar{
			Key:       ev.Key,
			Value:     ev.Value,
			Hidden:    hidden,
			UpdatedAt: ev.UpdatedAt,
		}
		for _, t := range ev.Target {
			tl := strings.ToLower(strings.TrimSpace(t))
			if tl == "production" || tl == "preview" {
				rawByTarget[tl] = append(rawByTarget[tl], rv)
			}
		}
	}

	buildTarget := func(target string, domains []string) (DeploymentConfig, bool) {
		rawVars := rawByTarget[target]
		if len(domains) == 0 && len(rawVars) == 0 {
			return DeploymentConfig{}, false
		}
		// 3. Latest READY deployment for freshness comparison (best-effort).
		var activeID string
		var activeAt int64
		depQ := url.Values{"projectId": {projectID}, "target": {target}, "state": {"READY"}, "limit": {"1"}}
		if teamID != "" {
			depQ.Set("teamId", teamID)
		}
		var depResp vercelDeploymentsResp
		if err := vercelGet(ctx, token, vercelAPIBase+"/v6/deployments?"+depQ.Encode(), &depResp); err == nil && len(depResp.Deployments) > 0 {
			activeID = depResp.Deployments[0].UID
			activeAt = depResp.Deployments[0].Ready
			if activeAt == 0 {
				activeAt = depResp.Deployments[0].Created
			}
		}

		// Classify at adapter boundary; rawVars are discarded immediately after.
		classified := ClassifyEnvVars(rawVars, activeAt)
		return DeploymentConfig{
			ID:              fmt.Sprintf("vercel:%s:%s", projectName, target),
			Provider:        "vercel",
			ProjectID:       projectID,
			Project:         projectName,
			Environment:     target,
			EnvClass:        ClassifyProviderEnv("vercel", target),
			Domains:         domains,
			ConfigScope:     ConfigScopeProjectConfig,
			ActiveDeployID:  activeID,
			ActiveDeployAt:  activeAt,
			EnvUpdatedAfter: classified.EnvUpdatedAfter,
			APIEndpoints:    classified.APIEndpoints,
			StripeKeys:      classified.StripeKeys,
			ClerkKeys:       classified.ClerkKeys,
			EmailSenders:    classified.EmailSenders,
			HiddenVarNames:  classified.HiddenVarNames,
			Found:           true,
		}, true
	}

	var out []DeploymentConfig
	if dc, ok := buildTarget("production", prodDomains); ok {
		out = append(out, dc)
	}
	if dc, ok := buildTarget("preview", previewDomains); ok {
		out = append(out, dc)
	}
	return out, nil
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
