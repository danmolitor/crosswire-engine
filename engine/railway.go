package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	railwayGraphQLURL = "https://backboard.railway.com/graphql/v2"
	railwayHTTPClient = http.DefaultClient
)

// RailwayDNSRecord is one DNS record Railway expects for a custom domain.
type RailwayDNSRecord struct {
	Hostlabel     string `json:"hostlabel"`
	RequiredValue string `json:"requiredValue"`
	CurrentValue  string `json:"currentValue"`
	RecordType    string `json:"recordType"`
	Status        string `json:"status"`
}

// RailwayDomainState captures what Railway GraphQL v2 reports about a custom
// domain. Read-only.
type RailwayDomainState struct {
	Domain            string             `json:"domain"`
	Found             bool               `json:"found"`
	ID                string             `json:"id,omitempty"`
	ProjectID         string             `json:"project_id,omitempty"`
	ProjectName       string             `json:"project_name,omitempty"`
	EnvironmentName   string             `json:"environment_name,omitempty"`
	ServiceName       string             `json:"service_name,omitempty"`
	CertificateStatus string             `json:"certificate_status,omitempty"`
	DNSRecords        []RailwayDNSRecord `json:"dns_records,omitempty"`
}

const railwayWorkspacesProjectsQuery = `query {
  me {
    workspaces {
      projects {
        edges {
          node {
            id
            name
            environments { edges { node { id name } } }
            services { edges { node { id name } } }
          }
        }
      }
    }
  }
}`

const railwayProjectsQuery = `query {
  projects {
    edges {
      node {
        id
        name
        environments { edges { node { id name } } }
        services { edges { node { id name } } }
      }
    }
  }
}`

type railwayProjectNode struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Environments struct {
		Edges []struct {
			Node struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"node"`
		} `json:"edges"`
	} `json:"environments"`
	Services struct {
		Edges []struct {
			Node struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"node"`
		} `json:"edges"`
	} `json:"services"`
}

const railwayDomainsQuery = `query($projectId: String!, $environmentId: String!, $serviceId: String!) {
  domains(projectId: $projectId, environmentId: $environmentId, serviceId: $serviceId) {
    customDomains {
      id
      domain
      status {
        certificateStatus
        dnsRecords {
          hostlabel
          requiredValue
          currentValue
          recordType
          status
        }
      }
    }
  }
}`

const railwayDeployDomainsQuery = `query($projectId: String!, $environmentId: String!, $serviceId: String!) {
  domains(projectId: $projectId, environmentId: $environmentId, serviceId: $serviceId) {
    customDomains {
      domain
    }
    serviceDomains {
      domain
    }
  }
}`

const railwayVariablesQuery = `query($projectId: String!, $environmentId: String!, $serviceId: String!) {
  variables(projectId: $projectId, environmentId: $environmentId, serviceId: $serviceId)
}`

const railwayLatestDeployQuery = `query($projectId: String!, $environmentId: String!, $serviceId: String!) {
  deployments(input: { projectId: $projectId, environmentId: $environmentId, serviceId: $serviceId }, first: 1) {
    edges {
      node {
        id
        status
        createdAt
      }
    }
  }
}`

type railwayServiceKey struct {
	projectID   string
	projectName string
	envID       string
	envName     string
	serviceID   string
	serviceName string
}

func flattenRailwayServiceKeys(projects []railwayProjectNode) []railwayServiceKey {
	var keys []railwayServiceKey
	for _, proj := range projects {
		for _, ee := range proj.Environments.Edges {
			for _, se := range proj.Services.Edges {
				keys = append(keys, railwayServiceKey{
					projectID:   proj.ID,
					projectName: proj.Name,
					envID:       ee.Node.ID,
					envName:     ee.Node.Name,
					serviceID:   se.Node.ID,
					serviceName: se.Node.Name,
				})
			}
		}
	}
	return keys
}

// ListRailwayCustomDomains queries Railway GraphQL v2 (read-only) in parallel
// across all accessible workspaces, projects, environments, and services and
// returns every configured custom domain with its required DNS records and
// certificate status.
func ListRailwayCustomDomains(ctx context.Context, token string) ([]RailwayDomainState, error) {
	projects, err := listRailwayProjects(ctx, token)
	if err != nil {
		return nil, err
	}
	keys := flattenRailwayServiceKeys(projects)
	if len(keys) == 0 {
		return nil, nil
	}

	perKey := make([][]RailwayDomainState, len(keys))
	errs := make([]error, len(keys))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, k := range keys {
		wg.Add(1)
		go func(idx int, k railwayServiceKey) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			var domResp struct {
				Domains struct {
					CustomDomains []struct {
						ID     string `json:"id"`
						Domain string `json:"domain"`
						Status struct {
							CertificateStatus string             `json:"certificateStatus"`
							DNSRecords        []RailwayDNSRecord `json:"dnsRecords"`
						} `json:"status"`
					} `json:"customDomains"`
				} `json:"domains"`
			}
			vars := map[string]any{
				"projectId":     k.projectID,
				"environmentId": k.envID,
				"serviceId":     k.serviceID,
			}
			if err := railwayGraphQL(ctx, token, railwayDomainsQuery, vars, &domResp); err != nil {
				errs[idx] = err
				return
			}
			var found []RailwayDomainState
			for _, cd := range domResp.Domains.CustomDomains {
				dn := normalizeDomain(cd.Domain)
				if dn == "" {
					continue
				}
				found = append(found, RailwayDomainState{
					Domain:            dn,
					Found:             true,
					ID:                cd.ID,
					ProjectID:         k.projectID,
					ProjectName:       k.projectName,
					EnvironmentName:   k.envName,
					ServiceName:       k.serviceName,
					CertificateStatus: cd.Status.CertificateStatus,
					DNSRecords:        cd.Status.DNSRecords,
				})
			}
			perKey[idx] = found
		}(i, k)
	}
	wg.Wait()

	var out []RailwayDomainState
	for i := range perKey {
		if errs[i] != nil {
			if strings.Contains(errs[i].Error(), "401") || strings.Contains(errs[i].Error(), "403") {
				return nil, errs[i]
			}
			continue
		}
		out = append(out, perKey[i]...)
	}
	return out, nil
}

// ListRailwayDeployments reads custom domains, service variables, and latest
// deployment metadata across Railway services (read-only, parallelized).
// Raw environment variable values are classified immediately at this adapter
// boundary via ClassifyEnvVars and never stored on DeploymentConfig.
func ListRailwayDeployments(ctx context.Context, token string) ([]DeploymentConfig, error) {
	projects, err := listRailwayProjects(ctx, token)
	if err != nil {
		return nil, err
	}
	keys := flattenRailwayServiceKeys(projects)
	if len(keys) == 0 {
		return nil, nil
	}

	results := make([]*DeploymentConfig, len(keys))
	errs := make([]error, len(keys))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup

	for i, k := range keys {
		wg.Add(1)
		go func(idx int, k railwayServiceKey) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			vars := map[string]any{
				"projectId":     k.projectID,
				"environmentId": k.envID,
				"serviceId":     k.serviceID,
			}

			// 1. Custom and provider-assigned service domains (*.up.railway.app).
			var domResp struct {
				Domains struct {
					CustomDomains []struct {
						Domain string `json:"domain"`
					} `json:"customDomains"`
					ServiceDomains []struct {
						Domain string `json:"domain"`
					} `json:"serviceDomains"`
				} `json:"domains"`
			}
			if err := railwayGraphQL(ctx, token, railwayDeployDomainsQuery, vars, &domResp); err != nil {
				errs[idx] = err
				return
			}
			var domains, serviceDomains []string
			for _, cd := range domResp.Domains.CustomDomains {
				if dn := normalizeDomain(cd.Domain); dn != "" {
					domains = append(domains, dn)
				}
			}
			for _, sd := range domResp.Domains.ServiceDomains {
				if dn := normalizeDomain(sd.Domain); dn != "" {
					serviceDomains = append(serviceDomains, dn)
				}
			}

			// 2. Service variables (classified immediately in memory — raw secrets discarded).
			var varResp struct {
				Variables map[string]string `json:"variables"`
			}
			var rawVars []RawEnvVar
			if err := railwayGraphQL(ctx, token, railwayVariablesQuery, vars, &varResp); err == nil {
				rawVars = make([]RawEnvVar, 0, len(varResp.Variables))
				for key, val := range varResp.Variables {
					rawVars = append(rawVars, RawEnvVar{Key: key, Value: val})
				}
			} else if strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "403") {
				errs[idx] = err
				return
			}

			// 3. Latest deployment metadata (best-effort).
			var activeID string
			var activeAt int64
			var depResp struct {
				Deployments struct {
					Edges []struct {
						Node struct {
							ID        string `json:"id"`
							Status    string `json:"status"`
							CreatedAt string `json:"createdAt"`
						} `json:"node"`
					} `json:"edges"`
				} `json:"deployments"`
			}
			if err := railwayGraphQL(ctx, token, railwayLatestDeployQuery, vars, &depResp); err == nil && len(depResp.Deployments.Edges) > 0 {
				node := depResp.Deployments.Edges[0].Node
				activeID = node.ID
				if t, parseErr := parseRFC3339Millis(node.CreatedAt); parseErr == nil {
					activeAt = t
				}
			}

			classified := ClassifyEnvVars(rawVars, activeAt)
			if len(domains) == 0 && len(serviceDomains) == 0 && len(classified.APIEndpoints) == 0 &&
				len(classified.StripeKeys) == 0 && len(classified.ClerkKeys) == 0 && len(classified.EmailSenders) == 0 {
				return
			}

			dc := DeploymentConfig{
				ID:              fmt.Sprintf("railway:%s/%s/%s", k.projectName, k.envName, k.serviceName),
				Provider:        "railway",
				ProjectID:       k.projectID,
				Project:         k.projectName,
				Service:         k.serviceName,
				Environment:     k.envName,
				EnvClass:        ClassifyProviderEnv("railway", k.envName),
				Domains:         domains,
				ServiceDomains:  serviceDomains,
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
			}
			results[idx] = &dc
		}(i, k)
	}
	wg.Wait()

	var out []DeploymentConfig
	for i := range results {
		if errs[i] != nil {
			if strings.Contains(errs[i].Error(), "401") || strings.Contains(errs[i].Error(), "403") {
				return nil, errs[i]
			}
			continue
		}
		if results[i] != nil {
			out = append(out, *results[i])
		}
	}
	return out, nil
}

func parseRFC3339Millis(s string) (int64, error) {
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
	if err != nil {
		t, err = time.Parse(time.RFC3339, strings.TrimSpace(s))
		if err != nil {
			return 0, err
		}
	}
	return t.UnixMilli(), nil
}

func listRailwayProjects(ctx context.Context, token string) ([]railwayProjectNode, error) {
	// Prefer me.workspaces.projects (works for both `railway login` OAuth tokens
	// and account tokens), falling back to root `projects` for workspace-scoped tokens.
	var wsResp struct {
		Me struct {
			Workspaces []struct {
				Projects struct {
					Edges []struct {
						Node railwayProjectNode `json:"node"`
					} `json:"edges"`
				} `json:"projects"`
			} `json:"workspaces"`
		} `json:"me"`
	}
	wsErr := railwayGraphQL(ctx, token, railwayWorkspacesProjectsQuery, nil, &wsResp)
	if wsErr == nil {
		var out []railwayProjectNode
		seen := map[string]bool{}
		for _, ws := range wsResp.Me.Workspaces {
			for _, pe := range ws.Projects.Edges {
				if pe.Node.ID != "" && !seen[pe.Node.ID] {
					seen[pe.Node.ID] = true
					out = append(out, pe.Node)
				}
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}

	var projResp struct {
		Projects struct {
			Edges []struct {
				Node railwayProjectNode `json:"node"`
			} `json:"edges"`
		} `json:"projects"`
	}
	if err := railwayGraphQL(ctx, token, railwayProjectsQuery, nil, &projResp); err != nil {
		if wsErr != nil {
			return nil, wsErr
		}
		return nil, err
	}
	out := make([]railwayProjectNode, 0, len(projResp.Projects.Edges))
	for _, pe := range projResp.Projects.Edges {
		out = append(out, pe.Node)
	}
	return out, nil
}

func railwayGraphQL(ctx context.Context, token, query string, variables map[string]any, dst any) error {
	payload := map[string]any{"query": query}
	if variables != nil {
		payload["variables"] = variables
	}
	rawBody, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, railwayGraphQLURL, bytes.NewReader(rawBody))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := railwayHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("Railway API %d: token rejected (check RAILWAY_API_TOKEN / RAILWAY_TOKEN)", resp.StatusCode)
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("Railway API %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var envelope struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return err
	}
	if len(envelope.Errors) > 0 {
		msg := envelope.Errors[0].Message
		if strings.Contains(strings.ToLower(msg), "not authorized") {
			return fmt.Errorf("Railway GraphQL: %s (if using ~/.railway/config.json OAuth, run `railway whoami` to refresh or set RAILWAY_API_TOKEN)", msg)
		}
		return fmt.Errorf("Railway GraphQL: %s", msg)
	}
	if len(envelope.Data) == 0 {
		return errors.New("Railway GraphQL returned empty data")
	}
	return json.Unmarshal(envelope.Data, dst)
}

// --- Railway Provider ---

func init() {
	RegisterProvider("railway", func(ctx context.Context, cfg RunConfig) Provider {
		return newRailwayProvider(cfg)
	})
}

type RailwayProvider struct {
	token   string
	initErr error

	mu      sync.Mutex
	loaded  bool
	domains []RailwayDomainState
	loadErr error
	readErr error
}

// ResolveRailwayToken returns the Railway token using standard precedence:
// explicit RunConfig > RAILWAY_API_TOKEN > RAILWAY_TOKEN > local `railway login`
// ~/.railway/config.json. Strictly read-only; never logs or persists tokens.
func ResolveRailwayToken(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if tok := os.Getenv("RAILWAY_API_TOKEN"); tok != "" {
		return tok
	}
	if tok := os.Getenv("RAILWAY_TOKEN"); tok != "" {
		return tok
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return readRailwayCLIToken(filepath.Join(home, ".railway", "config.json"))
}

func readRailwayCLIToken(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var doc struct {
		Token string `json:"token"`
		User  struct {
			Token       string `json:"token"`
			AccessToken string `json:"accessToken"`
		} `json:"user"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return ""
	}
	if t := strings.TrimSpace(doc.User.AccessToken); t != "" {
		return t
	}
	if t := strings.TrimSpace(doc.User.Token); t != "" {
		return t
	}
	return strings.TrimSpace(doc.Token)
}

func newRailwayProvider(cfg RunConfig) *RailwayProvider {
	p := &RailwayProvider{}
	tok := ResolveRailwayToken(cfg.RailwayToken)
	if tok == "" {
		p.initErr = errors.New("RAILWAY_API_TOKEN (or RAILWAY_TOKEN) not set and no ~/.railway/config.json token found")
		return p
	}
	p.token = tok
	return p
}

func (p *RailwayProvider) Name() string { return "railway" }

func (p *RailwayProvider) Domain(ctx context.Context, domain string) (RailwayDomainState, error) {
	if p.initErr != nil {
		return RailwayDomainState{}, p.initErr
	}
	want := normalizeDomain(domain)

	p.mu.Lock()
	if !p.loaded {
		p.mu.Unlock()
		list, err := ListRailwayCustomDomains(ctx, p.token)
		p.mu.Lock()
		if !p.loaded {
			p.domains = list
			p.loadErr = err
			p.loaded = true
			if err != nil && p.readErr == nil {
				p.readErr = err
			}
		}
	}
	list := p.domains
	err := p.loadErr
	p.mu.Unlock()

	if err != nil {
		return RailwayDomainState{Domain: want}, err
	}
	for _, d := range list {
		if d.Domain == want {
			return d, nil
		}
	}
	return RailwayDomainState{Domain: want, Found: false}, nil
}

func (p *RailwayProvider) Health() ProviderRead {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.initErr != nil:
		return ProviderRead{Provider: "railway", Readable: false, Detail: p.initErr.Error()}
	case p.readErr != nil:
		return ProviderRead{Provider: "railway", Readable: false, Detail: p.readErr.Error()}
	default:
		return ProviderRead{Provider: "railway", Readable: true, Detail: "token accepted"}
	}
}

func readRailwayDomain(ctx context.Context, p *Providers, domain string) (RailwayDomainState, error) {
	inst, err := p.Get(ctx, "railway")
	if err != nil {
		return RailwayDomainState{}, err
	}
	rp, ok := inst.(*RailwayProvider)
	if !ok {
		return RailwayDomainState{}, errors.New("registered railway provider has unexpected type")
	}
	return rp.Domain(ctx, domain)
}
