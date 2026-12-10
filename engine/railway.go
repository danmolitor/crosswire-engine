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

// ListRailwayCustomDomains queries Railway GraphQL v2 (read-only) across all
// accessible workspaces, projects, environments, and services and returns every
// configured custom domain with its required DNS records and certificate status.
func ListRailwayCustomDomains(ctx context.Context, token string) ([]RailwayDomainState, error) {
	projects, err := listRailwayProjects(ctx, token)
	if err != nil {
		return nil, err
	}

	var out []RailwayDomainState
	for _, proj := range projects {
		for _, ee := range proj.Environments.Edges {
			env := ee.Node
			for _, se := range proj.Services.Edges {
				svc := se.Node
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
					"projectId":     proj.ID,
					"environmentId": env.ID,
					"serviceId":     svc.ID,
				}
				if err := railwayGraphQL(ctx, token, railwayDomainsQuery, vars, &domResp); err != nil {
					// A service may not be deployed in every environment; skip non-auth errors per-service.
					if strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "403") {
						return nil, err
					}
					continue
				}
				for _, cd := range domResp.Domains.CustomDomains {
					dn := normalizeDomain(cd.Domain)
					if dn == "" {
						continue
					}
					out = append(out, RailwayDomainState{
						Domain:            dn,
						Found:             true,
						ID:                cd.ID,
						ProjectName:       proj.Name,
						EnvironmentName:   env.Name,
						ServiceName:       svc.Name,
						CertificateStatus: cd.Status.CertificateStatus,
						DNSRecords:        cd.Status.DNSRecords,
					})
				}
			}
		}
	}
	return out, nil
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
		return fmt.Errorf("Railway GraphQL: %s", envelope.Errors[0].Message)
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
