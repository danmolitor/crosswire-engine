// Package config loads and expands Crosswire's v2 multi-environment targets
// file (crosswire.yaml).
//
// Boundary: crosswire.yaml holds addressing only ("what exists and where" across
// environments and regions) — never secrets and never caller-asserted expected
// values (--expect-ports, --expect-value, --cf-expect-*, --target-group,
// --instance-profile).
package config

import (
	"fmt"
	"os"
	"sort"

	"gopkg.in/yaml.v3"

	"crosswire/engine"
)

const (
	DefaultPath   = "crosswire.yaml"
	SchemaVersion = 2
)

// File is the v2 crosswire.yaml schema.
type File struct {
	Version      int                    `yaml:"version"`
	Defaults     ScopeDefaults          `yaml:"defaults,omitempty"`
	Environments map[string]Environment `yaml:"environments,omitempty"`
}

// ScopeDefaults holds shared addressing defaults inherited by every environment.
type ScopeDefaults struct {
	AWS        AWSScope        `yaml:"aws,omitempty"`
	Cloudflare CloudflareScope `yaml:"cloudflare,omitempty"`
	GitHub     GitHubScope     `yaml:"github,omitempty"`
}

type AWSScope struct {
	Profile string `yaml:"profile,omitempty"`
	Region  string `yaml:"region,omitempty"`
}

type CloudflareScope struct {
	Zone string `yaml:"zone,omitempty"`
}

type GitHubScope struct {
	Repo   string `yaml:"repo,omitempty"`
	Branch string `yaml:"branch,omitempty"`
}

// Environment holds the addressed resources for one environment (e.g. prod, staging).
type Environment struct {
	AWS            AWSScope         `yaml:"aws,omitempty"`
	Cloudflare     CloudflareScope  `yaml:"cloudflare,omitempty"`
	GitHub         GitHubScope      `yaml:"github,omitempty"`
	Domains        []DomainTarget   `yaml:"domains,omitempty"`
	ALBs           []ALBTarget      `yaml:"albs,omitempty"`
	CognitoPools   []CognitoTarget  `yaml:"cognito_pools,omitempty"`
	EC2            []EC2Target      `yaml:"ec2,omitempty"`
	IAMRoles       []IAMRoleTarget  `yaml:"iam_roles,omitempty"`
	SecurityGroups []SGTarget       `yaml:"security_groups,omitempty"`
	SSMParams      []SSMTarget      `yaml:"ssm_params,omitempty"`
	CFRecords      []CFRecordTarget `yaml:"cf_records,omitempty"`
	TLSHosts       []TLSHostTarget  `yaml:"tls_hosts,omitempty"`
	DNSZones       []string         `yaml:"dns_zones,omitempty"`
	EmailDomains   []string         `yaml:"email_domains,omitempty"`
	ResendDomains  []string         `yaml:"resend_domains,omitempty"`
	StripeWebhooks []string         `yaml:"stripe_webhooks,omitempty"`
	VercelDomains  []string         `yaml:"vercel_domains,omitempty"`
	RailwayDomains []string         `yaml:"railway_domains,omitempty"`
	Deployments    []string         `yaml:"deployments,omitempty"`
	CORSEndpoints  []CORSTarget     `yaml:"cors_endpoints,omitempty"`
}

type CORSTarget struct {
	FrontendOrigin string `yaml:"frontend_origin"`
	APIURL         string `yaml:"api_url"`
	Method         string `yaml:"method,omitempty"`
	Headers        string `yaml:"headers,omitempty"`
	Credentials    bool   `yaml:"credentials,omitempty"`
}

type DomainTarget struct {
	Name   string `yaml:"name"`
	Region string `yaml:"region,omitempty"`
	ALB    string `yaml:"alb,omitempty"` // optional explicit pairing for ACM_SNI_ATTACHMENT
	CFZone string `yaml:"cf_zone,omitempty"`
}

type ALBTarget struct {
	Name   string `yaml:"name"`
	Region string `yaml:"region,omitempty"`
}

type CognitoTarget struct {
	PoolID       string `yaml:"pool_id"`
	Region       string `yaml:"region,omitempty"`
	DomainPrefix string `yaml:"domain_prefix,omitempty"` // informational; set by setup
	CustomDomain string `yaml:"custom_domain,omitempty"` // informational; set by setup
}

type EC2Target struct {
	Ref    string `yaml:"ref"`
	Region string `yaml:"region,omitempty"`
}

type IAMRoleTarget struct {
	Name           string `yaml:"name"`
	GitHubRepo     string `yaml:"github_repo,omitempty"`
	GitHubBranch   string `yaml:"github_branch,omitempty"`
	GitHubWorkflow string `yaml:"github_workflow,omitempty"` // optional path to .github/workflows/*.yml
}

type SGTarget struct {
	Ref    string `yaml:"ref"`
	Region string `yaml:"region,omitempty"`
}

type SSMTarget struct {
	Name   string `yaml:"name"`
	Region string `yaml:"region,omitempty"`
}

type CFRecordTarget struct {
	Name   string `yaml:"name"`
	CFZone string `yaml:"cf_zone,omitempty"`
	ALB    string `yaml:"alb,omitempty"`    // optional pairing for CLOUDFLARE_ALB_ORIGIN
	Region string `yaml:"region,omitempty"` // AWS region for paired ALB
}

type TLSHostTarget struct {
	Host string `yaml:"host"`
}

// Overrides carries explicit CLI/MCP call-time overrides and call-time
// assertion values. Non-empty fields always take precedence over environment
// variables and crosswire.yaml.
type Overrides struct {
	AWSProfile      string
	AWSRegion       string
	CloudflareToken string
	CloudflareZone  string

	// Single-resource addressing overrides (when caller passes flags directly).
	Domain        string
	ALB           string
	EC2           string
	IAMRole        string
	GitHubRepo     string
	GitHubBranch   string
	GitHubWorkflow string
	SecurityGroup  string
	SSMParam      string
	CFRecord      string
	CognitoPool   string
	TLSHost       string
	DNSZone       string
	EmailDomain   string
	ResendDomain  string
	StripeWebhook string
	VercelDomain     string
	RailwayDomain    string
	Deployment       string
	APIVar           string
	TargetDeployment string
	PeerDeployment   string
	SenderDomain     string
	FrontendOrigin   string
	APIURL           string
	CORSMethod       string
	CORSHeaders      string
	CORSCredentials  string

	// Call-time assertion / expected-counterpart flags (never stored in config).
	TargetGroup     string
	InstanceProfile string
	ExpectPorts     string
	ExpectValue     string
	CFExpectTarget  string
	CFExpectProxied string
	TLSMinDays      string
}

// HasAddressingOverride reports whether any addressing flag was explicitly passed.
func (o Overrides) HasAddressingOverride() bool {
	return o.Domain != "" || o.ALB != "" || o.EC2 != "" || o.IAMRole != "" ||
		o.SecurityGroup != "" || o.SSMParam != "" || o.CFRecord != "" || o.CognitoPool != "" ||
		o.TLSHost != "" || o.DNSZone != "" || o.EmailDomain != "" ||
		o.ResendDomain != "" || o.StripeWebhook != "" || o.VercelDomain != "" || o.RailwayDomain != "" ||
		o.Deployment != "" || (o.FrontendOrigin != "" && o.APIURL != "")
}

// Load reads a v2 crosswire.yaml file. If required is false and the file does
// not exist, returns (nil, nil). Legacy v1 files (missing version: 2 or
// environments) return a clear migration hint error.
func Load(path string, required bool) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) && !required {
			return nil, nil
		}
		return nil, err
	}
	var f File
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if f.Version != SchemaVersion {
		return nil, fmt.Errorf("%s: expected schema version: %d (got %d) — run `crosswire setup` or see crosswire.example.yaml for the v2 multi-environment format", path, SchemaVersion, f.Version)
	}
	return &f, nil
}

// Save writes f as YAML to path with a clear secret-free header comment.
func Save(path string, f *File) error {
	f.Version = SchemaVersion
	body, err := yaml.Marshal(f)
	if err != nil {
		return err
	}
	header := "# Crosswire targets file (v2) — addressing only, no secrets, safe to commit.\n" +
		"# Call-time assertions (--expect-ports, --expect-value, --cf-expect-*, --target-group, --instance-profile)\n" +
		"# are supplied at verify time and intentionally omitted here.\n\n"
	return os.WriteFile(path, append([]byte(header), body...), 0o644)
}

// EnvironmentNames returns sorted environment names defined in f.
func (f *File) EnvironmentNames() []string {
	if f == nil {
		return nil
	}
	names := make([]string, 0, len(f.Environments))
	for k := range f.Environments {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// BaseRunConfig computes the top-level RunConfig respecting precedence:
// CLI flags > shell env > defaults in crosswire.yaml.
func (f *File) BaseRunConfig(ov Overrides) engine.RunConfig {
	var defProf, defReg, defZone string
	if f != nil {
		defProf = f.Defaults.AWS.Profile
		defReg = f.Defaults.AWS.Region
		defZone = f.Defaults.Cloudflare.Zone
	}
	return engine.RunConfig{
		AWSProfile:      firstNonEmpty(ov.AWSProfile, os.Getenv("AWS_PROFILE"), defProf),
		AWSRegion:       firstNonEmpty(ov.AWSRegion, os.Getenv("AWS_REGION"), defReg),
		CloudflareToken: firstNonEmpty(ov.CloudflareToken, os.Getenv("CLOUDFLARE_API_TOKEN")),
		CloudflareZone:  firstNonEmpty(ov.CloudflareZone, os.Getenv("CROSSWIRE_CF_ZONE"), defZone),
	}
}

// BuildRuns expands the selected environments (or all environments if envFilter
// is empty) into concrete engine.TargetRuns.
//
// When explicitContracts is true, resources whose call-time assertion flag was
// omitted are still emitted so VerifyBatch reports the exact missing flag as
// UNKNOWN instead of silently skipping.
func (f *File) BuildRuns(envFilter []string, ov Overrides, explicitContracts bool) ([]engine.TargetRun, error) {
	if f == nil || len(f.Environments) == 0 {
		if len(envFilter) > 0 {
			return nil, fmt.Errorf("no environments configured (cannot select %v)", envFilter)
		}
		run := directRun("", ov, engine.RunConfig{})
		if len(run.Target) == 0 {
			return nil, nil
		}
		return []engine.TargetRun{run}, nil
	}

	selected, err := f.selectEnvs(envFilter)
	if err != nil {
		return nil, err
	}

	var runs []engine.TargetRun
	for _, envName := range selected {
		env := f.Environments[envName]
		envProfile := firstNonEmpty(ov.AWSProfile, os.Getenv("AWS_PROFILE"), env.AWS.Profile, f.Defaults.AWS.Profile)
		envRegion := firstNonEmpty(ov.AWSRegion, os.Getenv("AWS_REGION"), env.AWS.Region, f.Defaults.AWS.Region)
		envZone := firstNonEmpty(ov.CloudflareZone, os.Getenv("CROSSWIRE_CF_ZONE"), env.Cloudflare.Zone, f.Defaults.Cloudflare.Zone)
		envGHRepo := firstNonEmpty(ov.GitHubRepo, env.GitHub.Repo, f.Defaults.GitHub.Repo)
		envGHBranch := firstNonEmpty(ov.GitHubBranch, env.GitHub.Branch, f.Defaults.GitHub.Branch)

		resolveRegion := func(resRegion string) string {
			if ov.AWSRegion != "" {
				return ov.AWSRegion
			}
			if resRegion != "" {
				return resRegion
			}
			return envRegion
		}
		resolveZone := func(resZone string) string {
			if ov.CloudflareZone != "" {
				return ov.CloudflareZone
			}
			if resZone != "" {
				return resZone
			}
			return envZone
		}

		// If caller passed explicit addressing flags, run a single ad-hoc target
		// in this environment's scope rather than expanding every configured resource.
		if ov.HasAddressingOverride() {
			rc := engine.RunConfig{
				AWSProfile:     envProfile,
				AWSRegion:      envRegion,
				CloudflareZone: envZone,
			}
			r := directRun(envName, ov, rc)
			if r.Target.Has("iam-role") && !r.Target.Has("github-repo") && envGHRepo != "" {
				r.Target["github-repo"] = envGHRepo
			}
			if r.Target.Has("iam-role") && !r.Target.Has("github-branch") && envGHBranch != "" {
				r.Target["github-branch"] = envGHBranch
			}
			runs = append(runs, r)
			continue
		}

		albRegions := map[string]string{}
		for _, a := range env.ALBs {
			albRegions[a.Name] = a.Region
		}

		// Domains -> ACM_DNS_VALIDATION (+ ACM_SNI_ATTACHMENT when paired cleanly).
		for _, d := range env.Domains {
			if d.Name == "" {
				continue
			}
			t := engine.Target{"domain": d.Name}
			reg := d.Region
			pairedALB := d.ALB
			if pairedALB == "" && len(env.Domains) == 1 && len(env.ALBs) == 1 {
				// Auto-pair only when unambiguous (1 domain + 1 ALB) and regions don't conflict.
				albReg := env.ALBs[0].Region
				if reg == "" || albReg == "" || reg == albReg {
					pairedALB = env.ALBs[0].Name
				}
			}
			if pairedALB != "" {
				t["alb"] = pairedALB
				if reg == "" && albRegions[pairedALB] != "" {
					reg = albRegions[pairedALB]
				}
			}
			runs = append(runs, engine.TargetRun{
				Env:    envName,
				Target: t,
				Config: engine.RunConfig{
					AWSProfile:     envProfile,
					AWSRegion:      resolveRegion(reg),
					CloudflareZone: resolveZone(d.CFZone),
				},
			})
		}

		// ALBs -> ALB_ROUTES_TO_TG (needs --target-group at call time).
		if ov.TargetGroup != "" || explicitContracts {
			for _, a := range env.ALBs {
				if a.Name == "" {
					continue
				}
				t := engine.Target{"alb": a.Name}
				if ov.TargetGroup != "" {
					t["target-group"] = ov.TargetGroup
				}
				runs = append(runs, engine.TargetRun{
					Env:    envName,
					Target: t,
					Config: engine.RunConfig{
						AWSProfile: envProfile,
						AWSRegion:  resolveRegion(a.Region),
					},
				})
			}
		}

		// Cognito pools -> CALLBACK_REGISTERED.
		for _, cp := range env.CognitoPools {
			if cp.PoolID == "" {
				continue
			}
			runs = append(runs, engine.TargetRun{
				Env:    envName,
				Target: engine.Target{"cognito-pool": cp.PoolID},
				Config: engine.RunConfig{
					AWSProfile: envProfile,
					AWSRegion:  resolveRegion(cp.Region),
				},
			})
		}

		// EC2 -> EC2_INSTANCE_PROFILE (needs --instance-profile at call time).
		if ov.InstanceProfile != "" || explicitContracts {
			for _, e := range env.EC2 {
				if e.Ref == "" {
					continue
				}
				t := engine.Target{"ec2": e.Ref}
				if ov.InstanceProfile != "" {
					t["instance-profile"] = ov.InstanceProfile
				}
				runs = append(runs, engine.TargetRun{
					Env:    envName,
					Target: t,
					Config: engine.RunConfig{
						AWSProfile: envProfile,
						AWSRegion:  resolveRegion(e.Region),
					},
				})
			}
		}

		// IAM roles -> GITHUB_OIDC_ASSUMES_ROLE.
		for _, r := range env.IAMRoles {
			if r.Name == "" {
				continue
			}
			repo := firstNonEmpty(ov.GitHubRepo, r.GitHubRepo, envGHRepo)
			branch := firstNonEmpty(ov.GitHubBranch, r.GitHubBranch, envGHBranch)
			workflow := firstNonEmpty(ov.GitHubWorkflow, r.GitHubWorkflow)
			t := engine.Target{"iam-role": r.Name}
			if repo != "" {
				t["github-repo"] = repo
			}
			if branch != "" {
				t["github-branch"] = branch
			}
			if workflow != "" {
				t["github-workflow"] = workflow
			}
			runs = append(runs, engine.TargetRun{
				Env:    envName,
				Target: t,
				Config: engine.RunConfig{
					AWSProfile: envProfile,
					AWSRegion:  envRegion,
				},
			})
		}

		// Security groups -> SECURITY_GROUP_PORTS (needs --expect-ports at call time).
		if ov.ExpectPorts != "" || explicitContracts {
			for _, sg := range env.SecurityGroups {
				if sg.Ref == "" {
					continue
				}
				t := engine.Target{"security-group": sg.Ref}
				if ov.ExpectPorts != "" {
					t["expect-ports"] = ov.ExpectPorts
				}
				runs = append(runs, engine.TargetRun{
					Env:    envName,
					Target: t,
					Config: engine.RunConfig{
						AWSProfile: envProfile,
						AWSRegion:  resolveRegion(sg.Region),
					},
				})
			}
		}

		// SSM params -> SSM_PARAMETER (needs --expect-value at call time).
		if ov.ExpectValue != "" || explicitContracts {
			for _, s := range env.SSMParams {
				if s.Name == "" {
					continue
				}
				t := engine.Target{"ssm-param": s.Name}
				if ov.ExpectValue != "" {
					t["expect-value"] = ov.ExpectValue
				}
				runs = append(runs, engine.TargetRun{
					Env:    envName,
					Target: t,
					Config: engine.RunConfig{
						AWSProfile: envProfile,
						AWSRegion:  resolveRegion(s.Region),
					},
				})
			}
		}

		// Cloudflare CNAME records -> CLOUDFLARE_ALB_ORIGIN (when alb paired) and/or DNS_CNAME.
		for _, rec := range env.CFRecords {
			if rec.Name == "" {
				continue
			}
			if rec.ALB != "" || ov.CFExpectTarget != "" || explicitContracts {
				t := engine.Target{"cf-record": rec.Name}
				if rec.ALB != "" {
					t["alb"] = rec.ALB
				}
				if ov.CFExpectTarget != "" {
					t["cf-expect-target"] = ov.CFExpectTarget
				}
				if ov.CFExpectProxied != "" {
					t["cf-expect-proxied"] = ov.CFExpectProxied
				}
				runs = append(runs, engine.TargetRun{
					Env:    envName,
					Target: t,
					Config: engine.RunConfig{
						AWSProfile:     envProfile,
						AWSRegion:      resolveRegion(rec.Region),
						CloudflareZone: resolveZone(rec.CFZone),
					},
				})
			}
		}

		// TLS hosts -> TLS_LIVE_PRESENTATION.
		for _, th := range env.TLSHosts {
			if th.Host == "" {
				continue
			}
			t := engine.Target{"tls-host": th.Host}
			if ov.TLSMinDays != "" {
				t["tls-min-days"] = ov.TLSMinDays
			}
			runs = append(runs, engine.TargetRun{
				Env:    envName,
				Target: t,
			})
		}

		// DNS zones -> DNS_DELEGATION_HEALTH.
		for _, z := range env.DNSZones {
			if z == "" {
				continue
			}
			runs = append(runs, engine.TargetRun{
				Env:    envName,
				Target: engine.Target{"dns-zone": z},
			})
		}

		// Email domains -> EMAIL_AUTH_DNS.
		for _, ed := range env.EmailDomains {
			if ed == "" {
				continue
			}
			runs = append(runs, engine.TargetRun{
				Env:    envName,
				Target: engine.Target{"email-domain": ed},
				Config: engine.RunConfig{
					CloudflareZone: resolveZone(""),
				},
			})
		}

		// Resend domains -> RESEND_DNS_VERIFICATION.
		for _, rd := range env.ResendDomains {
			if rd == "" {
				continue
			}
			runs = append(runs, engine.TargetRun{
				Env:    envName,
				Target: engine.Target{"resend-domain": rd},
				Config: engine.RunConfig{
					CloudflareZone: resolveZone(""),
				},
			})
		}

		// Stripe webhooks -> STRIPE_WEBHOOK_REACHABILITY.
		for _, sw := range env.StripeWebhooks {
			if sw == "" {
				continue
			}
			t := engine.Target{"stripe-webhook": sw}
			if ov.TLSMinDays != "" {
				t["tls-min-days"] = ov.TLSMinDays
			}
			runs = append(runs, engine.TargetRun{
				Env:    envName,
				Target: t,
			})
		}

		// Vercel custom domains -> VERCEL_CLOUDFLARE_DNS.
		for _, vd := range env.VercelDomains {
			if vd == "" {
				continue
			}
			runs = append(runs, engine.TargetRun{
				Env:    envName,
				Target: engine.Target{"vercel-domain": vd},
				Config: engine.RunConfig{
					CloudflareZone: resolveZone(""),
				},
			})
		}

		// Railway custom domains -> RAILWAY_CLOUDFLARE_DNS.
		for _, rwd := range env.RailwayDomains {
			if rwd == "" {
				continue
			}
			runs = append(runs, engine.TargetRun{
				Env:    envName,
				Target: engine.Target{"railway-domain": rwd},
				Config: engine.RunConfig{
					CloudflareZone: resolveZone(""),
				},
			})
		}

		// Deployments -> API_ENDPOINT_ALIGNMENT / STRIPE_ENVIRONMENT_ALIGNMENT / EMAIL_SENDER_ALIGNMENT.
		for _, dep := range env.Deployments {
			if dep == "" {
				continue
			}
			runs = append(runs, engine.TargetRun{
				Env:    envName,
				Target: engine.Target{"deployment": dep},
			})
		}

		// CORS endpoints -> FRONTEND_API_CORS.
		for _, ce := range env.CORSEndpoints {
			if ce.FrontendOrigin == "" || ce.APIURL == "" {
				continue
			}
			t := engine.Target{
				"frontend-origin": ce.FrontendOrigin,
				"api-url":         ce.APIURL,
			}
			if ce.Method != "" {
				t["cors-method"] = ce.Method
			}
			if ce.Headers != "" {
				t["cors-headers"] = ce.Headers
			}
			if ce.Credentials {
				t["cors-credentials"] = "true"
			}
			runs = append(runs, engine.TargetRun{
				Env:    envName,
				Target: t,
			})
		}
	}

	return runs, nil
}

func (f *File) selectEnvs(envFilter []string) ([]string, error) {
	if len(envFilter) == 0 {
		return f.EnvironmentNames(), nil
	}
	known := f.EnvironmentNames()
	var out []string
	seen := map[string]bool{}
	for _, name := range envFilter {
		if _, ok := f.Environments[name]; !ok {
			return nil, fmt.Errorf("unknown environment %q (configured: %v)", name, known)
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out, nil
}

func directRun(env string, ov Overrides, rc engine.RunConfig) engine.TargetRun {
	t := engine.Target{}
	put := func(k, v string) {
		if v != "" {
			t[k] = v
		}
	}
	put("domain", ov.Domain)
	put("alb", ov.ALB)
	put("target-group", ov.TargetGroup)
	put("ec2", ov.EC2)
	put("instance-profile", ov.InstanceProfile)
	put("iam-role", ov.IAMRole)
	put("github-repo", ov.GitHubRepo)
	put("github-branch", ov.GitHubBranch)
	put("github-workflow", ov.GitHubWorkflow)
	put("security-group", ov.SecurityGroup)
	put("ssm-param", ov.SSMParam)
	put("cf-record", ov.CFRecord)
	put("cognito-pool", ov.CognitoPool)
	put("tls-host", ov.TLSHost)
	put("tls-min-days", ov.TLSMinDays)
	put("dns-zone", ov.DNSZone)
	put("email-domain", ov.EmailDomain)
	put("resend-domain", ov.ResendDomain)
	put("stripe-webhook", ov.StripeWebhook)
	put("vercel-domain", ov.VercelDomain)
	put("railway-domain", ov.RailwayDomain)
	put("deployment", ov.Deployment)
	put("api-var", ov.APIVar)
	put("target-deployment", ov.TargetDeployment)
	put("peer-deployment", ov.PeerDeployment)
	put("sender-domain", ov.SenderDomain)
	put("frontend-origin", ov.FrontendOrigin)
	put("api-url", ov.APIURL)
	put("cors-method", ov.CORSMethod)
	put("cors-headers", ov.CORSHeaders)
	put("cors-credentials", ov.CORSCredentials)
	put("expect-ports", ov.ExpectPorts)
	put("expect-value", ov.ExpectValue)
	put("cf-expect-target", ov.CFExpectTarget)
	put("cf-expect-proxied", ov.CFExpectProxied)
	return engine.TargetRun{Env: env, Target: t, Config: rc}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
