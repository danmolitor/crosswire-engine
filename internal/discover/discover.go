// Package discover inspects read-only provider state and local repository files
// to identify candidate infrastructure relationships and instantiate explicit
// Crosswire contracts.
//
// Architectural boundary (CHARTER.md):
//   - Discovery is strictly separate from verification.
//   - Every discovered binding explicitly records whether its provenance is
//     "confirmed" (declared by an authoritative cross-reference) or "inferred"
//     (observed structural association that may not reflect user intent).
//   - Discovery hands explicit TargetRuns to engine.VerifyBatch; it never
//     computes or overrides verification verdicts.
package discover

import (
	"fmt"
	"sort"
	"strings"

	"crosswire/engine"
	"crosswire/internal/config"
)

// Provenance distinguishes authoritatively declared relationships from
// inferred/observed associations.
type Provenance string

const (
	ProvenanceConfirmed Provenance = "confirmed"
	ProvenanceInferred  Provenance = "inferred"
)

// Options configures a read-only discovery scan.
type Options struct {
	AWSProfile      string
	AWSRegions      []string
	CloudflareToken string
	RepoDir         string
}

// Snapshot is the raw read-only inventory collected by Scan and consumed purely
// by Derive. Keeping Scan and Derive separate makes all derivation rules
// deterministic and unit-testable without live cloud credentials.
type Snapshot struct {
	AWSProfile      string
	AWSAccount      string
	AWSRegions      []string
	AWSConfigured   bool
	CFConfigured    bool
	RepoDir         string
	Git             config.GitInfo
	Certs           []DiscoveredCert
	ALBs            []DiscoveredALB
	CognitoPools    []DiscoveredCognito
	EC2Count        int
	SGCount         int
	CFZones         []engine.CFZoneInfo
	CFCNAMEs        []engine.CFRecordInfo
	Workflows       []engine.WorkflowOIDCState
	ScanNotes       []CoverageGap
}

type DiscoveredCert struct {
	ARN    string
	Domain string
	Status string
	Region string
}

type DiscoveredALB struct {
	Name             string
	DNSName          string
	State            string
	Region           string
	ListenerCertARNs []string
}

type DiscoveredCognito struct {
	PoolID              string
	Name                string
	Region              string
	Domain              string
	CustomDomain        string
	GoogleIdPConfigured bool
}

// Binding is one discovered contract instance ready to verify.
type Binding struct {
	Contract   string           `json:"contract"`
	Provenance Provenance       `json:"provenance"`
	Basis      string           `json:"basis"`
	Subject    string           `json:"subject"`
	Run        engine.TargetRun `json:"-"`
}

// CoverageGap records a resource, workflow, or provider seen during discovery
// that could not be automatically verified.
type CoverageGap struct {
	Area   string `json:"area"`
	Item   string `json:"item"`
	Reason string `json:"reason"`
}

// Result is the output of Derive: proposed bindings, a clean secret-free v2
// config file, and explicit coverage gaps.
type Result struct {
	ProvidersScanned []string      `json:"providers_scanned"`
	Bindings         []Binding     `json:"bindings"`
	Gaps             []CoverageGap `json:"coverage_gaps"`
	Config           *config.File  `json:"-"`
}

// Derive turns a read-only Snapshot into deterministic contract bindings,
// a secret-free v2 crosswire.yaml model, and explicit coverage gaps.
func Derive(snap Snapshot) Result {
	res := Result{
		Gaps: append([]CoverageGap(nil), snap.ScanNotes...),
		Config: &config.File{
			Version:      config.SchemaVersion,
			Environments: map[string]config.Environment{},
		},
	}

	if snap.AWSConfigured {
		res.ProvidersScanned = append(res.ProvidersScanned, "aws")
	}
	if snap.CFConfigured {
		res.ProvidersScanned = append(res.ProvidersScanned, "cloudflare")
	}
	if len(snap.Workflows) > 0 || snap.Git.Repo != "" {
		res.ProvidersScanned = append(res.ProvidersScanned, "git")
	}
	res.ProvidersScanned = append(res.ProvidersScanned, "tls")

	envName := "discovered"
	env := config.Environment{}
	if snap.AWSProfile != "" {
		res.Config.Defaults.AWS.Profile = snap.AWSProfile
	}
	if len(snap.AWSRegions) > 0 {
		res.Config.Defaults.AWS.Region = snap.AWSRegions[0]
		env.AWS.Region = snap.AWSRegions[0]
	}
	if snap.Git.Repo != "" {
		res.Config.Defaults.GitHub.Repo = snap.Git.Repo
	}
	if snap.Git.Branch != "" {
		env.GitHub.Branch = snap.Git.Branch
	}

	zoneMatch := func(name string) string {
		n := strings.ToLower(strings.TrimSuffix(name, "."))
		best := ""
		for _, z := range snap.CFZones {
			zn := strings.ToLower(strings.TrimSuffix(z.Name, "."))
			if n == zn || strings.HasSuffix(n, "."+zn) {
				if len(zn) > len(best) {
					best = z.Name
				}
			}
		}
		return best
	}

	scannedRegions := map[string]bool{}
	for _, r := range snap.AWSRegions {
		scannedRegions[r] = true
	}

	// Index ALBs by region+ARN-cert and by normalized DNSName.
	albByDNS := map[string]DiscoveredALB{}
	albsServingCert := map[string][]DiscoveredALB{} // key: region + "|" + certARN
	albAdded := map[string]bool{}
	for _, a := range snap.ALBs {
		if a.DNSName != "" {
			albByDNS[strings.ToLower(strings.TrimSuffix(a.DNSName, "."))] = a
		}
		for _, arn := range a.ListenerCertARNs {
			k := a.Region + "|" + arn
			albsServingCert[k] = append(albsServingCert[k], a)
		}
	}

	tlsHostSeen := map[string]bool{}
	addTLSHost := func(host, basis string) {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if h == "" || strings.HasPrefix(h, "*.") || strings.HasPrefix(h, "_") {
			return
		}
		if tlsHostSeen[h] {
			return
		}
		tlsHostSeen[h] = true
		env.TLSHosts = append(env.TLSHosts, config.TLSHostTarget{Host: h})
		res.Bindings = append(res.Bindings, Binding{
			Contract:   engine.ContractTLSPresentation,
			Provenance: ProvenanceInferred,
			Basis:      basis,
			Subject:    h,
			Run: engine.TargetRun{
				Env:       envName,
				Target:    engine.Target{"tls-host": h},
				Contracts: []string{engine.ContractTLSPresentation},
			},
		})
	}

	// 1. ACM certs -> ACM_DNS_VALIDATION (confirmed if zone in Cloudflare) +
	//    ACM_SNI_ATTACHMENT (inferred from observed ALB listener attachment) +
	//    TLS_LIVE_PRESENTATION (inferred for non-wildcard hostnames).
	for _, cert := range snap.Certs {
		zone := zoneMatch(cert.Domain)
		servingALBs := albsServingCert[cert.Region+"|"+cert.ARN]

		var pairedALB string
		if len(servingALBs) > 0 {
			pairedALB = servingALBs[0].Name
			if !albAdded[servingALBs[0].Region+"|"+servingALBs[0].Name] {
				albAdded[servingALBs[0].Region+"|"+servingALBs[0].Name] = true
				at := config.ALBTarget{Name: servingALBs[0].Name}
				if servingALBs[0].Region != env.AWS.Region {
					at.Region = servingALBs[0].Region
				}
				env.ALBs = append(env.ALBs, at)
			}
		}

		if zone != "" {
			dt := config.DomainTarget{Name: cert.Domain, CFZone: zone, ALB: pairedALB}
			if cert.Region != env.AWS.Region {
				dt.Region = cert.Region
			}
			env.Domains = append(env.Domains, dt)

			res.Bindings = append(res.Bindings, Binding{
				Contract:   engine.ContractACMDNSValidation,
				Provenance: ProvenanceConfirmed,
				Basis:      fmt.Sprintf("ACM cert (%s) domain falls under Cloudflare zone %s", cert.Region, zone),
				Subject:    cert.Domain,
				Run: engine.TargetRun{
					Env:       envName,
					Target:    engine.Target{"domain": cert.Domain},
					Contracts: []string{engine.ContractACMDNSValidation},
					Config: engine.RunConfig{
						AWSProfile:     snap.AWSProfile,
						AWSRegion:      cert.Region,
						CloudflareZone: zone,
					},
				},
			})
		} else if snap.CFConfigured {
			res.Gaps = append(res.Gaps, CoverageGap{
				Area:   "ACM_DNS_VALIDATION",
				Item:   fmt.Sprintf("%s (%s)", cert.Domain, cert.Region),
				Reason: "DNS zone not visible in Cloudflare — cannot verify ACM validation/renewal CNAME",
			})
		}

		// Preserve distinction: an observed ALB listener attachment is INFERRED,
		// not proof that this is the user's intended routing.
		for _, a := range servingALBs {
			res.Bindings = append(res.Bindings, Binding{
				Contract:   engine.ContractSNIAttachment,
				Provenance: ProvenanceInferred,
				Basis:      fmt.Sprintf("observed cert ARN on ALB %s (%s) HTTPS listener — confirms current attachment, not intended routing", a.Name, a.Region),
				Subject:    fmt.Sprintf("%s → %s", cert.Domain, a.Name),
				Run: engine.TargetRun{
					Env:       envName,
					Target:    engine.Target{"domain": cert.Domain, "alb": a.Name},
					Contracts: []string{engine.ContractSNIAttachment},
					Config: engine.RunConfig{
						AWSProfile: snap.AWSProfile,
						AWSRegion:  cert.Region,
					},
				},
			})
		}

		addTLSHost(cert.Domain, fmt.Sprintf("discovered non-wildcard ACM certificate domain (%s) — inferred public HTTPS target", cert.Region))
	}

	// 2. Cloudflare CNAMEs -> CLOUDFLARE_ALB_ORIGIN (when pointing to *.elb.amazonaws.com)
	//    + TLS_LIVE_PRESENTATION (inferred public CNAME hostnames).
	for _, rec := range snap.CFCNAMEs {
		// Skip DNS validation / DKIM / underscore helper records.
		if strings.HasPrefix(rec.Name, "_") || strings.Contains(rec.Name, "._domainkey.") {
			continue
		}

		targetHost := strings.ToLower(strings.TrimSuffix(rec.Content, "."))
		bareTarget := strings.TrimPrefix(targetHost, "dualstack.")

		if alb, ok := albByDNS[bareTarget]; ok {
			cr := config.CFRecordTarget{Name: rec.Name, CFZone: rec.Zone, ALB: alb.Name}
			if alb.Region != env.AWS.Region {
				cr.Region = alb.Region
			}
			env.CFRecords = append(env.CFRecords, cr)
			res.Bindings = append(res.Bindings, Binding{
				Contract:   engine.ContractCloudflareALBOrigin,
				Provenance: ProvenanceConfirmed,
				Basis:      fmt.Sprintf("Cloudflare CNAME points to active AWS ALB %s (%s)", alb.Name, alb.Region),
				Subject:    fmt.Sprintf("%s → %s", rec.Name, alb.Name),
				Run: engine.TargetRun{
					Env:       envName,
					Target:    engine.Target{"cf-record": rec.Name, "alb": alb.Name},
					Contracts: []string{engine.ContractCloudflareALBOrigin},
					Config: engine.RunConfig{
						AWSProfile:     snap.AWSProfile,
						AWSRegion:      alb.Region,
						CloudflareZone: rec.Zone,
					},
				},
			})
			addTLSHost(rec.Name, fmt.Sprintf("Cloudflare CNAME targeting ALB %s — inferred public HTTPS endpoint", alb.Name))
			continue
		}

		// CNAME points to an AWS ELB hostname not found in the scanned inventory:
		// never assume dangling (could belong to another AWS account or unscanned region).
		if albName, elbReg, ok := parseELBDNSName(bareTarget); ok {
			if snap.AWSConfigured && scannedRegions[elbReg] {
				res.Bindings = append(res.Bindings, Binding{
					Contract:   engine.ContractCloudflareALBOrigin,
					Provenance: ProvenanceInferred,
					Basis:      fmt.Sprintf("Cloudflare CNAME targets ELB hostname in scanned region %s (not seen in inventory; verify returns UNKNOWN if cross-account)", elbReg),
					Subject:    fmt.Sprintf("%s → %s", rec.Name, albName),
					Run: engine.TargetRun{
						Env:       envName,
						Target:    engine.Target{"cf-record": rec.Name, "alb": albName},
						Contracts: []string{engine.ContractCloudflareALBOrigin},
						Config: engine.RunConfig{
							AWSProfile:     snap.AWSProfile,
							AWSRegion:      elbReg,
							CloudflareZone: rec.Zone,
						},
					},
				})
			} else {
				res.Gaps = append(res.Gaps, CoverageGap{
					Area:   "CLOUDFLARE_ALB_ORIGIN",
					Item:   fmt.Sprintf("%s → %s", rec.Name, rec.Content),
					Reason: fmt.Sprintf("points to AWS ELB in %s, which was not scanned (pass --regions %s)", elbReg, elbReg),
				})
			}
		}
	}

	// 3. Cognito user pools with Google IdP -> CALLBACK_REGISTERED (confirmed).
	for _, pool := range snap.CognitoPools {
		if !pool.GoogleIdPConfigured {
			res.Gaps = append(res.Gaps, CoverageGap{
				Area:   "CALLBACK_REGISTERED",
				Item:   fmt.Sprintf("%s (%s)", pool.PoolID, pool.Region),
				Reason: "no Google identity provider configured on this Cognito pool",
			})
			continue
		}
		cp := config.CognitoTarget{
			PoolID:       pool.PoolID,
			DomainPrefix: pool.Domain,
			CustomDomain: pool.CustomDomain,
		}
		if pool.Region != env.AWS.Region {
			cp.Region = pool.Region
		}
		env.CognitoPools = append(env.CognitoPools, cp)
		res.Bindings = append(res.Bindings, Binding{
			Contract:   engine.ContractCallbackRegistered,
			Provenance: ProvenanceConfirmed,
			Basis:      fmt.Sprintf("Cognito pool %s (%s) configures a Google identity provider", pool.PoolID, pool.Region),
			Subject:    pool.PoolID,
			Run: engine.TargetRun{
				Env:       envName,
				Target:    engine.Target{"cognito-pool": pool.PoolID},
				Contracts: []string{engine.ContractCallbackRegistered},
				Config: engine.RunConfig{
					AWSProfile: snap.AWSProfile,
					AWSRegion:  pool.Region,
				},
			},
		})
	}

	// 4. Local .github/workflows/*.{yml,yaml} -> GITHUB_OIDC_ASSUMES_ROLE (confirmed).
	for _, wf := range snap.Workflows {
		if len(wf.JobsUsingAWS) == 0 {
			continue
		}
		if snap.Git.Repo == "" {
			res.Gaps = append(res.Gaps, CoverageGap{
				Area:   "GITHUB_OIDC_ASSUMES_ROLE",
				Item:   wf.Path,
				Reason: "uses aws-actions/configure-aws-credentials, but no GitHub origin remote was detected in .git",
			})
			continue
		}
		roleSeen := map[string]bool{}
		for _, job := range wf.JobsUsingAWS {
			if job.RoleName == "" {
				res.Gaps = append(res.Gaps, CoverageGap{
					Area:   "GITHUB_OIDC_ASSUMES_ROLE",
					Item:   fmt.Sprintf("%s (job %s)", wf.Path, job.Name),
					Reason: fmt.Sprintf("role-to-assume (%s) uses a dynamic expression — cannot auto-resolve IAM role name", job.RoleRaw),
				})
				continue
			}
			if roleSeen[job.RoleName] {
				continue
			}
			roleSeen[job.RoleName] = true
			env.IAMRoles = append(env.IAMRoles, config.IAMRoleTarget{
				Name:           job.RoleName,
				GitHubRepo:     snap.Git.Repo,
				GitHubWorkflow: wf.Path,
			})
			res.Bindings = append(res.Bindings, Binding{
				Contract:   engine.ContractAssumesRole,
				Provenance: ProvenanceConfirmed,
				Basis:      fmt.Sprintf("workflow %s declares role-to-assume %s for %s", wf.Path, job.RoleName, snap.Git.Repo),
				Subject:    fmt.Sprintf("%s (%s)", job.RoleName, wf.Path),
				Run: engine.TargetRun{
					Env: envName,
					Target: engine.Target{
						"iam-role":        job.RoleName,
						"github-repo":     snap.Git.Repo,
						"github-workflow": wf.Path,
					},
					Contracts: []string{engine.ContractAssumesRole},
					Config: engine.RunConfig{
						AWSProfile: snap.AWSProfile,
					},
				},
			})
		}
	}

	// 5. Explicit coverage notes for resources seen that require call-time intent.
	if snap.EC2Count > 0 {
		res.Gaps = append(res.Gaps, CoverageGap{
			Area:   "EC2_INSTANCE_PROFILE",
			Item:   fmt.Sprintf("%d EC2 instance(s)", snap.EC2Count),
			Reason: "intended IAM instance profile cannot be inferred — verify explicitly with --instance-profile",
		})
	}
	if snap.SGCount > 0 {
		res.Gaps = append(res.Gaps, CoverageGap{
			Area:   "SECURITY_GROUP_PORTS",
			Item:   fmt.Sprintf("%d security group(s)", snap.SGCount),
			Reason: "intended inbound port policy cannot be inferred — verify explicitly with --expect-ports",
		})
	}

	// Populate config only if any resources were discovered.
	if len(env.Domains) > 0 || len(env.ALBs) > 0 || len(env.CFRecords) > 0 ||
		len(env.CognitoPools) > 0 || len(env.IAMRoles) > 0 || len(env.TLSHosts) > 0 {
		res.Config.Environments[envName] = env
	}

	sort.Strings(res.ProvidersScanned)
	return res
}

// parseELBDNSName extracts (albName, region, true) from an AWS ALB DNS name
// such as "my-alb-123456789.us-east-2.elb.amazonaws.com" or
// "internal-my-alb-123456789.us-east-2.elb.amazonaws.com".
func parseELBDNSName(host string) (albName, region string, ok bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(host, "dualstack."), "."))
	const suffix = ".elb.amazonaws.com"
	if !strings.HasSuffix(host, suffix) {
		return "", "", false
	}
	rest := strings.TrimSuffix(host, suffix)
	dot := strings.LastIndexByte(rest, '.')
	if dot <= 0 || dot >= len(rest)-1 {
		return "", "", false
	}
	prefix := rest[:dot]
	region = rest[dot+1:]
	if strings.Count(region, "-") < 2 {
		return "", "", false
	}
	prefix = strings.TrimPrefix(prefix, "internal-")
	dash := strings.LastIndexByte(prefix, '-')
	if dash <= 0 {
		return "", "", false
	}
	// Trailing segment on ALB DNS names is numeric.
	digits := prefix[dash+1:]
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return "", "", false
		}
	}
	return prefix[:dash], region, true
}
