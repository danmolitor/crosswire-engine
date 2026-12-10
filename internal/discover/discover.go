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
	"net/url"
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
	ResendAPIKey    string
	StripeAPIKey    string
	VercelToken     string
	VercelTeamID    string
	RailwayToken    string
	RepoDir         string
	Domains         []string // optional domain filter (matches exact domain or any subdomain)
	All             bool     // scan every project across all accounts (bypass repo-link auto-scoping)
}

// Snapshot is the raw read-only inventory collected by Scan and consumed purely
// by Derive. Keeping Scan and Derive separate makes all derivation rules
// deterministic and unit-testable without live cloud credentials.
type Snapshot struct {
	AWSProfile        string
	AWSAccount        string
	AWSRegions        []string
	AWSConfigured     bool
	CFConfigured      bool
	ResendConfigured  bool
	StripeConfigured  bool
	VercelConfigured  bool
	RailwayConfigured bool
	RepoDir           string
	DomainFilter      []string
	RepoLinks         RepoLinks
	Git               config.GitInfo
	Certs             []DiscoveredCert
	ALBs              []DiscoveredALB
	CognitoPools      []DiscoveredCognito
	EC2Count          int
	SGCount           int
	CFZones           []engine.CFZoneInfo
	CFRecords         []engine.CFRecordInfo
	ResendDomains     []engine.ResendDomainInfo
	StripeWebhooks    []engine.StripeWebhookState
	VercelDomains     []engine.VercelDomainState
	RailwayDomains    []engine.RailwayDomainState
	Deployments       []engine.DeploymentConfig
	Workflows         []engine.WorkflowOIDCState
	ScanNotes         []CoverageGap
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
	ScopeNote        string        `json:"scope_note,omitempty"`
	EffectiveDomains []string      `json:"effective_domains,omitempty"`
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
		res.ProvidersScanned = append(res.ProvidersScanned, "dns")
	}
	if snap.ResendConfigured {
		res.ProvidersScanned = append(res.ProvidersScanned, "resend")
	}
	if snap.StripeConfigured {
		res.ProvidersScanned = append(res.ProvidersScanned, "stripe")
	}
	if snap.VercelConfigured {
		res.ProvidersScanned = append(res.ProvidersScanned, "vercel")
	}
	if snap.RailwayConfigured {
		res.ProvidersScanned = append(res.ProvidersScanned, "railway")
	}
	hasAWSWorkflow := false
	for _, wf := range snap.Workflows {
		if len(wf.JobsUsingAWS) > 0 {
			hasAWSWorkflow = true
			break
		}
	}
	if hasAWSWorkflow {
		res.ProvidersScanned = append(res.ProvidersScanned, "git")
	}
	for _, p := range snap.CognitoPools {
		if p.GoogleIdPConfigured {
			res.ProvidersScanned = append(res.ProvidersScanned, "google")
			break
		}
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

	// Optional --domain scope filter (or repo-linked project auto-scope when
	// neither --domain nor --all was passed).
	domainFilters := normalizeDomainFilters(snap.DomainFilter)
	if len(domainFilters) == 0 && snap.RepoLinks.HasAny() {
		if inferred := inferDomainsFromRepoLinks(snap); len(inferred) > 0 {
			domainFilters = inferred
			res.ScopeNote = fmt.Sprintf("auto-scoped to repo-linked project (%s) — pass --all to scan all accounts", strings.Join(inferred, ", "))
		}
	}
	res.EffectiveDomains = domainFilters
	hasDomainFilter := len(domainFilters) > 0
	matchesDomain := func(host string) bool {
		if !hasDomainFilter {
			return true
		}
		return hostMatchesDomainFilters(host, domainFilters)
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

	// Index public Cloudflare address records (A / AAAA / CNAME) so we only
	// infer TLS_LIVE_PRESENTATION for domains that actually resolve in Cloudflare,
	// rather than probing unrouted certs (which yields noisy NXDOMAIN UNKNOWNs).
	cfAddressHosts := map[string]bool{}
	cfProxiedHosts := map[string]bool{}
	cfEmailSignalByZone := map[string]bool{}
	for _, rec := range snap.CFRecords {
		rn := strings.ToLower(strings.TrimSuffix(rec.Name, "."))
		zn := strings.ToLower(strings.TrimSuffix(rec.Zone, "."))
		switch rec.Type {
		case "A", "AAAA", "CNAME":
			cfAddressHosts[rn] = true
			if rec.Proxied {
				cfProxiedHosts[rn] = true
			}
		case "MX":
			if rn == zn {
				cfEmailSignalByZone[zn] = true
			}
		case "TXT":
			low := strings.ToLower(strings.Trim(strings.TrimSpace(rec.Content), `"`))
			if rn == zn && (low == "v=spf1" || strings.HasPrefix(low, "v=spf1 ")) {
				cfEmailSignalByZone[zn] = true
			}
			if rn == "_dmarc."+zn && strings.HasPrefix(low, "v=dmarc1") {
				cfEmailSignalByZone[zn] = true
			}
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
	//    TLS_LIVE_PRESENTATION (inferred ONLY when public DNS record exists, or
	//    Cloudflare wasn't scanned for this zone).
	for _, cert := range snap.Certs {
		if !matchesDomain(cert.Domain) {
			continue
		}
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

		normDom := strings.ToLower(strings.TrimSuffix(cert.Domain, "."))
		if !strings.HasPrefix(normDom, "*.") {
			if zone != "" && len(snap.CFRecords) > 0 && !cfAddressHosts[normDom] {
				res.Gaps = append(res.Gaps, CoverageGap{
					Area:   "TLS_LIVE_PRESENTATION",
					Item:   cert.Domain,
					Reason: fmt.Sprintf("ACM cert exists (%s), but no public A/AAAA/CNAME record found in Cloudflare zone %s", cert.Region, zone),
				})
			} else {
				addTLSHost(cert.Domain, fmt.Sprintf("ACM cert domain (%s) with public DNS record — inferred HTTPS target", cert.Region))
				if strings.EqualFold(cert.Status, "ISSUED") {
					if cfProxiedHosts[normDom] {
						res.Gaps = append(res.Gaps, CoverageGap{
							Area:   "ACM_LIVE_CERT_MATCH",
							Item:   cert.Domain,
							Reason: fmt.Sprintf("ACM cert exists (%s), but %s is orange-cloud proxied by Cloudflare — public TLS:443 presents Cloudflare's edge certificate rather than ACM directly", cert.Region, cert.Domain),
						})
					} else {
						res.Bindings = append(res.Bindings, Binding{
							Contract:   engine.ContractACMLiveCertMatch,
							Provenance: ProvenanceInferred,
							Basis:      fmt.Sprintf("ISSUED ACM cert (%s) with non-proxied public DNS — verify live TLS:443 serves the managed ACM serial", cert.Region),
							Subject:    cert.Domain,
							Run: engine.TargetRun{
								Env:       envName,
								Target:    engine.Target{"domain": cert.Domain},
								Contracts: []string{engine.ContractACMLiveCertMatch},
								Config: engine.RunConfig{
									AWSProfile: snap.AWSProfile,
									AWSRegion:  cert.Region,
								},
							},
						})
					}
				}
			}
		}
	}

	// Track domains authoritatively declared as email senders (e.g. via Resend),
	// so EMAIL_AUTH_DNS can be tagged [confirmed] rather than [inferred].
	confirmedEmailDomains := map[string]bool{}
	for _, rd := range snap.ResendDomains {
		confirmedEmailDomains[strings.ToLower(strings.TrimSuffix(rd.Name, "."))] = true
	}

	// 2. Cloudflare zones -> DNS_DELEGATION_HEALTH (confirmed) + EMAIL_AUTH_DNS
	//    (confirmed if backed by an authoritative sending provider like Resend;
	//    inferred when detected solely from DNS MX/SPF/DMARC records).
	for _, z := range snap.CFZones {
		if !matchesDomain(z.Name) {
			continue
		}
		zn := strings.ToLower(strings.TrimSuffix(z.Name, "."))
		env.DNSZones = append(env.DNSZones, z.Name)
		res.Bindings = append(res.Bindings, Binding{
			Contract:   engine.ContractDNSDelegation,
			Provenance: ProvenanceConfirmed,
			Basis:      fmt.Sprintf("Cloudflare zone %s expects public NS delegation to match its assigned nameservers", z.Name),
			Subject:    z.Name,
			Run: engine.TargetRun{
				Env:       envName,
				Target:    engine.Target{"dns-zone": z.Name},
				Contracts: []string{engine.ContractDNSDelegation},
			},
		})

		if cfEmailSignalByZone[zn] || confirmedEmailDomains[zn] {
			prov := ProvenanceInferred
			basis := fmt.Sprintf("observed MX/SPF/DMARC record(s) in Cloudflare zone %s — inferred email obligation (not confirmed by a sending provider)", z.Name)
			if confirmedEmailDomains[zn] {
				prov = ProvenanceConfirmed
				basis = fmt.Sprintf("domain %s is registered as a sending domain in Resend", z.Name)
			}
			env.EmailDomains = append(env.EmailDomains, z.Name)
			res.Bindings = append(res.Bindings, Binding{
				Contract:   engine.ContractEmailAuthDNS,
				Provenance: prov,
				Basis:      basis,
				Subject:    z.Name,
				Run: engine.TargetRun{
					Env:       envName,
					Target:    engine.Target{"email-domain": z.Name},
					Contracts: []string{engine.ContractEmailAuthDNS},
					Config: engine.RunConfig{
						CloudflareZone: z.Name,
					},
				},
			})
		} else {
			res.Gaps = append(res.Gaps, CoverageGap{
				Area:   "EMAIL_AUTH_DNS",
				Item:   z.Name,
				Reason: "no MX, SPF, or DMARC records found (mail not configured or parked)",
			})
		}
	}

	// 3. Cloudflare records -> CLOUDFLARE_ALB_ORIGIN (CNAMEs -> *.elb.amazonaws.com)
	//    + TLS_LIVE_PRESENTATION (inferred for proxied A/AAAA/CNAME web hostnames).
	for _, rec := range snap.CFRecords {
		if !matchesDomain(rec.Name) {
			continue
		}
		if rec.Type != "A" && rec.Type != "AAAA" && rec.Type != "CNAME" {
			continue
		}
		// Skip DNS validation / DKIM / underscore helper records.
		if strings.HasPrefix(rec.Name, "_") || strings.Contains(rec.Name, "._domainkey.") {
			continue
		}

		// Proxied (orange-cloud) Cloudflare records always terminate public HTTPS:443.
		if rec.Proxied {
			addTLSHost(rec.Name, fmt.Sprintf("Cloudflare proxied %s record in zone %s — inferred public HTTPS endpoint", rec.Type, rec.Zone))
		}

		if rec.Type != "CNAME" {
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
		if hasDomainFilter && !matchesDomain(pool.CustomDomain) {
			continue
		}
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

	// 5. Resend sending domains -> RESEND_DNS_VERIFICATION (confirmed).
	for _, rd := range snap.ResendDomains {
		if !matchesDomain(rd.Name) {
			continue
		}
		zone := zoneMatch(rd.Name)
		if zone == "" {
			res.Gaps = append(res.Gaps, CoverageGap{
				Area:   "RESEND_DNS_VERIFICATION",
				Item:   rd.Name,
				Reason: "DNS zone not visible in Cloudflare — cannot verify Resend DKIM/SPF records",
			})
			continue
		}
		env.ResendDomains = append(env.ResendDomains, rd.Name)
		res.Bindings = append(res.Bindings, Binding{
			Contract:   engine.ContractResendDNS,
			Provenance: ProvenanceConfirmed,
			Basis:      fmt.Sprintf("Resend sending domain %s maps to Cloudflare zone %s", rd.Name, zone),
			Subject:    rd.Name,
			Run: engine.TargetRun{
				Env:       envName,
				Target:    engine.Target{"resend-domain": rd.Name},
				Contracts: []string{engine.ContractResendDNS},
				Config: engine.RunConfig{
					CloudflareZone: zone,
				},
			},
		})
	}

	// 6. Stripe webhook endpoints -> STRIPE_WEBHOOK_REACHABILITY (confirmed).
	for _, wh := range snap.StripeWebhooks {
		if hasDomainFilter && !matchesDomain(urlHostname(wh.URL)) {
			continue
		}
		env.StripeWebhooks = append(env.StripeWebhooks, wh.ID)
		res.Bindings = append(res.Bindings, Binding{
			Contract:   engine.ContractStripeWebhook,
			Provenance: ProvenanceConfirmed,
			Basis:      fmt.Sprintf("Stripe webhook endpoint %s targets %s", wh.ID, wh.URL),
			Subject:    fmt.Sprintf("%s (%s)", wh.ID, wh.URL),
			Run: engine.TargetRun{
				Env:       envName,
				Target:    engine.Target{"stripe-webhook": wh.ID},
				Contracts: []string{engine.ContractStripeWebhook},
			},
		})
	}

	// 7. Vercel custom domains -> VERCEL_CLOUDFLARE_DNS (confirmed) + TLS (inferred).
	for _, vd := range snap.VercelDomains {
		if !matchesDomain(vd.Domain) {
			continue
		}
		zone := zoneMatch(vd.Domain)
		if zone == "" {
			res.Gaps = append(res.Gaps, CoverageGap{
				Area:   "VERCEL_CLOUDFLARE_DNS",
				Item:   fmt.Sprintf("%s (project %s)", vd.Domain, vd.ProjectName),
				Reason: "DNS zone not visible in Cloudflare — cannot verify Vercel DNS target",
			})
		} else {
			env.VercelDomains = append(env.VercelDomains, vd.Domain)
			res.Bindings = append(res.Bindings, Binding{
				Contract:   engine.ContractVercelDNS,
				Provenance: ProvenanceConfirmed,
				Basis:      fmt.Sprintf("Vercel project %q binds custom domain %s in Cloudflare zone %s", vd.ProjectName, vd.Domain, zone),
				Subject:    fmt.Sprintf("%s (%s)", vd.Domain, vd.ProjectName),
				Run: engine.TargetRun{
					Env:       envName,
					Target:    engine.Target{"vercel-domain": vd.Domain},
					Contracts: []string{engine.ContractVercelDNS},
					Config: engine.RunConfig{
						CloudflareZone: zone,
					},
				},
			})
		}
		if zone == "" || len(snap.CFRecords) == 0 || cfAddressHosts[vd.Domain] {
			addTLSHost(vd.Domain, fmt.Sprintf("Vercel custom domain (%s) — inferred public HTTPS endpoint", vd.ProjectName))
		}
	}

	// 8. Railway custom domains -> RAILWAY_CLOUDFLARE_DNS (confirmed) + TLS (inferred).
	for _, rwd := range snap.RailwayDomains {
		if !matchesDomain(rwd.Domain) {
			continue
		}
		zone := zoneMatch(rwd.Domain)
		if zone == "" {
			res.Gaps = append(res.Gaps, CoverageGap{
				Area:   "RAILWAY_CLOUDFLARE_DNS",
				Item:   fmt.Sprintf("%s (%s/%s)", rwd.Domain, rwd.ProjectName, rwd.ServiceName),
				Reason: "DNS zone not visible in Cloudflare — cannot verify Railway DNS target",
			})
		} else {
			env.RailwayDomains = append(env.RailwayDomains, rwd.Domain)
			res.Bindings = append(res.Bindings, Binding{
				Contract:   engine.ContractRailwayDNS,
				Provenance: ProvenanceConfirmed,
				Basis:      fmt.Sprintf("Railway service %s/%s binds custom domain %s in Cloudflare zone %s", rwd.ProjectName, rwd.ServiceName, rwd.Domain, zone),
				Subject:    fmt.Sprintf("%s (%s)", rwd.Domain, rwd.ServiceName),
				Run: engine.TargetRun{
					Env:       envName,
					Target:    engine.Target{"railway-domain": rwd.Domain},
					Contracts: []string{engine.ContractRailwayDNS},
					Config: engine.RunConfig{
						CloudflareZone: zone,
					},
				},
			})
		}
		if zone == "" || len(snap.CFRecords) == 0 || cfAddressHosts[rwd.Domain] {
			addTLSHost(rwd.Domain, fmt.Sprintf("Railway custom domain (%s) — inferred public HTTPS endpoint", rwd.ServiceName))
		}
	}

	// 8b. Deployment identity & functional Level 3 relationships:
	//     - API_ENDPOINT_ALIGNMENT (authoritative env var -> backend deployment env)
	//     - FRONTEND_API_CORS (authoritatively derived from frontend's API URL var, never guessed)
	//     - STRIPE_ENVIRONMENT_ALIGNMENT (deployment & linked frontend<->backend Stripe mode)
	//     - EMAIL_SENDER_ALIGNMENT (deployment sender domain <-> Resend verified domain)
	deploys := append([]engine.DeploymentConfig(nil), snap.Deployments...)
	sort.Slice(deploys, func(i, j int) bool { return deploys[i].ID < deploys[j].ID })

	deployByDomain := map[string]engine.DeploymentConfig{}
	for _, d := range deploys {
		for _, dom := range d.Domains {
			dn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dom), "."))
			if dn != "" {
				deployByDomain[dn] = d
			}
		}
		for _, dom := range d.ServiceDomains {
			dn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dom), "."))
			if dn != "" {
				deployByDomain[dn] = d
			}
		}
	}

	// When --domain is set, keep deployments tied to those domain(s) (via bound
	// domains, API endpoints, or email senders) plus any backend peer deployment
	// they authoritatively point to (e.g. *.up.railway.app).
	includedDeploys := map[string]bool{}
	if hasDomainFilter {
		for _, d := range deploys {
			if deploymentMatchesDomain(d, domainFilters) {
				includedDeploys[d.ID] = true
				for _, ep := range d.APIEndpoints {
					if peer, ok := deployByDomain[ep.Host]; ok {
						includedDeploys[peer.ID] = true
					}
				}
			}
		}
	}

	deployCfgSeen := map[string]bool{}
	addDeployCfg := func(id string) {
		if id != "" && !deployCfgSeen[id] {
			deployCfgSeen[id] = true
			env.Deployments = append(env.Deployments, id)
		}
	}

	stripeCovered := map[string]bool{}
	clerkCovered := map[string]bool{}
	corsSeen := map[string]bool{}
	hasHTTPProbe := false

	// Pass 1: API alignment, authoritative CORS, and linked frontend <-> backend
	// Stripe & Clerk pairs (run before standalone checks so alphabetical order
	// never emits both a standalone backend check and a linked pair check).
	for _, d := range deploys {
		if hasDomainFilter && !includedDeploys[d.ID] {
			continue
		}
		for _, ep := range d.APIEndpoints {
			peer, hasPeer := deployByDomain[ep.Host]

			t := engine.Target{
				"deployment": d.ID,
				"api-var":    ep.VarName,
			}
			basis := fmt.Sprintf("deployment %s (%s) configures %s=%s", d.ID, d.EnvClass, ep.VarName, ep.URL)
			subject := fmt.Sprintf("%s (%s → %s)", d.ID, ep.VarName, ep.Host)
			if hasPeer {
				t["target-deployment"] = peer.ID
				basis = fmt.Sprintf("deployment %s (%s) configures %s=%s matching %s (%s)", d.ID, d.EnvClass, ep.VarName, ep.URL, peer.ID, peer.EnvClass)
				subject = fmt.Sprintf("%s → %s", d.ID, peer.ID)
			}
			addDeployCfg(d.ID)
			res.Bindings = append(res.Bindings, Binding{
				Contract:   engine.ContractAPIEndpointAlignment,
				Provenance: ProvenanceConfirmed,
				Basis:      basis,
				Subject:    subject,
				Run: engine.TargetRun{
					Env:       envName,
					Target:    t,
					Contracts: []string{engine.ContractAPIEndpointAlignment},
				},
			})

			// Authoritative FRONTEND_API_CORS: only when this deployment has bound
			// custom domain(s) and points at a remote cross-origin API URL.
			if ep.Scheme == "https" || ep.Scheme == "http" {
				if ep.Host != "" && ep.Host != "localhost" && ep.Host != "127.0.0.1" && ep.Host != "::1" && !strings.HasSuffix(ep.Host, ".local") {
					for _, dom := range d.Domains {
						dn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dom), "."))
						if dn == "" || dn == ep.Host {
							continue // same-origin does not trigger browser CORS
						}
						origin := "https://" + dn
						ck := origin + "|" + ep.URL
						if corsSeen[ck] {
							continue
						}
						corsSeen[ck] = true
						hasHTTPProbe = true
						ct := engine.Target{
							"frontend-origin":     origin,
							"api-url":             ep.URL,
							"frontend-deployment": d.ID,
						}
						if hasPeer {
							ct["api-deployment"] = peer.ID
						}
						env.CORSEndpoints = append(env.CORSEndpoints, config.CORSTarget{
							FrontendOrigin: origin,
							APIURL:         ep.URL,
						})
						res.Bindings = append(res.Bindings, Binding{
							Contract:   engine.ContractFrontendAPICORS,
							Provenance: ProvenanceConfirmed,
							Basis:      fmt.Sprintf("deployment %s serves %s and configures %s=%s", d.ID, origin, ep.VarName, ep.URL),
							Subject:    fmt.Sprintf("%s → %s", origin, ep.URL),
							Run: engine.TargetRun{
								Env:       envName,
								Target:    ct,
								Contracts: []string{engine.ContractFrontendAPICORS},
							},
						})
					}
				}
			}

			// Linked frontend <-> backend Stripe mode alignment when both configure Stripe keys.
			if hasPeer && len(d.StripeKeys) > 0 && len(peer.StripeKeys) > 0 && d.ID != peer.ID {
				pairKey := d.ID + "|" + peer.ID
				if !stripeCovered[pairKey] {
					stripeCovered[pairKey] = true
					stripeCovered[d.ID] = true
					stripeCovered[peer.ID] = true
					addDeployCfg(d.ID)
					addDeployCfg(peer.ID)
					res.Bindings = append(res.Bindings, Binding{
						Contract:   engine.ContractStripeEnvAlignment,
						Provenance: ProvenanceConfirmed,
						Basis:      fmt.Sprintf("linked deployments %s and %s both configure Stripe keys", d.ID, peer.ID),
						Subject:    fmt.Sprintf("%s ↔ %s", d.ID, peer.ID),
						Run: engine.TargetRun{
							Env: envName,
							Target: engine.Target{
								"deployment":      d.ID,
								"peer-deployment": peer.ID,
							},
							Contracts: []string{engine.ContractStripeEnvAlignment},
						},
					})
				}
			}

			// Linked frontend <-> backend Clerk auth alignment when both configure Clerk keys.
			if hasPeer && len(d.ClerkKeys) > 0 && len(peer.ClerkKeys) > 0 && d.ID != peer.ID {
				pairKey := d.ID + "|" + peer.ID
				if !clerkCovered[pairKey] {
					clerkCovered[pairKey] = true
					clerkCovered[d.ID] = true
					clerkCovered[peer.ID] = true
					hasHTTPProbe = true
					addDeployCfg(d.ID)
					addDeployCfg(peer.ID)
					res.Bindings = append(res.Bindings, Binding{
						Contract:   engine.ContractClerkEnvAlignment,
						Provenance: ProvenanceConfirmed,
						Basis:      fmt.Sprintf("linked deployments %s and %s both configure Clerk keys", d.ID, peer.ID),
						Subject:    fmt.Sprintf("%s ↔ %s", d.ID, peer.ID),
						Run: engine.TargetRun{
							Env: envName,
							Target: engine.Target{
								"deployment":      d.ID,
								"peer-deployment": peer.ID,
							},
							Contracts: []string{engine.ContractClerkEnvAlignment},
						},
					})
				}
			}
		}
	}

	// Pass 2: Standalone Stripe, Clerk, and Email sender alignment checks for
	// deployments not already covered by a linked pair.
	var stripeDepsSeen []string
	for _, d := range deploys {
		if hasDomainFilter && !includedDeploys[d.ID] {
			continue
		}
		if len(d.StripeKeys) > 0 {
			stripeDepsSeen = append(stripeDepsSeen, d.ID)
		}

		if len(d.StripeKeys) > 0 && !stripeCovered[d.ID] {
			stripeCovered[d.ID] = true
			addDeployCfg(d.ID)
			res.Bindings = append(res.Bindings, Binding{
				Contract:   engine.ContractStripeEnvAlignment,
				Provenance: ProvenanceConfirmed,
				Basis:      fmt.Sprintf("deployment %s (%s) configures %d Stripe key variable(s)", d.ID, d.EnvClass, len(d.StripeKeys)),
				Subject:    d.ID,
				Run: engine.TargetRun{
					Env:       envName,
					Target:    engine.Target{"deployment": d.ID},
					Contracts: []string{engine.ContractStripeEnvAlignment},
				},
			})
		}

		if len(d.ClerkKeys) > 0 && !clerkCovered[d.ID] {
			clerkCovered[d.ID] = true
			hasHTTPProbe = true
			addDeployCfg(d.ID)
			res.Bindings = append(res.Bindings, Binding{
				Contract:   engine.ContractClerkEnvAlignment,
				Provenance: ProvenanceConfirmed,
				Basis:      fmt.Sprintf("deployment %s (%s) configures %d Clerk key variable(s)", d.ID, d.EnvClass, len(d.ClerkKeys)),
				Subject:    d.ID,
				Run: engine.TargetRun{
					Env:       envName,
					Target:    engine.Target{"deployment": d.ID},
					Contracts: []string{engine.ContractClerkEnvAlignment},
				},
			})
		}

		if len(d.EmailSenders) > 0 {
			if snap.ResendConfigured {
				addDeployCfg(d.ID)
				var doms []string
				for _, s := range d.EmailSenders {
					doms = append(doms, s.Domain)
				}
				res.Bindings = append(res.Bindings, Binding{
					Contract:   engine.ContractEmailSenderAlignment,
					Provenance: ProvenanceConfirmed,
					Basis:      fmt.Sprintf("deployment %s configures email sender domain(s) [%s]", d.ID, strings.Join(doms, ", ")),
					Subject:    fmt.Sprintf("%s (%s)", d.ID, strings.Join(doms, ", ")),
					Run: engine.TargetRun{
						Env:       envName,
						Target:    engine.Target{"deployment": d.ID},
						Contracts: []string{engine.ContractEmailSenderAlignment},
					},
				})
			} else {
				res.Gaps = append(res.Gaps, CoverageGap{
					Area:   "EMAIL_SENDER_ALIGNMENT",
					Item:   d.ID,
					Reason: "configures email sender variable(s), but RESEND_API_KEY is not set",
				})
			}
		}
	}
	if len(stripeDepsSeen) > 0 && !snap.StripeConfigured {
		alreadyNoted := false
		for _, g := range res.Gaps {
			if g.Area == "stripe" {
				alreadyNoted = true
				break
			}
		}
		if !alreadyNoted {
			res.Gaps = append(res.Gaps, CoverageGap{
				Area:   "STRIPE_WEBHOOK_REACHABILITY",
				Item:   strings.Join(stripeDepsSeen, ", "),
				Reason: "Stripe keys detected on deployment(s), but CROSSWIRE_STRIPE_KEY is not set — mint a read-only restricted key (rk_live_..., Webhook Endpoints: Read) to verify webhooks",
			})
		}
	}
	if len(deploys) > 0 {
		res.ProvidersScanned = append(res.ProvidersScanned, "deployments")
	}
	if hasHTTPProbe {
		res.ProvidersScanned = append(res.ProvidersScanned, "http")
	}

	// 9. Explicit coverage notes for resources seen that require call-time intent.
	if !hasDomainFilter {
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
	}

	// Populate config only if any resources were discovered.
	if len(env.Domains) > 0 || len(env.ALBs) > 0 || len(env.CFRecords) > 0 ||
		len(env.CognitoPools) > 0 || len(env.IAMRoles) > 0 || len(env.TLSHosts) > 0 ||
		len(env.DNSZones) > 0 || len(env.EmailDomains) > 0 ||
		len(env.ResendDomains) > 0 || len(env.StripeWebhooks) > 0 ||
		len(env.VercelDomains) > 0 || len(env.RailwayDomains) > 0 ||
		len(env.Deployments) > 0 || len(env.CORSEndpoints) > 0 {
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

func normalizeDomainFilters(raw []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range raw {
		d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r), "."))
		d = strings.TrimPrefix(d, "https://")
		d = strings.TrimPrefix(d, "http://")
		if i := strings.IndexByte(d, '/'); i >= 0 {
			d = d[:i]
		}
		d = strings.TrimPrefix(d, "*.")
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func hostMatchesDomainFilters(host string, filters []string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	h = strings.TrimPrefix(h, "*.")
	if h == "" {
		return false
	}
	for _, f := range filters {
		if h == f || strings.HasSuffix(h, "."+f) {
			return true
		}
	}
	return false
}

func deploymentMatchesDomain(d engine.DeploymentConfig, filters []string) bool {
	for _, dom := range d.Domains {
		if hostMatchesDomainFilters(dom, filters) {
			return true
		}
	}
	for _, dom := range d.ServiceDomains {
		if hostMatchesDomainFilters(dom, filters) {
			return true
		}
	}
	for _, ep := range d.APIEndpoints {
		if hostMatchesDomainFilters(ep.Host, filters) {
			return true
		}
	}
	for _, s := range d.EmailSenders {
		if hostMatchesDomainFilters(s.Domain, filters) {
			return true
		}
	}
	for _, ck := range d.ClerkKeys {
		if hostMatchesDomainFilters(ck.FrontendAPIHost, filters) {
			return true
		}
	}
	return false
}

func urlHostname(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// inferDomainsFromRepoLinks collects the root/zone domains associated with any
// Vercel or Railway project linked to the local repo directory.
func inferDomainsFromRepoLinks(snap Snapshot) []string {
	var hosts []string
	for _, vd := range snap.VercelDomains {
		if snap.RepoLinks.VercelProjectID != "" && vd.ProjectID == snap.RepoLinks.VercelProjectID {
			hosts = append(hosts, vd.Domain)
		}
	}
	for _, rwd := range snap.RailwayDomains {
		if snap.RepoLinks.RailwayProjectID != "" && rwd.ProjectID == snap.RepoLinks.RailwayProjectID {
			hosts = append(hosts, rwd.Domain)
		}
	}
	for _, d := range snap.Deployments {
		matched := (d.Provider == "vercel" && snap.RepoLinks.VercelProjectID != "" && d.ProjectID == snap.RepoLinks.VercelProjectID) ||
			(d.Provider == "railway" && snap.RepoLinks.RailwayProjectID != "" && d.ProjectID == snap.RepoLinks.RailwayProjectID)
		if !matched {
			continue
		}
		hosts = append(hosts, d.Domains...)
		for _, s := range d.EmailSenders {
			hosts = append(hosts, s.Domain)
		}
		for _, ck := range d.ClerkKeys {
			if ck.FrontendAPIHost != "" {
				hosts = append(hosts, ck.FrontendAPIHost)
			}
		}
	}
	if len(hosts) == 0 {
		return nil
	}

	// Lift subdomains (api.formepdf.com, app.formepdf.com) up to their matching
	// Cloudflare zone apex (formepdf.com) when present so sibling services
	// (e.g. Vercel landing page + Railway API) stay in scope together.
	seen := map[string]bool{}
	var out []string
	for _, h := range hosts {
		hn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if hn == "" {
			continue
		}
		bestZone := ""
		for _, z := range snap.CFZones {
			zn := strings.ToLower(strings.TrimSuffix(z.Name, "."))
			if hn == zn || strings.HasSuffix(hn, "."+zn) {
				if len(zn) > len(bestZone) {
					bestZone = zn
				}
			}
		}
		target := hn
		if bestZone != "" {
			target = bestZone
		}
		if !seen[target] {
			seen[target] = true
			out = append(out, target)
		}
	}
	sort.Strings(out)
	return out
}
