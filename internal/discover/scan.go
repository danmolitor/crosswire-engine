package discover

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	cip "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"crosswire/engine"
	"crosswire/internal/config"
)

// Scan performs a parallel, strictly read-only inventory scan across AWS
// regions, Cloudflare zones/CNAMEs, and local .github/workflows YAML files.
// Missing credentials or access denials are recorded as ScanNotes (coverage
// gaps) rather than aborting the scan.
func Scan(ctx context.Context, opts Options) Snapshot {
	repoDir := opts.RepoDir
	if repoDir == "" {
		repoDir = "."
	}
	profile := opts.AWSProfile
	if profile == "" {
		profile = os.Getenv("AWS_PROFILE")
	}
	cfToken := opts.CloudflareToken
	if cfToken == "" {
		cfToken = os.Getenv("CLOUDFLARE_API_TOKEN")
	}
	resendKey := opts.ResendAPIKey
	if resendKey == "" {
		resendKey = os.Getenv("RESEND_API_KEY")
	}
	stripeKey, stripeKeyErr := engine.ResolveStripeKey(opts.StripeAPIKey)
	vercelToken := engine.ResolveVercelToken(opts.VercelToken)
	vercelTeam := opts.VercelTeamID
	if vercelTeam == "" {
		vercelTeam = os.Getenv("VERCEL_TEAM_ID")
	}
	railwayToken := engine.ResolveRailwayToken(opts.RailwayToken)

	var repoLinks RepoLinks
	if len(opts.Domains) == 0 && !opts.All {
		repoLinks = DetectRepoLinks(repoDir)
	}

	snap := Snapshot{
		AWSProfile:   profile,
		RepoDir:      repoDir,
		DomainFilter: append([]string(nil), opts.Domains...),
		RepoLinks:    repoLinks,
		Git:          config.DetectGit(repoDir),
	}
	if stripeKeyErr != nil {
		snap.ScanNotes = append(snap.ScanNotes, CoverageGap{
			Area:   "stripe",
			Item:   "CROSSWIRE_STRIPE_KEY",
			Reason: stripeKeyErr.Error(),
		})
	}

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	addNote := func(area, item, reason string) {
		mu.Lock()
		snap.ScanNotes = append(snap.ScanNotes, CoverageGap{Area: area, Item: item, Reason: reason})
		mu.Unlock()
	}

	// 1. Local .github/workflows scan (fast, offline, read-only).
	wg.Add(1)
	go func() {
		defer wg.Done()
		wfs, notes := scanWorkflows(repoDir, snap.Git.Repo)
		mu.Lock()
		snap.Workflows = wfs
		snap.ScanNotes = append(snap.ScanNotes, notes...)
		mu.Unlock()
	}()

	// 2. Cloudflare zones + CNAMEs scan (read-only: zone:read + dns:read).
	wg.Add(1)
	go func() {
		defer wg.Done()
		if cfToken == "" {
			addNote("cloudflare", "CLOUDFLARE_API_TOKEN", "not set — skipping Cloudflare zone and CNAME discovery")
			return
		}
		zones, err := engine.ListCloudflareZones(ctx, cfToken)
		if err != nil {
			addNote("cloudflare", "zones", "could not list Cloudflare zones: "+err.Error())
			return
		}
		mu.Lock()
		snap.CFConfigured = true
		snap.CFZones = zones
		mu.Unlock()

		var allRecs []engine.CFRecordInfo
		for _, z := range zones {
			recs, err := engine.ListCloudflareZoneRecords(ctx, cfToken, z.ID, z.Name)
			if err != nil {
				addNote("cloudflare", z.Name, "could not list DNS records: "+err.Error())
				continue
			}
			allRecs = append(allRecs, recs...)
		}
		mu.Lock()
		snap.CFRecords = allRecs
		mu.Unlock()
	}()

	// 3. AWS multi-region scan (read-only).
	wg.Add(1)
	go func() {
		defer wg.Done()
		regions := resolveAWSRegions(ctx, profile, opts.AWSRegions)
		baseCfg, err := loadAWS(ctx, profile, regions[0])
		if err != nil {
			addNote("aws", "credentials", "AWS credentials not available — skipping AWS discovery")
			return
		}
		idOut, err := sts.NewFromConfig(baseCfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		if err != nil {
			addNote("aws", "credentials", "AWS credentials not active (sts:GetCallerIdentity failed) — skipping AWS discovery")
			return
		}
		mu.Lock()
		snap.AWSConfigured = true
		snap.AWSAccount = aws.ToString(idOut.Account)
		snap.AWSRegions = regions
		mu.Unlock()

		type regOut struct {
			certs   []DiscoveredCert
			albs    []DiscoveredALB
			pools   []DiscoveredCognito
			ec2Cnt  int
			sgCnt   int
			notes   []CoverageGap
		}
		results := make([]regOut, len(regions))
		var rwg sync.WaitGroup
		for i, reg := range regions {
			rwg.Add(1)
			go func(idx int, r string) {
				defer rwg.Done()
				cfg, err := loadAWS(ctx, profile, r)
				if err != nil {
					results[idx].notes = append(results[idx].notes, CoverageGap{Area: "aws", Item: r, Reason: err.Error()})
					return
				}
				results[idx] = scanAWSRegion(ctx, cfg, r)
			}(i, reg)
		}
		rwg.Wait()

		mu.Lock()
		for _, ro := range results {
			snap.Certs = append(snap.Certs, ro.certs...)
			snap.ALBs = append(snap.ALBs, ro.albs...)
			snap.CognitoPools = append(snap.CognitoPools, ro.pools...)
			snap.EC2Count += ro.ec2Cnt
			snap.SGCount += ro.sgCnt
			snap.ScanNotes = append(snap.ScanNotes, ro.notes...)
		}
		mu.Unlock()
	}()

	// 4. Resend sending domains (optional — runs when RESEND_API_KEY is set).
	if resendKey != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			doms, err := engine.ListResendDomains(ctx, resendKey)
			if err != nil {
				addNote("resend", "domains", "could not list Resend domains: "+err.Error())
				return
			}
			mu.Lock()
			snap.ResendConfigured = true
			snap.ResendDomains = doms
			mu.Unlock()
		}()
	}

	// 5. Stripe webhook endpoints (optional — runs when STRIPE_API_KEY is set).
	if stripeKey != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			whs, err := engine.ListStripeWebhooks(ctx, stripeKey)
			if err != nil {
				addNote("stripe", "webhook_endpoints", "could not list Stripe webhook endpoints: "+err.Error())
				return
			}
			mu.Lock()
			snap.StripeConfigured = true
			snap.StripeWebhooks = whs
			mu.Unlock()
		}()
	}

	// 6. Vercel custom domains + deployment identity/config metadata (optional).
	if vercelToken != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			doms, err := engine.ListVercelCustomDomains(ctx, vercelToken, vercelTeam)
			if err != nil {
				addNote("vercel", "domains", "could not list Vercel custom domains: "+err.Error())
				return
			}
			mu.Lock()
			snap.VercelConfigured = true
			snap.VercelDomains = doms
			mu.Unlock()

			deploys, depErr := engine.ListVercelDeployments(ctx, vercelToken, vercelTeam)
			if depErr != nil {
				addNote("vercel", "deployments", "could not read Vercel deployment config: "+depErr.Error())
				return
			}
			mu.Lock()
			snap.Deployments = append(snap.Deployments, deploys...)
			mu.Unlock()
		}()
	}

	// 7. Railway custom domains + deployment identity/config metadata (optional).
	if railwayToken != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			doms, err := engine.ListRailwayCustomDomains(ctx, railwayToken)
			if err != nil {
				addNote("railway", "domains", "could not list Railway custom domains: "+err.Error())
				return
			}
			mu.Lock()
			snap.RailwayConfigured = true
			snap.RailwayDomains = doms
			mu.Unlock()

			deploys, depErr := engine.ListRailwayDeployments(ctx, railwayToken)
			if depErr != nil {
				addNote("railway", "deployments", "could not read Railway deployment config: "+depErr.Error())
				return
			}
			mu.Lock()
			snap.Deployments = append(snap.Deployments, deploys...)
			mu.Unlock()
		}()
	}

	wg.Wait()
	return snap
}

func scanAWSRegion(ctx context.Context, cfg aws.Config, region string) (out struct {
	certs  []DiscoveredCert
	albs   []DiscoveredALB
	pools  []DiscoveredCognito
	ec2Cnt int
	sgCnt  int
	notes  []CoverageGap
}) {
	acmc := acm.NewFromConfig(cfg)
	elbc := elbv2.NewFromConfig(cfg)
	ec2c := ec2.NewFromConfig(cfg)
	cipc := cip.NewFromConfig(cfg)

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	addNote := func(area, reason string) {
		mu.Lock()
		out.notes = append(out.notes, CoverageGap{Area: area, Item: region, Reason: reason})
		mu.Unlock()
	}

	// ACM certificates
	wg.Add(1)
	go func() {
		defer wg.Done()
		p := acm.NewListCertificatesPaginator(acmc, &acm.ListCertificatesInput{
			CertificateStatuses: []acmtypes.CertificateStatus{
				acmtypes.CertificateStatusIssued,
				acmtypes.CertificateStatusPendingValidation,
			},
		})
		var certs []DiscoveredCert
		for p.HasMorePages() {
			page, err := p.NextPage(ctx)
			if err != nil {
				addNote("aws:acm", "could not list certificates: "+shortAWSErr(err))
				return
			}
			for _, c := range page.CertificateSummaryList {
				certs = append(certs, DiscoveredCert{
					ARN:    aws.ToString(c.CertificateArn),
					Domain: aws.ToString(c.DomainName),
					Status: string(c.Status),
					Region: region,
				})
			}
		}
		mu.Lock()
		out.certs = certs
		mu.Unlock()
	}()

	// ALBs + HTTPS listener certs
	wg.Add(1)
	go func() {
		defer wg.Done()
		lbOut, err := elbc.DescribeLoadBalancers(ctx, &elbv2.DescribeLoadBalancersInput{})
		if err != nil {
			addNote("aws:elbv2", "could not list load balancers: "+shortAWSErr(err))
			return
		}
		var albs []DiscoveredALB
		for _, lb := range lbOut.LoadBalancers {
			name := aws.ToString(lb.LoadBalancerName)
			st, err := engine.ReadALB(ctx, elbc, name)
			if err != nil {
				addNote("aws:elbv2", fmt.Sprintf("could not inspect ALB %s: %s", name, shortAWSErr(err)))
				continue
			}
			if !st.Found {
				continue
			}
			albs = append(albs, DiscoveredALB{
				Name:             st.Name,
				DNSName:          st.DNSName,
				State:            st.State,
				Region:           region,
				ListenerCertARNs: st.ListenerCertARNs,
			})
		}
		mu.Lock()
		out.albs = albs
		mu.Unlock()
	}()

	// Cognito user pools (ListUserPools is optional; note cleanly if denied)
	wg.Add(1)
	go func() {
		defer wg.Done()
		pools, err := engine.ListCognitoPools(ctx, cipc)
		if err != nil {
			addNote("aws:cognito", "cognito-idp:ListUserPools not granted — skipped Cognito pool discovery")
			return
		}
		var found []DiscoveredCognito
		for _, p := range pools {
			cog, err := engine.ReadCognito(ctx, cipc, region, p.ID)
			if err != nil {
				addNote("aws:cognito", fmt.Sprintf("could not read pool %s: %s", p.ID, shortAWSErr(err)))
				continue
			}
			found = append(found, DiscoveredCognito{
				PoolID:              p.ID,
				Name:                p.Name,
				Region:              region,
				Domain:              cog.Domain,
				CustomDomain:        cog.CustomDomain,
				GoogleIdPConfigured: cog.GoogleIdPConfigured,
			})
		}
		mu.Lock()
		out.pools = found
		mu.Unlock()
	}()

	// EC2 instance count (for explicit coverage gap reporting)
	wg.Add(1)
	go func() {
		defer wg.Done()
		p := ec2.NewDescribeInstancesPaginator(ec2c, &ec2.DescribeInstancesInput{
			Filters: []ec2types.Filter{{Name: aws.String("instance-state-name"), Values: []string{"running", "stopped"}}},
		})
		cnt := 0
		for p.HasMorePages() {
			page, err := p.NextPage(ctx)
			if err != nil {
				return
			}
			for _, r := range page.Reservations {
				cnt += len(r.Instances)
			}
		}
		mu.Lock()
		out.ec2Cnt = cnt
		mu.Unlock()
	}()

	// Security group count (for explicit coverage gap reporting)
	wg.Add(1)
	go func() {
		defer wg.Done()
		p := ec2.NewDescribeSecurityGroupsPaginator(ec2c, &ec2.DescribeSecurityGroupsInput{})
		cnt := 0
		for p.HasMorePages() {
			page, err := p.NextPage(ctx)
			if err != nil {
				return
			}
			cnt += len(page.SecurityGroups)
		}
		mu.Lock()
		out.sgCnt = cnt
		mu.Unlock()
	}()

	wg.Wait()
	return out
}

func scanWorkflows(repoDir, repo string) ([]engine.WorkflowOIDCState, []CoverageGap) {
	wfDir := filepath.Join(repoDir, ".github", "workflows")
	entries, err := os.ReadDir(wfDir)
	if err != nil {
		return nil, nil // no workflows directory in cwd — totally normal
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		low := strings.ToLower(e.Name())
		if strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	var out []engine.WorkflowOIDCState
	var notes []CoverageGap
	for _, n := range names {
		relPath := filepath.ToSlash(filepath.Join(".github", "workflows", n))
		fullPath := filepath.Join(wfDir, n)
		wf, err := engine.ReadGitHubWorkflow(fullPath, repo)
		if err != nil {
			notes = append(notes, CoverageGap{Area: "github-workflow", Item: relPath, Reason: err.Error()})
			continue
		}
		wf.Path = relPath
		out = append(out, wf)
	}
	return out, notes
}

func resolveAWSRegions(ctx context.Context, profile string, explicit []string) []string {
	if len(explicit) > 0 {
		return explicit
	}
	if r := os.Getenv("AWS_REGION"); r != "" {
		return []string{r}
	}
	if cfg, err := loadAWS(ctx, profile, ""); err == nil && cfg.Region != "" {
		return []string{cfg.Region}
	}
	return []string{"us-east-1"}
}

func loadAWS(ctx context.Context, profile, region string) (aws.Config, error) {
	var opts []func(*awsconfig.LoadOptions) error
	if profile != "" {
		opts = append(opts, awsconfig.WithSharedConfigProfile(profile))
	}
	if region != "" {
		opts = append(opts, awsconfig.WithRegion(region))
	}
	return awsconfig.LoadDefaultConfig(ctx, opts...)
}

func shortAWSErr(err error) string {
	s := err.Error()
	if strings.Contains(s, "AccessDenied") || strings.Contains(s, "UnauthorizedOperation") {
		return "access denied (run `crosswire permissions`)"
	}
	return s
}
