package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	cip "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"golang.org/x/term"

	"crosswire/engine"
	"crosswire/internal/config"
)

// runSetup is the interactive 90-second onboarding flow:
//  1. Ambient read-only pre-flight (AWS caller identity, Cloudflare token, local .git).
//  2. Multi-environment, multi-region, multi-select resource picker (addressing only).
//  3. Writes secret-free v2 crosswire.yaml.
//  4. Offers to run `crosswire verify` immediately for instant feedback.
func runSetup(configPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	in := bufio.NewReader(os.Stdin)

	cfg := &config.File{
		Version:      config.SchemaVersion,
		Environments: map[string]config.Environment{},
	}
	if existing, err := config.Load(configPath, false); err == nil && existing != nil {
		cfg = existing
		if cfg.Environments == nil {
			cfg.Environments = map[string]config.Environment{}
		}
	}

	fmt.Printf("Crosswire setup — populate %s\n", configPath)
	fmt.Println("Read-only: never modifies infrastructure, never stores secrets.")
	fmt.Println()

	// --- 1. Ambient pre-flight ---
	fmt.Println("Detected locally:")
	defProfile := firstNonEmpty(os.Getenv("AWS_PROFILE"), cfg.Defaults.AWS.Profile)
	awsAccount := detectAWSAccount(ctx, defProfile)
	if awsAccount != "" {
		profLabel := defProfile
		if profLabel == "" {
			profLabel = "default"
		}
		fmt.Printf("  ✓ AWS         profile %q · account %s\n", profLabel, awsAccount)
	} else {
		fmt.Println("  – AWS         not detected (configure ~/.aws or AWS_PROFILE)")
	}

	cfToken := os.Getenv("CLOUDFLARE_API_TOKEN")
	enteredCFToken := false
	var cfZones []engine.CFZoneInfo
	if cfToken != "" {
		if z, err := engine.ListCloudflareZones(ctx, cfToken); err == nil {
			cfZones = z
			fmt.Printf("  ✓ Cloudflare  CLOUDFLARE_API_TOKEN (%d zone(s) visible)\n", len(z))
		} else {
			fmt.Printf("  ! Cloudflare  CLOUDFLARE_API_TOKEN set, but could not list zones (%s)\n", friendlyErr(err))
		}
	} else {
		fmt.Println("  – Cloudflare  CLOUDFLARE_API_TOKEN not set")
	}

	gitInfo := config.DetectGit(".")
	if gitInfo.Repo != "" {
		branchNote := ""
		if gitInfo.Branch != "" {
			branchNote = fmt.Sprintf(" (branch: %s)", gitInfo.Branch)
		}
		fmt.Printf("  ✓ Git         %s%s\n", gitInfo.Repo, branchNote)
		if cfg.Defaults.GitHub.Repo == "" {
			cfg.Defaults.GitHub.Repo = gitInfo.Repo
		}
	} else {
		fmt.Println("  – Git         no GitHub origin remote detected")
	}
	fmt.Println()

	// --- 2. Shared defaults (AWS profile + Cloudflare zone) ---
	profile := ask(in, "AWS profile (blank for default chain)", defProfile)
	cfg.Defaults.AWS.Profile = profile

	if cfToken == "" {
		fmt.Println("\n── Cloudflare (ACM_DNS_VALIDATION, DNS_CNAME) ──")
		tok := askSecret(in, "Cloudflare API token (Zone:Read, blank to skip)")
		if tok != "" {
			cfToken = tok
			enteredCFToken = true
			z, err := engine.ListCloudflareZones(ctx, cfToken)
			if err != nil {
				fmt.Printf("  (could not list zones: %s — skipping)\n", friendlyErr(err))
			} else {
				cfZones = z
			}
		} else {
			fmt.Println("  (skipped)")
		}
	}
	if len(cfZones) > 0 {
		fmt.Println("\n── Default Cloudflare zone ──")
		items := make([]choice, 0, len(cfZones))
		for _, z := range cfZones {
			items = append(items, choice{label: fmt.Sprintf("%-28s %s", z.Name, z.ID), value: z.Name})
		}
		if v, ok := pickOne(in, "Cloudflare zone", items); ok {
			cfg.Defaults.Cloudflare.Zone = v
		}
	}

	// --- 3. Multi-environment setup loop ---
	defaultEnvName := "prod"
	for {
		fmt.Println()
		envName := ask(in, "Environment name", defaultEnvName)
		if envName == "" {
			break
		}
		env := cfg.Environments[envName]
		defRegions := firstNonEmpty(env.AWS.Region, os.Getenv("AWS_REGION"), cfg.Defaults.AWS.Region, "us-east-1")
		regionInput := ask(in, fmt.Sprintf("AWS region(s) for %q (comma-separated)", envName), defRegions)
		regions := splitList(regionInput)
		if len(regions) == 0 {
			regions = []string{"us-east-1"}
		}
		env.AWS.Region = regions[0]
		if cfg.Defaults.AWS.Region == "" {
			cfg.Defaults.AWS.Region = regions[0]
		}
		if env.GitHub.Branch == "" && gitInfo.Branch != "" && envName == "prod" {
			env.GitHub.Branch = gitInfo.Branch
		}

		// Scan AWS resources across all requested regions.
		var certItems, albItems, ec2Items, sgItems, poolItems []regionalChoice
		multiRegion := len(regions) > 1
		for _, reg := range regions {
			awsCfg, err := loadAWSConfig(ctx, profile, reg)
			if err != nil {
				fmt.Printf("  (could not load AWS config for %s: %s)\n", reg, friendlyErr(err))
				continue
			}
			ec2c := ec2.NewFromConfig(awsCfg)
			elbc := elbv2.NewFromConfig(awsCfg)
			acmc := acm.NewFromConfig(awsCfg)
			cipc := cip.NewFromConfig(awsCfg)

			certItems = append(certItems, listCertsRegional(ctx, acmc, reg, multiRegion)...)
			albItems = append(albItems, listALBsRegional(ctx, elbc, reg, multiRegion)...)
			ec2Items = append(ec2Items, listEC2Regional(ctx, ec2c, reg, multiRegion)...)
			sgItems = append(sgItems, listSGsRegional(ctx, ec2c, reg, multiRegion)...)
			poolItems = append(poolItems, listPoolsRegional(ctx, cipc, reg, multiRegion)...)
		}

		if len(certItems) > 0 {
			fmt.Printf("\n── %s: ACM certificates (ACM_DNS_VALIDATION, ACM_SNI_ATTACHMENT) ──\n", envName)
			if picks := pickMultiRegional(in, "certificate(s)", certItems); len(picks) > 0 {
				env.Domains = nil
				for _, p := range picks {
					d := config.DomainTarget{Name: p.value}
					if p.region != env.AWS.Region {
						d.Region = p.region
					}
					env.Domains = append(env.Domains, d)
				}
			}
		}

		if len(albItems) > 0 {
			fmt.Printf("\n── %s: Load balancers (ACM_SNI_ATTACHMENT, ALB_ROUTES_TO_TG) ──\n", envName)
			if picks := pickMultiRegional(in, "load balancer(s)", albItems); len(picks) > 0 {
				env.ALBs = nil
				for _, p := range picks {
					a := config.ALBTarget{Name: p.value}
					if p.region != env.AWS.Region {
						a.Region = p.region
					}
					env.ALBs = append(env.ALBs, a)
				}
			}
		}

		// Optional explicit domain <-> ALB pairing when multiple domains or ALBs exist.
		if len(env.Domains) > 0 && len(env.ALBs) > 0 && (len(env.Domains) > 1 || len(env.ALBs) > 1) {
			fmt.Printf("\n── %s: Pair domains to ALBs (optional, for ACM_SNI_ATTACHMENT) ──\n", envName)
			albChoices := make([]choice, len(env.ALBs))
			for i, a := range env.ALBs {
				reg := firstNonEmpty(a.Region, env.AWS.Region)
				albChoices[i] = choice{label: fmt.Sprintf("%-26s (%s)", a.Name, reg), value: a.Name}
			}
			for i := range env.Domains {
				fmt.Printf("  Domain %s:\n", env.Domains[i].Name)
				if v, ok := pickOne(in, "ALB for "+env.Domains[i].Name, albChoices); ok {
					env.Domains[i].ALB = v
				}
			}
		}

		if len(poolItems) > 0 {
			fmt.Printf("\n── %s: Cognito user pools (CALLBACK_REGISTERED) ──\n", envName)
			if picks := pickMultiRegional(in, "user pool(s)", poolItems); len(picks) > 0 {
				env.CognitoPools = nil
				for _, p := range picks {
					cp := config.CognitoTarget{PoolID: p.value}
					if p.region != env.AWS.Region {
						cp.Region = p.region
					}
					if awsCfg, err := loadAWSConfig(ctx, profile, p.region); err == nil {
						if cog, err := engine.ReadCognito(ctx, cip.NewFromConfig(awsCfg), p.region, p.value); err == nil {
							cp.CustomDomain = cog.CustomDomain
							if cp.CustomDomain == "" {
								cp.DomainPrefix = cog.Domain
							}
						}
					}
					env.CognitoPools = append(env.CognitoPools, cp)
				}
			}
		} else {
			fmt.Printf("\n── %s: Cognito user pools (CALLBACK_REGISTERED) ──\n", envName)
			if poolID := ask(in, "Cognito user pool id (blank to skip)", ""); poolID != "" {
				env.CognitoPools = []config.CognitoTarget{{PoolID: poolID}}
			}
		}

		if len(ec2Items) > 0 {
			fmt.Printf("\n── %s: EC2 instances (EC2_INSTANCE_PROFILE) ──\n", envName)
			if picks := pickMultiRegional(in, "EC2 instance(s)", ec2Items); len(picks) > 0 {
				env.EC2 = nil
				for _, p := range picks {
					e := config.EC2Target{Ref: p.value}
					if p.region != env.AWS.Region {
						e.Region = p.region
					}
					env.EC2 = append(env.EC2, e)
				}
			}
		}

		if len(sgItems) > 0 {
			fmt.Printf("\n── %s: Security groups (SECURITY_GROUP_PORTS) ──\n", envName)
			if picks := pickMultiRegional(in, "security group(s)", sgItems); len(picks) > 0 {
				env.SecurityGroups = nil
				for _, p := range picks {
					sg := config.SGTarget{Ref: p.value}
					if p.region != env.AWS.Region {
						sg.Region = p.region
					}
					env.SecurityGroups = append(env.SecurityGroups, sg)
				}
			}
		}

		cfg.Environments[envName] = env

		if !askYesNo(in, "\nAdd another environment (e.g. staging)?", false) {
			break
		}
		defaultEnvName = "staging"
	}

	// --- 4. Confirm & write ---
	fmt.Printf("\nAbout to write %s (v%d, secret-free):\n", configPath, config.SchemaVersion)
	fmt.Printf("  defaults.aws.profile:     %s\n", orDash(cfg.Defaults.AWS.Profile))
	fmt.Printf("  defaults.cloudflare.zone: %s\n", orDash(cfg.Defaults.Cloudflare.Zone))
	fmt.Printf("  defaults.github.repo:     %s\n", orDash(cfg.Defaults.GitHub.Repo))
	for _, name := range cfg.EnvironmentNames() {
		e := cfg.Environments[name]
		fmt.Printf("  env %-12s region=%s  domains=%d  albs=%d  cognito=%d  ec2=%d  sgs=%d\n",
			name+":", orDash(e.AWS.Region), len(e.Domains), len(e.ALBs), len(e.CognitoPools), len(e.EC2), len(e.SecurityGroups))
	}

	if !askYesNo(in, "\nWrite "+configPath+"?", true) {
		fmt.Println("Aborted — nothing written.")
		return nil
	}
	if err := config.Save(configPath, cfg); err != nil {
		return err
	}
	fmt.Printf("Wrote %s (secret-free — safe to commit).\n", configPath)
	if enteredCFToken {
		fmt.Println("Note: your Cloudflare token was NOT written to disk.")
		fmt.Println("      Export it for future runs:  export CLOUDFLARE_API_TOKEN=...")
	}

	// --- 5. Immediate verification payoff ---
	if askYesNo(in, "\nRun verification now?", true) {
		fmt.Println()
		ov := config.Overrides{CloudflareToken: cfToken}
		runs, err := cfg.BuildRuns(nil, ov, false)
		if err != nil {
			fmt.Printf("Could not build verification targets: %v\n", err)
		} else if len(runs) == 0 {
			fmt.Println("No contracts runnable yet without call-time flags (see `crosswire verify --help`).")
		} else {
			rep, err := engine.VerifyBatch(context.Background(), runs, cfg.BaseRunConfig(ov), nil)
			if err != nil {
				fmt.Printf("Verify error: %v\n", err)
			} else {
				printReport(rep)
			}
		}
	}

	fmt.Println("\nNext steps:")
	fmt.Println("  • Run anytime:       crosswire verify")
	fmt.Println("  • Wire AI agent:     crosswire mcp --print-config")
	fmt.Println("  • Add to CI:         crosswire ci --print-workflow")
	fmt.Println("  • Min IAM policy:    crosswire permissions")
	return nil
}

func detectAWSAccount(ctx context.Context, profile string) string {
	awsCfg, err := loadAWSConfig(ctx, profile, "us-east-1")
	if err != nil {
		return ""
	}
	out, err := sts.NewFromConfig(awsCfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return ""
	}
	return aws.ToString(out.Account)
}

func loadAWSConfig(ctx context.Context, profile, region string) (aws.Config, error) {
	var opts []func(*awsconfig.LoadOptions) error
	if profile != "" {
		opts = append(opts, awsconfig.WithSharedConfigProfile(profile))
	}
	if region != "" {
		opts = append(opts, awsconfig.WithRegion(region))
	}
	return awsconfig.LoadDefaultConfig(ctx, opts...)
}

// --- input helpers ---

func ask(in *bufio.Reader, label, def string) string {
	if def != "" {
		fmt.Printf("%s [%s]: ", label, def)
	} else {
		fmt.Printf("%s: ", label)
	}
	line, _ := in.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return def
	}
	return line
}

func askYesNo(in *bufio.Reader, label string, defYes bool) bool {
	hint := "[y/N]"
	if defYes {
		hint = "[Y/n]"
	}
	fmt.Printf("%s %s: ", label, hint)
	line, _ := in.ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	if line == "" {
		return defYes
	}
	return line == "y" || line == "yes"
}

// askSecret reads a secret without echoing to the terminal when stdin is a TTY.
func askSecret(in *bufio.Reader, label string) string {
	fmt.Printf("%s: ", label)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		fmt.Println()
		if err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	line, _ := in.ReadString('\n')
	return strings.TrimSpace(line)
}

type choice struct{ label, value string }

type regionalChoice struct {
	label  string
	value  string
	region string
}

func pickOne(in *bufio.Reader, typeName string, items []choice) (string, bool) {
	if len(items) == 0 {
		fmt.Printf("  (none found — skipping)\n")
		return "", false
	}
	for i, it := range items {
		fmt.Printf("  %d) %s\n", i+1, it.label)
	}
	for {
		fmt.Printf("Select %s [number, or Enter to skip]: ", typeName)
		line, _ := in.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return "", false
		}
		if n, err := strconv.Atoi(line); err == nil && n >= 1 && n <= len(items) {
			fmt.Printf("  -> %s\n", items[n-1].value)
			return items[n-1].value, true
		}
		fmt.Println("  invalid — enter a number from the list, or press Enter to skip")
	}
}

func pickMultiRegional(in *bufio.Reader, typeName string, items []regionalChoice) []regionalChoice {
	if len(items) == 0 {
		return nil
	}
	for i, it := range items {
		fmt.Printf("  %d) %s\n", i+1, it.label)
	}
	for {
		fmt.Printf("Select %s [e.g. 1,2 or 'all', Enter to skip]: ", typeName)
		line, _ := in.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return nil
		}
		if strings.EqualFold(line, "all") {
			return items
		}
		var picked []regionalChoice
		seen := map[int]bool{}
		valid := true
		for _, tok := range strings.Split(line, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			n, err := strconv.Atoi(tok)
			if err != nil || n < 1 || n > len(items) {
				valid = false
				break
			}
			if !seen[n] {
				seen[n] = true
				picked = append(picked, items[n-1])
			}
		}
		if valid && len(picked) > 0 {
			vals := make([]string, len(picked))
			for i, p := range picked {
				vals[i] = p.value
			}
			fmt.Printf("  -> %s\n", strings.Join(vals, ", "))
			return picked
		}
		fmt.Println("  invalid — enter comma-separated numbers, 'all', or press Enter to skip")
	}
}

// --- regional listers (all read-only, same actions the contract readers use) ---

func regionTag(reg string, show bool) string {
	if !show {
		return ""
	}
	return " [" + reg + "]"
}

func listEC2Regional(ctx context.Context, cli *ec2.Client, reg string, showReg bool) []regionalChoice {
	var items []regionalChoice
	p := ec2.NewDescribeInstancesPaginator(cli, &ec2.DescribeInstancesInput{
		Filters: []ec2types.Filter{{Name: aws.String("instance-state-name"), Values: []string{"running", "stopped", "pending", "stopping"}}},
	})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			listErr("EC2 instances ("+reg+")", err)
			return nil
		}
		for _, r := range out.Reservations {
			for _, inst := range r.Instances {
				id := aws.ToString(inst.InstanceId)
				state := ""
				if inst.State != nil {
					state = string(inst.State.Name)
				}
				items = append(items, regionalChoice{
					label:  fmt.Sprintf("%-20s %-20s %s%s", id, orDash(tagValue(inst.Tags, "Name")), state, regionTag(reg, showReg)),
					value:  id,
					region: reg,
				})
			}
		}
	}
	return items
}

func listALBsRegional(ctx context.Context, cli *elbv2.Client, reg string, showReg bool) []regionalChoice {
	out, err := cli.DescribeLoadBalancers(ctx, &elbv2.DescribeLoadBalancersInput{})
	if err != nil {
		listErr("load balancers ("+reg+")", err)
		return nil
	}
	var items []regionalChoice
	for _, lb := range out.LoadBalancers {
		state := ""
		if lb.State != nil {
			state = string(lb.State.Code)
		}
		name := aws.ToString(lb.LoadBalancerName)
		items = append(items, regionalChoice{
			label:  fmt.Sprintf("%-26s %-12s %s%s", name, string(lb.Type), state, regionTag(reg, showReg)),
			value:  name,
			region: reg,
		})
	}
	return items
}

func listCertsRegional(ctx context.Context, cli *acm.Client, reg string, showReg bool) []regionalChoice {
	var items []regionalChoice
	p := acm.NewListCertificatesPaginator(cli, &acm.ListCertificatesInput{
		CertificateStatuses: []acmtypes.CertificateStatus{
			acmtypes.CertificateStatusIssued,
			acmtypes.CertificateStatusPendingValidation,
		},
	})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			listErr("ACM certificates ("+reg+")", err)
			return nil
		}
		for _, c := range page.CertificateSummaryList {
			dn := aws.ToString(c.DomainName)
			items = append(items, regionalChoice{
				label:  fmt.Sprintf("%-32s %s%s", dn, string(c.Status), regionTag(reg, showReg)),
				value:  dn,
				region: reg,
			})
		}
	}
	return items
}

func listSGsRegional(ctx context.Context, cli *ec2.Client, reg string, showReg bool) []regionalChoice {
	var items []regionalChoice
	p := ec2.NewDescribeSecurityGroupsPaginator(cli, &ec2.DescribeSecurityGroupsInput{})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			listErr("security groups ("+reg+")", err)
			return nil
		}
		for _, sg := range out.SecurityGroups {
			id := aws.ToString(sg.GroupId)
			items = append(items, regionalChoice{
				label:  fmt.Sprintf("%-22s %s%s", id, aws.ToString(sg.GroupName), regionTag(reg, showReg)),
				value:  id,
				region: reg,
			})
		}
	}
	return items
}

func listPoolsRegional(ctx context.Context, cli *cip.Client, reg string, showReg bool) []regionalChoice {
	pools, err := engine.ListCognitoPools(ctx, cli)
	if err != nil {
		// cognito-idp:ListUserPools is optional; stay quiet unless unexpected.
		return nil
	}
	var items []regionalChoice
	for _, p := range pools {
		items = append(items, regionalChoice{
			label:  fmt.Sprintf("%-24s %s%s", p.Name, p.ID, regionTag(reg, showReg)),
			value:  p.ID,
			region: reg,
		})
	}
	return items
}

func listErr(what string, err error) {
	fmt.Printf("  (could not list %s: %s)\n", what, friendlyErr(err))
}

func friendlyErr(err error) string {
	s := err.Error()
	if strings.Contains(s, "AccessDenied") || strings.Contains(s, "UnauthorizedOperation") {
		return "access denied — run `crosswire permissions` for the minimal read-only IAM policy"
	}
	return s
}

func tagValue(tags []ec2types.Tag, key string) string {
	for _, t := range tags {
		if aws.ToString(t.Key) == key {
			return aws.ToString(t.Value)
		}
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
