package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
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

type regionScanResult struct {
	certs         []regionalChoice
	albs          []regionalChoice
	ec2s          []regionalChoice
	sgs           []regionalChoice
	pools         []regionalChoice
	cognitoDenied bool
	warnings      []string
}

// setupDeps isolates external I/O so runSetupWith is fully unit-testable
// without hitting AWS, Cloudflare, or real TTYs.
type setupDeps struct {
	detectAWSAccount func(ctx context.Context, profile string) string
	listCFZones      func(ctx context.Context, token string) ([]engine.CFZoneInfo, error)
	detectGit        func(dir string) config.GitInfo
	scanRegion       func(ctx context.Context, profile, region string, showRegion bool) regionScanResult
	readCognito      func(ctx context.Context, profile, region, poolID string) (engine.CognitoState, error)
	readSecret       func(in *bufio.Reader, out io.Writer, label string) string
	runVerify        func(ctx context.Context, cfg *config.File, cfToken string, out io.Writer)
	getenv           func(string) string
}

func defaultSetupDeps() setupDeps {
	return setupDeps{
		detectAWSAccount: detectAWSAccount,
		listCFZones:      engine.ListCloudflareZones,
		detectGit:        config.DetectGit,
		scanRegion:       scanAWSRegion,
		readCognito: func(ctx context.Context, profile, region, poolID string) (engine.CognitoState, error) {
			awsCfg, err := loadAWSConfig(ctx, profile, region)
			if err != nil {
				return engine.CognitoState{}, err
			}
			return engine.ReadCognito(ctx, cip.NewFromConfig(awsCfg), region, poolID)
		},
		readSecret: askSecret,
		runVerify: func(ctx context.Context, cfg *config.File, cfToken string, out io.Writer) {
			ov := config.Overrides{CloudflareToken: cfToken}
			runs, err := cfg.BuildRuns(nil, ov, false)
			if err != nil {
				fmt.Fprintf(out, "Could not build verification targets: %v\n", err)
				return
			}
			if len(runs) == 0 {
				fmt.Fprintln(out, "No contracts runnable yet without call-time flags (see `crosswire verify --help`).")
				return
			}
			rep, err := engine.VerifyBatch(ctx, runs, cfg.BaseRunConfig(ov), nil)
			if err != nil {
				fmt.Fprintf(out, "Verify error: %v\n", err)
				return
			}
			printReportTo(out, rep)
		},
		getenv: os.Getenv,
	}
}

// runSetup is the interactive 90-second onboarding flow:
//  1. Ambient read-only pre-flight (AWS caller identity, Cloudflare token, local .git).
//  2. Parallel multi-region, multi-environment, multi-select resource picker (addressing only).
//  3. Writes secret-free v2 crosswire.yaml.
//  4. Offers to run `crosswire verify` immediately for instant feedback.
func runSetup(configPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	return runSetupWith(ctx, configPath, os.Stdin, os.Stdout, defaultSetupDeps())
}

func runSetupWith(ctx context.Context, configPath string, r io.Reader, out io.Writer, deps setupDeps) error {
	in := bufio.NewReader(r)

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

	fmt.Fprintf(out, "Crosswire setup — populate %s\n", configPath)
	fmt.Fprintln(out, "Read-only: never modifies infrastructure, never stores secrets.")
	fmt.Fprintln(out)

	// --- 1. Ambient pre-flight ---
	fmt.Fprintln(out, "Detected locally:")
	defProfile := firstNonEmpty(deps.getenv("AWS_PROFILE"), cfg.Defaults.AWS.Profile)
	awsAccount := deps.detectAWSAccount(ctx, defProfile)
	if awsAccount != "" {
		profLabel := defProfile
		if profLabel == "" {
			profLabel = "default"
		}
		fmt.Fprintf(out, "  ✓ AWS         profile %q · account %s\n", profLabel, awsAccount)
	} else {
		fmt.Fprintln(out, "  – AWS         not detected (configure ~/.aws or AWS_PROFILE)")
	}

	cfToken := deps.getenv("CLOUDFLARE_API_TOKEN")
	enteredCFToken := false
	var cfZones []engine.CFZoneInfo
	if cfToken != "" {
		if z, err := deps.listCFZones(ctx, cfToken); err == nil {
			cfZones = z
			fmt.Fprintf(out, "  ✓ Cloudflare  CLOUDFLARE_API_TOKEN (%d zone(s) visible)\n", len(z))
		} else {
			fmt.Fprintf(out, "  ! Cloudflare  CLOUDFLARE_API_TOKEN set, but could not list zones (%s)\n", friendlyErr(err))
		}
	} else {
		fmt.Fprintln(out, "  – Cloudflare  CLOUDFLARE_API_TOKEN not set")
	}

	gitInfo := deps.detectGit(".")
	if gitInfo.Repo != "" {
		branchNote := ""
		if gitInfo.Branch != "" {
			branchNote = fmt.Sprintf(" (branch: %s)", gitInfo.Branch)
		}
		fmt.Fprintf(out, "  ✓ Git         %s%s\n", gitInfo.Repo, branchNote)
		if cfg.Defaults.GitHub.Repo == "" {
			cfg.Defaults.GitHub.Repo = gitInfo.Repo
		}
	} else {
		fmt.Fprintln(out, "  – Git         no GitHub origin remote detected")
	}
	fmt.Fprintln(out)

	// --- 2. Shared defaults (AWS profile + Cloudflare zone) ---
	profile := askTo(in, out, "AWS profile (blank for default chain)", defProfile)
	cfg.Defaults.AWS.Profile = profile

	if cfToken == "" {
		fmt.Fprintln(out, "\n── Cloudflare (ACM_DNS_VALIDATION, DNS_CNAME) ──")
		tok := deps.readSecret(in, out, "Cloudflare API token (Zone:Read, blank to skip)")
		if tok != "" {
			cfToken = tok
			enteredCFToken = true
			z, err := deps.listCFZones(ctx, cfToken)
			if err != nil {
				fmt.Fprintf(out, "  (could not list zones: %s — skipping)\n", friendlyErr(err))
			} else {
				cfZones = z
			}
		} else {
			fmt.Fprintln(out, "  (skipped)")
		}
	}
	if len(cfZones) > 0 {
		fmt.Fprintln(out, "\n── Default Cloudflare zone ──")
		items := make([]choice, 0, len(cfZones))
		for _, z := range cfZones {
			items = append(items, choice{label: fmt.Sprintf("%-28s %s", z.Name, z.ID), value: z.Name})
		}
		if v, ok := pickOneTo(in, out, "Cloudflare zone", items); ok {
			cfg.Defaults.Cloudflare.Zone = v
		}
	}

	// --- 3. Multi-environment setup loop ---
	defaultEnvName := "prod"
	for {
		fmt.Fprintln(out)
		envName := askTo(in, out, "Environment name", defaultEnvName)
		if envName == "" {
			break
		}
		env := cfg.Environments[envName]
		defRegions := firstNonEmpty(env.AWS.Region, deps.getenv("AWS_REGION"), cfg.Defaults.AWS.Region, "us-east-1")
		regionInput := askTo(in, out, fmt.Sprintf("AWS region(s) for %q (comma-separated)", envName), defRegions)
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

		// Scan AWS resources across all requested regions in parallel (preserving region order).
		fmt.Fprintf(out, "Scanning AWS resources in %s...\n", strings.Join(regions, ", "))
		multiRegion := len(regions) > 1
		scanResults := make([]regionScanResult, len(regions))
		var wg sync.WaitGroup
		for i, reg := range regions {
			wg.Add(1)
			go func(idx int, r string) {
				defer wg.Done()
				scanResults[idx] = deps.scanRegion(ctx, profile, r, multiRegion)
			}(i, reg)
		}
		wg.Wait()

		var certItems, albItems, ec2Items, sgItems, poolItems []regionalChoice
		cognitoDenied := false
		for _, sr := range scanResults {
			for _, w := range sr.warnings {
				fmt.Fprintf(out, "  (%s)\n", w)
			}
			certItems = append(certItems, sr.certs...)
			albItems = append(albItems, sr.albs...)
			ec2Items = append(ec2Items, sr.ec2s...)
			sgItems = append(sgItems, sr.sgs...)
			poolItems = append(poolItems, sr.pools...)
			if sr.cognitoDenied {
				cognitoDenied = true
			}
		}

		if len(certItems) > 0 {
			fmt.Fprintf(out, "\n── %s: ACM certificates (ACM_DNS_VALIDATION, ACM_SNI_ATTACHMENT) ──\n", envName)
			if picks := pickMultiRegionalTo(in, out, "certificate(s)", certItems); len(picks) > 0 {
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
			fmt.Fprintf(out, "\n── %s: Load balancers (ACM_SNI_ATTACHMENT, ALB_ROUTES_TO_TG) ──\n", envName)
			if picks := pickMultiRegionalTo(in, out, "load balancer(s)", albItems); len(picks) > 0 {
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
		// AWS requires ACM certs and ALBs to share a region, so filter ALBs by matching region.
		if len(env.Domains) > 0 && len(env.ALBs) > 0 && (len(env.Domains) > 1 || len(env.ALBs) > 1) {
			printedHeader := false
			for i := range env.Domains {
				domReg := firstNonEmpty(env.Domains[i].Region, env.AWS.Region)
				var albChoices []choice
				for _, a := range env.ALBs {
					albReg := firstNonEmpty(a.Region, env.AWS.Region)
					if albReg != domReg {
						continue
					}
					albChoices = append(albChoices, choice{
						label: fmt.Sprintf("%-26s (%s)", a.Name, albReg),
						value: a.Name,
					})
				}
				if len(albChoices) == 0 {
					continue
				}
				if !printedHeader {
					fmt.Fprintf(out, "\n── %s: Pair domains to same-region ALBs (optional, for ACM_SNI_ATTACHMENT) ──\n", envName)
					printedHeader = true
				}
				fmt.Fprintf(out, "  Domain %s (%s):\n", env.Domains[i].Name, domReg)
				if v, ok := pickOneTo(in, out, "ALB for "+env.Domains[i].Name, albChoices); ok {
					env.Domains[i].ALB = v
				}
			}
		}

		if len(poolItems) > 0 {
			fmt.Fprintf(out, "\n── %s: Cognito user pools (CALLBACK_REGISTERED) ──\n", envName)
			if picks := pickMultiRegionalTo(in, out, "user pool(s)", poolItems); len(picks) > 0 {
				env.CognitoPools = nil
				for _, p := range picks {
					cp := config.CognitoTarget{PoolID: p.value}
					if p.region != env.AWS.Region {
						cp.Region = p.region
					}
					if cog, err := deps.readCognito(ctx, profile, p.region, p.value); err == nil {
						cp.CustomDomain = cog.CustomDomain
						if cp.CustomDomain == "" {
							cp.DomainPrefix = cog.Domain
						}
					}
					env.CognitoPools = append(env.CognitoPools, cp)
				}
			}
		} else if cognitoDenied {
			// Only prompt manually when cognito-idp:ListUserPools was denied —
			// skip quietly when the region legitimately has 0 pools.
			fmt.Fprintf(out, "\n── %s: Cognito user pools (CALLBACK_REGISTERED) ──\n", envName)
			fmt.Fprintln(out, "  (cognito-idp:ListUserPools not granted — enter pool id manually or press Enter to skip)")
			if poolID := askTo(in, out, "Cognito user pool id (blank to skip)", ""); poolID != "" {
				env.CognitoPools = []config.CognitoTarget{{PoolID: poolID}}
			}
		}

		if len(ec2Items) > 0 {
			fmt.Fprintf(out, "\n── %s: EC2 instances (EC2_INSTANCE_PROFILE) ──\n", envName)
			if picks := pickMultiRegionalTo(in, out, "EC2 instance(s)", ec2Items); len(picks) > 0 {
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
			fmt.Fprintf(out, "\n── %s: Security groups (SECURITY_GROUP_PORTS) ──\n", envName)
			if picks := pickMultiRegionalTo(in, out, "security group(s)", sgItems); len(picks) > 0 {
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

		if !askYesNoTo(in, out, "\nAdd another environment (e.g. staging)?", false) {
			break
		}
		defaultEnvName = "staging"
	}

	// --- 4. Confirm & write ---
	fmt.Fprintf(out, "\nAbout to write %s (v%d, secret-free):\n", configPath, config.SchemaVersion)
	fmt.Fprintf(out, "  defaults.aws.profile:     %s\n", orDash(cfg.Defaults.AWS.Profile))
	fmt.Fprintf(out, "  defaults.cloudflare.zone: %s\n", orDash(cfg.Defaults.Cloudflare.Zone))
	fmt.Fprintf(out, "  defaults.github.repo:     %s\n", orDash(cfg.Defaults.GitHub.Repo))
	for _, name := range cfg.EnvironmentNames() {
		e := cfg.Environments[name]
		fmt.Fprintf(out, "  env %-12s region=%s  domains=%d  albs=%d  cognito=%d  ec2=%d  sgs=%d\n",
			name+":", orDash(e.AWS.Region), len(e.Domains), len(e.ALBs), len(e.CognitoPools), len(e.EC2), len(e.SecurityGroups))
	}

	if !askYesNoTo(in, out, "\nWrite "+configPath+"?", true) {
		fmt.Fprintln(out, "Aborted — nothing written.")
		return nil
	}
	if err := config.Save(configPath, cfg); err != nil {
		return err
	}
	fmt.Fprintf(out, "Wrote %s (secret-free — safe to commit).\n", configPath)
	if enteredCFToken {
		fmt.Fprintln(out, "Note: your Cloudflare token was NOT written to disk.")
		fmt.Fprintln(out, "      Export it for future runs:  export CLOUDFLARE_API_TOKEN=...")
	}

	// --- 5. Immediate verification payoff ---
	if askYesNoTo(in, out, "\nRun verification now?", true) {
		fmt.Fprintln(out)
		deps.runVerify(context.Background(), cfg, cfToken, out)
	}

	fmt.Fprintln(out, "\nNext steps:")
	fmt.Fprintln(out, "  • Run anytime:       crosswire verify")
	fmt.Fprintln(out, "  • Wire AI agent:     crosswire mcp --print-config")
	fmt.Fprintln(out, "  • Add to CI:         crosswire ci --print-workflow")
	fmt.Fprintln(out, "  • Min IAM policy:    crosswire permissions")
	return nil
}

func scanAWSRegion(ctx context.Context, profile, reg string, showReg bool) regionScanResult {
	var res regionScanResult
	awsCfg, err := loadAWSConfig(ctx, profile, reg)
	if err != nil {
		res.warnings = append(res.warnings, fmt.Sprintf("could not load AWS config for %s: %s", reg, friendlyErr(err)))
		return res
	}
	ec2c := ec2.NewFromConfig(awsCfg)
	elbc := elbv2.NewFromConfig(awsCfg)
	acmc := acm.NewFromConfig(awsCfg)
	cipc := cip.NewFromConfig(awsCfg)

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	addWarn := func(w string) {
		if w == "" {
			return
		}
		mu.Lock()
		res.warnings = append(res.warnings, w)
		mu.Unlock()
	}

	wg.Add(5)
	go func() {
		defer wg.Done()
		items, w := listCertsRegional(ctx, acmc, reg, showReg)
		res.certs = items
		addWarn(w)
	}()
	go func() {
		defer wg.Done()
		items, w := listALBsRegional(ctx, elbc, reg, showReg)
		res.albs = items
		addWarn(w)
	}()
	go func() {
		defer wg.Done()
		items, w := listEC2Regional(ctx, ec2c, reg, showReg)
		res.ec2s = items
		addWarn(w)
	}()
	go func() {
		defer wg.Done()
		items, w := listSGsRegional(ctx, ec2c, reg, showReg)
		res.sgs = items
		addWarn(w)
	}()
	go func() {
		defer wg.Done()
		items, denied := listPoolsRegional(ctx, cipc, reg, showReg)
		res.pools = items
		res.cognitoDenied = denied
	}()
	wg.Wait()
	return res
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

func askTo(in *bufio.Reader, out io.Writer, label, def string) string {
	if def != "" {
		fmt.Fprintf(out, "%s [%s]: ", label, def)
	} else {
		fmt.Fprintf(out, "%s: ", label)
	}
	line, _ := in.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return def
	}
	return line
}

func askYesNoTo(in *bufio.Reader, out io.Writer, label string, defYes bool) bool {
	hint := "[y/N]"
	if defYes {
		hint = "[Y/n]"
	}
	fmt.Fprintf(out, "%s %s: ", label, hint)
	line, _ := in.ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	if line == "" {
		return defYes
	}
	return line == "y" || line == "yes"
}

// askSecret reads a secret without echoing to the terminal when stdin is a TTY.
func askSecret(in *bufio.Reader, out io.Writer, label string) string {
	fmt.Fprintf(out, "%s: ", label)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(out)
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

func pickOneTo(in *bufio.Reader, out io.Writer, typeName string, items []choice) (string, bool) {
	if len(items) == 0 {
		fmt.Fprintln(out, "  (none found — skipping)")
		return "", false
	}
	for i, it := range items {
		fmt.Fprintf(out, "  %d) %s\n", i+1, it.label)
	}
	for {
		fmt.Fprintf(out, "Select %s [number, or Enter to skip]: ", typeName)
		line, err := in.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return "", false
		}
		if n, convErr := strconv.Atoi(line); convErr == nil && n >= 1 && n <= len(items) {
			fmt.Fprintf(out, "  -> %s\n", items[n-1].value)
			return items[n-1].value, true
		}
		if err != nil {
			return "", false
		}
		fmt.Fprintln(out, "  invalid — enter a number from the list, or press Enter to skip")
	}
}

func pickMultiRegionalTo(in *bufio.Reader, out io.Writer, typeName string, items []regionalChoice) []regionalChoice {
	if len(items) == 0 {
		return nil
	}
	for i, it := range items {
		fmt.Fprintf(out, "  %d) %s\n", i+1, it.label)
	}
	for {
		fmt.Fprintf(out, "Select %s [e.g. 1,2 or 'all', Enter to skip]: ", typeName)
		line, err := in.ReadString('\n')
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
			n, convErr := strconv.Atoi(tok)
			if convErr != nil || n < 1 || n > len(items) {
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
			fmt.Fprintf(out, "  -> %s\n", strings.Join(vals, ", "))
			return picked
		}
		if err != nil {
			return nil
		}
		fmt.Fprintln(out, "  invalid — enter comma-separated numbers, 'all', or press Enter to skip")
	}
}

// --- regional listers (all read-only, same actions the contract readers use) ---

func regionTag(reg string, show bool) string {
	if !show {
		return ""
	}
	return " [" + reg + "]"
}

func listEC2Regional(ctx context.Context, cli *ec2.Client, reg string, showReg bool) ([]regionalChoice, string) {
	var items []regionalChoice
	p := ec2.NewDescribeInstancesPaginator(cli, &ec2.DescribeInstancesInput{
		Filters: []ec2types.Filter{{Name: aws.String("instance-state-name"), Values: []string{"running", "stopped", "pending", "stopping"}}},
	})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			return nil, fmt.Sprintf("could not list EC2 instances (%s): %s", reg, friendlyErr(err))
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
	return items, ""
}

func listALBsRegional(ctx context.Context, cli *elbv2.Client, reg string, showReg bool) ([]regionalChoice, string) {
	out, err := cli.DescribeLoadBalancers(ctx, &elbv2.DescribeLoadBalancersInput{})
	if err != nil {
		return nil, fmt.Sprintf("could not list load balancers (%s): %s", reg, friendlyErr(err))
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
	return items, ""
}

func listCertsRegional(ctx context.Context, cli *acm.Client, reg string, showReg bool) ([]regionalChoice, string) {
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
			return nil, fmt.Sprintf("could not list ACM certificates (%s): %s", reg, friendlyErr(err))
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
	return items, ""
}

func listSGsRegional(ctx context.Context, cli *ec2.Client, reg string, showReg bool) ([]regionalChoice, string) {
	var items []regionalChoice
	p := ec2.NewDescribeSecurityGroupsPaginator(cli, &ec2.DescribeSecurityGroupsInput{})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			return nil, fmt.Sprintf("could not list security groups (%s): %s", reg, friendlyErr(err))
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
	return items, ""
}

func listPoolsRegional(ctx context.Context, cli *cip.Client, reg string, showReg bool) ([]regionalChoice, bool) {
	pools, err := engine.ListCognitoPools(ctx, cli)
	if err != nil {
		// cognito-idp:ListUserPools is optional; flag denied so setup falls back to prompt.
		return nil, true
	}
	var items []regionalChoice
	for _, p := range pools {
		items = append(items, regionalChoice{
			label:  fmt.Sprintf("%-24s %s%s", p.Name, p.ID, regionTag(reg, showReg)),
			value:  p.ID,
			region: reg,
		})
	}
	return items, false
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
