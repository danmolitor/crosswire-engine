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
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	cip "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"gopkg.in/yaml.v3"

	"crosswire/engine"
)

// runSetup is an interactive picker that populates the AWS addressing in a
// crosswire.yaml. It lists each resource type with the same read-only Describe/
// List calls the contracts already use (no new IAM permissions), lets the user
// pick one or skip, and writes the choices back — preserving any
// Cloudflare/Cognito/GitHub sections it doesn't touch.
//
// It makes NO relationship judgments: each resource type is chosen on its own,
// one at a time. It is a lookup convenience, not a discovery engine.
func runSetup(configPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	in := bufio.NewReader(os.Stdin)

	existing, err := loadConfig(configPath, false)
	if err != nil {
		return err
	}
	cfg := &fileConfig{}
	if existing != nil {
		cfg = existing
	}

	fmt.Printf("Crosswire setup — populate %s (AWS resources only)\n\n", configPath)

	defProfile := firstNonEmpty(cfg.AWS.Profile, os.Getenv("AWS_PROFILE"))
	defRegion := firstNonEmpty(cfg.AWS.Region, os.Getenv("AWS_REGION"))
	profile := ask(in, "AWS profile", defProfile)
	region := ask(in, "AWS region", defRegion)
	if region == "" {
		return fmt.Errorf("a region is required to list resources")
	}
	cfg.AWS.Profile = profile
	cfg.AWS.Region = region

	opts := []func(*config.LoadOptions) error{config.WithRegion(region)}
	if profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(profile))
	}
	awsCfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return fmt.Errorf("load AWS credentials: %w", err)
	}
	ec2c := ec2.NewFromConfig(awsCfg)
	elbc := elbv2.NewFromConfig(awsCfg)
	acmc := acm.NewFromConfig(awsCfg)

	// Each resource type is picked independently. A blank pick skips it and
	// leaves any existing value untouched.
	fmt.Println("\n── EC2 instances (EC2_INSTANCE_PROFILE) ──")
	if v, ok := pick(ctx, in, "EC2 instance", listEC2(ctx, ec2c)); ok {
		cfg.EC2 = v
	}
	fmt.Println("\n── Load balancers (ACM_SNI_ATTACHMENT, ALB_ROUTES_TO_TG) ──")
	if v, ok := pick(ctx, in, "load balancer", listALBs(ctx, elbc)); ok {
		cfg.ALB = v
	}
	fmt.Println("\n── ACM certificates (ACM_SNI_ATTACHMENT, ACM_DNS_VALIDATION) ──")
	if v, ok := pick(ctx, in, "certificate domain", listCerts(ctx, acmc)); ok {
		cfg.Domain = v
	}
	fmt.Println("\n── Security groups (SECURITY_GROUP_PORTS) ──")
	if v, ok := pick(ctx, in, "security group", listSGs(ctx, ec2c)); ok {
		cfg.SecurityGroup = v
	}

	// --- Cloudflare ---
	enteredCFToken := setupCloudflare(ctx, in, cfg)

	// --- Cognito ---
	setupCognito(ctx, in, cfg, awsCfg, region)

	fmt.Printf("\nAbout to write %s:\n", configPath)
	row := func(label, val string) { fmt.Printf("  %-17s %s\n", label, val) }
	row("aws.profile:", orDash(cfg.AWS.Profile))
	row("aws.region:", cfg.AWS.Region)
	row("domain:", orDash(cfg.Domain))
	row("alb:", orDash(cfg.ALB))
	row("ec2:", orDash(cfg.EC2))
	row("security_group:", orDash(cfg.SecurityGroup))
	row("cloudflare.zone:", orDash(cfg.Cloudflare.Zone))
	row("cognito.pool_id:", orDash(cfg.Cognito.PoolID))
	row("cognito.domain:", orDash(firstNonEmpty(cfg.Cognito.DomainPrefix, cfg.Cognito.CustomDomain)))
	if cfg.GitHub.Repo != "" {
		fmt.Println("  (existing github section preserved)")
	}
	fmt.Println("  note: expected counterparts stay call-time flags —")
	fmt.Println("        ALB_ROUTES_TO_TG needs --target-group, EC2_INSTANCE_PROFILE needs")
	fmt.Println("        --instance-profile, SECURITY_GROUP_PORTS needs --expect-ports.")

	if strings.ToLower(ask(in, "\nWrite "+configPath+"? [y/N]", "")) != "y" {
		fmt.Println("Aborted — nothing written.")
		return nil
	}

	out, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.WriteFile(configPath, out, 0o644); err != nil {
		return err
	}
	fmt.Printf("Wrote %s.\n", configPath)
	if enteredCFToken {
		fmt.Println("Note: the Cloudflare token you entered was NOT saved to the config (no secrets there).")
		fmt.Println("      Set it as an env var so runs pick it up:  export CLOUDFLARE_API_TOKEN=...")
	}
	fmt.Println("Next: crosswire verify --contract <name>  (see: crosswire verify)")
	return nil
}

// setupCloudflare handles the Cloudflare token check + zone picker. Returns true
// if the user entered the token interactively (so we can remind them to set it
// as an env var). The token is never written to the config.
func setupCloudflare(ctx context.Context, in *bufio.Reader, cfg *fileConfig) bool {
	fmt.Println("\n── Cloudflare zones (ACM_DNS_VALIDATION, DNS_CNAME) ──")
	token := os.Getenv("CLOUDFLARE_API_TOKEN")
	entered := false
	if token == "" {
		fmt.Println("  CLOUDFLARE_API_TOKEN is not set in the environment.")
		token = ask(in, "  Cloudflare API token (Zone:Read — blank to skip Cloudflare)", "")
		entered = token != ""
	}
	if token == "" {
		fmt.Println("  (skipped — no token)")
		return false
	}
	zones, err := engine.ListCloudflareZones(ctx, token)
	if err != nil {
		fmt.Printf("  (could not list zones: %v — skipping)\n", err)
		return entered
	}
	items := make([]choice, 0, len(zones))
	for _, z := range zones {
		items = append(items, choice{label: fmt.Sprintf("%-28s %s", z.Name, z.ID), value: z.Name})
	}
	if v, ok := pick(ctx, in, "Cloudflare zone", items); ok {
		cfg.Cloudflare.Zone = v
	}
	return entered
}

// setupCognito lists user pools (via the optional ListUserPools; falls back to
// prompting for the id if it isn't granted), then resolves the selected pool's
// domain with the already-used DescribeUserPool and writes pool_id + domain.
func setupCognito(ctx context.Context, in *bufio.Reader, cfg *fileConfig, awsCfg aws.Config, region string) {
	fmt.Println("\n── Cognito user pools (CALLBACK_REGISTERED) ──")
	cipc := cip.NewFromConfig(awsCfg)

	poolID := ""
	pools, err := engine.ListCognitoPools(ctx, cipc)
	switch {
	case err != nil:
		fmt.Printf("  (could not list pools — cognito-idp:ListUserPools not granted? %v)\n", err)
		poolID = ask(in, "  Cognito user pool id (or blank to skip)", "")
	case len(pools) == 0:
		fmt.Println("  (none found — skipping)")
	default:
		items := make([]choice, 0, len(pools))
		for _, p := range pools {
			items = append(items, choice{label: fmt.Sprintf("%-24s %s", p.Name, p.ID), value: p.ID})
		}
		if v, ok := pick(ctx, in, "user pool", items); ok {
			poolID = v
		}
	}
	if poolID == "" {
		return
	}
	cfg.Cognito.PoolID = poolID

	// Resolve the pool's domain (addressing — which pool, not an assertion).
	cog, err := engine.ReadCognito(ctx, cipc, region, poolID)
	if err != nil {
		fmt.Printf("  (wrote pool_id; could not read its domain: %v)\n", err)
		return
	}
	if cog.CustomDomain != "" {
		cfg.Cognito.CustomDomain = cog.CustomDomain
		cfg.Cognito.DomainPrefix = ""
		fmt.Printf("  -> pool %s (custom domain %s)\n", poolID, cog.CustomDomain)
	} else {
		cfg.Cognito.DomainPrefix = cog.Domain
		cfg.Cognito.CustomDomain = ""
		fmt.Printf("  -> pool %s (domain prefix %s)\n", poolID, orDash(cog.Domain))
	}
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

type choice struct{ label, value string }

// pick prints a numbered list and returns (value, true) on a selection, or
// ("", false) if the user skips or the list is empty.
func pick(ctx context.Context, in *bufio.Reader, typeName string, items []choice) (string, bool) {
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

// --- listers (all read-only, same actions the contract readers use) ---

func listEC2(ctx context.Context, cli *ec2.Client) []choice {
	out, err := cli.DescribeInstances(ctx, &ec2.DescribeInstancesInput{
		Filters: []ec2types.Filter{{Name: aws.String("instance-state-name"), Values: []string{"running", "stopped", "pending", "stopping"}}},
	})
	if err != nil {
		return listErr("EC2 instances", err)
	}
	var items []choice
	for _, r := range out.Reservations {
		for _, inst := range r.Instances {
			id := aws.ToString(inst.InstanceId)
			state := ""
			if inst.State != nil {
				state = string(inst.State.Name)
			}
			items = append(items, choice{
				label: fmt.Sprintf("%-20s %-20s %s", id, orDash(tagValue(inst.Tags, "Name")), state),
				value: id,
			})
		}
	}
	return items
}

func listALBs(ctx context.Context, cli *elbv2.Client) []choice {
	out, err := cli.DescribeLoadBalancers(ctx, &elbv2.DescribeLoadBalancersInput{})
	if err != nil {
		return listErr("load balancers", err)
	}
	var items []choice
	for _, lb := range out.LoadBalancers {
		state := ""
		if lb.State != nil {
			state = string(lb.State.Code)
		}
		items = append(items, choice{
			label: fmt.Sprintf("%-26s %-12s %s", aws.ToString(lb.LoadBalancerName), string(lb.Type), state),
			value: aws.ToString(lb.LoadBalancerName),
		})
	}
	return items
}

func listCerts(ctx context.Context, cli *acm.Client) []choice {
	var items []choice
	p := acm.NewListCertificatesPaginator(cli, &acm.ListCertificatesInput{
		CertificateStatuses: []acmtypes.CertificateStatus{
			acmtypes.CertificateStatusIssued,
			acmtypes.CertificateStatusPendingValidation,
		},
	})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return listErr("ACM certificates", err)
		}
		for _, c := range page.CertificateSummaryList {
			items = append(items, choice{
				label: fmt.Sprintf("%-32s %s", aws.ToString(c.DomainName), string(c.Status)),
				value: aws.ToString(c.DomainName),
			})
		}
	}
	return items
}

func listSGs(ctx context.Context, cli *ec2.Client) []choice {
	out, err := cli.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{})
	if err != nil {
		return listErr("security groups", err)
	}
	var items []choice
	for _, sg := range out.SecurityGroups {
		items = append(items, choice{
			label: fmt.Sprintf("%-22s %s", aws.ToString(sg.GroupId), aws.ToString(sg.GroupName)),
			value: aws.ToString(sg.GroupId),
		})
	}
	return items
}

// listErr surfaces a listing failure inline (e.g. an unexpected AccessDenied)
// and returns no items, so the type is simply skipped rather than aborting.
func listErr(what string, err error) []choice {
	fmt.Printf("  (could not list %s: %v)\n", what, err)
	return nil
}

func tagValue(tags []ec2types.Tag, key string) string {
	for _, t := range tags {
		if aws.ToString(t.Key) == key {
			return aws.ToString(t.Value)
		}
	}
	return ""
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
