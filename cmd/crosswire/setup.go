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
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"gopkg.in/yaml.v3"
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
	fmt.Println("\n── Target groups (ALB_ROUTES_TO_TG) ──")
	if v, ok := pick(ctx, in, "target group", listTGs(ctx, elbc)); ok {
		cfg.TargetGroup = v
	}
	fmt.Println("\n── ACM certificates (ACM_SNI_ATTACHMENT, ACM_DNS_VALIDATION) ──")
	if v, ok := pick(ctx, in, "certificate domain", listCerts(ctx, acmc)); ok {
		cfg.Domain = v
	}
	fmt.Println("\n── Security groups (SECURITY_GROUP_PORTS) ──")
	if v, ok := pick(ctx, in, "security group", listSGs(ctx, ec2c)); ok {
		cfg.SecurityGroup = v
	}

	fmt.Printf("\nAbout to write %s:\n", configPath)
	fmt.Printf("  aws.profile:    %s\n", orDash(cfg.AWS.Profile))
	fmt.Printf("  aws.region:     %s\n", cfg.AWS.Region)
	fmt.Printf("  domain:         %s\n", orDash(cfg.Domain))
	fmt.Printf("  alb:            %s\n", orDash(cfg.ALB))
	fmt.Printf("  target_group:   %s\n", orDash(cfg.TargetGroup))
	fmt.Printf("  ec2:            %s\n", orDash(cfg.EC2))
	fmt.Printf("  security_group: %s\n", orDash(cfg.SecurityGroup))
	if hasNonAWSSections(cfg) {
		fmt.Println("  (existing cloudflare / cognito / github sections preserved)")
	}
	fmt.Println("  note: EC2_INSTANCE_PROFILE also needs --instance-profile at run time;")
	fmt.Println("        SECURITY_GROUP_PORTS also needs --expect-ports (asserted values stay flags).")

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
	return nil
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

func listTGs(ctx context.Context, cli *elbv2.Client) []choice {
	out, err := cli.DescribeTargetGroups(ctx, &elbv2.DescribeTargetGroupsInput{})
	if err != nil {
		return listErr("target groups", err)
	}
	var items []choice
	for _, tg := range out.TargetGroups {
		items = append(items, choice{
			label: fmt.Sprintf("%-26s %s:%d", aws.ToString(tg.TargetGroupName), string(tg.Protocol), aws.ToInt32(tg.Port)),
			value: aws.ToString(tg.TargetGroupName),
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

func hasNonAWSSections(c *fileConfig) bool {
	return c.Cloudflare.Zone != "" || c.Cognito.PoolID != "" || c.GitHub.Repo != ""
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
