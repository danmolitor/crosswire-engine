package discover

import (
	"strings"
	"testing"

	"crosswire/engine"
	"crosswire/internal/config"
)

func TestDerive_ProvenanceAndCoverageGaps(t *testing.T) {
	snap := Snapshot{
		AWSProfile:    "personal",
		AWSConfigured: true,
		AWSRegions:    []string{"us-east-1", "us-east-2"},
		CFConfigured:  true,
		Git:           config.GitInfo{Repo: "anomica/crosswire", Branch: "main"},
		CFZones:       []engine.CFZoneInfo{{ID: "z1", Name: "anomica.ai"}},
		Certs: []DiscoveredCert{
			{ARN: "arn:acm:us-east-1:apex", Domain: "anomica.ai", Status: "ISSUED", Region: "us-east-1"},
			{ARN: "arn:acm:us-east-2:stg", Domain: "staging.anomica.ai", Status: "ISSUED", Region: "us-east-2"},
			{ARN: "arn:acm:us-east-2:unrouted", Domain: "unused.anomica.ai", Status: "ISSUED", Region: "us-east-2"},
			{ARN: "arn:acm:us-east-1:ext", Domain: "other-vendor.net", Status: "ISSUED", Region: "us-east-1"},
		},
		ALBs: []DiscoveredALB{
			{
				Name:             "crosswire-alb",
				DNSName:          "crosswire-alb-123456.us-east-2.elb.amazonaws.com",
				State:            "active",
				Region:           "us-east-2",
				ListenerCertARNs: []string{"arn:acm:us-east-2:stg"},
			},
		},
		CFRecords: []engine.CFRecordInfo{
			{Zone: "anomica.ai", Type: "A", Name: "anomica.ai", Content: "1.2.3.4", Proxied: true},
			{Zone: "anomica.ai", Type: "CNAME", Name: "staging.anomica.ai", Content: "crosswire-alb-123456.us-east-2.elb.amazonaws.com", Proxied: true},
			{Zone: "anomica.ai", Type: "CNAME", Name: "_abc.anomica.ai", Content: "_xyz.acm-validations.aws", Proxied: false},
			{Zone: "anomica.ai", Type: "CNAME", Name: "legacy.anomica.ai", Content: "old-alb-999999.eu-west-1.elb.amazonaws.com", Proxied: false},
			{Zone: "anomica.ai", Type: "MX", Name: "anomica.ai", Content: "aspmx.l.google.com"},
		},
		CognitoPools: []DiscoveredCognito{
			{PoolID: "us-east-2_google", Region: "us-east-2", Domain: "app-auth", GoogleIdPConfigured: true},
			{PoolID: "us-east-2_nogoogle", Region: "us-east-2", GoogleIdPConfigured: false},
		},
		Workflows: []engine.WorkflowOIDCState{
			{
				Path:         ".github/workflows/deploy.yml",
				Found:        true,
				IDTokenWrite: true,
				JobsUsingAWS: []engine.WorkflowAWSJob{
					{Name: "deploy", RoleName: "deploy-role", RoleRaw: "arn:aws:iam::1:role/deploy-role", IDTokenWrite: true},
					{Name: "dyn", RoleName: "", RoleRaw: "${{ secrets.AWS_ROLE }}", IDTokenWrite: true},
				},
			},
		},
		EC2Count: 2,
		SGCount:  3,
	}

	res := Derive(snap)

	findBinding := func(contract, subjectSubstr string) (Binding, bool) {
		for _, b := range res.Bindings {
			if b.Contract == contract && strings.Contains(b.Subject, subjectSubstr) {
				return b, true
			}
		}
		return Binding{}, false
	}

	// Confirmed: ACM_DNS_VALIDATION for anomica.ai & staging.anomica.ai.
	if b, ok := findBinding(engine.ContractACMDNSValidation, "anomica.ai"); !ok || b.Provenance != ProvenanceConfirmed {
		t.Errorf("expected confirmed ACM_DNS_VALIDATION for anomica.ai, got (%+v, %v)", b, ok)
	}
	// Inferred (Safeguard 3!): ACM_SNI_ATTACHMENT from observed ALB listener must be INFERRED, not confirmed.
	if b, ok := findBinding(engine.ContractSNIAttachment, "staging.anomica.ai"); !ok || b.Provenance != ProvenanceInferred {
		t.Errorf("ACM_SNI_ATTACHMENT from observed ALB listener must be INFERRED, got (%+v, %v)", b, ok)
	}
	// Confirmed: CLOUDFLARE_ALB_ORIGIN for staging.anomica.ai -> crosswire-alb.
	if b, ok := findBinding(engine.ContractCloudflareALBOrigin, "staging.anomica.ai"); !ok || b.Provenance != ProvenanceConfirmed {
		t.Errorf("expected confirmed CLOUDFLARE_ALB_ORIGIN, got (%+v, %v)", b, ok)
	}
	// Confirmed: CALLBACK_REGISTERED for Google IdP pool.
	if b, ok := findBinding(engine.ContractCallbackRegistered, "us-east-2_google"); !ok || b.Provenance != ProvenanceConfirmed {
		t.Errorf("expected confirmed CALLBACK_REGISTERED, got (%+v, %v)", b, ok)
	}
	// Confirmed: GITHUB_OIDC_ASSUMES_ROLE for literal role-to-assume.
	if b, ok := findBinding(engine.ContractAssumesRole, "deploy-role"); !ok || b.Provenance != ProvenanceConfirmed {
		t.Errorf("expected confirmed GITHUB_OIDC_ASSUMES_ROLE, got (%+v, %v)", b, ok)
	}
	// Inferred: TLS_LIVE_PRESENTATION skips underscore validation records AND
	// unrouted certs (unused.anomica.ai has no A/AAAA/CNAME in Cloudflare).
	if _, ok := findBinding(engine.ContractTLSPresentation, "_abc.anomica.ai"); ok {
		t.Error("must never emit TLS_LIVE_PRESENTATION for underscore validation CNAMEs")
	}
	if _, ok := findBinding(engine.ContractTLSPresentation, "unused.anomica.ai"); ok {
		t.Error("must not infer TLS_LIVE_PRESENTATION for cert with no public DNS record in Cloudflare")
	}
	if b, ok := findBinding(engine.ContractTLSPresentation, "anomica.ai"); !ok || b.Provenance != ProvenanceInferred {
		t.Errorf("expected inferred TLS_LIVE_PRESENTATION for anomica.ai, got (%+v, %v)", b, ok)
	}
	// Confirmed: DNS_DELEGATION_HEALTH; Inferred: DNS-only EMAIL_AUTH_DNS (not backed by a sending provider).
	if b, ok := findBinding(engine.ContractDNSDelegation, "anomica.ai"); !ok || b.Provenance != ProvenanceConfirmed {
		t.Errorf("expected confirmed DNS_DELEGATION_HEALTH for anomica.ai, got (%+v, %v)", b, ok)
	}
	if b, ok := findBinding(engine.ContractEmailAuthDNS, "anomica.ai"); !ok || b.Provenance != ProvenanceInferred {
		t.Errorf("DNS-only EMAIL_AUTH_DNS must be INFERRED, got (%+v, %v)", b, ok)
	}

	// Coverage gaps must surface:
	// - unused.anomica.ai (cert with no public DNS record)
	// - other-vendor.net (not in Cloudflare)
	// - legacy.anomica.ai (eu-west-1 not scanned)
	// - us-east-2_nogoogle (no Google IdP)
	// - dynamic secret role-to-assume
	// - EC2 & SG counts
	gapText := ""
	for _, g := range res.Gaps {
		gapText += g.Area + ":" + g.Item + ":" + g.Reason + "\n"
	}
	for _, want := range []string{"unused.anomica.ai", "other-vendor.net", "eu-west-1", "us-east-2_nogoogle", "secrets.AWS_ROLE", "2 EC2", "3 security group"} {
		if !strings.Contains(gapText, want) {
			t.Errorf("expected coverage gap mentioning %q; got:\n%s", want, gapText)
		}
	}

	// Config generated is valid v2 and builds runnable targets.
	if res.Config == nil || res.Config.Version != config.SchemaVersion || len(res.Config.Environments) != 1 {
		t.Fatalf("unexpected generated config: %+v", res.Config)
	}
}

func TestDerive_StackBProviders(t *testing.T) {
	snap := Snapshot{
		CFConfigured:      true,
		ResendConfigured:  true,
		StripeConfigured:  true,
		VercelConfigured:  true,
		RailwayConfigured: true,
		CFZones:           []engine.CFZoneInfo{{ID: "z1", Name: "example.com"}},
		CFRecords: []engine.CFRecordInfo{
			{Zone: "example.com", Type: "CNAME", Name: "app.example.com", Content: "cname.vercel-dns.com"},
			{Zone: "example.com", Type: "CNAME", Name: "api.example.com", Content: "abc.up.railway.app"},
		},
		ResendDomains:  []engine.ResendDomainInfo{{ID: "d1", Name: "example.com", Status: "verified"}},
		StripeWebhooks: []engine.StripeWebhookState{{ID: "we_1", URL: "https://api.example.com/webhooks/stripe", Status: "enabled"}},
		VercelDomains:  []engine.VercelDomainState{{Domain: "app.example.com", ProjectName: "web", Found: true}},
		RailwayDomains: []engine.RailwayDomainState{{Domain: "api.example.com", ProjectName: "core", ServiceName: "api", Found: true}},
	}

	res := Derive(snap)
	has := func(contract string, prov Provenance) bool {
		for _, b := range res.Bindings {
			if b.Contract == contract && b.Provenance == prov {
				return true
			}
		}
		return false
	}

	for _, contract := range []string{
		engine.ContractResendDNS,
		engine.ContractStripeWebhook,
		engine.ContractVercelDNS,
		engine.ContractRailwayDNS,
		engine.ContractEmailAuthDNS, // upgraded to confirmed because Resend declares example.com!
	} {
		if !has(contract, ProvenanceConfirmed) {
			t.Errorf("expected confirmed %s binding in %+v", contract, res.Bindings)
		}
	}
}

func TestParseELBDNSName(t *testing.T) {
	tests := []struct {
		in     string
		alb    string
		region string
		ok     bool
	}{
		{"crosswire-alb-123456789.us-east-2.elb.amazonaws.com", "crosswire-alb", "us-east-2", true},
		{"dualstack.my-web-alb-998877.us-east-1.elb.amazonaws.com.", "my-web-alb", "us-east-1", true},
		{"internal-api-alb-42.eu-west-1.elb.amazonaws.com", "api-alb", "eu-west-1", true},
		{"example.com", "", "", false},
		{"not-an-alb.s3.amazonaws.com", "", "", false},
	}
	for _, tt := range tests {
		alb, reg, ok := parseELBDNSName(tt.in)
		if ok != tt.ok || alb != tt.alb || reg != tt.region {
			t.Errorf("parseELBDNSName(%q) = (%q, %q, %v), want (%q, %q, %v)", tt.in, alb, reg, ok, tt.alb, tt.region, tt.ok)
		}
	}
}
