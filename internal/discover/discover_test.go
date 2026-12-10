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

func TestDeriveDeploymentLevel3Contracts(t *testing.T) {
	snap := Snapshot{
		VercelConfigured:  true,
		RailwayConfigured: true,
		ResendConfigured:  true,
		Deployments: []engine.DeploymentConfig{
			{
				ID:          "vercel:forme-web:production",
				Provider:    "vercel",
				Project:     "forme-web",
				Environment: "production",
				EnvClass:    engine.EnvProduction,
				Domains:     []string{"formepdf.com"},
				APIEndpoints: []engine.APIEndpointRef{
					{VarName: "NEXT_PUBLIC_API_URL", URL: "https://api.formepdf.com", Scheme: "https", Host: "api.formepdf.com"},
				},
				StripeKeys: []engine.StripeKeyRef{
					{VarName: "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY", KeyKind: "publishable", Mode: engine.StripeModeLive},
				},
				Found: true,
			},
			{
				ID:          "railway:forme/production/api",
				Provider:    "railway",
				Project:     "forme",
				Service:     "api",
				Environment: "production",
				EnvClass:    engine.EnvProduction,
				Domains:     []string{"api.formepdf.com"},
				StripeKeys: []engine.StripeKeyRef{
					{VarName: "STRIPE_SECRET_KEY", KeyKind: "secret", Mode: engine.StripeModeLive},
				},
				EmailSenders: []engine.EmailSenderRef{
					{VarName: "EMAIL_FROM", Domain: "formepdf.com"},
				},
				Found: true,
			},
			// Unrelated sibling domain with NO APIEndpoints — must NEVER emit CORS.
			{
				ID:          "vercel:blog:production",
				Provider:    "vercel",
				Project:     "blog",
				Environment: "production",
				EnvClass:    engine.EnvProduction,
				Domains:     []string{"blog.formepdf.com"},
				Found:       true,
			},
		},
	}

	res := Derive(snap)

	var gotAPI, gotCORS, gotStripePair, gotEmail bool
	for _, b := range res.Bindings {
		switch b.Contract {
		case engine.ContractAPIEndpointAlignment:
			if b.Run.Target["deployment"] == "vercel:forme-web:production" && b.Run.Target["target-deployment"] == "railway:forme/production/api" {
				gotAPI = true
			}
		case engine.ContractFrontendAPICORS:
			if b.Run.Target["frontend-origin"] == "https://blog.formepdf.com" {
				t.Errorf("unexpected guessed CORS binding for unrelated blog.formepdf.com: %+v", b)
			}
			if b.Run.Target["frontend-origin"] == "https://formepdf.com" && b.Run.Target["api-url"] == "https://api.formepdf.com" {
				gotCORS = true
			}
		case engine.ContractStripeEnvAlignment:
			if b.Run.Target["deployment"] == "vercel:forme-web:production" && b.Run.Target["peer-deployment"] == "railway:forme/production/api" {
				gotStripePair = true
			}
		case engine.ContractEmailSenderAlignment:
			if b.Run.Target["deployment"] == "railway:forme/production/api" {
				gotEmail = true
			}
		}
	}

	if !gotAPI {
		t.Errorf("expected API_ENDPOINT_ALIGNMENT binding, got %+v", res.Bindings)
	}
	if !gotCORS {
		t.Errorf("expected authoritative FRONTEND_API_CORS binding, got %+v", res.Bindings)
	}
	if !gotStripePair {
		t.Errorf("expected linked STRIPE_ENVIRONMENT_ALIGNMENT binding, got %+v", res.Bindings)
	}
	if !gotEmail {
		t.Errorf("expected EMAIL_SENDER_ALIGNMENT binding, got %+v", res.Bindings)
	}
}

func TestDeriveDomainFilter(t *testing.T) {
	snap := Snapshot{
		CFConfigured:      true,
		ResendConfigured:  true,
		VercelConfigured:  true,
		RailwayConfigured: true,
		DomainFilter:      []string{"formepdf.com"},
		SGCount:           8,
		CFZones: []engine.CFZoneInfo{
			{ID: "z1", Name: "formepdf.com"},
			{ID: "z2", Name: "anomica.ai"},
		},
		ResendDomains: []engine.ResendDomainInfo{
			{ID: "r1", Name: "formepdf.com", Status: "verified"},
			{ID: "r2", Name: "balancedbiologics.com", Status: "verified"},
		},
		VercelDomains: []engine.VercelDomainState{
			{Domain: "formepdf.com", ProjectName: "forme-landing", Found: true},
			{Domain: "other.anomica.ai", ProjectName: "anomica", Found: true},
		},
		RailwayDomains: []engine.RailwayDomainState{
			{Domain: "api.formepdf.com", ProjectName: "forme", ServiceName: "api", Found: true},
			{Domain: "orders.balancedbiologics.com", ProjectName: "bb", ServiceName: "orders", Found: true},
		},
		Deployments: []engine.DeploymentConfig{
			{
				ID:          "railway:forme/production/web",
				Environment: "production",
				EnvClass:    engine.EnvProduction,
				Domains:     []string{"app.formepdf.com"},
				APIEndpoints: []engine.APIEndpointRef{
					{VarName: "VITE_API_URL", URL: "https://forme-api-prod.up.railway.app", Scheme: "https", Host: "forme-api-prod.up.railway.app"},
				},
				Found: true,
			},
			{
				ID:             "railway:forme/production/api",
				Environment:    "production",
				EnvClass:       engine.EnvProduction,
				ServiceDomains: []string{"forme-api-prod.up.railway.app"},
				StripeKeys:     []engine.StripeKeyRef{{VarName: "STRIPE_SECRET_KEY", KeyKind: "secret", Mode: engine.StripeModeLive}},
				Found:          true,
			},
			{
				ID:           "railway:bb/production/api",
				Environment:  "production",
				EnvClass:     engine.EnvProduction,
				Domains:      []string{"orders.balancedbiologics.com"},
				EmailSenders: []engine.EmailSenderRef{{VarName: "EMAIL_FROM", Domain: "balancedbiologics.com"}},
				Found:        true,
			},
		},
	}

	res := Derive(snap)
	if len(res.Bindings) == 0 {
		t.Fatal("expected bindings for formepdf.com")
	}

	var sawLinkedStripe bool
	for _, b := range res.Bindings {
		if strings.Contains(b.Subject, "anomica.ai") || strings.Contains(b.Subject, "balancedbiologics.com") {
			t.Errorf("unexpected unrelated domain leaked through --domain filter: %+v", b)
		}
		if b.Contract == engine.ContractStripeEnvAlignment && b.Run.Target["deployment"] == "railway:forme/production/api" {
			sawLinkedStripe = true
		}
	}
	if !sawLinkedStripe {
		t.Errorf("expected transitively linked *.up.railway.app peer deployment to be kept under --domain filter")
	}
	for _, g := range res.Gaps {
		if g.Area == "SECURITY_GROUP_PORTS" || strings.Contains(g.Item, "balancedbiologics.com") || strings.Contains(g.Item, "anomica.ai") {
			t.Errorf("unexpected unrelated coverage gap under --domain filter: %+v", g)
		}
	}
}

func TestDeriveRepoLinkAutoScopeAndStripeNudge(t *testing.T) {
	snap := Snapshot{
		CFConfigured:      true,
		VercelConfigured:  true,
		RailwayConfigured: true,
		RepoLinks:         RepoLinks{RailwayProjectID: "proj_forme"},
		CFZones: []engine.CFZoneInfo{
			{ID: "z1", Name: "formepdf.com"},
			{ID: "z2", Name: "anomica.ai"},
		},
		VercelDomains: []engine.VercelDomainState{
			{Domain: "formepdf.com", ProjectID: "proj_v_forme", ProjectName: "forme-landing", Found: true},
			{Domain: "anomica.ai", ProjectID: "proj_v_anomica", ProjectName: "anomica", Found: true},
		},
		RailwayDomains: []engine.RailwayDomainState{
			{Domain: "api.formepdf.com", ProjectID: "proj_forme", ProjectName: "forme", ServiceName: "api", Found: true},
		},
		Deployments: []engine.DeploymentConfig{
			{
				ID: "railway:forme/production/api", Provider: "railway", ProjectID: "proj_forme",
				Environment: "production", EnvClass: engine.EnvProduction,
				Domains:    []string{"api.formepdf.com"},
				StripeKeys: []engine.StripeKeyRef{{VarName: "STRIPE_SECRET_KEY", KeyKind: "secret", Mode: engine.StripeModeLive}},
				Found:      true,
			},
		},
	}

	res := Derive(snap)
	if res.ScopeNote == "" || !strings.Contains(res.ScopeNote, "formepdf.com") {
		t.Fatalf("expected auto-scope note mentioning formepdf.com, got %q", res.ScopeNote)
	}
	for _, b := range res.Bindings {
		if strings.Contains(b.Subject, "anomica.ai") {
			t.Errorf("unrelated anomica.ai leaked past repo-link auto-scope: %+v", b)
		}
	}
	var sawStripeGap bool
	for _, g := range res.Gaps {
		if g.Area == "STRIPE_WEBHOOK_REACHABILITY" && strings.Contains(g.Reason, "CROSSWIRE_STRIPE_KEY") {
			sawStripeGap = true
		}
	}
	if !sawStripeGap {
		t.Errorf("expected targeted CROSSWIRE_STRIPE_KEY coverage gap when Stripe keys seen on deployment, got %+v", res.Gaps)
	}
}
