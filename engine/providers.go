package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	cip "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

// Provider is a read-only provider handle scoped to one verification run.
// Implementations must be safe for concurrent use by multiple contracts.
type Provider interface {
	Name() string
	Health() ProviderRead
}

// ProviderFactory constructs a read-only Provider for a verification run.
type ProviderFactory func(ctx context.Context, cfg RunConfig) Provider

var (
	providerRegistryMu sync.RWMutex
	providerRegistry   = map[string]ProviderFactory{}
)

// RegisterProvider registers a named provider factory. Built-in providers
// ("aws", "cloudflare", "google") register themselves at init; new providers
// register here without modifying core engine orchestration.
func RegisterProvider(name string, factory ProviderFactory) {
	providerRegistryMu.Lock()
	defer providerRegistryMu.Unlock()
	providerRegistry[name] = factory
}

// ProviderNames returns the sorted names of all registered providers.
func ProviderNames() []string {
	providerRegistryMu.RLock()
	defer providerRegistryMu.RUnlock()
	names := make([]string, 0, len(providerRegistry))
	for n := range providerRegistry {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func init() {
	RegisterProvider("aws", func(ctx context.Context, cfg RunConfig) Provider {
		return newAWSProvider(cfg)
	})
	RegisterProvider("cloudflare", func(ctx context.Context, cfg RunConfig) Provider {
		return newCFProvider(cfg)
	})
	RegisterProvider("google", func(ctx context.Context, cfg RunConfig) Provider {
		return newGoogleProvider()
	})
	RegisterProvider("tls", func(ctx context.Context, cfg RunConfig) Provider {
		return newTLSProvider()
	})
	RegisterProvider("dns", func(ctx context.Context, cfg RunConfig) Provider {
		return newDNSProvider()
	})
}

// Providers holds the memoized, read-only provider handles for one Verify run.
// Safe for concurrent use across contracts.
type Providers struct {
	mu        sync.Mutex
	cfg       RunConfig
	instances map[string]Provider
}

func newProviders(ctx context.Context, cfg RunConfig, needed map[string]bool) *Providers {
	p := &Providers{
		cfg:       cfg,
		instances: map[string]Provider{},
	}
	for name := range needed {
		_, _ = p.Get(ctx, name)
	}
	return p
}

// Get lazily constructs (or returns the memoized) provider for name.
func (p *Providers) Get(ctx context.Context, name string) (Provider, error) {
	p.mu.Lock()
	if inst, ok := p.instances[name]; ok {
		p.mu.Unlock()
		return inst, nil
	}
	p.mu.Unlock()

	providerRegistryMu.RLock()
	factory, ok := providerRegistry[name]
	providerRegistryMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("provider %q is not registered", name)
	}

	inst := factory(ctx, p.cfg)

	p.mu.Lock()
	defer p.mu.Unlock()
	if existing, exists := p.instances[name]; exists {
		return existing, nil
	}
	p.instances[name] = inst
	return inst, nil
}

// health summarizes, per needed provider, whether it could be read at all — a
// blind spot is recorded, never silent.
func (p *Providers) health(needed map[string]bool) []ProviderRead {
	names := make([]string, 0, len(needed))
	for n := range needed {
		names = append(names, n)
	}
	sort.Strings(names)

	p.mu.Lock()
	defer p.mu.Unlock()

	out := make([]ProviderRead, 0, len(names))
	for _, n := range names {
		if inst, ok := p.instances[n]; ok && inst != nil {
			out = append(out, inst.Health())
		} else {
			out = append(out, ProviderRead{Provider: n, Readable: false, Detail: "not initialized"})
		}
	}
	return out
}

func (p *Providers) aws(ctx context.Context) (*AWSProvider, error) {
	inst, err := p.Get(ctx, "aws")
	if err != nil {
		return nil, err
	}
	ap, ok := inst.(*AWSProvider)
	if !ok {
		return nil, errors.New("registered aws provider has unexpected type")
	}
	return ap, nil
}

func (p *Providers) cf(ctx context.Context) (*CFProvider, error) {
	inst, err := p.Get(ctx, "cloudflare")
	if err != nil {
		return nil, err
	}
	cp, ok := inst.(*CFProvider)
	if !ok {
		return nil, errors.New("registered cloudflare provider has unexpected type")
	}
	return cp, nil
}

func (p *Providers) google(ctx context.Context) (*GoogleProvider, error) {
	inst, err := p.Get(ctx, "google")
	if err != nil {
		return nil, err
	}
	gp, ok := inst.(*GoogleProvider)
	if !ok {
		return nil, errors.New("registered google provider has unexpected type")
	}
	return gp, nil
}

func (p *Providers) tls(ctx context.Context) (*TLSProvider, error) {
	inst, err := p.Get(ctx, "tls")
	if err != nil {
		return nil, err
	}
	tp, ok := inst.(*TLSProvider)
	if !ok {
		return nil, errors.New("registered tls provider has unexpected type")
	}
	return tp, nil
}

func (p *Providers) dns(ctx context.Context) (*DNSProvider, error) {
	inst, err := p.Get(ctx, "dns")
	if err != nil {
		return nil, err
	}
	dp, ok := inst.(*DNSProvider)
	if !ok {
		return nil, errors.New("registered dns provider has unexpected type")
	}
	return dp, nil
}

// --- AWS (multi-region, thread-safe, memoized) ---

// AWSScope selects an AWS profile and region for a single read. Empty fields
// inherit the provider's defaults (RunConfig -> ambient ~/.aws / env -> us-east-1).
type AWSScope struct {
	Profile string
	Region  string
}

func awsScopeFromTarget(t Target) AWSScope {
	return AWSScope{
		Profile: t.Get("aws-profile"),
		Region:  t.Get("aws-region"),
	}
}

type awsSessionKey struct {
	profile string
	region  string
}

type awsResourceKey struct {
	profile string
	region  string
	ref     string
}

type awsSession struct {
	cfg     aws.Config
	elb     *elasticloadbalancingv2.Client
	ec2     *ec2.Client
	iam     *iam.Client
	ssm     *ssm.Client
	cognito *cip.Client
	err     error
}

type AWSProvider struct {
	defaultProfile string
	defaultRegion  string

	mu        sync.Mutex
	sessions  map[awsSessionKey]*awsSession
	certs     map[awsResourceKey]awsCertMemo
	albs      map[awsResourceKey]awsALBMemo
	routings  map[awsResourceKey]awsRoutingMemo
	tgs       map[awsResourceKey]awsTGMemo
	instances map[awsResourceKey]awsInstanceMemo
	roles     map[awsResourceKey]awsRoleMemo
	sgs       map[awsResourceKey]awsSGMemo
	params    map[awsResourceKey]awsParamMemo
	cognitos  map[awsResourceKey]awsCognitoMemo
	regions   map[string]bool
	initErr   error
	readErr   error
}

type awsCertMemo struct {
	st  AWSState
	err error
}
type awsALBMemo struct {
	st  ALBState
	err error
}
type awsRoutingMemo struct {
	st  RoutingState
	err error
}
type awsTGMemo struct {
	st  TargetGroupState
	err error
}
type awsInstanceMemo struct {
	st  EC2State
	err error
}
type awsRoleMemo struct {
	st  RoleState
	err error
}
type awsSGMemo struct {
	st  SGState
	err error
}
type awsParamMemo struct {
	st  SSMParamState
	err error
}
type awsCognitoMemo struct {
	st  CognitoState
	err error
}

func newAWSProvider(cfg RunConfig) *AWSProvider {
	return &AWSProvider{
		defaultProfile: cfg.AWSProfile,
		defaultRegion:  cfg.AWSRegion,
		sessions:       map[awsSessionKey]*awsSession{},
		certs:          map[awsResourceKey]awsCertMemo{},
		albs:           map[awsResourceKey]awsALBMemo{},
		routings:       map[awsResourceKey]awsRoutingMemo{},
		tgs:            map[awsResourceKey]awsTGMemo{},
		instances:      map[awsResourceKey]awsInstanceMemo{},
		roles:          map[awsResourceKey]awsRoleMemo{},
		sgs:            map[awsResourceKey]awsSGMemo{},
		params:         map[awsResourceKey]awsParamMemo{},
		cognitos:       map[awsResourceKey]awsCognitoMemo{},
		regions:        map[string]bool{},
	}
}

func (p *AWSProvider) Name() string { return "aws" }

func (p *AWSProvider) resolveScope(scope AWSScope) awsSessionKey {
	prof := scope.Profile
	if prof == "" {
		prof = p.defaultProfile
	}
	reg := scope.Region
	if reg == "" {
		reg = p.defaultRegion
	}
	return awsSessionKey{profile: prof, region: reg}
}

func (p *AWSProvider) session(ctx context.Context, scope AWSScope) (*awsSession, awsSessionKey, error) {
	key := p.resolveScope(scope)

	p.mu.Lock()
	if s, ok := p.sessions[key]; ok {
		p.mu.Unlock()
		if s.err != nil {
			return nil, key, s.err
		}
		return s, awsSessionKey{profile: key.profile, region: s.cfg.Region}, nil
	}
	p.mu.Unlock()

	var opts []func(*config.LoadOptions) error
	if key.profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(key.profile))
	}
	if key.region != "" {
		opts = append(opts, config.WithRegion(key.region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	s := &awsSession{}
	if err != nil {
		s.err = fmt.Errorf("load AWS credentials (~/.aws / env): %w", err)
	} else {
		if cfg.Region == "" {
			cfg.Region = "us-east-1"
		}
		s.cfg = cfg
		s.elb = elasticloadbalancingv2.NewFromConfig(cfg)
		s.ec2 = ec2.NewFromConfig(cfg)
		s.iam = iam.NewFromConfig(cfg)
		s.ssm = ssm.NewFromConfig(cfg)
		s.cognito = cip.NewFromConfig(cfg)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if existing, ok := p.sessions[key]; ok {
		if existing.err != nil {
			return nil, key, existing.err
		}
		return existing, awsSessionKey{profile: key.profile, region: existing.cfg.Region}, nil
	}
	p.sessions[key] = s
	if s.err != nil {
		if p.initErr == nil {
			p.initErr = s.err
		}
		return nil, key, s.err
	}
	p.regions[s.cfg.Region] = true
	return s, awsSessionKey{profile: key.profile, region: s.cfg.Region}, nil
}

func (p *AWSProvider) note(err error) {
	if err == nil {
		return
	}
	p.mu.Lock()
	if p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
}

// Cert returns the ACM state for a domain in scope, memoized.
func (p *AWSProvider) Cert(ctx context.Context, scope AWSScope, domain string) (AWSState, error) {
	s, eff, err := p.session(ctx, scope)
	if err != nil {
		return AWSState{}, err
	}
	rk := awsResourceKey{profile: eff.profile, region: eff.region, ref: domain}
	p.mu.Lock()
	if m, ok := p.certs[rk]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ReadACM(ctx, s.cfg, domain)
	p.mu.Lock()
	p.certs[rk] = awsCertMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

// ALB returns the load balancer state for a name in scope, memoized.
func (p *AWSProvider) ALB(ctx context.Context, scope AWSScope, name string) (ALBState, error) {
	s, eff, err := p.session(ctx, scope)
	if err != nil {
		return ALBState{}, err
	}
	rk := awsResourceKey{profile: eff.profile, region: eff.region, ref: name}
	p.mu.Lock()
	if m, ok := p.albs[rk]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ReadALB(ctx, s.elb, name)
	p.mu.Lock()
	p.albs[rk] = awsALBMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

// Instance returns EC2 state for a ref (instance-id or Name tag) in scope, memoized.
func (p *AWSProvider) Instance(ctx context.Context, scope AWSScope, ref string) (EC2State, error) {
	s, eff, err := p.session(ctx, scope)
	if err != nil {
		return EC2State{}, err
	}
	rk := awsResourceKey{profile: eff.profile, region: eff.region, ref: ref}
	p.mu.Lock()
	if m, ok := p.instances[rk]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ReadEC2(ctx, s.ec2, ref)
	p.mu.Lock()
	p.instances[rk] = awsInstanceMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

// Routing returns the set of target groups an ALB forwards to in scope, memoized.
func (p *AWSProvider) Routing(ctx context.Context, scope AWSScope, albName string) (RoutingState, error) {
	s, eff, err := p.session(ctx, scope)
	if err != nil {
		return RoutingState{}, err
	}
	rk := awsResourceKey{profile: eff.profile, region: eff.region, ref: albName}
	p.mu.Lock()
	if m, ok := p.routings[rk]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ReadALBRouting(ctx, s.elb, albName)
	p.mu.Lock()
	p.routings[rk] = awsRoutingMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

// TargetGroup resolves a target group by name in scope, memoized.
func (p *AWSProvider) TargetGroup(ctx context.Context, scope AWSScope, name string) (TargetGroupState, error) {
	s, eff, err := p.session(ctx, scope)
	if err != nil {
		return TargetGroupState{}, err
	}
	rk := awsResourceKey{profile: eff.profile, region: eff.region, ref: name}
	p.mu.Lock()
	if m, ok := p.tgs[rk]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ReadTargetGroup(ctx, s.elb, name)
	p.mu.Lock()
	p.tgs[rk] = awsTGMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

// Role returns an IAM role's trust policy (global per AWS account/profile), memoized.
func (p *AWSProvider) Role(ctx context.Context, scope AWSScope, name string) (RoleState, error) {
	s, eff, err := p.session(ctx, scope)
	if err != nil {
		return RoleState{}, err
	}
	// IAM is global per account/profile.
	rk := awsResourceKey{profile: eff.profile, ref: name}
	p.mu.Lock()
	if m, ok := p.roles[rk]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ReadRole(ctx, s.iam, name)
	p.mu.Lock()
	p.roles[rk] = awsRoleMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

// SecurityGroup resolves a security group by id or name in scope, memoized.
func (p *AWSProvider) SecurityGroup(ctx context.Context, scope AWSScope, ref string) (SGState, error) {
	s, eff, err := p.session(ctx, scope)
	if err != nil {
		return SGState{}, err
	}
	rk := awsResourceKey{profile: eff.profile, region: eff.region, ref: ref}
	p.mu.Lock()
	if m, ok := p.sgs[rk]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ReadSecurityGroup(ctx, s.ec2, ref)
	p.mu.Lock()
	p.sgs[rk] = awsSGMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

// SSMParameter fetches a Parameter Store value in scope, memoized.
func (p *AWSProvider) SSMParameter(ctx context.Context, scope AWSScope, name string) (SSMParamState, error) {
	s, eff, err := p.session(ctx, scope)
	if err != nil {
		return SSMParamState{}, err
	}
	rk := awsResourceKey{profile: eff.profile, region: eff.region, ref: name}
	p.mu.Lock()
	if m, ok := p.params[rk]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ReadSSMParameter(ctx, s.ssm, name)
	p.mu.Lock()
	p.params[rk] = awsParamMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

// Cognito reads a user pool's hosted domain + Google IdP client id, memoized.
// If poolID carries a region prefix (e.g. "us-east-2_abc") and scope.Region is
// empty, the pool's own region is used automatically.
func (p *AWSProvider) Cognito(ctx context.Context, scope AWSScope, poolID string) (CognitoState, error) {
	if scope.Region == "" {
		if r := cognitoPoolRegion(poolID); r != "" {
			scope.Region = r
		}
	}
	s, eff, err := p.session(ctx, scope)
	if err != nil {
		return CognitoState{}, err
	}
	rk := awsResourceKey{profile: eff.profile, region: eff.region, ref: poolID}
	p.mu.Lock()
	if m, ok := p.cognitos[rk]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ReadCognito(ctx, s.cognito, s.cfg.Region, poolID)
	p.mu.Lock()
	p.cognitos[rk] = awsCognitoMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

func cognitoPoolRegion(poolID string) string {
	if i := strings.IndexByte(poolID, '_'); i > 0 {
		prefix := poolID[:i]
		if strings.Count(prefix, "-") >= 2 {
			return prefix
		}
	}
	return ""
}

func (p *AWSProvider) Health() ProviderRead {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.initErr != nil:
		return ProviderRead{Provider: "aws", Readable: false, Detail: p.initErr.Error()}
	case p.readErr != nil:
		return ProviderRead{Provider: "aws", Readable: false, Detail: p.readErr.Error()}
	default:
		regs := make([]string, 0, len(p.regions))
		for r := range p.regions {
			regs = append(regs, r)
		}
		sort.Strings(regs)
		detail := "ready"
		if len(regs) == 1 {
			detail = "region " + regs[0]
		} else if len(regs) > 1 {
			detail = "regions " + strings.Join(regs, ", ")
		}
		return ProviderRead{Provider: "aws", Readable: true, Detail: detail}
	}
}

// --- Google (live authorize-endpoint probe; not a documented API) ---

type GoogleProvider struct {
	mu      sync.Mutex
	probes  map[string]googleProbeMemo
	readErr error
}

type googleProbeMemo struct {
	st  GoogleProbeState
	err error
}

func newGoogleProvider() *GoogleProvider {
	return &GoogleProvider{probes: map[string]googleProbeMemo{}}
}

func (p *GoogleProvider) Name() string { return "google" }

// Probe replays the anonymous Google authorize request for a (clientID,
// redirectURI) and classifies whether the redirect_uri is registered. Memoized.
func (p *GoogleProvider) Probe(ctx context.Context, clientID, redirectURI string) (GoogleProbeState, error) {
	key := clientID + "|" + redirectURI
	p.mu.Lock()
	if m, ok := p.probes[key]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ProbeGoogleRedirect(ctx, clientID, redirectURI)
	p.mu.Lock()
	p.probes[key] = googleProbeMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

func (p *GoogleProvider) Health() ProviderRead {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.readErr != nil {
		return ProviderRead{Provider: "google", Readable: false, Detail: p.readErr.Error()}
	}
	return ProviderRead{Provider: "google", Readable: true, Detail: "live authorize-endpoint probe (unauthenticated, read-only)"}
}

// --- TLS (live unauthenticated TLS handshake probe) ---

type TLSProvider struct {
	mu      sync.Mutex
	probes  map[string]tlsProbeMemo
	readErr error
}

type tlsProbeMemo struct {
	st  TLSProbeState
	err error
}

func newTLSProvider() *TLSProvider {
	return &TLSProvider{probes: map[string]tlsProbeMemo{}}
}

func (p *TLSProvider) Name() string { return "tls" }

func (p *TLSProvider) Probe(ctx context.Context, host string) (TLSProbeState, error) {
	key := normalizeDomain(host)
	p.mu.Lock()
	if m, ok := p.probes[key]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ProbeTLS(ctx, host)
	p.mu.Lock()
	p.probes[key] = tlsProbeMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

func (p *TLSProvider) Health() ProviderRead {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.readErr != nil {
		return ProviderRead{Provider: "tls", Readable: false, Detail: p.readErr.Error()}
	}
	return ProviderRead{Provider: "tls", Readable: true, Detail: "live TLS:443 probe (unauthenticated, read-only)"}
}

// --- Public DNS (live unauthenticated NS resolver) ---

type DNSProvider struct {
	mu      sync.Mutex
	ns      map[string]dnsNSMemo
	readErr error
}

type dnsNSMemo struct {
	st  PublicNSState
	err error
}

func newDNSProvider() *DNSProvider {
	return &DNSProvider{ns: map[string]dnsNSMemo{}}
}

func (p *DNSProvider) Name() string { return "dns" }

func (p *DNSProvider) NS(ctx context.Context, zone string) (PublicNSState, error) {
	key := normalizeDomain(zone)
	p.mu.Lock()
	if m, ok := p.ns[key]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := LookupPublicNS(ctx, zone)
	p.mu.Lock()
	p.ns[key] = dnsNSMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

func (p *DNSProvider) Health() ProviderRead {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.readErr != nil {
		return ProviderRead{Provider: "dns", Readable: false, Detail: p.readErr.Error()}
	}
	return ProviderRead{Provider: "dns", Readable: true, Detail: "public DNS resolver (unauthenticated, read-only)"}
}

// --- Cloudflare ---

type CFProvider struct {
	token       string
	defaultZone string
	initErr     error

	mu         sync.Mutex
	zones      map[string]cfZoneMemo
	zoneStates map[string]cfZoneStateMemo
	records    map[string]cfRecordMemo
	recLists   map[string]cfRecListMemo
	caas       map[string]cfCAAMemo
	emails     map[string]cfEmailMemo
	readErr    error
}

type cfZoneMemo struct {
	zone string
	err  error
}
type cfZoneStateMemo struct {
	st  CFZoneState
	err error
}
type cfRecordMemo struct {
	st  CFState
	err error
}
type cfRecListMemo struct {
	recs []CFRecordInfo
	err  error
}
type cfCAAMemo struct {
	label string
	recs  []CAARecord
	err   error
}
type cfEmailMemo struct {
	st  EmailDNSState
	err error
}

func newCFProvider(cfg RunConfig) *CFProvider {
	p := &CFProvider{
		defaultZone: cfg.CloudflareZone,
		zones:       map[string]cfZoneMemo{},
		zoneStates:  map[string]cfZoneStateMemo{},
		records:     map[string]cfRecordMemo{},
		recLists:    map[string]cfRecListMemo{},
		caas:        map[string]cfCAAMemo{},
		emails:      map[string]cfEmailMemo{},
	}
	tok := cfg.CloudflareToken
	if tok == "" {
		tok = os.Getenv("CLOUDFLARE_API_TOKEN")
	}
	if tok == "" {
		p.initErr = errors.New("CLOUDFLARE_API_TOKEN not set")
		return p
	}
	p.token = tok
	return p
}

func (p *CFProvider) Name() string { return "cloudflare" }

// ResolveZone finds the zone for a record name (honoring target override ->
// RunConfig.CloudflareZone -> CROSSWIRE_CF_ZONE -> auto-resolve), memoized.
func (p *CFProvider) ResolveZone(ctx context.Context, pinnedZone, name string) (string, error) {
	if p.initErr != nil {
		return "", p.initErr
	}
	if pinnedZone != "" {
		return pinnedZone, nil
	}
	if p.defaultZone != "" {
		return p.defaultZone, nil
	}
	if z := os.Getenv("CROSSWIRE_CF_ZONE"); z != "" {
		return z, nil
	}
	p.mu.Lock()
	if m, ok := p.zones[name]; ok {
		p.mu.Unlock()
		return m.zone, m.err
	}
	p.mu.Unlock()

	z, err := ResolveZone(ctx, p.token, name)
	p.mu.Lock()
	p.zones[name] = cfZoneMemo{z, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return z, err
}

// Record returns the CNAME state for a name in a zone, memoized.
func (p *CFProvider) Record(ctx context.Context, zone, name string) (CFState, error) {
	if p.initErr != nil {
		return CFState{}, p.initErr
	}
	key := zone + "|" + name
	p.mu.Lock()
	if m, ok := p.records[key]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ReadCloudflare(ctx, p.token, zone, name)
	p.mu.Lock()
	p.records[key] = cfRecordMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

// CAA returns the effective CAA records governing domain in zone (walking up
// parent labels to zone apex), memoized.
func (p *CFProvider) CAA(ctx context.Context, zone, domain string) (string, []CAARecord, error) {
	if p.initErr != nil {
		return "", nil, p.initErr
	}
	key := zone + "|" + normalizeDomain(domain)
	p.mu.Lock()
	if m, ok := p.caas[key]; ok {
		p.mu.Unlock()
		return m.label, m.recs, m.err
	}
	p.mu.Unlock()

	label, recs, err := ReadCloudflareCAA(ctx, p.token, zone, domain)
	p.mu.Lock()
	p.caas[key] = cfCAAMemo{label: label, recs: recs, err: err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return label, recs, err
}

// ZoneState returns Cloudflare's authoritative status and assigned nameservers
// for zone, memoized.
func (p *CFProvider) ZoneState(ctx context.Context, zone string) (CFZoneState, error) {
	if p.initErr != nil {
		return CFZoneState{}, p.initErr
	}
	key := normalizeDomain(zone)
	p.mu.Lock()
	if m, ok := p.zoneStates[key]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ReadCloudflareZone(ctx, p.token, zone)
	p.mu.Lock()
	p.zoneStates[key] = cfZoneStateMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

// Records returns all Cloudflare DNS records matching (zone, recType, name),
// memoized. Empty recType matches all record types for name.
func (p *CFProvider) Records(ctx context.Context, zone, recType, name string) ([]CFRecordInfo, error) {
	if p.initErr != nil {
		return nil, p.initErr
	}
	key := zone + "|" + strings.ToUpper(recType) + "|" + normalizeDomain(name)
	p.mu.Lock()
	if m, ok := p.recLists[key]; ok {
		p.mu.Unlock()
		return m.recs, m.err
	}
	p.mu.Unlock()

	recs, err := ReadCloudflareRecords(ctx, p.token, zone, recType, name)
	p.mu.Lock()
	p.recLists[key] = cfRecListMemo{recs: recs, err: err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return recs, err
}

// EmailDNS returns MX, SPF, and DMARC records for domain in zone, memoized.
func (p *CFProvider) EmailDNS(ctx context.Context, zone, domain string) (EmailDNSState, error) {
	if p.initErr != nil {
		return EmailDNSState{}, p.initErr
	}
	key := zone + "|" + normalizeDomain(domain)
	p.mu.Lock()
	if m, ok := p.emails[key]; ok {
		p.mu.Unlock()
		return m.st, m.err
	}
	p.mu.Unlock()

	st, err := ReadCloudflareEmailDNS(ctx, p.token, zone, domain)
	p.mu.Lock()
	p.emails[key] = cfEmailMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	p.mu.Unlock()
	return st, err
}

func (p *CFProvider) Health() ProviderRead {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.initErr != nil:
		return ProviderRead{Provider: "cloudflare", Readable: false, Detail: p.initErr.Error()}
	case p.readErr != nil:
		return ProviderRead{Provider: "cloudflare", Readable: false, Detail: p.readErr.Error()}
	default:
		return ProviderRead{Provider: "cloudflare", Readable: true, Detail: "token accepted"}
	}
}

// --- small provider-guarded accessors shared by contracts ---

func readCert(ctx context.Context, p *Providers, t Target, domain string) (AWSState, error) {
	ap, err := p.aws(ctx)
	if err != nil {
		return AWSState{}, err
	}
	return ap.Cert(ctx, awsScopeFromTarget(t), domain)
}

func readALB(ctx context.Context, p *Providers, t Target, name string) (ALBState, error) {
	ap, err := p.aws(ctx)
	if err != nil {
		return ALBState{}, err
	}
	return ap.ALB(ctx, awsScopeFromTarget(t), name)
}

func resolveZone(ctx context.Context, p *Providers, t Target, name string) (string, error) {
	cp, err := p.cf(ctx)
	if err != nil {
		return "", err
	}
	return cp.ResolveZone(ctx, t.Get("cf-zone"), name)
}

func readRecord(ctx context.Context, p *Providers, zone, name string) (CFState, error) {
	cp, err := p.cf(ctx)
	if err != nil {
		return CFState{}, err
	}
	return cp.Record(ctx, zone, name)
}

func readRecords(ctx context.Context, p *Providers, zone, recType, name string) ([]CFRecordInfo, error) {
	cp, err := p.cf(ctx)
	if err != nil {
		return nil, err
	}
	return cp.Records(ctx, zone, recType, name)
}

func readCAA(ctx context.Context, p *Providers, zone, domain string) (string, []CAARecord, error) {
	cp, err := p.cf(ctx)
	if err != nil {
		return "", nil, err
	}
	return cp.CAA(ctx, zone, domain)
}

func readCFZoneState(ctx context.Context, p *Providers, zone string) (CFZoneState, error) {
	cp, err := p.cf(ctx)
	if err != nil {
		return CFZoneState{}, err
	}
	return cp.ZoneState(ctx, zone)
}

func readEmailDNS(ctx context.Context, p *Providers, zone, domain string) (EmailDNSState, error) {
	cp, err := p.cf(ctx)
	if err != nil {
		return EmailDNSState{}, err
	}
	return cp.EmailDNS(ctx, zone, domain)
}

func lookupPublicNS(ctx context.Context, p *Providers, zone string) (PublicNSState, error) {
	dp, err := p.dns(ctx)
	if err != nil {
		return PublicNSState{}, err
	}
	return dp.NS(ctx, zone)
}
