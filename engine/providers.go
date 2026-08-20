package engine

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	cip "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

// Providers holds the read-only provider handles for one Verify run. Each
// per-resource read is memoized, so a resource (e.g. the ACM cert for a domain)
// is fetched at most once even when several contracts need it. All reads are
// read-only.
type Providers struct {
	AWS    *AWSProvider
	CF     *CFProvider
	Google *GoogleProvider
}

func newProviders(ctx context.Context, needed map[string]bool) *Providers {
	p := &Providers{}
	if needed["aws"] {
		p.AWS = newAWSProvider(ctx)
	}
	if needed["cloudflare"] {
		p.CF = newCFProvider()
	}
	if needed["google"] {
		p.Google = newGoogleProvider()
	}
	return p
}

// health summarizes, per needed provider, whether it could be read at all — a
// blind spot is recorded, never silent. Readability reflects the actual reads:
// a provider whose credentials/config failed, or whose first real read hit an
// auth/API error, is reported unreadable.
func (p *Providers) health(needed map[string]bool) []ProviderRead {
	var out []ProviderRead
	if needed["aws"] {
		out = append(out, p.AWS.health())
	}
	if needed["cloudflare"] {
		out = append(out, p.CF.health())
	}
	if needed["google"] {
		out = append(out, p.Google.health())
	}
	return out
}

// --- AWS ---

type AWSProvider struct {
	cfg     aws.Config
	elb     *elasticloadbalancingv2.Client
	ec2     *ec2.Client
	iam     *iam.Client
	ssm     *ssm.Client
	cognito *cip.Client
	initErr error

	certs     map[string]awsCertMemo
	albs      map[string]awsALBMemo
	routings  map[string]awsRoutingMemo
	tgs       map[string]awsTGMemo
	instances map[string]awsInstanceMemo
	roles     map[string]awsRoleMemo
	sgs       map[string]awsSGMemo
	params    map[string]awsParamMemo
	cognitos  map[string]awsCognitoMemo
	readErr   error // first hard read error (auth/API), for health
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

func newAWSProvider(ctx context.Context) *AWSProvider {
	p := &AWSProvider{
		certs:     map[string]awsCertMemo{},
		albs:      map[string]awsALBMemo{},
		routings:  map[string]awsRoutingMemo{},
		tgs:       map[string]awsTGMemo{},
		instances: map[string]awsInstanceMemo{},
		roles:     map[string]awsRoleMemo{},
		sgs:       map[string]awsSGMemo{},
		params:    map[string]awsParamMemo{},
		cognitos:  map[string]awsCognitoMemo{},
	}
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		p.initErr = fmt.Errorf("load AWS credentials (~/.aws / env): %w", err)
		return p
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	p.cfg = cfg
	p.elb = elasticloadbalancingv2.NewFromConfig(cfg)
	p.ec2 = ec2.NewFromConfig(cfg)
	p.iam = iam.NewFromConfig(cfg)
	p.ssm = ssm.NewFromConfig(cfg)
	p.cognito = cip.NewFromConfig(cfg)
	return p
}

// Cert returns the ACM state for a domain, memoized.
func (p *AWSProvider) Cert(ctx context.Context, domain string) (AWSState, error) {
	if p.initErr != nil {
		return AWSState{}, p.initErr
	}
	if m, ok := p.certs[domain]; ok {
		return m.st, m.err
	}
	st, err := ReadACM(ctx, p.cfg, domain)
	p.certs[domain] = awsCertMemo{st, err}
	p.note(err)
	return st, err
}

// ALB returns the load balancer state for a name, memoized.
func (p *AWSProvider) ALB(ctx context.Context, name string) (ALBState, error) {
	if p.initErr != nil {
		return ALBState{}, p.initErr
	}
	if m, ok := p.albs[name]; ok {
		return m.st, m.err
	}
	st, err := ReadALB(ctx, p.elb, name)
	p.albs[name] = awsALBMemo{st, err}
	p.note(err)
	return st, err
}

// Instance returns EC2 state for a ref (instance-id or Name tag), memoized.
func (p *AWSProvider) Instance(ctx context.Context, ref string) (EC2State, error) {
	if p.initErr != nil {
		return EC2State{}, p.initErr
	}
	if m, ok := p.instances[ref]; ok {
		return m.st, m.err
	}
	st, err := ReadEC2(ctx, p.ec2, ref)
	p.instances[ref] = awsInstanceMemo{st, err}
	p.note(err)
	return st, err
}

// Routing returns the set of target groups an ALB forwards to, memoized.
func (p *AWSProvider) Routing(ctx context.Context, albName string) (RoutingState, error) {
	if p.initErr != nil {
		return RoutingState{}, p.initErr
	}
	if m, ok := p.routings[albName]; ok {
		return m.st, m.err
	}
	st, err := ReadALBRouting(ctx, p.elb, albName)
	p.routings[albName] = awsRoutingMemo{st, err}
	p.note(err)
	return st, err
}

// TargetGroup resolves a target group by name, memoized.
func (p *AWSProvider) TargetGroup(ctx context.Context, name string) (TargetGroupState, error) {
	if p.initErr != nil {
		return TargetGroupState{}, p.initErr
	}
	if m, ok := p.tgs[name]; ok {
		return m.st, m.err
	}
	st, err := ReadTargetGroup(ctx, p.elb, name)
	p.tgs[name] = awsTGMemo{st, err}
	p.note(err)
	return st, err
}

// Role returns an IAM role's trust policy, memoized.
func (p *AWSProvider) Role(ctx context.Context, name string) (RoleState, error) {
	if p.initErr != nil {
		return RoleState{}, p.initErr
	}
	if m, ok := p.roles[name]; ok {
		return m.st, m.err
	}
	st, err := ReadRole(ctx, p.iam, name)
	p.roles[name] = awsRoleMemo{st, err}
	p.note(err)
	return st, err
}

// SecurityGroup resolves a security group by id or name, memoized.
func (p *AWSProvider) SecurityGroup(ctx context.Context, ref string) (SGState, error) {
	if p.initErr != nil {
		return SGState{}, p.initErr
	}
	if m, ok := p.sgs[ref]; ok {
		return m.st, m.err
	}
	st, err := ReadSecurityGroup(ctx, p.ec2, ref)
	p.sgs[ref] = awsSGMemo{st, err}
	p.note(err)
	return st, err
}

// SSMParameter fetches a Parameter Store value, memoized.
func (p *AWSProvider) SSMParameter(ctx context.Context, name string) (SSMParamState, error) {
	if p.initErr != nil {
		return SSMParamState{}, p.initErr
	}
	if m, ok := p.params[name]; ok {
		return m.st, m.err
	}
	st, err := ReadSSMParameter(ctx, p.ssm, name)
	p.params[name] = awsParamMemo{st, err}
	p.note(err)
	return st, err
}

// Cognito reads a user pool's hosted domain + Google IdP client id, memoized.
// Uses the provider's region (the pool must live there).
func (p *AWSProvider) Cognito(ctx context.Context, poolID string) (CognitoState, error) {
	if p.initErr != nil {
		return CognitoState{}, p.initErr
	}
	if m, ok := p.cognitos[poolID]; ok {
		return m.st, m.err
	}
	st, err := ReadCognito(ctx, p.cognito, p.cfg.Region, poolID)
	p.cognitos[poolID] = awsCognitoMemo{st, err}
	p.note(err)
	return st, err
}

func (p *AWSProvider) note(err error) {
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
}

// --- Google (live authorize-endpoint probe; not a documented API) ---

type GoogleProvider struct {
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

// Probe replays the anonymous Google authorize request for a (clientID,
// redirectURI) and classifies whether the redirect_uri is registered. Memoized.
func (p *GoogleProvider) Probe(ctx context.Context, clientID, redirectURI string) (GoogleProbeState, error) {
	key := clientID + "|" + redirectURI
	if m, ok := p.probes[key]; ok {
		return m.st, m.err
	}
	st, err := ProbeGoogleRedirect(ctx, clientID, redirectURI)
	p.probes[key] = googleProbeMemo{st, err}
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
	return st, err
}

func (p *GoogleProvider) health() ProviderRead {
	switch {
	case p == nil:
		return ProviderRead{Provider: "google", Readable: false, Detail: "not initialized"}
	case p.readErr != nil:
		return ProviderRead{Provider: "google", Readable: false, Detail: p.readErr.Error()}
	default:
		return ProviderRead{Provider: "google", Readable: true, Detail: "live authorize-endpoint probe (unauthenticated, read-only)"}
	}
}

func (p *AWSProvider) health() ProviderRead {
	switch {
	case p == nil:
		return ProviderRead{Provider: "aws", Readable: false, Detail: "not initialized"}
	case p.initErr != nil:
		return ProviderRead{Provider: "aws", Readable: false, Detail: p.initErr.Error()}
	case p.readErr != nil:
		return ProviderRead{Provider: "aws", Readable: false, Detail: p.readErr.Error()}
	default:
		return ProviderRead{Provider: "aws", Readable: true, Detail: fmt.Sprintf("region %s", p.cfg.Region)}
	}
}

// --- Cloudflare ---

type CFProvider struct {
	token   string
	initErr error

	zones   map[string]cfZoneMemo
	records map[string]cfRecordMemo
	readErr error
}

type cfZoneMemo struct {
	zone string
	err  error
}
type cfRecordMemo struct {
	st  CFState
	err error
}

func newCFProvider() *CFProvider {
	p := &CFProvider{zones: map[string]cfZoneMemo{}, records: map[string]cfRecordMemo{}}
	tok := os.Getenv("CLOUDFLARE_API_TOKEN")
	if tok == "" {
		p.initErr = errors.New("CLOUDFLARE_API_TOKEN not set")
		return p
	}
	p.token = tok
	return p
}

// ResolveZone finds the zone for a record name (or honors CROSSWIRE_CF_ZONE),
// memoized.
func (p *CFProvider) ResolveZone(ctx context.Context, name string) (string, error) {
	if p.initErr != nil {
		return "", p.initErr
	}
	if z := os.Getenv("CROSSWIRE_CF_ZONE"); z != "" {
		return z, nil
	}
	if m, ok := p.zones[name]; ok {
		return m.zone, m.err
	}
	z, err := ResolveZone(ctx, p.token, name)
	p.zones[name] = cfZoneMemo{z, err}
	p.note(err)
	return z, err
}

// Record returns the CNAME state for a name in a zone, memoized.
func (p *CFProvider) Record(ctx context.Context, zone, name string) (CFState, error) {
	if p.initErr != nil {
		return CFState{}, p.initErr
	}
	key := zone + "|" + name
	if m, ok := p.records[key]; ok {
		return m.st, m.err
	}
	st, err := ReadCloudflare(ctx, p.token, zone, name)
	p.records[key] = cfRecordMemo{st, err}
	p.note(err)
	return st, err
}

func (p *CFProvider) note(err error) {
	if err != nil && p.readErr == nil {
		p.readErr = err
	}
}

func (p *CFProvider) health() ProviderRead {
	switch {
	case p == nil:
		return ProviderRead{Provider: "cloudflare", Readable: false, Detail: "not initialized"}
	case p.initErr != nil:
		return ProviderRead{Provider: "cloudflare", Readable: false, Detail: p.initErr.Error()}
	case p.readErr != nil:
		return ProviderRead{Provider: "cloudflare", Readable: false, Detail: p.readErr.Error()}
	default:
		return ProviderRead{Provider: "cloudflare", Readable: true, Detail: "token accepted"}
	}
}

// --- small provider-guarded accessors shared by contracts ---

func readCert(ctx context.Context, p *Providers, domain string) (AWSState, error) {
	if p.AWS == nil {
		return AWSState{}, errors.New("AWS provider not initialized")
	}
	return p.AWS.Cert(ctx, domain)
}

func resolveZone(ctx context.Context, p *Providers, name string) (string, error) {
	if p.CF == nil {
		return "", errors.New("Cloudflare provider not initialized")
	}
	return p.CF.ResolveZone(ctx, name)
}

func readRecord(ctx context.Context, p *Providers, zone, name string) (CFState, error) {
	if p.CF == nil {
		return CFState{}, errors.New("Cloudflare provider not initialized")
	}
	return p.CF.Record(ctx, zone, name)
}
