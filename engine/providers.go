package engine

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
)

// Providers holds the read-only provider handles for one Verify run. Each
// per-resource read is memoized, so a resource (e.g. the ACM cert for a domain)
// is fetched at most once even when several contracts need it. All reads are
// read-only.
type Providers struct {
	AWS *AWSProvider
	CF  *CFProvider
}

func newProviders(ctx context.Context, needed map[string]bool) *Providers {
	p := &Providers{}
	if needed["aws"] {
		p.AWS = newAWSProvider(ctx)
	}
	if needed["cloudflare"] {
		p.CF = newCFProvider()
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
	return out
}

// --- AWS ---

type AWSProvider struct {
	cfg     aws.Config
	elb     *elasticloadbalancingv2.Client
	initErr error

	certs   map[string]awsCertMemo
	albs    map[string]awsALBMemo
	readErr error // first hard read error (auth/API), for health
}

type awsCertMemo struct {
	st  AWSState
	err error
}
type awsALBMemo struct {
	st  ALBState
	err error
}

func newAWSProvider(ctx context.Context) *AWSProvider {
	p := &AWSProvider{certs: map[string]awsCertMemo{}, albs: map[string]awsALBMemo{}}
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

func (p *AWSProvider) note(err error) {
	if err != nil && p.readErr == nil {
		p.readErr = err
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
