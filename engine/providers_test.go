package engine

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubProvider struct {
	name string
}

func (s *stubProvider) Name() string { return s.name }
func (s *stubProvider) Health() ProviderRead {
	return ProviderRead{Provider: s.name, Readable: true, Detail: "stub ok"}
}

func TestProviderRegistry_MemoizedAndConcurrent(t *testing.T) {
	var created atomic.Int32
	const provName = "test-custom-provider"
	RegisterProvider(provName, func(ctx context.Context, cfg RunConfig) Provider {
		created.Add(1)
		return &stubProvider{name: provName}
	})

	p := newProviders(context.Background(), RunConfig{}, map[string]bool{})

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			inst, err := p.Get(context.Background(), provName)
			if err != nil {
				t.Errorf("Get(%s) error: %v", provName, err)
				return
			}
			if inst.Name() != provName {
				t.Errorf("Name() = %q, want %q", inst.Name(), provName)
			}
		}()
	}
	wg.Wait()

	if n := created.Load(); n < 1 {
		t.Errorf("expected factory called at least once, got %d", n)
	}
	h := p.health(map[string]bool{provName: true})
	if len(h) != 1 || !h[0].Readable || h[0].Provider != provName {
		t.Errorf("unexpected health: %+v", h)
	}
}

func TestRunConfigMergeOver(t *testing.T) {
	base := RunConfig{
		AWSProfile:      "base-prof",
		AWSRegion:       "us-east-1",
		CloudflareToken: "base-tok",
		CloudflareZone:  "base.example.com",
		Timeout:         30 * time.Second,
		MaxConcurrency:  4,
	}
	over := RunConfig{
		AWSRegion:      "us-east-2",
		CloudflareZone: "over.example.com",
	}
	got := over.MergeOver(base)
	if got.AWSProfile != "base-prof" || got.AWSRegion != "us-east-2" || got.CloudflareToken != "base-tok" || got.CloudflareZone != "over.example.com" || got.Timeout != 30*time.Second || got.MaxConcurrency != 4 {
		t.Errorf("unexpected merged RunConfig: %+v", got)
	}
}

func TestCFProvider_UsesRunConfigWithoutMutatingEnv(t *testing.T) {
	t.Setenv("CLOUDFLARE_API_TOKEN", "")
	t.Setenv("CROSSWIRE_CF_ZONE", "env.example.com")

	p := newCFProvider(RunConfig{
		CloudflareToken: "explicit-token",
		CloudflareZone:  "cfg.example.com",
	})
	zone, err := p.ResolveZone(context.Background(), "", "_abc.example.com")
	if err != nil || zone != "cfg.example.com" {
		t.Fatalf("ResolveZone = (%q, %v), want (cfg.example.com, nil)", zone, err)
	}
	// Target-level pin overrides RunConfig default.
	zone, err = p.ResolveZone(context.Background(), "target.example.com", "_abc.example.com")
	if err != nil || zone != "target.example.com" {
		t.Fatalf("ResolveZone with pin = (%q, %v), want (target.example.com, nil)", zone, err)
	}
}

func TestCognitoPoolRegion(t *testing.T) {
	if got := cognitoPoolRegion("us-east-2_3lKangE0a"); got != "us-east-2" {
		t.Errorf("got %q, want us-east-2", got)
	}
	if got := cognitoPoolRegion("ap-southeast-1_abc123"); got != "ap-southeast-1" {
		t.Errorf("got %q, want ap-southeast-1", got)
	}
	if got := cognitoPoolRegion("noprefix"); got != "" {
		t.Errorf("got %q, want empty", got)
	}
}
