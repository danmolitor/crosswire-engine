package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadSaveRoundTripAndVersionGuard(t *testing.T) {
	dir := t.TempDir()

	// Optional missing file returns (nil, nil).
	if f, err := Load(filepath.Join(dir, "missing.yaml"), false); err != nil || f != nil {
		t.Fatalf("missing optional config: got (%v, %v)", f, err)
	}
	if _, err := Load(filepath.Join(dir, "missing.yaml"), true); err == nil {
		t.Fatal("missing required config must error")
	}

	// Legacy v1 file rejected cleanly with migration hint.
	v1Path := filepath.Join(dir, "v1.yaml")
	if err := os.WriteFile(v1Path, []byte("domain: example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(v1Path, true); err == nil {
		t.Fatal("v1 config without version: 2 must be rejected")
	}

	// Save + Load v2 round trip.
	v2Path := filepath.Join(dir, "crosswire.yaml")
	orig := &File{
		Version: SchemaVersion,
		Defaults: ScopeDefaults{
			AWS:        AWSScope{Profile: "personal", Region: "us-east-1"},
			Cloudflare: CloudflareScope{Zone: "anomica.ai"},
			GitHub:     GitHubScope{Repo: "anomica/crosswire"},
		},
		Environments: map[string]Environment{
			"prod": {
				AWS:     AWSScope{Region: "us-east-1"},
				Domains: []DomainTarget{{Name: "anomica.ai"}},
				ALBs:    []ALBTarget{{Name: "crosswire-alb", Region: "us-east-2"}},
			},
			"staging": {
				AWS:     AWSScope{Region: "us-east-2"},
				Domains: []DomainTarget{{Name: "staging.anomica.ai", ALB: "crosswire-alb"}},
				ALBs:    []ALBTarget{{Name: "crosswire-alb"}},
			},
		},
	}
	if err := Save(v2Path, orig); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := Load(v2Path, true)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Version != 2 || len(got.Environments) != 2 {
		t.Fatalf("unexpected loaded config: %+v", got)
	}
}

func TestPrecedence_FlagsOverEnvOverConfig(t *testing.T) {
	t.Setenv("AWS_PROFILE", "env-prof")
	t.Setenv("AWS_REGION", "eu-west-1")
	t.Setenv("CROSSWIRE_CF_ZONE", "env.example.com")

	f := &File{
		Version: SchemaVersion,
		Defaults: ScopeDefaults{
			AWS:        AWSScope{Profile: "def-prof", Region: "us-east-1"},
			Cloudflare: CloudflareScope{Zone: "def.example.com"},
		},
		Environments: map[string]Environment{
			"prod": {
				AWS: AWSScope{Profile: "prod-prof", Region: "us-east-2"},
				Domains: []DomainTarget{
					{Name: "a.example.com"},
					{Name: "b.example.com", Region: "ap-south-1"}, // explicit resource region
				},
			},
		},
	}

	// Without CLI flags: env vars win over defaults/env-block, while explicit
	// per-resource region pins that resource.
	base := f.BaseRunConfig(Overrides{})
	if base.AWSProfile != "env-prof" || base.AWSRegion != "eu-west-1" || base.CloudflareZone != "env.example.com" {
		t.Errorf("BaseRunConfig without flags = %+v", base)
	}
	runs, err := f.BuildRuns(nil, Overrides{}, false)
	if err != nil || len(runs) != 2 {
		t.Fatalf("BuildRuns = (%v, %v)", runs, err)
	}
	if runs[0].Config.AWSRegion != "eu-west-1" {
		t.Errorf("unpinned domain region = %q, want eu-west-1 (from env)", runs[0].Config.AWSRegion)
	}
	if runs[1].Config.AWSRegion != "ap-south-1" {
		t.Errorf("explicitly pinned domain region = %q, want ap-south-1", runs[1].Config.AWSRegion)
	}

	// With CLI flags: flags win over everything including per-resource pins.
	flagOv := Overrides{AWSProfile: "flag-prof", AWSRegion: "us-west-2", CloudflareZone: "flag.example.com"}
	runs, err = f.BuildRuns(nil, flagOv, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range runs {
		if r.Config.AWSProfile != "flag-prof" || r.Config.AWSRegion != "us-west-2" || r.Config.CloudflareZone != "flag.example.com" {
			t.Errorf("CLI flags must override all scopes, got %+v", r.Config)
		}
	}
}

func TestBuildRuns_DomainALBPairingNoCartesianProduct(t *testing.T) {
	f := &File{
		Version: SchemaVersion,
		Environments: map[string]Environment{
			"single": {
				AWS:     AWSScope{Region: "us-east-2"},
				Domains: []DomainTarget{{Name: "staging.example.com"}},
				ALBs:    []ALBTarget{{Name: "staging-alb"}},
			},
			"multi": {
				AWS: AWSScope{Region: "us-east-2"},
				Domains: []DomainTarget{
					{Name: "web.example.com", ALB: "web-alb"},
					{Name: "apex.example.com"}, // intentionally unbound
				},
				ALBs: []ALBTarget{
					{Name: "web-alb"},
					{Name: "api-alb"},
				},
			},
		},
	}

	// Single env: 1 domain + 1 ALB auto-pairs.
	sRuns, err := f.BuildRuns([]string{"single"}, Overrides{}, false)
	if err != nil || len(sRuns) != 1 {
		t.Fatalf("single runs = (%v, %v)", sRuns, err)
	}
	if sRuns[0].Target["alb"] != "staging-alb" {
		t.Errorf("1-to-1 env should auto-pair ALB, got %v", sRuns[0].Target)
	}

	// Multi env: explicit pairing preserved, unbound domain does NOT pair arbitrarily.
	mRuns, err := f.BuildRuns([]string{"multi"}, Overrides{}, false)
	if err != nil || len(mRuns) != 2 {
		t.Fatalf("multi runs = (%v, %v)", mRuns, err)
	}
	if mRuns[0].Target["alb"] != "web-alb" {
		t.Errorf("explicit pair missing: %v", mRuns[0].Target)
	}
	if mRuns[1].Target.Has("alb") {
		t.Errorf("unbound domain in multi-ALB env must not Cartesian-pair, got %v", mRuns[1].Target)
	}

	// Unknown env errors cleanly.
	if _, err := f.BuildRuns([]string{"nonexistent"}, Overrides{}, false); err == nil {
		t.Fatal("unknown environment must error")
	}
}

func TestDetectGit(t *testing.T) {
	// URL parser unit cases.
	cases := map[string]string{
		"git@github.com:anomica/crosswire.git":       "anomica/crosswire",
		"ssh://git@github.com/anomica/crosswire.git": "anomica/crosswire",
		"https://github.com/anomica/crosswire.git":   "anomica/crosswire",
		"https://github.com/anomica/crosswire":       "anomica/crosswire",
		"https://gitlab.com/anomica/crosswire.git":   "",
	}
	for in, want := range cases {
		if got := parseGitHubRemoteURL(in); got != want {
			t.Errorf("parseGitHubRemoteURL(%q) = %q, want %q", in, got, want)
		}
	}

	// Simulated repo directory.
	dir := t.TempDir()
	gitDir := filepath.Join(dir, ".git")
	if err := os.Mkdir(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644)
	_ = os.WriteFile(filepath.Join(gitDir, "config"), []byte("[remote \"origin\"]\n\turl = git@github.com:anomica/crosswire.git\n"), 0o644)

	sub := filepath.Join(dir, "nested", "pkg")
	_ = os.MkdirAll(sub, 0o755)
	info := DetectGit(sub)
	if info.Repo != "anomica/crosswire" || info.Branch != "main" {
		t.Errorf("DetectGit = %+v, want anomica/crosswire + main", info)
	}
}
