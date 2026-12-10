package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestApplyEnv_EnvOverridesConfig(t *testing.T) {
	t.Setenv("AWS_PROFILE", "shell-profile")
	t.Setenv("AWS_REGION", "")
	t.Setenv("CROSSWIRE_CF_ZONE", "shell.example.com")

	cfg := &fileConfig{}
	cfg.AWS.Profile = "config-profile"
	cfg.AWS.Region = "us-east-2"
	cfg.Cloudflare.Zone = "config.example.com"

	cfg.applyEnv()

	if got := os.Getenv("AWS_PROFILE"); got != "shell-profile" {
		t.Errorf("AWS_PROFILE = %q, want shell-profile (env must override config)", got)
	}
	if got := os.Getenv("AWS_REGION"); got != "us-east-2" {
		t.Errorf("AWS_REGION = %q, want us-east-2 (config should fill unset env)", got)
	}
	if got := os.Getenv("CROSSWIRE_CF_ZONE"); got != "shell.example.com" {
		t.Errorf("CROSSWIRE_CF_ZONE = %q, want shell.example.com (env must override config)", got)
	}
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "nope.yaml")

	if cfg, err := loadConfig(missing, false); err != nil || cfg != nil {
		t.Fatalf("optional missing config: got (%v, %v), want (nil, nil)", cfg, err)
	}
	if _, err := loadConfig(missing, true); err == nil {
		t.Fatal("required missing config must error")
	}

	path := filepath.Join(dir, "crosswire.yaml")
	content := `
aws:
  profile: dev
  region: us-west-2
domain: app.example.com
alb: web-alb
cloudflare:
  zone: example.com
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path, true)
	if err != nil {
		t.Fatalf("loadConfig error: %v", err)
	}
	if cfg.AWS.Profile != "dev" || cfg.AWS.Region != "us-west-2" || cfg.Cloudflare.Zone != "example.com" {
		t.Errorf("unexpected parsed config: %+v", cfg)
	}
	target := cfg.target()
	if target["domain"] != "app.example.com" || target["alb"] != "web-alb" {
		t.Errorf("unexpected target map: %v", target)
	}
}
