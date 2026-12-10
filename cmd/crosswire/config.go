package main

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"

	"crosswire/engine"
)

const defaultConfigPath = "crosswire.yaml"

// fileConfig is the targets file: addressing only — "what exists and where."
// It deliberately has NO fields for asserted/expected values (port lists,
// parameter values, expected CNAME targets/proxy). Those are supplied as flags
// at call time by design; there is intentionally nowhere to put them here, so
// this file can never drift into a declared-desired-state / config-management
// surface.
type fileConfig struct {
	AWS struct {
		Profile string `yaml:"profile,omitempty"`
		Region  string `yaml:"region,omitempty"`
	} `yaml:"aws,omitempty"`
	Domain     string `yaml:"domain,omitempty"`
	Cloudflare struct {
		Zone string `yaml:"zone,omitempty"`
	} `yaml:"cloudflare,omitempty"`
	Cognito struct {
		PoolID       string `yaml:"pool_id,omitempty"`
		DomainPrefix string `yaml:"domain_prefix,omitempty"` // informational; the contract discovers the live domain
		CustomDomain string `yaml:"custom_domain,omitempty"` // informational; set instead of domain_prefix when the pool uses one
	} `yaml:"cognito,omitempty"`
	GitHub struct {
		Repo   string `yaml:"repo,omitempty"`
		Branch string `yaml:"branch,omitempty"`
	} `yaml:"github,omitempty"`

	// Resource identifiers for the remaining contracts (names/IDs of things
	// that exist — not asserted values).
	//
	// NOTE: the "expected counterpart" of a pair contract — the intended
	// target group (ALB_ROUTES_TO_TG) and the intended instance profile
	// (EC2_INSTANCE_PROFILE) — is deliberately NOT here. Those assert what
	// "correct" looks like, so they're supplied as call-time flags
	// (--target-group, --instance-profile), same as --expect-ports /
	// --expect-value / --cf-expect-*.
	ALB           string `yaml:"alb,omitempty"`
	EC2           string `yaml:"ec2,omitempty"`
	IAMRole       string `yaml:"iam_role,omitempty"`
	SecurityGroup string `yaml:"security_group,omitempty"`
	SSMParam      string `yaml:"ssm_param,omitempty"`
	CFRecord      string `yaml:"cf_record,omitempty"`
}

// loadConfig reads a targets file. If required is false and the file is absent,
// it returns (nil, nil) — running purely from flags is fine.
func loadConfig(path string, required bool) (*fileConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) && !required {
			return nil, nil
		}
		return nil, err
	}
	var c fileConfig
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &c, nil
}

// applyEnv applies the ambient settings the engine reads from the environment
// (AWS profile/region, Cloudflare zone) from the config when not already set
// in the environment, preserving standard precedence (flags > env > config).
func (c *fileConfig) applyEnv() {
	setIfUnset := func(env, val string) {
		if val != "" && os.Getenv(env) == "" {
			os.Setenv(env, val)
		}
	}
	setIfUnset("AWS_PROFILE", c.AWS.Profile)
	setIfUnset("AWS_REGION", c.AWS.Region)
	setIfUnset("CROSSWIRE_CF_ZONE", c.Cloudflare.Zone)
}

// target returns the addressing Target keys this config provides.
func (c *fileConfig) target() engine.Target {
	t := engine.Target{}
	put := func(k, v string) {
		if v != "" {
			t[k] = v
		}
	}
	put("domain", c.Domain)
	put("cognito-pool", c.Cognito.PoolID)
	put("github-repo", c.GitHub.Repo)
	put("github-branch", c.GitHub.Branch)
	put("alb", c.ALB)
	put("ec2", c.EC2)
	put("iam-role", c.IAMRole)
	put("security-group", c.SecurityGroup)
	put("ssm-param", c.SSMParam)
	put("cf-record", c.CFRecord)
	// target-group and instance-profile are intentionally NOT sourced from the
	// config — they are call-time flags.
	return t
}
