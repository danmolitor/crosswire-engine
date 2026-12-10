package engine

import "time"

// DefaultTimeout is the per-run verification timeout when RunConfig.Timeout is zero.
const DefaultTimeout = 30 * time.Second

// DefaultMaxConcurrency bounds concurrent contract evaluations in a single run.
const DefaultMaxConcurrency = 4

// RunConfig carries explicit per-run provider settings and execution options.
// Zero-valued fields fall back to the ambient environment (~/.aws, env vars).
// Nothing in the engine mutates process environment variables.
type RunConfig struct {
	AWSProfile      string
	AWSRegion       string
	CloudflareToken string
	CloudflareZone  string
	ResendAPIKey    string
	StripeAPIKey    string
	VercelToken     string
	VercelTeamID    string
	RailwayToken    string
	Timeout         time.Duration
	MaxConcurrency  int
}

// MergeOver returns a RunConfig where non-zero fields of c override base.
func (c RunConfig) MergeOver(base RunConfig) RunConfig {
	out := base
	if c.AWSProfile != "" {
		out.AWSProfile = c.AWSProfile
	}
	if c.AWSRegion != "" {
		out.AWSRegion = c.AWSRegion
	}
	if c.CloudflareToken != "" {
		out.CloudflareToken = c.CloudflareToken
	}
	if c.CloudflareZone != "" {
		out.CloudflareZone = c.CloudflareZone
	}
	if c.ResendAPIKey != "" {
		out.ResendAPIKey = c.ResendAPIKey
	}
	if c.StripeAPIKey != "" {
		out.StripeAPIKey = c.StripeAPIKey
	}
	if c.VercelToken != "" {
		out.VercelToken = c.VercelToken
	}
	if c.VercelTeamID != "" {
		out.VercelTeamID = c.VercelTeamID
	}
	if c.RailwayToken != "" {
		out.RailwayToken = c.RailwayToken
	}
	if c.Timeout > 0 {
		out.Timeout = c.Timeout
	}
	if c.MaxConcurrency > 0 {
		out.MaxConcurrency = c.MaxConcurrency
	}
	return out
}
