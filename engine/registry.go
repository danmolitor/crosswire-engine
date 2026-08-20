package engine

import "context"

// Contract is one independent check. Verify runs every registered contract that
// AppliesTo the target, sharing one read per provider across all of them.
//
// A contract declares which providers it reads (so the engine builds only those
// and reports their health) and whether the target carries what it needs. Its
// Evaluate never returns a raw error: an unreadable provider or unmet
// precondition becomes an UNKNOWN ContractResult with a reason — never coerced
// to PASS.
type Contract interface {
	Name() string
	Providers() []string
	AppliesTo(t Target) bool
	Evaluate(ctx context.Context, t Target, p *Providers) ContractResult
}

// registry is the set of known contracts. New contracts add themselves here.
var registry []Contract

func init() {
	registry = append(registry,
		dnsValidationContract{},
		sniAttachmentContract{},
		hasInstanceProfileContract{},
		routesToContract{},
		assumesRoleContract{},
		dnsCnameContract{},
		securityGroupContract{},
		ssmEnvContract{},
		callbackRegisteredContract{},
	)
}
