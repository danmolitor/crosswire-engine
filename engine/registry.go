package engine

import "context"

// Contract is one independent check. Verify runs every registered contract
// whose RequiredKeys are all present in the target, sharing memoized read-only
// provider observations across all of them.
//
// A contract declares its metadata (kind, observation method, providers,
// required/optional keys, least-privilege permissions, and out-of-scope
// boundary). Its Evaluate never returns a raw error: an unreadable provider or
// unmet precondition becomes an UNKNOWN ContractResult with a reason — never
// coerced to PASS.
type Contract interface {
	Name() string
	Meta() ContractMeta
	Providers() []string
	// RequiredKeys are the Target keys this contract needs; it applies to a
	// target only when all are present. Naming them lets the engine tell a user
	// exactly which flag is missing.
	RequiredKeys() []string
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
		tlsPresentationContract{},
		cfALBOriginContract{},
		dnsDelegationContract{},
		emailAuthDNSContract{},
		resendDNSContract{},
		stripeWebhookContract{},
		vercelDNSContract{},
		railwayDNSContract{},
		apiEndpointAlignmentContract{},
		frontendAPICORSContract{},
		stripeEnvAlignmentContract{},
		emailSenderAlignmentContract{},
		acmLiveCertMatchContract{},
		clerkEnvAlignmentContract{},
	)
}

// ContractMetas returns the metadata for every registered contract in registry
// order.
func ContractMetas() []ContractMeta {
	out := make([]ContractMeta, 0, len(registry))
	for _, c := range registry {
		out = append(out, c.Meta())
	}
	return out
}

// ContractMetaByName looks up a registered contract's metadata by name
// (case-insensitive, '-' and '_' interchangeable).
func ContractMetaByName(name string) (ContractMeta, bool) {
	want := normalizeContractName(name)
	for _, c := range registry {
		if c.Name() == want {
			return c.Meta(), true
		}
	}
	return ContractMeta{}, false
}
