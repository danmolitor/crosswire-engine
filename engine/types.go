// Package engine is the verification core of Crosswire.
//
// It independently reads real state from AWS and Cloudflare and checks whether
// those two vendors agree with each other. Everything else in the project — the
// CLI, the MCP tool, a future CI action, a future dashboard — is a thin shell
// over the single exported entrypoint Verify. No caller should duplicate this
// logic; they all call Verify.
//
// Nothing here writes to any provider. The AWS side needs only
// acm:DescribeCertificate and acm:ListCertificates; the Cloudflare side needs
// only zone:read and dns:read.
package engine

import "time"

// ContractACMDNSValidation is the machine-readable name of the one contract
// this MVP checks.
const ContractACMDNSValidation = "ACM_DNS_VALIDATION"

// Status is the three-valued verdict of a check. Unknown means "could not be
// determined" — a provider was unreadable, or the contract couldn't reach a
// verdict from valid data. Unknown is never silently coerced to Pass.
type Status string

const (
	StatusPass    Status = "PASS"
	StatusFail    Status = "FAIL"
	StatusUnknown Status = "UNKNOWN"
)

// FailureMode names which way a contract failed, so callers (agents,
// dashboards, CI) don't have to parse the prose in Observed. Empty unless the
// status is Fail.
type FailureMode string

const (
	FailureNone FailureMode = ""

	// ACM_DNS_VALIDATION modes.
	FailureMissing    FailureMode = "missing"     // validation record absent from DNS
	FailureProxied    FailureMode = "proxied"     // record exists but is orange-clouded
	FailureMismatch   FailureMode = "mismatch"    // record exists, unproxied, wrong value
	FailureCAABlocked FailureMode = "caa-blocked" // CAA record restricts issuance and excludes Amazon CAs

	// ACM_SNI_ATTACHMENT modes.
	FailureListenerMissing FailureMode = "listener-missing"   // ALB has no HTTPS listener
	FailureNotAttached     FailureMode = "not-attached"       // HTTPS listener has no certs
	FailureWrongCert       FailureMode = "wrong-cert-serving" // a different cert is attached instead

	// EC2_INSTANCE_PROFILE modes.
	FailureNoneAttached FailureMode = "none-attached"           // no instance profile attached
	FailureWrongProfile FailureMode = "wrong-profile-attached"  // a different profile is attached

	// ALB_ROUTES_TO_TG modes.
	FailureNoRuleMatch     FailureMode = "no-rule-match"      // no listener rule forwards anywhere
	FailureWrongTargetGrp  FailureMode = "wrong-target-group" // rules forward elsewhere

	// GITHUB_OIDC_ASSUMES_ROLE modes.
	FailureProviderNotConfigured FailureMode = "provider-not-configured"     // no GitHub OIDC trust at all
	FailureTrustMissingRepo      FailureMode = "trust-policy-missing-repo"   // OIDC present, repo not covered
	FailureWrongBranchScope      FailureMode = "wrong-branch-scope"          // repo covered, branch not
	FailureWrongSubjectScope     FailureMode = "wrong-subject-scope"         // workflow emits environment/PR sub claim not covered by trust policy
	FailureMissingIDTokenPerm    FailureMode = "missing-id-token-permission" // workflow lacks permissions.id-token: write
	FailureWorkflowRoleMismatch  FailureMode = "workflow-role-mismatch"      // workflow role-to-assume points to a different IAM role

	// DNS_CNAME modes (missing is shared with ACM_DNS_VALIDATION).
	FailureWrongTarget   FailureMode = "wrong-target"   // record points elsewhere
	FailureProxyMismatch FailureMode = "proxy-mismatch" // proxy status not as asserted

	// SECURITY_GROUP_PORTS modes.
	FailureUnexpectedPort FailureMode = "unexpected-port" // a port open that isn't intended
	FailureMissingPort    FailureMode = "missing-port"    // an intended port not open

	// SSM_PARAMETER modes.
	FailureMissingParameter FailureMode = "missing-parameter" // parameter absent
	FailureValueMismatch    FailureMode = "value-mismatch"    // parameter value differs

	// CALLBACK_REGISTERED mode (pool-domain-unreadable / no-google-idp /
	// probe-inconclusive / request-failed are UNKNOWN reasons, not FAIL modes).
	FailureNotRegistered FailureMode = "not-registered" // Google rejected the redirect_uri (redirect_uri_mismatch)

	// TLS_LIVE_PRESENTATION modes.
	FailureHandshakeFailed  FailureMode = "handshake-failed"   // TCP 443 answered, but TLS handshake failed
	FailureCertExpired      FailureMode = "cert-expired"       // certificate in chain is expired or not yet valid
	FailureCertExpiringSoon FailureMode = "cert-expiring-soon" // validated chain expires within threshold
	FailureHostnameMismatch FailureMode = "hostname-mismatch"  // presented cert does not cover host
	FailureUntrustedChain   FailureMode = "untrusted-chain"    // self-signed, untrusted root, or missing intermediate

	// CLOUDFLARE_ALB_ORIGIN modes (missing is shared with ACM_DNS_VALIDATION).
	FailureWrongOrigin  FailureMode = "wrong-origin"   // CNAME points to a different target than the ALB DNS name
	FailureALBNotActive FailureMode = "alb-not-active" // ALB provisioning state is not active

	// DNS_DELEGATION_HEALTH modes.
	FailureNSMismatch    FailureMode = "ns-mismatch"     // public DNS NS records differ from Cloudflare assigned nameservers
	FailureMissingNS     FailureMode = "missing-ns"      // public DNS returned no NS records for zone
	FailureZoneNotActive FailureMode = "zone-not-active" // Cloudflare zone status is not active

	// EMAIL_AUTH_DNS modes.
	FailureDuplicateSPF   FailureMode = "duplicate-spf"   // multiple v=spf1 TXT records (RFC 7208 PermError)
	FailureDuplicateDMARC FailureMode = "duplicate-dmarc" // multiple v=DMARC1 TXT records (RFC 7489 discard)
	FailurePermissiveSPF  FailureMode = "permissive-spf"  // SPF uses +all (allows any sender)
	FailureMissingSPF     FailureMode = "missing-spf"     // domain lacks a v=spf1 record
	FailureMissingDMARC   FailureMode = "missing-dmarc"   // domain lacks a _dmarc v=DMARC1 record
	FailureInvalidDMARC   FailureMode = "invalid-dmarc"   // DMARC record lacks a valid p= policy

	// RESEND_DNS_VERIFICATION / VERCEL_CLOUDFLARE_DNS / RAILWAY_CLOUDFLARE_DNS shared modes
	// (missing, proxied, mismatch, wrong-target are shared with existing modes above).
	FailureNotVerified FailureMode = "not-verified" // DNS matches, yet provider still reports unverified/misconfigured

	// STRIPE_WEBHOOK_REACHABILITY modes (TLS failure modes shared with TLS_LIVE_PRESENTATION).
	FailureWebhookDisabled      FailureMode = "webhook-disabled"        // Stripe endpoint status is disabled
	FailureInsecureURL          FailureMode = "insecure-url"            // webhook URL does not use https://
	FailureEndpoint5xx          FailureMode = "endpoint-5xx"            // live HTTP probe returned HTTP 5xx (origin/gateway down)
	FailureWebhookRouteNotFound FailureMode = "webhook-route-not-found" // both HEAD and OPTIONS returned 404 (no handler at path)
	FailureWebhookRedirect      FailureMode = "webhook-redirect"        // cross-host/permanent 301/308 redirect (Stripe does not follow redirects)

	// API_ENDPOINT_ALIGNMENT modes (TLS failure modes shared with TLS_LIVE_PRESENTATION).
	FailureLocalTargetInProd FailureMode = "local-target-in-prod" // production deployment points API URL at localhost/loopback/.local
	FailureInsecureAPIURL    FailureMode = "insecure-api-url"     // production deployment uses http:// API URL
	FailureCrossEnvTarget    FailureMode = "cross-env-target"     // deployment points at a backend in a different authoritative environment class

	// FRONTEND_API_CORS modes (endpoint-5xx shared with STRIPE_WEBHOOK_REACHABILITY).
	FailureCORSOriginRejected       FailureMode = "cors-origin-rejected"         // preflight omitted Access-Control-Allow-Origin
	FailureCORSOriginMismatch       FailureMode = "cors-origin-mismatch"         // Access-Control-Allow-Origin authorizes a different origin
	FailureCORSWildcardWithCreds    FailureMode = "cors-wildcard-with-creds"     // ACAO: * combined with ACAC: true (rejected by browsers)
	FailureCORSCredentialsDenied    FailureMode = "cors-credentials-not-allowed" // credentials required but ACAC != true
	FailureCORSMethodNotAllowed     FailureMode = "cors-method-not-allowed"      // requested method absent from Access-Control-Allow-Methods
	FailureCORSHeadersNotAllowed    FailureMode = "cors-headers-not-allowed"     // requested headers absent from Access-Control-Allow-Headers

	// STRIPE_ENVIRONMENT_ALIGNMENT modes.
	FailureTestKeyInProd     FailureMode = "test-key-in-production" // production deployment configured with Stripe test key (pk_test_/sk_test_/rk_test_)
	FailureLiveKeyInNonProd  FailureMode = "live-key-in-nonprod"    // staging/dev deployment configured with Stripe live key (pk_live_/sk_live_/rk_live_)
	FailureStripeModeMismatch FailureMode = "stripe-mode-mismatch"  // mixed live/test Stripe keys within a deployment or across linked frontend/backend

	// EMAIL_SENDER_ALIGNMENT modes.
	FailureSenderDomainNotInResend FailureMode = "sender-domain-not-in-resend" // configured sender domain is not registered in Resend
	FailureSenderDomainUnverified  FailureMode = "sender-domain-unverified"    // configured sender domain exists in Resend but status != verified

	// ACM_LIVE_CERT_MATCH modes (GoCardless renewed-but-not-reloaded check; TLS failure modes shared).
	FailureStaleCertServing FailureMode = "stale-cert-serving" // ACM holds a newer certificate than the one presented on TLS:443
	FailureLiveCertMismatch FailureMode = "live-cert-mismatch" // TLS:443 presents a different certificate serial than the ACM-managed certificate

	// CLERK_ENVIRONMENT_ALIGNMENT modes (TLS failure modes shared for Frontend API host).
	FailureClerkTestKeyInProd    FailureMode = "clerk-test-key-in-production" // production deployment configured with Clerk test/dev key (pk_test_/sk_test_)
	FailureClerkLiveKeyInNonProd FailureMode = "clerk-live-key-in-nonprod"    // staging/dev deployment configured with Clerk live key (pk_live_/sk_live_)
	FailureClerkModeMismatch     FailureMode = "clerk-mode-mismatch"          // mixed live/test Clerk keys within a deployment or across linked frontend/backend
	FailureClerkInstanceMismatch FailureMode = "clerk-instance-mismatch"      // linked deployments decode to different Clerk Frontend API tenants
	FailureClerkJWKSUnavailable  FailureMode = "clerk-jwks-unavailable"       // Clerk Frontend API /.well-known/jwks.json did not return valid JWKS
)

// AWSState is what the AWS reader observes about an ACM certificate for a
// domain. It is read-only: a snapshot of what ACM currently reports.
type AWSState struct {
	Domain         string `json:"domain"`
	Found          bool   `json:"found"`
	CertificateARN string `json:"certificate_arn"`
	// Status is the ACM certificate status, e.g. "PENDING_VALIDATION" or
	// "ISSUED".
	Status string `json:"status"`
	// ValidationName / ValidationValue are the exact CNAME record ACM expects
	// to exist in DNS for the domain's validation to succeed. Empty if ACM
	// published no DNS validation record (e.g. an email-validated cert).
	ValidationName  string `json:"validation_name"`
	ValidationValue string `json:"validation_value"`
	// Managed certificate identity fields returned by acm:DescribeCertificate
	// (used by ACM_LIVE_CERT_MATCH to compare managed vs. live presented certs).
	Serial   string    `json:"serial,omitempty"`
	Issuer   string    `json:"issuer,omitempty"`
	NotAfter time.Time `json:"not_after,omitempty"`
}

// CAARecord is one parsed DNS CAA record (RFC 8659).
type CAARecord struct {
	Tag   string `json:"tag"`   // "issue", "issuewild", "iodef"
	Value string `json:"value"` // e.g. "amazon.com", "letsencrypt.org", ";"
}

// CFState is what the Cloudflare reader observes about a single DNS record in a
// zone (and optionally the effective CAA policy governing the domain). Read-only.
type CFState struct {
	Zone       string `json:"zone"`
	RecordName string `json:"record_name"`
	Found      bool   `json:"found"`
	// Proxied is true when the record is orange-clouded (Cloudflare proxies
	// it) and false when it is DNS-only (grey cloud).
	Proxied bool `json:"proxied"`
	// Content is what the record currently points to.
	Content string `json:"content"`
	// CAAChecked is true when CAA records were queried for the domain.
	CAAChecked bool `json:"caa_checked,omitempty"`
	// CAALabel is the closest ancestor label where CAA records were found.
	CAALabel string `json:"caa_label,omitempty"`
	// CAARecords holds the CAA records at CAALabel (empty if none exist up to zone apex).
	CAARecords []CAARecord `json:"caa_records,omitempty"`
}

// Result is one contract's verdict over already-read, valid provider state.
// The orchestrator (Verify) is responsible for provider readability; a contract
// only ever sees data it can trust. Status is normally Pass or Fail, but a
// contract may return Unknown if it genuinely can't decide — never Pass by
// default. Expected and Observed are always populated so a report is honest
// either way; FailureMode is set only on Fail.
type Result struct {
	Status      Status      `json:"status"`
	FailureMode FailureMode `json:"failure_mode,omitempty"`
	Expected    string      `json:"expected"`
	Observed    string      `json:"observed"`
}

// ContractKind classifies a contract per CHARTER.md.
type ContractKind string

const (
	KindRelational ContractKind = "relational"
	KindBehavioral ContractKind = "behavioral"
	KindAssertion  ContractKind = "assertion"
)

// ObservationMethod records how a contract gathers its evidence.
type ObservationMethod string

const (
	ObservationAPI   ObservationMethod = "api"
	ObservationProbe ObservationMethod = "probe"
)

// ContractMeta describes a registered contract's obligation, inputs,
// least-privilege permissions, and explicit coverage boundary.
type ContractMeta struct {
	Name              string            `json:"name"`
	Kind              ContractKind      `json:"kind"`
	ObservationMethod ObservationMethod `json:"observation_method"`
	Providers         []string          `json:"providers"`
	RequiredKeys      []string          `json:"required_keys"`
	OptionalKeys      []string          `json:"optional_keys,omitempty"`
	Summary           string            `json:"summary"`
	Permissions       []string          `json:"permissions"`
	OutOfScope        string            `json:"out_of_scope"`
}

// TargetRun binds one Target (addressing keys) to an optional environment label,
// optional per-run contract restriction, and per-run scope overrides (region,
// profile, Cloudflare zone).
type TargetRun struct {
	Env       string
	Target    Target
	Contracts []string  // optional per-run contract filter; empty runs all applicable
	Config    RunConfig
}

// ContractResult is one contract's entry in a Report.
type ContractResult struct {
	Env               string            `json:"env,omitempty"`
	Contract          string            `json:"contract"`
	Kind              ContractKind      `json:"kind,omitempty"`
	ObservationMethod ObservationMethod `json:"observation_method,omitempty"`
	Status            Status            `json:"status"`
	FailureMode       FailureMode       `json:"failure_mode,omitempty"`
	Expected          string            `json:"expected,omitempty"`
	Observed          string            `json:"observed,omitempty"`
	Reason            string            `json:"reason,omitempty"`  // why Unknown, when it is
	Context           map[string]string `json:"context,omitempty"` // small contract-specific facts (e.g. acm_status)
}

// ProviderRead records whether a provider's current state could be read at all.
// An unreadable provider is recorded here, never skipped silently — its truth
// is simply currently unknown.
type ProviderRead struct {
	Provider string `json:"provider"`
	Readable bool   `json:"readable"`
	Detail   string `json:"detail,omitempty"`
}

// Report is the full output of Verify: an overall status plus every contract's
// individual outcome (not just the worst one) and the read-state of every
// provider consulted.
type Report struct {
	Domain        string           `json:"domain,omitempty"`
	Environments  []string         `json:"environments,omitempty"`
	OverallStatus Status           `json:"overall_status"`
	Results       []ContractResult `json:"results"`
	Providers     []ProviderRead   `json:"providers"`
	CheckedAt     time.Time        `json:"checked_at"`
}

// First returns the primary contract result. With a single contract today this
// is Results[0]; ok is false only if no contract ran.
func (r Report) First() (ContractResult, bool) {
	if len(r.Results) == 0 {
		return ContractResult{}, false
	}
	return r.Results[0], true
}

// overall folds per-contract results into a single status: Fail if any failed,
// else Unknown if any is unknown (or none ran), else Pass.
func overall(results []ContractResult) Status {
	if len(results) == 0 {
		return StatusUnknown
	}
	hasUnknown := false
	for _, r := range results {
		switch r.Status {
		case StatusFail:
			return StatusFail
		case StatusUnknown:
			hasUnknown = true
		}
	}
	if hasUnknown {
		return StatusUnknown
	}
	return StatusPass
}
