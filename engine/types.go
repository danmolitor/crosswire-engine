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

// ContractACMDNSValidation is the machine-readable name of the one contract
// this MVP checks.
const ContractACMDNSValidation = "ACM_DNS_VALIDATION"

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
}

// CFState is what the Cloudflare reader observes about a single DNS record in a
// zone. It is read-only.
type CFState struct {
	Zone       string `json:"zone"`
	RecordName string `json:"record_name"`
	Found      bool   `json:"found"`
	// Proxied is true when the record is orange-clouded (Cloudflare proxies
	// it) and false when it is DNS-only (grey cloud).
	Proxied bool `json:"proxied"`
	// Content is what the record currently points to.
	Content string `json:"content"`
}

// Result is the verdict of a single contract: did the two observed states
// agree? Expected and Observed are human-readable and always populated, whether
// the contract passed or failed, so a report is honest either way.
type Result struct {
	Passed   bool   `json:"passed"`
	Expected string `json:"expected"`
	Observed string `json:"observed"`
}

// Report is the full output of Verify — everything a caller needs to render a
// PASS/FAIL, in any surface (CLI text, MCP JSON, CI annotation).
type Report struct {
	Domain    string `json:"domain"`
	Contract  string `json:"contract"`
	Passed    bool   `json:"passed"`
	Expected  string `json:"expected"`
	Observed  string `json:"observed"`
	ACMStatus string `json:"acm_status"`
	// AWS and Cloudflare carry the raw observed state, for callers (agents,
	// dashboards) that want the underlying facts rather than just the verdict.
	AWS AWSState `json:"aws"`
	CF  CFState  `json:"cloudflare"`
}
