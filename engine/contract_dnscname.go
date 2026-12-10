package engine

import (
	"context"
	"fmt"
)

// ContractDNSCname is the machine-readable name of the general Cloudflare CNAME
// contract.
const ContractDNSCname = "DNS_CNAME"

// dnsCnameContract is the general-purpose version of the DNS logic
// dns-validation special-cases: a CNAME exists, points to the intended target,
// and (optionally) has the intended proxy status. Cloudflare-only. The intended
// state is asserted inline (cf-expect-target, cf-expect-proxied) — an assertion
// a CLI/CI run makes, not a maintained desired-state file.
type dnsCnameContract struct{}

func (dnsCnameContract) Name() string        { return ContractDNSCname }
func (dnsCnameContract) Providers() []string { return []string{"cloudflare"} }
func (dnsCnameContract) RequiredKeys() []string { return []string{"cf-record", "cf-expect-target"} }
func (dnsCnameContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractDNSCname,
		Kind:              KindAssertion,
		ObservationMethod: ObservationAPI,
		Providers:         []string{"cloudflare"},
		RequiredKeys:      []string{"cf-record", "cf-expect-target"},
		OptionalKeys:      []string{"cf-expect-proxied", "cf-zone"},
		Summary:           "Cloudflare CNAME exists, points to the asserted target, and matches optional proxy status",
		Permissions:       []string{"cloudflare:zone:read", "cloudflare:dns:read"},
		OutOfScope:        "Asserts caller-supplied target/proxy expectations; does not verify the upstream target resource itself.",
	}
}

func (dnsCnameContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	name := t.Get("cf-record")
	wantTarget := t.Get("cf-expect-target")

	var wantProxied *bool
	if t.Has("cf-expect-proxied") {
		b := t.Get("cf-expect-proxied") == "true"
		wantProxied = &b
	}

	cf, cfErr := CFState{}, error(nil)
	if zone, zErr := resolveZone(ctx, p, t, name); zErr != nil {
		cfErr = zErr
	} else {
		cf, cfErr = readRecord(ctx, p, zone, name)
	}
	return judgeDNSCname(name, wantTarget, wantProxied, cf, cfErr)
}

func judgeDNSCname(name, wantTarget string, wantProxied *bool, cf CFState, cfErr error) ContractResult {
	cr := ContractResult{Contract: ContractDNSCname}
	if cfErr != nil {
		cr.Status = StatusUnknown
		cr.Reason = "could not read Cloudflare: " + cfErr.Error()
		return cr
	}
	res := DNSCnameContract(cf, wantTarget, wantProxied)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	return cr
}

// DNSCnameContract is the pure comparison of a CNAME against an inline
// assertion.
//
// Failure modes: missing (no record) · wrong-target (points elsewhere) ·
// proxy-mismatch (proxy status not as asserted).
func DNSCnameContract(cf CFState, wantTarget string, wantProxied *bool) Result {
	expected := fmt.Sprintf("%s → %s", cf.RecordName, wantTarget)
	if wantProxied != nil {
		expected += fmt.Sprintf(" (proxied=%v)", *wantProxied)
	}

	if !cf.Found {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureMissing,
			Expected:    expected,
			Observed:    fmt.Sprintf("no CNAME record %s found in zone %s", cf.RecordName, orDash(cf.Zone)),
		}
	}
	if cf.Content != wantTarget {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureWrongTarget,
			Expected:    expected,
			Observed:    fmt.Sprintf("%s → %s", cf.RecordName, orDash(cf.Content)),
		}
	}
	if wantProxied != nil && cf.Proxied != *wantProxied {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureProxyMismatch,
			Expected:    expected,
			Observed:    fmt.Sprintf("%s → %s but proxied=%v", cf.RecordName, cf.Content, cf.Proxied),
		}
	}
	return Result{
		Status:   StatusPass,
		Expected: expected,
		Observed: fmt.Sprintf("%s → %s (proxied=%v)", cf.RecordName, cf.Content, cf.Proxied),
	}
}
