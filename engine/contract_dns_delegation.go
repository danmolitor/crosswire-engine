package engine

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// ContractDNSDelegation is the machine-readable name of the Cloudflare zone ↔
// public DNS nameserver delegation contract.
const ContractDNSDelegation = "DNS_DELEGATION_HEALTH"

// dnsDelegationContract verifies that public DNS NS delegation agrees with
// Cloudflare's authoritative assigned nameservers and that the zone is active.
type dnsDelegationContract struct{}

func (dnsDelegationContract) Name() string          { return ContractDNSDelegation }
func (dnsDelegationContract) Providers() []string   { return []string{"cloudflare", "dns"} }
func (dnsDelegationContract) RequiredKeys() []string { return []string{"dns-zone"} }
func (dnsDelegationContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractDNSDelegation,
		Kind:              KindRelational,
		ObservationMethod: ObservationAPI,
		Providers:         []string{"cloudflare", "dns"},
		RequiredKeys:      []string{"dns-zone"},
		OptionalKeys:      []string{"cf-zone"},
		Summary:           "Public DNS NS delegation matches Cloudflare's assigned nameservers and the zone is active",
		Permissions:       []string{"cloudflare:zone:read", "dns:lookup:NS (unauthenticated, read-only)"},
		OutOfScope:        "Checks recursive public NS visibility against Cloudflare's assigned nameservers; does not query registrar WHOIS/RDAP lock state or validate DNSSEC DS records.",
	}
}

func (dnsDelegationContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	zone := t.Get("dns-zone")
	cfZone, cfErr := readCFZoneState(ctx, p, zone)

	var pubNS PublicNSState
	var dnsErr error
	if cfErr == nil && cfZone.Found {
		pubNS, dnsErr = lookupPublicNS(ctx, p, zone)
	}
	return judgeDNSDelegation(zone, cfZone, cfErr, pubNS, dnsErr)
}

func judgeDNSDelegation(zone string, cfZone CFZoneState, cfErr error, pubNS PublicNSState, dnsErr error) ContractResult {
	cr := ContractResult{Contract: ContractDNSDelegation}
	switch {
	case cfErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read Cloudflare zone: " + cfErr.Error()
		return cr
	case !cfZone.Found:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("Cloudflare zone %q not visible to this token", zone)
		return cr
	case len(cfZone.NameServers) == 0:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("Cloudflare zone %q reported no assigned nameservers", zone)
		return cr
	case dnsErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not resolve public NS records: " + dnsErr.Error()
		return cr
	}

	res := DNSDelegationContract(cfZone, pubNS)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = map[string]string{
		"zone":        cfZone.Zone,
		"zone_status": cfZone.Status,
	}
	return cr
}

// DNSDelegationContract is the pure comparison between Cloudflare's assigned
// nameservers/status and the NS records observed in public DNS.
func DNSDelegationContract(cf CFZoneState, pub PublicNSState) Result {
	wantNS := normalizedSorted(cf.NameServers)
	gotNS := normalizedSorted(pub.Nameservers)

	expected := fmt.Sprintf("zone %s active with public NS = [%s]", cf.Zone, strings.Join(wantNS, ", "))

	if len(gotNS) == 0 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureMissingNS,
			Expected:    expected,
			Observed:    fmt.Sprintf("no public NS records found for %s", cf.Zone),
		}
	}

	if !slices.Equal(wantNS, gotNS) {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureNSMismatch,
			Expected:    expected,
			Observed:    fmt.Sprintf("public NS = [%s] (differs from Cloudflare assigned [%s])", strings.Join(gotNS, ", "), strings.Join(wantNS, ", ")),
		}
	}

	if cf.Status != "" && !strings.EqualFold(cf.Status, "active") {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureZoneNotActive,
			Expected:    expected,
			Observed:    fmt.Sprintf("public NS matches [%s], but Cloudflare zone status is %q (not active)", strings.Join(gotNS, ", "), cf.Status),
		}
	}

	return Result{
		Status:   StatusPass,
		Expected: expected,
		Observed: fmt.Sprintf("zone %s active; public NS matches [%s]", cf.Zone, strings.Join(gotNS, ", ")),
	}
}

func normalizedSorted(items []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range items {
		n := normalizeDomain(s)
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}
