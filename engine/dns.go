package engine

import (
	"context"
	"fmt"
	"net"
	"sort"
)

// PublicNSState holds the authoritative nameservers observed via public DNS
// resolution for a zone. Read-only, unauthenticated.
type PublicNSState struct {
	Zone        string   `json:"zone"`
	Nameservers []string `json:"nameservers"`
}

// LookupPublicNS queries public DNS for the NS records of zone, normalizing
// hostnames to lowercase without trailing dots and sorting them.
func LookupPublicNS(ctx context.Context, zone string) (PublicNSState, error) {
	z := normalizeDomain(zone)
	st := PublicNSState{Zone: z}
	if z == "" {
		return st, fmt.Errorf("empty DNS zone")
	}

	recs, err := net.DefaultResolver.LookupNS(ctx, z)
	if err != nil {
		var dnsErr *net.DNSError
		if isDNSNotFound(err, &dnsErr) {
			return st, nil // empty NS set -> contract evaluates missing-ns
		}
		return st, fmt.Errorf("dns LookupNS(%s): %w", z, err)
	}
	seen := map[string]bool{}
	for _, r := range recs {
		h := normalizeDomain(r.Host)
		if h != "" && !seen[h] {
			seen[h] = true
			st.Nameservers = append(st.Nameservers, h)
		}
	}
	sort.Strings(st.Nameservers)
	return st, nil
}

func isDNSNotFound(err error, dst **net.DNSError) bool {
	if e, ok := err.(*net.DNSError); ok && e.IsNotFound {
		*dst = e
		return true
	}
	return false
}
