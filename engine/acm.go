package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
)

// ReadACM is the AWS reader. Given a domain, it finds that domain's ACM
// certificate and returns its validation status plus the exact CNAME record ACM
// expects for DNS validation.
//
// Read-only. Uses only acm:ListCertificates (to find the cert by domain) and
// acm:DescribeCertificate (to read its status and validation record). It never
// writes anything.
//
// A returned error means the read itself could not complete (bad credentials,
// wrong region, API failure). A cert that simply does not exist is not an error
// — it comes back as AWSState{Found: false}.
func ReadACM(ctx context.Context, cfg aws.Config, domain string) (AWSState, error) {
	st := AWSState{Domain: domain}
	cli := acm.NewFromConfig(cfg)

	arn, err := acmFindByDomain(ctx, cli, domain)
	if err != nil {
		return st, fmt.Errorf("acm:ListCertificates: %w", err)
	}
	if arn == "" {
		return st, nil // not found — not an error
	}
	st.Found = true
	st.CertificateARN = arn

	desc, err := cli.DescribeCertificate(ctx, &acm.DescribeCertificateInput{
		CertificateArn: aws.String(arn),
	})
	if err != nil {
		return st, fmt.Errorf("acm:DescribeCertificate: %w", err)
	}

	cert := desc.Certificate
	st.Status = string(cert.Status)
	st.Serial = aws.ToString(cert.Serial)
	st.Issuer = aws.ToString(cert.Issuer)
	if cert.NotAfter != nil {
		st.NotAfter = cert.NotAfter.UTC()
	}

	// Pull the DNS validation record. Prefer the option whose DomainName is the
	// domain we were asked about; otherwise take the first DNS option.
	name, value := acmValidationRecord(cert.DomainValidationOptions, domain)
	st.ValidationName = name
	st.ValidationValue = value

	return st, nil
}

// acmFindByDomain lists certificates (ISSUED or PENDING_VALIDATION) and returns
// the ARN covering domain (exact primary domain/SAN match preferred over
// single-label wildcard match). Empty string if none match; returns an error if
// multiple certificates match ambiguously.
func acmFindByDomain(ctx context.Context, cli *acm.Client, domain string) (string, error) {
	var summaries []acmtypes.CertificateSummary
	p := acm.NewListCertificatesPaginator(cli, &acm.ListCertificatesInput{
		CertificateStatuses: []acmtypes.CertificateStatus{
			acmtypes.CertificateStatusIssued,
			acmtypes.CertificateStatusPendingValidation,
		},
	})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return "", err
		}
		summaries = append(summaries, page.CertificateSummaryList...)
	}
	return selectACMCert(summaries, domain)
}

// selectACMCert chooses the unique certificate covering domain. Exact matches
// (primary DomainName or SAN) take precedence over wildcard matches (*.parent).
// Multiple matches at the winning tier return an ambiguity error rather than
// guessing.
func selectACMCert(summaries []acmtypes.CertificateSummary, domain string) (string, error) {
	want := normalizeDomain(domain)
	var exact, wildcard []string

	for _, c := range summaries {
		arn := aws.ToString(c.CertificateArn)
		names := make([]string, 0, 1+len(c.SubjectAlternativeNameSummaries))
		if d := aws.ToString(c.DomainName); d != "" {
			names = append(names, d)
		}
		names = append(names, c.SubjectAlternativeNameSummaries...)

		matchedExact := false
		matchedWildcard := false
		for _, n := range names {
			nn := normalizeDomain(n)
			if nn == want {
				matchedExact = true
				break
			}
			if acmWildcardMatches(nn, want) {
				matchedWildcard = true
			}
		}
		switch {
		case matchedExact:
			exact = append(exact, arn)
		case matchedWildcard:
			wildcard = append(wildcard, arn)
		}
	}

	matches := exact
	if len(matches) == 0 {
		matches = wildcard
	}
	switch len(matches) {
	case 0:
		return "", nil
	case 1:
		return matches[0], nil
	default:
		return "", fmt.Errorf("ambiguous ACM lookup for %q: %d matching certificates (%s)", domain, len(matches), strings.Join(matches, ", "))
	}
}

func normalizeDomain(d string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
}

// acmWildcardMatches reports whether an ACM wildcard name (e.g. "*.example.com")
// covers domain (e.g. "api.example.com", but not "example.com" or
// "a.b.example.com").
func acmWildcardMatches(pattern, domain string) bool {
	if !strings.HasPrefix(pattern, "*.") {
		return false
	}
	suffix := pattern[1:] // ".example.com"
	if !strings.HasSuffix(domain, suffix) {
		return false
	}
	label := strings.TrimSuffix(domain, suffix)
	return label != "" && !strings.Contains(label, ".")
}

// acmValidationRecord returns the CNAME name/value ACM expects for DNS
// validation. It prefers an exact domain match, then a wildcard match, falling
// back to the first DNS option. Trailing dots are trimmed so the values compare
// cleanly against Cloudflare's.
func acmValidationRecord(opts []acmtypes.DomainValidation, domain string) (name, value string) {
	want := normalizeDomain(domain)
	var wildcardName, wildcardValue string
	var fallbackName, fallbackValue string
	for _, opt := range opts {
		if opt.ValidationMethod != acmtypes.ValidationMethodDns || opt.ResourceRecord == nil {
			continue
		}
		n := strings.TrimSuffix(aws.ToString(opt.ResourceRecord.Name), ".")
		v := strings.TrimSuffix(aws.ToString(opt.ResourceRecord.Value), ".")
		optDomain := normalizeDomain(aws.ToString(opt.DomainName))
		if optDomain == want {
			return n, v
		}
		if wildcardName == "" && acmWildcardMatches(optDomain, want) {
			wildcardName, wildcardValue = n, v
		}
		if fallbackName == "" {
			fallbackName, fallbackValue = n, v
		}
	}
	if wildcardName != "" {
		return wildcardName, wildcardValue
	}
	return fallbackName, fallbackValue
}
