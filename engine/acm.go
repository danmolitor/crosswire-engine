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

	// Pull the DNS validation record. Prefer the option whose DomainName is the
	// domain we were asked about; otherwise take the first DNS option.
	name, value := acmValidationRecord(cert.DomainValidationOptions, domain)
	st.ValidationName = name
	st.ValidationValue = value

	return st, nil
}

// acmFindByDomain lists certificates (ISSUED or PENDING_VALIDATION) and returns
// the ARN whose primary domain matches. Empty string if none match.
func acmFindByDomain(ctx context.Context, cli *acm.Client, domain string) (string, error) {
	domain = strings.TrimSuffix(domain, ".")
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
		for _, c := range page.CertificateSummaryList {
			if strings.TrimSuffix(aws.ToString(c.DomainName), ".") == domain {
				return aws.ToString(c.CertificateArn), nil
			}
		}
	}
	return "", nil
}

// acmValidationRecord returns the CNAME name/value ACM expects for DNS
// validation. It prefers the option matching domain, falls back to the first
// DNS option. Trailing dots are trimmed so the values compare cleanly against
// Cloudflare's.
func acmValidationRecord(opts []acmtypes.DomainValidation, domain string) (name, value string) {
	domain = strings.TrimSuffix(domain, ".")
	var fallbackName, fallbackValue string
	for _, opt := range opts {
		if opt.ValidationMethod != acmtypes.ValidationMethodDns || opt.ResourceRecord == nil {
			continue
		}
		n := strings.TrimSuffix(aws.ToString(opt.ResourceRecord.Name), ".")
		v := strings.TrimSuffix(aws.ToString(opt.ResourceRecord.Value), ".")
		if strings.TrimSuffix(aws.ToString(opt.DomainName), ".") == domain {
			return n, v
		}
		if fallbackName == "" {
			fallbackName, fallbackValue = n, v
		}
	}
	return fallbackName, fallbackValue
}
