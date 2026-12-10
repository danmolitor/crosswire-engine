package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

func TestSelectACMCert(t *testing.T) {
	cert := func(arn, primary string, sans ...string) acmtypes.CertificateSummary {
		return acmtypes.CertificateSummary{
			CertificateArn:                  aws.String(arn),
			DomainName:                      aws.String(primary),
			SubjectAlternativeNameSummaries: sans,
		}
	}

	t.Run("exact primary match", func(t *testing.T) {
		got, err := selectACMCert([]acmtypes.CertificateSummary{
			cert("arn:1", "example.com"),
			cert("arn:2", "other.com"),
		}, "example.com.")
		if err != nil || got != "arn:1" {
			t.Fatalf("got (%q, %v), want (arn:1, nil)", got, err)
		}
	})

	t.Run("exact SAN match", func(t *testing.T) {
		got, err := selectACMCert([]acmtypes.CertificateSummary{
			cert("arn:1", "example.com", "example.com", "api.example.com"),
		}, "API.example.com")
		if err != nil || got != "arn:1" {
			t.Fatalf("got (%q, %v), want (arn:1, nil)", got, err)
		}
	})

	t.Run("wildcard match single label only", func(t *testing.T) {
		summaries := []acmtypes.CertificateSummary{
			cert("arn:wc", "*.example.com", "*.example.com"),
		}
		if got, err := selectACMCert(summaries, "api.example.com"); err != nil || got != "arn:wc" {
			t.Fatalf("single-label subdomain: got (%q, %v), want (arn:wc, nil)", got, err)
		}
		if got, err := selectACMCert(summaries, "example.com"); err != nil || got != "" {
			t.Fatalf("apex must not match wildcard: got (%q, %v)", got, err)
		}
		if got, err := selectACMCert(summaries, "a.b.example.com"); err != nil || got != "" {
			t.Fatalf("multi-label subdomain must not match wildcard: got (%q, %v)", got, err)
		}
	})

	t.Run("exact preferred over wildcard", func(t *testing.T) {
		got, err := selectACMCert([]acmtypes.CertificateSummary{
			cert("arn:wc", "*.example.com"),
			cert("arn:exact", "api.example.com"),
		}, "api.example.com")
		if err != nil || got != "arn:exact" {
			t.Fatalf("got (%q, %v), want (arn:exact, nil)", got, err)
		}
	})

	t.Run("ambiguous exact matches return error", func(t *testing.T) {
		_, err := selectACMCert([]acmtypes.CertificateSummary{
			cert("arn:old", "example.com"),
			cert("arn:new", "example.com"),
		}, "example.com")
		if err == nil || !strings.Contains(err.Error(), "ambiguous") {
			t.Fatalf("expected ambiguity error, got %v", err)
		}
	})
}

func TestACMValidationRecord_WildcardAndExact(t *testing.T) {
	opts := []acmtypes.DomainValidation{
		{
			DomainName:       aws.String("*.example.com"),
			ValidationMethod: acmtypes.ValidationMethodDns,
			ResourceRecord:   &acmtypes.ResourceRecord{Name: aws.String("_wc.example.com."), Value: aws.String("_wcval.")},
		},
		{
			DomainName:       aws.String("api.example.com"),
			ValidationMethod: acmtypes.ValidationMethodDns,
			ResourceRecord:   &acmtypes.ResourceRecord{Name: aws.String("_api.api.example.com."), Value: aws.String("_apival.")},
		},
	}

	if n, v := acmValidationRecord(opts, "api.example.com"); n != "_api.api.example.com" || v != "_apival" {
		t.Errorf("exact match: got (%q, %q)", n, v)
	}
	if n, v := acmValidationRecord(opts, "www.example.com"); n != "_wc.example.com" || v != "_wcval" {
		t.Errorf("wildcard match: got (%q, %q)", n, v)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCloudflareZonesPagination(t *testing.T) {
	oldClient := cfHTTPClient
	cfHTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if !strings.HasSuffix(r.URL.Path, "/zones") {
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
			}
			page := r.URL.Query().Get("page")
			var resp cfZonesResponse
			resp.Success = true
			resp.ResultInfo = cfResultInfo{PerPage: 50, TotalPages: 2}
			switch page {
			case "1":
				resp.ResultInfo.Page = 1
				resp.Result = []cfZone{{ID: "z1", Name: "first.example.com"}}
			case "2":
				resp.ResultInfo.Page = 2
				resp.Result = []cfZone{{ID: "z2", Name: "second.example.org"}}
			default:
				t.Errorf("unexpected page query %q", page)
			}
			var buf bytes.Buffer
			_ = json.NewEncoder(&buf).Encode(resp)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(&buf),
				Header:     http.Header{"Content-Type": []string{"application/json"}},
			}, nil
		}),
	}
	defer func() { cfHTTPClient = oldClient }()

	zone, err := ResolveZone(context.Background(), "tok", "_abc.app.second.example.org.")
	if err != nil {
		t.Fatalf("ResolveZone error: %v", err)
	}
	if zone != "second.example.org" {
		t.Errorf("ResolveZone = %q, want second.example.org", zone)
	}

	zones, err := ListCloudflareZones(context.Background(), "tok")
	if err != nil {
		t.Fatalf("ListCloudflareZones error: %v", err)
	}
	if len(zones) != 2 {
		t.Errorf("ListCloudflareZones returned %d zones, want 2", len(zones))
	}
}

func TestSelectEC2Instance(t *testing.T) {
	inst := func(id string, state ec2types.InstanceStateName) ec2types.Instance {
		return ec2types.Instance{
			InstanceId: aws.String(id),
			State:      &ec2types.InstanceState{Name: state},
		}
	}

	t.Run("Name lookup ignores terminated instances", func(t *testing.T) {
		got, ok, err := selectEC2Instance("web", []ec2types.Instance{
			inst("i-old", ec2types.InstanceStateNameTerminated),
			inst("i-live", ec2types.InstanceStateNameRunning),
		})
		if err != nil || !ok || aws.ToString(got.InstanceId) != "i-live" {
			t.Fatalf("got (%s, %v, %v), want i-live", aws.ToString(got.InstanceId), ok, err)
		}
	})

	t.Run("Name lookup errors when multiple live instances match", func(t *testing.T) {
		_, _, err := selectEC2Instance("web", []ec2types.Instance{
			inst("i-1", ec2types.InstanceStateNameRunning),
			inst("i-2", ec2types.InstanceStateNameStopped),
		})
		if err == nil || !strings.Contains(err.Error(), "ambiguous") {
			t.Fatalf("expected ambiguity error, got %v", err)
		}
	})

	t.Run("ID lookup returns instance even if terminated", func(t *testing.T) {
		got, ok, err := selectEC2Instance("i-old", []ec2types.Instance{
			inst("i-old", ec2types.InstanceStateNameTerminated),
		})
		if err != nil || !ok || aws.ToString(got.InstanceId) != "i-old" {
			t.Fatalf("got (%s, %v, %v), want i-old", aws.ToString(got.InstanceId), ok, err)
		}
	})
}

func TestSelectSecurityGroup(t *testing.T) {
	sg := func(id, vpc string) ec2types.SecurityGroup {
		return ec2types.SecurityGroup{GroupId: aws.String(id), VpcId: aws.String(vpc)}
	}

	if _, ok, err := selectSecurityGroup("default", nil); err != nil || ok {
		t.Fatalf("empty must be not found, got ok=%v err=%v", ok, err)
	}
	if got, ok, err := selectSecurityGroup("web", []ec2types.SecurityGroup{sg("sg-1", "vpc-1")}); err != nil || !ok || aws.ToString(got.GroupId) != "sg-1" {
		t.Fatalf("single match failed: got %v ok=%v err=%v", got, ok, err)
	}
	if _, _, err := selectSecurityGroup("default", []ec2types.SecurityGroup{sg("sg-1", "vpc-1"), sg("sg-2", "vpc-2")}); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguity error, got %v", err)
	}
}

func TestParseGitHubTrust_IgnoresDeny(t *testing.T) {
	denyDoc := `{
      "Version": "2012-10-17",
      "Statement": [{
        "Effect": "Deny",
        "Principal": { "Federated": "arn:aws:iam::123:oidc-provider/token.actions.githubusercontent.com" },
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {
          "StringLike": { "token.actions.githubusercontent.com:sub": "repo:org/app:ref:refs/heads/main" }
        }
      }]
    }`
	oidc, subs := parseGitHubTrust(denyDoc)
	if oidc || len(subs) != 0 {
		t.Errorf("Deny statement must not grant GitHub OIDC trust, got oidc=%v subs=%v", oidc, subs)
	}
}

func TestCAAWalkLabelsAndCloudflareRead(t *testing.T) {
	got := caaWalkLabels("*.api.staging.example.com.", "example.com")
	want := []string{"api.staging.example.com", "staging.example.com", "example.com"}
	if len(got) != len(want) {
		t.Fatalf("caaWalkLabels = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("label[%d] = %q, want %q", i, got[i], want[i])
		}
	}

	// Verify ReadCloudflareCAA walks up from subdomain to zone apex and stops
	// at the closest label with CAA records.
	oldClient := cfHTTPClient
	cfHTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var buf bytes.Buffer
			switch {
			case strings.HasSuffix(r.URL.Path, "/zones"):
				_ = json.NewEncoder(&buf).Encode(cfZonesResponse{
					Success: true,
					Result:  []cfZone{{ID: "z1", Name: "example.com"}},
				})
			case strings.Contains(r.URL.Path, "/dns_records") && r.URL.Query().Get("type") == "CAA":
				name := r.URL.Query().Get("name")
				resp := cfDNSResponse{Success: true}
				if name == "example.com" {
					rec := cfDNSRecord{Name: "example.com", Type: "CAA", Content: `0 issue "letsencrypt.org"`}
					rec.Data.Tag = "issue"
					rec.Data.Value = "letsencrypt.org"
					resp.Result = []cfDNSRecord{rec}
				}
				_ = json.NewEncoder(&buf).Encode(resp)
			default:
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(&buf),
				Header:     http.Header{"Content-Type": []string{"application/json"}},
			}, nil
		}),
	}
	defer func() { cfHTTPClient = oldClient }()

	label, recs, err := ReadCloudflareCAA(context.Background(), "tok", "example.com", "api.example.com")
	if err != nil {
		t.Fatalf("ReadCloudflareCAA error: %v", err)
	}
	if label != "example.com" || len(recs) != 1 || recs[0].Tag != "issue" || recs[0].Value != "letsencrypt.org" {
		t.Errorf("got (%q, %+v), want (example.com, [issue letsencrypt.org])", label, recs)
	}
}
