package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ContractSecurityGroupPorts is the machine-readable name of the security-group
// inbound-ports contract.
const ContractSecurityGroupPorts = "SECURITY_GROUP_PORTS"

// securityGroupContract checks a security group's open inbound ports against an
// asserted intended list. AWS-only. Intent is asserted inline (expect-ports).
type securityGroupContract struct{}

func (securityGroupContract) Name() string        { return ContractSecurityGroupPorts }
func (securityGroupContract) Providers() []string { return []string{"aws"} }
func (securityGroupContract) RequiredKeys() []string {
	return []string{"security-group", "expect-ports"}
}
func (securityGroupContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractSecurityGroupPorts,
		Kind:              KindAssertion,
		ObservationMethod: ObservationAPI,
		Providers:         []string{"aws"},
		RequiredKeys:      []string{"security-group", "expect-ports"},
		OptionalKeys:      []string{"aws-region", "aws-profile"},
		Summary:           "Security group inbound ports match the caller-asserted port list (catches exposure drift)",
		Permissions:       []string{"aws:ec2:DescribeSecurityGroups"},
		OutOfScope:        "Checks inbound port numbers against caller-supplied expectations; does not evaluate source CIDRs, security group references, or NACLs.",
	}
}

func (securityGroupContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	ref := t.Get("security-group")
	intended, parseErr := parsePorts(t.Get("expect-ports"))

	cr := ContractResult{Contract: ContractSecurityGroupPorts}
	if parseErr != nil {
		cr.Status = StatusUnknown
		cr.Reason = "invalid --expect-ports: " + parseErr.Error()
		return cr
	}

	sg, err := readSecurityGroup(ctx, p, t, ref)
	return judgeSecurityGroup(ref, intended, sg, err)
}

func judgeSecurityGroup(ref string, intended []int, sg SGState, err error) ContractResult {
	cr := ContractResult{Contract: ContractSecurityGroupPorts}
	switch {
	case err != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read security group: " + err.Error()
		return cr
	case !sg.Found:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("security group %q not found", ref)
		return cr
	}

	res := SecurityGroupPortsContract(sg, intended)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = map[string]string{"security_group_id": sg.ID, "security_group_name": sg.Name}
	return cr
}

// SecurityGroupPortsContract is the pure comparison of open inbound ports to the
// intended set. Assumes the group was found.
//
// Failure modes: unexpected-port (a port open that isn't intended — the
// exposure-drift case, includes wide-open rules and ranges) · missing-port (an
// intended port not open).
func SecurityGroupPortsContract(sg SGState, intended []int) Result {
	want := map[int]bool{}
	for _, p := range intended {
		want[p] = true
	}
	got := map[int]bool{}
	for _, p := range sg.InboundPorts {
		got[p] = true
	}

	var extra, missing []int
	for p := range got {
		if !want[p] {
			extra = append(extra, p)
		}
	}
	for p := range want {
		if !got[p] {
			missing = append(missing, p)
		}
	}
	sort.Ints(extra)
	sort.Ints(missing)

	expected := fmt.Sprintf("inbound ports on %s = {%s}", sgLabel(sg), portList(intended))

	// Exposure drift (extra open ports / ranges / wide-open) takes priority.
	if sg.WideOpen || len(extra) > 0 || len(sg.InboundRanges) > 0 {
		var parts []string
		if sg.WideOpen {
			parts = append(parts, "ALL ports open")
		}
		if len(extra) > 0 {
			parts = append(parts, "ports {"+portList(extra)+"}")
		}
		if len(sg.InboundRanges) > 0 {
			parts = append(parts, "ranges {"+strings.Join(sg.InboundRanges, ",")+"}")
		}
		return Result{
			Status:      StatusFail,
			FailureMode: FailureUnexpectedPort,
			Expected:    expected,
			Observed:    "unexpected inbound exposure: " + strings.Join(parts, ", "),
		}
	}
	if len(missing) > 0 {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureMissingPort,
			Expected:    expected,
			Observed:    fmt.Sprintf("intended ports not open: {%s}", portList(missing)),
		}
	}
	return Result{
		Status:   StatusPass,
		Expected: expected,
		Observed: fmt.Sprintf("open inbound ports {%s} match", portList(sg.InboundPorts)),
	}
}

func sgLabel(sg SGState) string {
	if sg.Name != "" {
		return sg.Name
	}
	return sg.ID
}

func portList(ports []int) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}

// parsePorts parses a comma-separated port list ("22,80,443").
func parsePorts(s string) ([]int, error) {
	var out []int
	for _, tok := range strings.Split(s, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		n, err := strconv.Atoi(tok)
		if err != nil {
			return nil, fmt.Errorf("%q is not a port number", tok)
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, errors.New("no ports given")
	}
	sort.Ints(out)
	return out, nil
}

func readSecurityGroup(ctx context.Context, p *Providers, t Target, ref string) (SGState, error) {
	ap, err := p.aws(ctx)
	if err != nil {
		return SGState{}, err
	}
	return ap.SecurityGroup(ctx, awsScopeFromTarget(t), ref)
}
