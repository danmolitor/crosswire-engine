package engine

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

// SGState is what the AWS reader observes about a security group's inbound
// rules. Read-only.
type SGState struct {
	Ref   string `json:"ref"`
	Found bool   `json:"found"`
	ID    string `json:"id"`
	Name  string `json:"name"`
	// InboundPorts is the set of single-port TCP/UDP ports open inbound.
	InboundPorts []int `json:"inbound_ports"`
	// InboundRanges holds multi-port ranges (e.g. "8000-9000") for reporting.
	InboundRanges []string `json:"inbound_ranges"`
	// WideOpen is true if any rule opens all ports/protocols (-1 or 0-65535).
	WideOpen bool `json:"wide_open"`
}

// ReadSecurityGroup looks up a security group by id ("sg-...") or name.
// Read-only: ec2:DescribeSecurityGroups. A missing group is not an error; an
// ambiguous group-name match across multiple VPCs returns an error.
func ReadSecurityGroup(ctx context.Context, cli *ec2.Client, ref string) (SGState, error) {
	st := SGState{Ref: ref}

	in := &ec2.DescribeSecurityGroupsInput{}
	if strings.HasPrefix(ref, "sg-") {
		in.GroupIds = []string{ref}
	} else {
		in.Filters = []ec2types.Filter{{Name: aws.String("group-name"), Values: []string{ref}}}
	}

	var all []ec2types.SecurityGroup
	p := ec2.NewDescribeSecurityGroupsPaginator(cli, in)
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			if strings.Contains(err.Error(), "InvalidGroup.NotFound") || strings.Contains(err.Error(), "InvalidGroupId.Malformed") {
				return st, nil
			}
			return st, fmt.Errorf("ec2:DescribeSecurityGroups: %w", err)
		}
		all = append(all, out.SecurityGroups...)
	}
	sg, ok, err := selectSecurityGroup(ref, all)
	if err != nil {
		return st, err
	}
	if !ok {
		return st, nil
	}
	st.Found = true
	st.ID = aws.ToString(sg.GroupId)
	st.Name = aws.ToString(sg.GroupName)

	ports := map[int]bool{}
	for _, perm := range sg.IpPermissions {
		proto := aws.ToString(perm.IpProtocol)
		if proto == "-1" {
			st.WideOpen = true
			continue
		}
		from, to := int(aws.ToInt32(perm.FromPort)), int(aws.ToInt32(perm.ToPort))
		if perm.FromPort == nil || perm.ToPort == nil {
			st.WideOpen = true
			continue
		}
		switch {
		case from == 0 && to == 65535:
			st.WideOpen = true
		case from == to:
			ports[from] = true
		default:
			st.InboundRanges = append(st.InboundRanges, fmt.Sprintf("%d-%d", from, to))
		}
	}
	for p := range ports {
		st.InboundPorts = append(st.InboundPorts, p)
	}
	sort.Ints(st.InboundPorts)
	sort.Strings(st.InboundRanges)
	return st, nil
}

// selectSecurityGroup picks the unique matching security group, returning an
// ambiguity error when a group-name lookup matches multiple groups (e.g. across
// VPCs) rather than silently picking the first one.
func selectSecurityGroup(ref string, groups []ec2types.SecurityGroup) (ec2types.SecurityGroup, bool, error) {
	switch len(groups) {
	case 0:
		return ec2types.SecurityGroup{}, false, nil
	case 1:
		return groups[0], true, nil
	default:
		desc := make([]string, len(groups))
		for i, g := range groups {
			vpc := aws.ToString(g.VpcId)
			if vpc != "" {
				desc[i] = fmt.Sprintf("%s (%s)", aws.ToString(g.GroupId), vpc)
			} else {
				desc[i] = aws.ToString(g.GroupId)
			}
		}
		return ec2types.SecurityGroup{}, false, fmt.Errorf("ambiguous security group lookup for %q: %d matching groups (%s) — specify a security group id", ref, len(groups), strings.Join(desc, ", "))
	}
}
