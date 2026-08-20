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
// Read-only: ec2:DescribeSecurityGroups. A missing group is not an error.
func ReadSecurityGroup(ctx context.Context, cli *ec2.Client, ref string) (SGState, error) {
	st := SGState{Ref: ref}

	in := &ec2.DescribeSecurityGroupsInput{}
	if strings.HasPrefix(ref, "sg-") {
		in.GroupIds = []string{ref}
	} else {
		in.Filters = []ec2types.Filter{{Name: aws.String("group-name"), Values: []string{ref}}}
	}

	out, err := cli.DescribeSecurityGroups(ctx, in)
	if err != nil {
		if strings.Contains(err.Error(), "InvalidGroup.NotFound") || strings.Contains(err.Error(), "InvalidGroupId.Malformed") {
			return st, nil
		}
		return st, fmt.Errorf("ec2:DescribeSecurityGroups: %w", err)
	}
	if len(out.SecurityGroups) == 0 {
		return st, nil
	}
	sg := out.SecurityGroups[0]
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
