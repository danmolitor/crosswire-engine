package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

// EC2State is what the AWS reader observes about an EC2 instance. Read-only.
type EC2State struct {
	Ref      string `json:"ref"` // the id or Name we looked it up by
	Found    bool   `json:"found"`
	ID       string `json:"id"`
	State    string `json:"state"` // running, stopped, ...
	PublicIP string `json:"public_ip"`
	// InstanceProfileARN is the IAM instance profile currently attached, empty
	// if none.
	InstanceProfileARN string `json:"instance_profile_arn"`
}

// ReadEC2 looks up an instance by instance-id (an "i-..." ref) or by Name tag.
// Read-only: ec2:DescribeInstances. A missing instance is not an error — it
// comes back as EC2State{Found:false}. Lookup by Name tag ignores terminated/
// shutting-down instances and returns an ambiguity error if multiple live
// instances share that Name.
func ReadEC2(ctx context.Context, cli *ec2.Client, ref string) (EC2State, error) {
	st := EC2State{Ref: ref}

	in := &ec2.DescribeInstancesInput{}
	if strings.HasPrefix(ref, "i-") {
		in.InstanceIds = []string{ref}
	} else {
		in.Filters = []ec2types.Filter{{Name: aws.String("tag:Name"), Values: []string{ref}}}
	}

	var all []ec2types.Instance
	p := ec2.NewDescribeInstancesPaginator(cli, in)
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			// An unknown instance-id is returned as an API error; treat as not-found.
			if strings.Contains(err.Error(), "InvalidInstanceID.NotFound") {
				return st, nil
			}
			return st, fmt.Errorf("ec2:DescribeInstances: %w", err)
		}
		for _, r := range out.Reservations {
			all = append(all, r.Instances...)
		}
	}

	inst, ok, err := selectEC2Instance(ref, all)
	if err != nil {
		return st, err
	}
	if !ok {
		return st, nil // not found
	}
	st.Found = true
	st.ID = aws.ToString(inst.InstanceId)
	if inst.State != nil {
		st.State = string(inst.State.Name)
	}
	st.PublicIP = aws.ToString(inst.PublicIpAddress)
	if inst.IamInstanceProfile != nil {
		st.InstanceProfileARN = aws.ToString(inst.IamInstanceProfile.Arn)
	}
	return st, nil
}

// selectEC2Instance picks the unique matching instance. For Name-tag lookups,
// terminated and shutting-down instances are excluded; multiple remaining
// matches return an ambiguity error rather than guessing.
func selectEC2Instance(ref string, instances []ec2types.Instance) (ec2types.Instance, bool, error) {
	byID := strings.HasPrefix(ref, "i-")
	var matches []ec2types.Instance
	for _, inst := range instances {
		if !byID && inst.State != nil {
			if inst.State.Name == ec2types.InstanceStateNameTerminated || inst.State.Name == ec2types.InstanceStateNameShuttingDown {
				continue
			}
		}
		matches = append(matches, inst)
	}
	switch len(matches) {
	case 0:
		return ec2types.Instance{}, false, nil
	case 1:
		return matches[0], true, nil
	default:
		ids := make([]string, len(matches))
		for i, inst := range matches {
			state := ""
			if inst.State != nil {
				state = string(inst.State.Name)
			}
			ids[i] = fmt.Sprintf("%s (%s)", aws.ToString(inst.InstanceId), state)
		}
		return ec2types.Instance{}, false, fmt.Errorf("ambiguous EC2 lookup for %q: %d matching instances (%s) — specify an instance id", ref, len(matches), strings.Join(ids, ", "))
	}
}

// profileName extracts the instance-profile name from an ARN
// (arn:aws:iam::acct:instance-profile/NAME → NAME). Returns "" for empty input.
func profileName(arn string) string {
	if arn == "" {
		return ""
	}
	if i := strings.LastIndex(arn, "/"); i >= 0 {
		return arn[i+1:]
	}
	return arn
}
