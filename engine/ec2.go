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
// comes back as EC2State{Found:false}.
func ReadEC2(ctx context.Context, cli *ec2.Client, ref string) (EC2State, error) {
	st := EC2State{Ref: ref}

	in := &ec2.DescribeInstancesInput{}
	if strings.HasPrefix(ref, "i-") {
		in.InstanceIds = []string{ref}
	} else {
		in.Filters = []ec2types.Filter{{Name: aws.String("tag:Name"), Values: []string{ref}}}
	}

	out, err := cli.DescribeInstances(ctx, in)
	if err != nil {
		// An unknown instance-id is returned as an API error; treat as not-found.
		if strings.Contains(err.Error(), "InvalidInstanceID.NotFound") {
			return st, nil
		}
		return st, fmt.Errorf("ec2:DescribeInstances: %w", err)
	}

	inst, ok := firstInstance(out)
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

func firstInstance(out *ec2.DescribeInstancesOutput) (ec2types.Instance, bool) {
	for _, r := range out.Reservations {
		for _, inst := range r.Instances {
			return inst, true
		}
	}
	return ec2types.Instance{}, false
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
