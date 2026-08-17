package engine

import (
	"errors"
	"testing"
)

// --- EC2_INSTANCE_PROFILE ---

func TestHasInstanceProfileContract(t *testing.T) {
	inst := func(arn string) EC2State { return EC2State{Found: true, ID: "i-123", InstanceProfileARN: arn} }
	const arnMy = "arn:aws:iam::1:instance-profile/MyProfile"
	const arnOther = "arn:aws:iam::1:instance-profile/OtherProfile"

	tests := []struct {
		desc string
		inst EC2State
		want string
		st   Status
		mode FailureMode
	}{
		{"match => PASS", inst(arnMy), "MyProfile", StatusPass, FailureNone},
		{"none attached => FAIL", inst(""), "MyProfile", StatusFail, FailureNoneAttached},
		{"wrong profile => FAIL", inst(arnOther), "MyProfile", StatusFail, FailureWrongProfile},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := HasInstanceProfileContract(tt.inst, tt.want)
			if got.Status != tt.st || got.FailureMode != tt.mode {
				t.Errorf("got %s/%s, want %s/%s", got.Status, got.FailureMode, tt.st, tt.mode)
			}
		})
	}
}

func TestJudgeInstanceProfile_UnknownNeverPass(t *testing.T) {
	if cr := judgeInstanceProfile("i-1", "P", EC2State{}, errors.New("boom")); cr.Status != StatusUnknown || cr.Reason == "" {
		t.Errorf("unreadable EC2 must be UNKNOWN with reason, got %s/%q", cr.Status, cr.Reason)
	}
	if cr := judgeInstanceProfile("i-1", "P", EC2State{Found: false}, nil); cr.Status != StatusUnknown {
		t.Errorf("missing instance must be UNKNOWN, got %s", cr.Status)
	}
}

// --- ALB_ROUTES_TO_TG ---

func TestRoutesToContract(t *testing.T) {
	tg := TargetGroupState{Name: "web-tg", Found: true, ARN: "arn:tg:web"}
	tests := []struct {
		desc    string
		routing RoutingState
		st      Status
		mode    FailureMode
	}{
		{"forwards to it => PASS", RoutingState{ALBName: "web", ALBFound: true, ForwardedTGARN: []string{"arn:tg:web", "arn:tg:x"}}, StatusPass, FailureNone},
		{"forwards nowhere => FAIL", RoutingState{ALBName: "web", ALBFound: true, ForwardedTGARN: nil}, StatusFail, FailureNoRuleMatch},
		{"forwards elsewhere => FAIL", RoutingState{ALBName: "web", ALBFound: true, ForwardedTGARN: []string{"arn:tg:other"}}, StatusFail, FailureWrongTargetGrp},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := RoutesToContract(tt.routing, tg)
			if got.Status != tt.st || got.FailureMode != tt.mode {
				t.Errorf("got %s/%s, want %s/%s", got.Status, got.FailureMode, tt.st, tt.mode)
			}
		})
	}
}

func TestJudgeRoutesTo_UnknownNeverPass(t *testing.T) {
	goodTG := TargetGroupState{Found: true, ARN: "arn:tg"}
	goodR := RoutingState{ALBFound: true, ForwardedTGARN: []string{"arn:tg"}}
	cases := []ContractResult{
		judgeRoutesTo("a", "t", RoutingState{}, errors.New("x"), goodTG, nil),
		judgeRoutesTo("a", "t", RoutingState{ALBFound: false}, nil, goodTG, nil),
		judgeRoutesTo("a", "t", goodR, nil, TargetGroupState{}, errors.New("x")),
		judgeRoutesTo("a", "t", goodR, nil, TargetGroupState{Found: false}, nil),
	}
	for i, cr := range cases {
		if cr.Status != StatusUnknown || cr.Reason == "" {
			t.Errorf("case %d: want UNKNOWN with reason, got %s/%q", i, cr.Status, cr.Reason)
		}
	}
}

// --- GITHUB_OIDC_ASSUMES_ROLE ---

func TestAssumesRoleContract(t *testing.T) {
	role := func(oidc bool, subs ...string) RoleState {
		return RoleState{Found: true, GitHubOIDC: oidc, GitHubSubs: subs}
	}
	tests := []struct {
		desc   string
		role   RoleState
		repo   string
		branch string
		st     Status
		mode   FailureMode
	}{
		{"exact branch => PASS", role(true, "repo:org/app:ref:refs/heads/main"), "org/app", "main", StatusPass, FailureNone},
		{"wildcard sub => PASS", role(true, "repo:org/app:*"), "org/app", "main", StatusPass, FailureNone},
		{"repo only, no branch => PASS", role(true, "repo:org/app:ref:refs/heads/main"), "org/app", "", StatusPass, FailureNone},
		{"no oidc => FAIL provider", role(false), "org/app", "main", StatusFail, FailureProviderNotConfigured},
		{"repo not covered => FAIL missing-repo", role(true, "repo:other/app:*"), "org/app", "main", StatusFail, FailureTrustMissingRepo},
		{"wrong branch => FAIL branch-scope", role(true, "repo:org/app:ref:refs/heads/prod"), "org/app", "main", StatusFail, FailureWrongBranchScope},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := AssumesRoleContract(tt.role, tt.repo, tt.branch)
			if got.Status != tt.st || got.FailureMode != tt.mode {
				t.Errorf("got %s/%s, want %s/%s", got.Status, got.FailureMode, tt.st, tt.mode)
			}
		})
	}
}

func TestJudgeAssumesRole_UnknownNeverPass(t *testing.T) {
	if cr := judgeAssumesRole("r", "o/r", "main", RoleState{}, errors.New("x")); cr.Status != StatusUnknown || cr.Reason == "" {
		t.Errorf("unreadable role must be UNKNOWN, got %s/%q", cr.Status, cr.Reason)
	}
	if cr := judgeAssumesRole("r", "o/r", "main", RoleState{Found: false}, nil); cr.Status != StatusUnknown {
		t.Errorf("missing role must be UNKNOWN, got %s", cr.Status)
	}
}

// parseGitHubTrust is the fiddly bit — string-or-array fields, only :sub
// conditions, only GitHub-federated statements.
func TestParseGitHubTrust(t *testing.T) {
	doc := `{
      "Version": "2012-10-17",
      "Statement": [{
        "Effect": "Allow",
        "Principal": { "Federated": "arn:aws:iam::123:oidc-provider/token.actions.githubusercontent.com" },
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {
          "StringLike": { "token.actions.githubusercontent.com:sub": ["repo:org/app:ref:refs/heads/main"] },
          "StringEquals": { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" }
        }
      }]
    }`
	oidc, subs := parseGitHubTrust(doc)
	if !oidc {
		t.Fatal("expected GitHub OIDC to be detected")
	}
	if len(subs) != 1 || subs[0] != "repo:org/app:ref:refs/heads/main" {
		t.Errorf("subs = %v, want the one sub pattern (aud must be ignored)", subs)
	}

	noGH := `{"Statement":[{"Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRoleWithWebIdentity"}]}`
	if oidc, _ := parseGitHubTrust(noGH); oidc {
		t.Error("non-GitHub federation must not be detected as GitHub OIDC")
	}
}

func TestGlobMatch(t *testing.T) {
	cases := []struct {
		pattern, s string
		want       bool
	}{
		{"repo:org/app:*", "repo:org/app:ref:refs/heads/main", true},
		{"repo:org/app:ref:refs/heads/*", "repo:org/app:ref:refs/heads/main", true},
		{"repo:org/app:ref:refs/heads/prod", "repo:org/app:ref:refs/heads/main", false},
		{"org/app", "org/app", true},
		{"org/*", "org/app", true},
	}
	for _, c := range cases {
		if got := globMatch(c.pattern, c.s); got != c.want {
			t.Errorf("globMatch(%q,%q)=%v, want %v", c.pattern, c.s, got, c.want)
		}
	}
}
