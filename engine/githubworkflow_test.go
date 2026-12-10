package engine

import (
	"errors"
	"strings"
	"testing"
)

func TestParseGitHubWorkflow_AndAssumesRoleContract(t *testing.T) {
	// Classic real-world OIDC footgun: workflow job specifies `environment: production`,
	// so GitHub emits `repo:org/app:environment:production` instead of `refs/heads/main`.
	envWorkflow := []byte(`
name: Deploy
on:
  push:
    branches: [main]
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: production
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy-role
          aws-region: us-east-1
`)

	wf, err := ParseGitHubWorkflow(".github/workflows/deploy.yml", envWorkflow, "org/app")
	if err != nil {
		t.Fatalf("ParseGitHubWorkflow error: %v", err)
	}
	if !wf.IDTokenWrite {
		t.Error("expected IDTokenWrite=true")
	}
	if len(wf.RoleNames) != 1 || wf.RoleNames[0] != "deploy-role" {
		t.Errorf("RoleNames = %v, want [deploy-role]", wf.RoleNames)
	}
	if len(wf.ExpectedSubs) != 1 || wf.ExpectedSubs[0] != "repo:org/app:environment:production" {
		t.Errorf("ExpectedSubs = %v, want [repo:org/app:environment:production]", wf.ExpectedSubs)
	}

	// AWS trust policy only allows refs/heads/main -> must FAIL wrong-subject-scope!
	branchOnlyRole := RoleState{
		Name:       "deploy-role",
		Found:      true,
		GitHubOIDC: true,
		GitHubSubs: []string{"repo:org/app:ref:refs/heads/main"},
	}
	res := AssumesRoleWithWorkflowContract(branchOnlyRole, "org/app", "", wf)
	if res.Status != StatusFail || res.FailureMode != FailureWrongSubjectScope {
		t.Errorf("environment sub mismatch: got %s/%s (%s), want FAIL/wrong-subject-scope", res.Status, res.FailureMode, res.Observed)
	}

	// AWS trust policy covers environment:production -> PASS!
	envRole := RoleState{
		Name:       "deploy-role",
		Found:      true,
		GitHubOIDC: true,
		GitHubSubs: []string{"repo:org/app:environment:production"},
	}
	res = AssumesRoleWithWorkflowContract(envRole, "org/app", "", wf)
	if res.Status != StatusPass {
		t.Errorf("matching environment sub: got %s/%s (%s), want PASS", res.Status, res.FailureMode, res.Observed)
	}

	// Role mismatch between workflow role-to-assume and verified IAM role -> FAIL workflow-role-mismatch.
	otherRole := RoleState{
		Name:       "wrong-role",
		Found:      true,
		GitHubOIDC: true,
		GitHubSubs: []string{"repo:org/app:*"},
	}
	res = AssumesRoleWithWorkflowContract(otherRole, "org/app", "", wf)
	if res.Status != StatusFail || res.FailureMode != FailureWorkflowRoleMismatch {
		t.Errorf("role mismatch: got %s/%s, want FAIL/workflow-role-mismatch", res.Status, res.FailureMode)
	}
}

func TestParseGitHubWorkflow_MissingIDTokenPermission(t *testing.T) {
	noPerm := []byte(`
name: Deploy
on:
  push:
    branches: [main]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy-role
`)
	wf, err := ParseGitHubWorkflow(".github/workflows/deploy.yml", noPerm, "org/app")
	if err != nil {
		t.Fatalf("ParseGitHubWorkflow error: %v", err)
	}
	if wf.IDTokenWrite {
		t.Fatal("expected IDTokenWrite=false when permissions block absent")
	}

	role := RoleState{Name: "deploy-role", Found: true, GitHubOIDC: true, GitHubSubs: []string{"repo:org/app:*"}}
	res := AssumesRoleWithWorkflowContract(role, "org/app", "main", wf)
	if res.Status != StatusFail || res.FailureMode != FailureMissingIDTokenPerm {
		t.Errorf("missing id-token: got %s/%s, want FAIL/missing-id-token-permission", res.Status, res.FailureMode)
	}
}

func TestJudgeAssumesRoleWithWorkflow_UnknownNeverPass(t *testing.T) {
	goodRole := RoleState{Name: "deploy-role", Found: true, GitHubOIDC: true, GitHubSubs: []string{"repo:org/app:*"}}
	goodWF := WorkflowOIDCState{Path: "deploy.yml", Found: true, IDTokenWrite: true}

	if cr := judgeAssumesRoleWithWorkflow("deploy-role", "org/app", "main", goodRole, nil, WorkflowOIDCState{Path: "missing.yml", Found: false}, nil); cr.Status != StatusUnknown || !strings.Contains(cr.Reason, "not found") {
		t.Errorf("missing workflow must be UNKNOWN, got %+v", cr)
	}
	if cr := judgeAssumesRoleWithWorkflow("deploy-role", "org/app", "main", goodRole, nil, WorkflowOIDCState{}, errors.New("bad yaml")); cr.Status != StatusUnknown {
		t.Errorf("unreadable workflow must be UNKNOWN, got %+v", cr)
	}
	if cr := judgeAssumesRoleWithWorkflow("deploy-role", "org/app", "main", RoleState{}, errors.New("iam err"), goodWF, nil); cr.Status != StatusUnknown {
		t.Errorf("unreadable IAM role must be UNKNOWN, got %+v", cr)
	}
}
