package engine

import (
	"context"
	"fmt"
	"strings"
)

// ContractAssumesRole is the machine-readable name of the GitHub-OIDC ↔ IAM
// trust contract.
const ContractAssumesRole = "GITHUB_OIDC_ASSUMES_ROLE"

// assumesRoleContract checks that an IAM role's trust policy actually lets a
// given GitHub repo (and optionally branch) assume it via OIDC — a common,
// silent CI/CD failure. AWS-only (the "GitHub side" is the repo/branch you
// name, not a live GitHub read). Keyed on iam-role + github-repo.
type assumesRoleContract struct{}

func (assumesRoleContract) Name() string        { return ContractAssumesRole }
func (assumesRoleContract) Providers() []string { return []string{"aws"} }
func (assumesRoleContract) RequiredKeys() []string { return []string{"iam-role", "github-repo"} }
func (assumesRoleContract) Meta() ContractMeta {
	return ContractMeta{
		Name:              ContractAssumesRole,
		Kind:              KindRelational,
		ObservationMethod: ObservationAPI,
		Providers:         []string{"aws"},
		RequiredKeys:      []string{"iam-role", "github-repo"},
		OptionalKeys:      []string{"github-branch", "github-workflow", "aws-profile"},
		Summary:           "IAM role trust policy allows the named GitHub repository/branch (and, when github-workflow is set, the workflow's id-token permission, role-to-assume, and exact emitted OIDC sub claims)",
		Permissions:       []string{"aws:iam:GetRole"},
		OutOfScope:        "Does not verify GitHub OIDC provider thumbprints, secret-templated role ARNs, or the IAM role's attached permission policies.",
	}
}

func (assumesRoleContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	roleName := t.Get("iam-role")
	repo, branch, wfPath := t.Get("github-repo"), t.Get("github-branch"), t.Get("github-workflow")

	role, err := readRole(ctx, p, t, roleName)
	if wfPath == "" {
		return judgeAssumesRole(roleName, repo, branch, role, err)
	}

	wf, wfErr := ReadGitHubWorkflow(wfPath, repo)
	return judgeAssumesRoleWithWorkflow(roleName, repo, branch, role, err, wf, wfErr)
}

func judgeAssumesRole(roleName, repo, branch string, role RoleState, err error) ContractResult {
	cr := ContractResult{Contract: ContractAssumesRole}
	switch {
	case err != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read IAM role: " + err.Error()
		return cr
	case !role.Found:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("IAM role %q not found", roleName)
		return cr
	}

	res := AssumesRoleContract(role, repo, branch)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = map[string]string{"role_arn": role.ARN, "github_oidc": fmt.Sprintf("%v", role.GitHubOIDC)}
	return cr
}

func judgeAssumesRoleWithWorkflow(roleName, repo, branch string, role RoleState, roleErr error, wf WorkflowOIDCState, wfErr error) ContractResult {
	cr := ContractResult{Contract: ContractAssumesRole}
	switch {
	case wfErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read GitHub workflow: " + wfErr.Error()
		return cr
	case !wf.Found:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("GitHub workflow file %q not found", wf.Path)
		return cr
	case roleErr != nil:
		cr.Status = StatusUnknown
		cr.Reason = "could not read IAM role: " + roleErr.Error()
		return cr
	case !role.Found:
		cr.Status = StatusUnknown
		cr.Reason = fmt.Sprintf("IAM role %q not found", roleName)
		return cr
	}

	res := AssumesRoleWithWorkflowContract(role, repo, branch, wf)
	cr.Status = res.Status
	cr.FailureMode = res.FailureMode
	cr.Expected = res.Expected
	cr.Observed = res.Observed
	cr.Context = map[string]string{
		"role_arn":    role.ARN,
		"github_oidc": fmt.Sprintf("%v", role.GitHubOIDC),
		"workflow":    wf.Path,
	}
	return cr
}

// AssumesRoleWithWorkflowContract evaluates both sides: the local GitHub
// Actions workflow YAML (id-token: write permission, literal role-to-assume,
// and exact emitted OIDC sub claims including job environments and PR triggers)
// against the live AWS IAM role trust policy.
func AssumesRoleWithWorkflowContract(role RoleState, repo, branch string, wf WorkflowOIDCState) Result {
	// 1. Workflow must grant id-token: write so GitHub actually issues an OIDC JWT.
	if !wf.IDTokenWrite {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureMissingIDTokenPerm,
			Expected:    fmt.Sprintf("workflow %s grants permissions.id-token: write for AWS OIDC", wf.Path),
			Observed:    fmt.Sprintf("workflow %s is missing permissions.id-token: write", wf.Path),
		}
	}

	// 2. If the workflow hardcodes literal role-to-assume ARN(s), confirm it
	// matches the IAM role being verified.
	if len(wf.RoleNames) > 0 && role.Name != "" {
		matched := false
		for _, rn := range wf.RoleNames {
			if rn == role.Name {
				matched = true
				break
			}
		}
		if !matched {
			return Result{
				Status:      StatusFail,
				FailureMode: FailureWorkflowRoleMismatch,
				Expected:    fmt.Sprintf("workflow %s assumes IAM role %s", wf.Path, role.Name),
				Observed:    fmt.Sprintf("workflow %s assumes %s (not %s)", wf.Path, strings.Join(wf.RoleNames, ", "), role.Name),
			}
		}
	}

	// 3. Check the base IAM role trust policy (OIDC provider + repo coverage).
	base := AssumesRoleContract(role, repo, branch)
	if base.Status == StatusFail {
		return base
	}

	// 4. Verify every exact OIDC sub claim the workflow emits (e.g. environment
	// or pull_request claims, which replace branch refs in GitHub's JWT).
	var unmatched []string
	for _, claim := range wf.ExpectedSubs {
		covered := false
		for _, sub := range role.GitHubSubs {
			if globMatch(sub, claim) {
				covered = true
				break
			}
		}
		if !covered {
			unmatched = append(unmatched, claim)
		}
	}
	if len(unmatched) > 0 {
		mode := FailureWrongSubjectScope
		if len(wf.Environments) == 0 && !wf.HasPullReq {
			mode = FailureWrongBranchScope
		}
		return Result{
			Status:      StatusFail,
			FailureMode: mode,
			Expected:    fmt.Sprintf("IAM role %s trust policy covers workflow %s OIDC sub claim(s): %s", role.Name, wf.Path, strings.Join(wf.ExpectedSubs, ", ")),
			Observed:    fmt.Sprintf("workflow emits sub claim(s) [%s] rejected by trust policy (allowed: %s)", strings.Join(unmatched, ", "), orDash(strings.Join(role.GitHubSubs, ", "))),
		}
	}

	if len(wf.ExpectedSubs) > 0 {
		return Result{
			Status:   StatusPass,
			Expected: fmt.Sprintf("workflow %s (id-token: write) and IAM role %s agree on OIDC sub claims", wf.Path, role.Name),
			Observed: fmt.Sprintf("workflow id-token: write enabled; trust policy covers all emitted sub claims (%s)", strings.Join(wf.ExpectedSubs, ", ")),
		}
	}
	return base
}

// AssumesRoleContract is the pure comparison: does the role's trust policy allow
// this repo (and branch) via GitHub OIDC? Assumes the role was found.
//
// Failure modes: provider-not-configured (no GitHub OIDC trust at all) ·
// trust-policy-missing-repo (OIDC present, repo not covered) · wrong-branch-scope
// (repo covered, but not this branch).
func AssumesRoleContract(role RoleState, repo, branch string) Result {
	subject := "repo " + repo
	if branch != "" {
		subject += " branch " + branch
	}
	expected := fmt.Sprintf("role trust policy allows %s via GitHub OIDC", subject)

	if !role.GitHubOIDC {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureProviderNotConfigured,
			Expected:    expected,
			Observed:    "role trust policy has no GitHub OIDC federation",
		}
	}

	repoCovered := false
	for _, sub := range role.GitHubSubs {
		if globMatch(subRepo(sub), repo) {
			repoCovered = true
			break
		}
	}
	if !repoCovered {
		return Result{
			Status:      StatusFail,
			FailureMode: FailureTrustMissingRepo,
			Expected:    expected,
			Observed:    fmt.Sprintf("GitHub OIDC trusted, but no sub condition covers %s (allowed: %s)", repo, orDash(strings.Join(role.GitHubSubs, ", "))),
		}
	}

	// If no branch to check, repo coverage is enough.
	if branch == "" {
		return Result{Status: StatusPass, Expected: expected, Observed: fmt.Sprintf("repo %s is trusted", repo)}
	}

	target := fmt.Sprintf("repo:%s:ref:refs/heads/%s", repo, branch)
	for _, sub := range role.GitHubSubs {
		if globMatch(sub, target) {
			return Result{Status: StatusPass, Expected: expected, Observed: fmt.Sprintf("matched sub pattern %q", sub)}
		}
	}
	return Result{
		Status:      StatusFail,
		FailureMode: FailureWrongBranchScope,
		Expected:    expected,
		Observed:    fmt.Sprintf("repo %s trusted, but not branch %s (allowed subs: %s)", repo, branch, orDash(strings.Join(role.GitHubSubs, ", "))),
	}
}

// subRepo extracts the "org/repo" portion from a GitHub OIDC sub pattern like
// "repo:org/repo:ref:refs/heads/main" → "org/repo".
func subRepo(sub string) string {
	rest := strings.TrimPrefix(sub, "repo:")
	if i := strings.Index(rest, ":"); i >= 0 {
		return rest[:i]
	}
	return rest
}

// globMatch reports whether pattern (with '*' wildcards) matches s.
func globMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

func readRole(ctx context.Context, p *Providers, t Target, name string) (RoleState, error) {
	ap, err := p.aws(ctx)
	if err != nil {
		return RoleState{}, err
	}
	return ap.Role(ctx, awsScopeFromTarget(t), name)
}
