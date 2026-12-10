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
		OptionalKeys:      []string{"github-branch", "aws-profile"},
		Summary:           "IAM role trust policy allows the named GitHub repository (and optional branch) via GitHub OIDC",
		Permissions:       []string{"aws:iam:GetRole"},
		OutOfScope:        "Does not inspect GitHub Actions workflow YAML files, OIDC provider thumbprints, or the role's permission policies.",
	}
}

func (assumesRoleContract) Evaluate(ctx context.Context, t Target, p *Providers) ContractResult {
	roleName := t.Get("iam-role")
	repo, branch := t.Get("github-repo"), t.Get("github-branch")

	role, err := readRole(ctx, p, t, roleName)
	return judgeAssumesRole(roleName, repo, branch, role, err)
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
