package engine

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// WorkflowOIDCState captures what a local GitHub Actions workflow YAML file
// actually requests when authenticating to AWS via OIDC. Read-only local file
// inspection — zero GitHub API token required.
type WorkflowOIDCState struct {
	Path          string            `json:"path"`
	Found         bool              `json:"found"`
	IDTokenWrite  bool              `json:"id_token_write"`
	RoleNames     []string          `json:"role_names,omitempty"`      // literal role names from role-to-assume
	Environments  []string          `json:"environments,omitempty"`    // job-level environment names
	PushBranches  []string          `json:"push_branches,omitempty"`   // push trigger branch filters
	HasPullReq    bool              `json:"has_pull_request"`          // pull_request trigger present
	ExpectedSubs  []string          `json:"expected_subs,omitempty"`   // derived OIDC sub claims GitHub emits
	JobsUsingAWS  []WorkflowAWSJob  `json:"jobs_using_aws,omitempty"`
}

// WorkflowAWSJob summarizes one job in a workflow that invokes
// aws-actions/configure-aws-credentials.
type WorkflowAWSJob struct {
	Name         string `json:"name"`
	RoleName     string `json:"role_name,omitempty"`
	RoleRaw      string `json:"role_raw,omitempty"`
	Environment  string `json:"environment,omitempty"`
	IDTokenWrite bool   `json:"id_token_write"`
}

// ReadGitHubWorkflow reads and parses a local GitHub Actions workflow YAML file
// and extracts the OIDC settings relevant to AWS IAM federation.
func ReadGitHubWorkflow(path, repo string) (WorkflowOIDCState, error) {
	st := WorkflowOIDCState{Path: path}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return st, fmt.Errorf("read workflow %s: %w", path, err)
	}
	return ParseGitHubWorkflow(path, b, repo)
}

// ParseGitHubWorkflow parses workflow YAML bytes and derives the exact OIDC
// `sub` claims GitHub Actions will emit for jobs that assume an AWS role.
func ParseGitHubWorkflow(path string, content []byte, repo string) (WorkflowOIDCState, error) {
	st := WorkflowOIDCState{Path: path, Found: true}

	var doc yaml.Node
	if err := yaml.Unmarshal(content, &doc); err != nil {
		return st, fmt.Errorf("parse workflow YAML %s: %w", path, err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return st, fmt.Errorf("workflow %s: expected YAML mapping at root", path)
	}
	root := doc.Content[0]

	topIDToken := parseIDTokenWrite(mappingValue(root, "permissions"))
	st.PushBranches, st.HasPullReq = parseWorkflowTriggers(mappingValue(root, "on"))

	jobsNode := mappingValue(root, "jobs")
	roleSet := map[string]bool{}
	envSet := map[string]bool{}
	anyJobIDToken := topIDToken

	if jobsNode != nil && jobsNode.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(jobsNode.Content); i += 2 {
			jobName := jobsNode.Content[i].Value
			jobNode := jobsNode.Content[i+1]
			if jobNode.Kind != yaml.MappingNode {
				continue
			}

			jobPermNode := mappingValue(jobNode, "permissions")
			jobIDToken := topIDToken
			if jobPermNode != nil {
				// Job-level permissions override top-level permissions in GitHub Actions.
				jobIDToken = parseIDTokenWrite(jobPermNode)
			}

			jobEnv := parseJobEnvironment(mappingValue(jobNode, "environment"))
			roles := extractConfigureAWSRoles(mappingValue(jobNode, "steps"))
			if len(roles) == 0 {
				continue
			}

			for _, rawRole := range roles {
				roleName := parseIAMRoleName(rawRole)
				st.JobsUsingAWS = append(st.JobsUsingAWS, WorkflowAWSJob{
					Name:         jobName,
					RoleName:     roleName,
					RoleRaw:      rawRole,
					Environment:  jobEnv,
					IDTokenWrite: jobIDToken,
				})
				if roleName != "" {
					roleSet[roleName] = true
				}
				if jobEnv != "" {
					envSet[jobEnv] = true
				}
				if jobIDToken {
					anyJobIDToken = true
				}
			}
		}
	}

	// If AWS jobs were found, require every AWS-assuming job to have id-token: write.
	if len(st.JobsUsingAWS) > 0 {
		allWrite := true
		for _, j := range st.JobsUsingAWS {
			if !j.IDTokenWrite {
				allWrite = false
				break
			}
		}
		st.IDTokenWrite = allWrite
	} else {
		st.IDTokenWrite = anyJobIDToken
	}

	for r := range roleSet {
		st.RoleNames = append(st.RoleNames, r)
	}
	sort.Strings(st.RoleNames)

	for e := range envSet {
		st.Environments = append(st.Environments, e)
	}
	sort.Strings(st.Environments)

	if repo != "" {
		st.ExpectedSubs = deriveExpectedSubs(repo, st)
	}
	return st, nil
}

// deriveExpectedSubs computes the exact OIDC `sub` claims GitHub Actions emits:
//   - If a job specifies `environment: <name>`, GitHub emits `repo:<repo>:environment:<name>`
//     (which replaces the branch/PR ref claim!).
//   - Otherwise, GitHub emits `repo:<repo>:ref:refs/heads/<branch>` for push branches
//     and `repo:<repo>:pull_request` for pull_request triggers.
func deriveExpectedSubs(repo string, st WorkflowOIDCState) []string {
	seen := map[string]bool{}
	add := func(s string) {
		seen[s] = true
	}

	hasNonEnvJob := len(st.JobsUsingAWS) == 0
	for _, j := range st.JobsUsingAWS {
		if j.Environment != "" {
			add(fmt.Sprintf("repo:%s:environment:%s", repo, j.Environment))
		} else {
			hasNonEnvJob = true
		}
	}
	if hasNonEnvJob {
		for _, br := range st.PushBranches {
			add(fmt.Sprintf("repo:%s:ref:refs/heads/%s", repo, br))
		}
		if st.HasPullReq {
			add(fmt.Sprintf("repo:%s:pull_request", repo))
		}
	}

	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func mappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func parseIDTokenWrite(n *yaml.Node) bool {
	if n == nil {
		return false
	}
	if n.Kind == yaml.ScalarNode {
		return strings.EqualFold(n.Value, "write-all")
	}
	if n.Kind == yaml.MappingNode {
		v := mappingValue(n, "id-token")
		return v != nil && strings.EqualFold(v.Value, "write")
	}
	return false
}

func parseJobEnvironment(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	if n.Kind == yaml.ScalarNode {
		v := strings.TrimSpace(n.Value)
		if strings.Contains(v, "${{") {
			return ""
		}
		return v
	}
	if n.Kind == yaml.MappingNode {
		if name := mappingValue(n, "name"); name != nil {
			v := strings.TrimSpace(name.Value)
			if !strings.Contains(v, "${{") {
				return v
			}
		}
	}
	return ""
}

func parseWorkflowTriggers(on *yaml.Node) (branches []string, hasPR bool) {
	if on == nil {
		return nil, false
	}
	switch on.Kind {
	case yaml.ScalarNode:
		if on.Value == "pull_request" || on.Value == "pull_request_target" {
			hasPR = true
		}
	case yaml.SequenceNode:
		for _, item := range on.Content {
			if item.Value == "pull_request" || item.Value == "pull_request_target" {
				hasPR = true
			}
		}
	case yaml.MappingNode:
		if mappingValue(on, "pull_request") != nil || mappingValue(on, "pull_request_target") != nil {
			hasPR = true
		}
		if push := mappingValue(on, "push"); push != nil && push.Kind == yaml.MappingNode {
			if br := mappingValue(push, "branches"); br != nil && br.Kind == yaml.SequenceNode {
				for _, item := range br.Content {
					v := strings.TrimSpace(item.Value)
					if v != "" && !strings.Contains(v, "${{") {
						branches = append(branches, v)
					}
				}
			}
		}
	}
	return branches, hasPR
}

func extractConfigureAWSRoles(steps *yaml.Node) []string {
	if steps == nil || steps.Kind != yaml.SequenceNode {
		return nil
	}
	var roles []string
	for _, step := range steps.Content {
		if step.Kind != yaml.MappingNode {
			continue
		}
		uses := mappingValue(step, "uses")
		if uses == nil || !strings.Contains(uses.Value, "aws-actions/configure-aws-credentials") {
			continue
		}
		with := mappingValue(step, "with")
		if with == nil {
			continue
		}
		role := mappingValue(with, "role-to-assume")
		if role != nil && strings.TrimSpace(role.Value) != "" {
			roles = append(roles, strings.TrimSpace(role.Value))
		}
	}
	return roles
}

// parseIAMRoleName extracts the role name from an IAM role ARN
// (arn:aws:iam::123456789012:role/path/my-role -> my-role). Returns "" if the
// value is an unresolved GitHub Actions expression (${{ ... }}).
func parseIAMRoleName(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Contains(raw, "${{") {
		return ""
	}
	if i := strings.LastIndex(raw, "/"); i >= 0 {
		return raw[i+1:]
	}
	return raw
}
