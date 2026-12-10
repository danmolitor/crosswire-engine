package config

import (
	"os"
	"path/filepath"
	"strings"
)

// GitInfo holds read-only metadata detected from a local .git directory.
type GitInfo struct {
	Repo   string // "owner/repo" for GitHub remotes, empty otherwise
	Branch string // current HEAD branch name, empty if detached
}

// DetectGit inspects dir (and parent directories up to filesystem root) for a
// .git directory and extracts the GitHub origin repo and current branch purely
// from local files (no subprocesses, no network).
func DetectGit(dir string) GitInfo {
	gitDir := findGitDir(dir)
	if gitDir == "" {
		return GitInfo{}
	}
	var info GitInfo
	if b, err := os.ReadFile(filepath.Join(gitDir, "HEAD")); err == nil {
		info.Branch = parseGitHEAD(string(b))
	}
	if b, err := os.ReadFile(filepath.Join(gitDir, "config")); err == nil {
		info.Repo = parseGitHubOrigin(string(b))
	}
	return info
}

func findGitDir(start string) string {
	cur, err := filepath.Abs(start)
	if err != nil {
		return ""
	}
	for {
		cand := filepath.Join(cur, ".git")
		if st, err := os.Stat(cand); err == nil {
			if st.IsDir() {
				return cand
			}
			// Git worktree/submodule pointer file: "gitdir: <path>"
			if b, err := os.ReadFile(cand); err == nil {
				line := strings.TrimSpace(string(b))
				if strings.HasPrefix(line, "gitdir:") {
					target := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
					if !filepath.IsAbs(target) {
						target = filepath.Join(cur, target)
					}
					return target
				}
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
}

func parseGitHEAD(head string) string {
	line := strings.TrimSpace(head)
	const prefix = "ref: refs/heads/"
	if strings.HasPrefix(line, prefix) {
		return strings.TrimPrefix(line, prefix)
	}
	return ""
}

// parseGitHubOrigin extracts "owner/repo" from [remote "origin"] url in a
// .git/config file. Handles HTTPS and SSH GitHub URLs.
func parseGitHubOrigin(cfg string) string {
	inOrigin := false
	for _, raw := range strings.Split(cfg, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "[") {
			inOrigin = strings.EqualFold(line, `[remote "origin"]`)
			continue
		}
		if !inOrigin {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != "url" {
			continue
		}
		return parseGitHubRemoteURL(strings.TrimSpace(v))
	}
	return ""
}

// parseGitHubRemoteURL converts a GitHub git URL (SSH or HTTPS) to "owner/repo".
func parseGitHubRemoteURL(u string) string {
	u = strings.TrimSuffix(strings.TrimSpace(u), ".git")
	var path string
	switch {
	case strings.HasPrefix(u, "git@github.com:"):
		path = strings.TrimPrefix(u, "git@github.com:")
	case strings.HasPrefix(u, "ssh://git@github.com/"):
		path = strings.TrimPrefix(u, "ssh://git@github.com/")
	case strings.HasPrefix(u, "https://github.com/"):
		path = strings.TrimPrefix(u, "https://github.com/")
	case strings.HasPrefix(u, "http://github.com/"):
		path = strings.TrimPrefix(u, "http://github.com/")
	default:
		return ""
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return parts[0] + "/" + parts[1]
}
