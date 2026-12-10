package discover

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// RepoLinks holds authoritative local project links found in the current
// working directory (or parent repo directories), such as `.vercel/project.json`
// or Railway CLI's `~/.railway/config.json` directory bindings.
type RepoLinks struct {
	VercelProjectID  string
	RailwayProjectID string
}

// HasAny reports whether any authoritative local project link was detected.
func (r RepoLinks) HasAny() bool {
	return r.VercelProjectID != "" || r.RailwayProjectID != ""
}

// DetectRepoLinks inspects repoDir (walking up parent directories) for
// authoritative local Vercel/Railway project links. Strictly read-only; never
// reads tokens or secrets.
func DetectRepoLinks(repoDir string) RepoLinks {
	abs, err := filepath.Abs(repoDir)
	if err != nil {
		return RepoLinks{}
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}

	var links RepoLinks

	// 1. Walk up looking for `.vercel/project.json`.
	for dir := abs; ; dir = filepath.Dir(dir) {
		p := filepath.Join(dir, ".vercel", "project.json")
		if b, err := os.ReadFile(p); err == nil {
			var doc struct {
				ProjectID string `json:"projectId"`
			}
			if json.Unmarshal(b, &doc) == nil && strings.TrimSpace(doc.ProjectID) != "" {
				links.VercelProjectID = strings.TrimSpace(doc.ProjectID)
				break
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
	}

	// 2. Check `~/.railway/config.json` `projects` map for abs or any parent dir.
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		links.RailwayProjectID = detectRailwayProjectLink(filepath.Join(home, ".railway", "config.json"), abs)
	}

	return links
}

func detectRailwayProjectLink(configPath, absDir string) string {
	b, err := os.ReadFile(configPath)
	if err != nil {
		return ""
	}
	var doc struct {
		Projects map[string]struct {
			Project string `json:"project"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Projects) == 0 {
		return ""
	}
	for dir := absDir; ; dir = filepath.Dir(dir) {
		if entry, ok := doc.Projects[dir]; ok && strings.TrimSpace(entry.Project) != "" {
			return strings.TrimSpace(entry.Project)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
	}
	return ""
}
