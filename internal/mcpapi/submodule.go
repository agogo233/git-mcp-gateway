package mcpapi

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/local/git-mcp-gateway/internal/gittools"
)

// submodule is one entry of a .gitmodules file.
type submodule struct {
	Name   string
	Path   string
	URL    string
	Update string
}

// parseGitmodules parses the INI-style .gitmodules content.
func parseGitmodules(data []byte) []submodule {
	var out []submodule
	section := ""
	cur := -1
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.Trim(line, "[]")
			if strings.HasPrefix(section, `submodule `) {
				out = append(out, submodule{Name: strings.Trim(strings.TrimPrefix(section, `submodule`), ` "`)})
				cur = len(out) - 1
			} else {
				cur = -1
			}
			continue
		}
		if cur < 0 {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "path":
			out[cur].Path = v
		case "url":
			out[cur].URL = v
		case "update":
			out[cur].Update = v
		}
	}
	return out
}

// validateSubmodules checks that a .gitmodules file (when present) points only
// at the configured host and carries no ext-protocol or custom-update
// commands. It runs before git_submodule_update so a malicious .gitmodules
// can never reach the execution environment. Submodules are fetched with the
// same account key, so no extra credential names are needed.
func (s *Server) validateSubmodules(repo string) error {
	path, err := s.Repos.Resolve(repo)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(path, ".gitmodules"))
	if err != nil {
		return nil // no submodules — nothing to do
	}
	cfg := s.Store.Get()
	for _, sm := range parseGitmodules(data) {
		if strings.HasPrefix(sm.Update, "!") {
			return fmt.Errorf("submodule %q: custom update command is not allowed", sm.Name)
		}
		if strings.Contains(sm.URL, "ext::") || strings.HasPrefix(sm.URL, "!") {
			return fmt.Errorf("submodule %q: url %q is not allowed", sm.Name, sm.URL)
		}
		if strings.Contains(sm.Path, "..") || strings.HasPrefix(sm.Path, "/") {
			return fmt.Errorf("submodule %q: path %q is not allowed", sm.Name, sm.Path)
		}
		host, _, ok := gittools.ParseGitURL(sm.URL)
		if !ok || !strings.EqualFold(host, cfg.Server.GitHubHost) {
			return fmt.Errorf("submodule %q: url %q is not a %s repository", sm.Name, sm.URL, cfg.Server.GitHubHost)
		}
	}
	return nil
}
