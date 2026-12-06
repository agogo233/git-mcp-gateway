package mcpapi

import (
	"context"
	"fmt"

	"github.com/local/git-mcp-gateway/internal/gittools"
	"github.com/local/git-mcp-gateway/internal/sanitize"
)

func sanitizeText(s string) string { return sanitize.Clean(s) }

// toolDef describes one MCP tool. Run performs the full orchestration.
type toolDef struct {
	Name        string
	Description string
	Schema      map[string]any
	Run         func(ctx context.Context, c *callCtx, args map[string]any) (string, error)
}

// repoTool wraps a repository-scoped git tool: it extracts the repo and
// account arguments and delegates to the orchestration core.
func repoTool(name, desc string, schema map[string]any,
	build func(c *callCtx, a map[string]any) ([]string, error)) *toolDef {
	return &toolDef{
		Name: name, Description: desc, Schema: schema,
		Run: func(ctx context.Context, c *callCtx, a map[string]any) (string, error) {
			repo, err := strArg(a, "repo")
			if err != nil {
				return "", err
			}
			account, err := strArg(a, "account")
			if err != nil {
				return "", err
			}
			return c.runGit(ctx, repo, account, func() ([]string, error) {
				return build(c, a)
			})
		},
	}
}

func strArg(args map[string]any, key string) (string, error) {
	v, ok := args[key]
	if !ok || v == nil {
		return "", fmt.Errorf("missing required argument %q", key)
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return "", fmt.Errorf("argument %q must be a non-empty string", key)
	}
	return s, nil
}

func optString(args map[string]any, key string) string {
	if v, ok := args[key].(string); ok {
		return v
	}
	return ""
}

func optBool(args map[string]any, key string) bool {
	v, _ := args[key].(bool)
	return v
}

func optInt(args map[string]any, key string) int {
	if f, ok := args[key].(float64); ok {
		return int(f)
	}
	return 0
}

func objSchema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func boolProp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func intProp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func arrProp(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}

// Argument descriptors shared by every tool.
func repoProp() map[string]any {
	return strProp("workspace-relative repository path, e.g. \"acme/repo\"")
}

func accountProp() map[string]any {
	return strProp("GitHub account to operate as, e.g. \"work\" or \"personal\"")
}

func urlProp(desc string) map[string]any {
	return strProp(desc + " (must point at the configured host)")
}

// toolDefs returns the MCP tool catalogue.
func (s *Server) toolDefs() []map[string]any {
	out := []map[string]any{}
	for _, d := range s.tools {
		out = append(out, map[string]any{
			"name":        d.Name,
			"description": d.Description,
			"inputSchema": d.Schema,
		})
	}
	return out
}

func (s *Server) toolByName(name string) (*toolDef, bool) {
	for _, d := range s.tools {
		if d.Name == name {
			return d, true
		}
	}
	return nil, false
}

func (s *Server) initTools() {
	// git_clone and git_set_remote carry a url argument and do not require an
	// existing clone, so they get their own Run closures.
	cloneSchema := objSchema(map[string]any{
		"repo":    repoProp(),
		"url":     urlProp("repository to clone"),
		"account": accountProp(),
	}, "repo", "url", "account")
	s.tools = append(s.tools, &toolDef{
		Name: "git_clone",
		Description: "Clone a repository into its workspace target (or fetch it if already " +
			"cloned). The only tool that downloads. URL must point at the configured host.",
		Schema: cloneSchema,
		Run: func(ctx context.Context, c *callCtx, a map[string]any) (string, error) {
			repo, err := strArg(a, "repo")
			if err != nil {
				return "", err
			}
			url, err := strArg(a, "url")
			if err != nil {
				return "", err
			}
			account, err := strArg(a, "account")
			if err != nil {
				return "", err
			}
			return c.runClone(ctx, repo, url, account)
		},
	})

	setRemoteSchema := objSchema(map[string]any{
		"repo":    repoProp(),
		"url":     urlProp("new origin URL"),
		"account": accountProp(),
	}, "repo", "url", "account")
	s.tools = append(s.tools, &toolDef{
		Name: "git_set_remote",
		Description: "Point a cloned workspace's origin at a new URL (adds it when missing). " +
			"The URL must point at the configured host.",
		Schema: setRemoteSchema,
		Run: func(ctx context.Context, c *callCtx, a map[string]any) (string, error) {
			repo, err := strArg(a, "repo")
			if err != nil {
				return "", err
			}
			url, err := strArg(a, "url")
			if err != nil {
				return "", err
			}
			account, err := strArg(a, "account")
			if err != nil {
				return "", err
			}
			return c.runSetRemote(ctx, repo, url, account)
		},
	})

	std := map[string]any{"repo": repoProp(), "account": accountProp()}
	s.tools = append(s.tools,
		repoTool("git_status",
			"Show working tree status (porcelain + branch info).",
			objSchema(std, "repo", "account"),
			func(c *callCtx, a map[string]any) ([]string, error) {
				return []string{"git", "status", "--porcelain=v1", "-b"}, nil
			}),

		repoTool("git_diff",
			"Show unstaged diff (staged=true for staged changes).",
			objSchema(map[string]any{"repo": repoProp(), "account": accountProp(), "staged": boolProp("show staged changes instead")}, "repo", "account"),
			func(c *callCtx, a map[string]any) ([]string, error) {
				if optBool(a, "staged") {
					return []string{"git", "diff", "--staged"}, nil
				}
				return []string{"git", "diff"}, nil
			}),

		repoTool("git_log",
			"Show recent commit history (oneline, newest first).",
			objSchema(map[string]any{"repo": repoProp(), "account": accountProp(), "limit": intProp("max entries (default 20, cap 100)")}, "repo", "account"),
			func(c *callCtx, a map[string]any) ([]string, error) {
				return []string{"git", "log", "--oneline", "-n", gittools.LogLimit(optInt(a, "limit"))}, nil
			}),

		repoTool("git_branch_list",
			"List local and remote branches with tip commits.",
			objSchema(std, "repo", "account"),
			func(c *callCtx, a map[string]any) ([]string, error) {
				return []string{"git", "branch", "-a", "-v"}, nil
			}),

		repoTool("git_fetch",
			"Fetch all remotes with pruning.",
			objSchema(std, "repo", "account"),
			func(c *callCtx, a map[string]any) ([]string, error) {
				return []string{"git", "fetch", "--all", "--prune"}, nil
			}),

		repoTool("git_pull",
			"Fast-forward pull from the tracking remote.",
			objSchema(std, "repo", "account"),
			func(c *callCtx, a map[string]any) ([]string, error) {
				return []string{"git", "pull", "--ff-only"}, nil
			}),

		repoTool("git_add",
			"Stage changes. Omit paths to stage everything (-A); an explicit empty array is an error.",
			objSchema(map[string]any{"repo": repoProp(), "account": accountProp(), "paths": arrProp("relative paths to stage")}, "repo", "account"),
			func(c *callCtx, a map[string]any) ([]string, error) {
				v, present := a["paths"]
				if !present {
					return []string{"git", "add", "-A"}, nil
				}
				raw, _ := v.([]any)
				if len(raw) == 0 {
					return nil, fmt.Errorf("paths must not be an empty array; omit \"paths\" to stage everything")
				}
				cmd := []string{"git", "add", "--"}
				for _, p := range raw {
					ps, _ := p.(string)
					if err := gittools.ValidateRelPath(ps); err != nil {
						return nil, err
					}
					cmd = append(cmd, ps)
				}
				return cmd, nil
			}),

		repoTool("git_commit",
			"Commit staged changes with a message (author identity is the account's).",
			objSchema(map[string]any{"repo": repoProp(), "account": accountProp(), "message": strProp("commit message")}, "repo", "account", "message"),
			func(c *callCtx, a map[string]any) ([]string, error) {
				msg, err := strArg(a, "message")
				if err != nil {
					return nil, err
				}
				return []string{"git", "commit", "-m", msg}, nil
			}),

		repoTool("git_push",
			"Push a local branch to origin.",
			objSchema(map[string]any{"repo": repoProp(), "account": accountProp(), "branch": strProp("local branch to push")}, "repo", "account", "branch"),
			func(c *callCtx, a map[string]any) ([]string, error) {
				branch, err := strArg(a, "branch")
				if err != nil {
					return nil, err
				}
				if err := gittools.ValidateRefName(branch); err != nil {
					return nil, err
				}
				return []string{"git", "push", "origin", branch}, nil
			}),

		repoTool("git_create_branch",
			"Create a new branch (optionally from a start point).",
			objSchema(map[string]any{"repo": repoProp(), "account": accountProp(), "name": strProp("new branch name"), "from": strProp("optional start point")}, "repo", "account", "name"),
			func(c *callCtx, a map[string]any) ([]string, error) {
				name, err := strArg(a, "name")
				if err != nil {
					return nil, err
				}
				if err := gittools.ValidateRefName(name); err != nil {
					return nil, err
				}
				if from := optString(a, "from"); from != "" {
					if err := gittools.ValidateRefName(from); err != nil {
						return nil, err
					}
					return []string{"git", "branch", name, from}, nil
				}
				return []string{"git", "branch", name}, nil
			}),

		repoTool("git_checkout",
			"Check out a branch or tag.",
			objSchema(map[string]any{"repo": repoProp(), "account": accountProp(), "branch": strProp("branch or tag to check out")}, "repo", "account", "branch"),
			func(c *callCtx, a map[string]any) ([]string, error) {
				branch, err := strArg(a, "branch")
				if err != nil {
					return nil, err
				}
				if err := gittools.ValidateRefName(branch); err != nil {
					return nil, err
				}
				return []string{"git", "checkout", branch}, nil
			}),

		repoTool("git_stash_push",
			"Stash current changes (optional message).",
			objSchema(map[string]any{"repo": repoProp(), "account": accountProp(), "message": strProp("optional stash message")}, "repo", "account"),
			func(c *callCtx, a map[string]any) ([]string, error) {
				if msg := optString(a, "message"); msg != "" {
					return []string{"git", "stash", "push", "-m", msg}, nil
				}
				return []string{"git", "stash", "push"}, nil
			}),

		repoTool("git_stash_pop",
			"Pop the latest stash.",
			objSchema(std, "repo", "account"),
			func(c *callCtx, a map[string]any) ([]string, error) {
				return []string{"git", "stash", "pop"}, nil
			}),

		repoTool("git_submodule_update",
			"Initialize/update git submodules (single level; .gitmodules is validated against the host first).",
			objSchema(std, "repo", "account"),
			func(c *callCtx, a map[string]any) ([]string, error) {
				repo, err := strArg(a, "repo")
				if err != nil {
					return nil, err
				}
				if err := c.s.validateSubmodules(repo); err != nil {
					return nil, err
				}
				return []string{"git", "submodule", "update", "--init"}, nil
			}),
	)

	// run_git is a restricted escape hatch: only allowlisted subcommands and
	// safe flags pass, and remote-writing subcommands are refused (use
	// git_set_remote instead).
	s.tools = append(s.tools, &toolDef{
		Name: "run_git",
		Description: "Run an allowlisted git command (e.g. [\"git\",\"log\",\"--oneline\",\"-n\",\"5\"]). " +
			"Dangerous flags and subcommands are rejected; remote changes are refused.",
		Schema: objSchema(map[string]any{
			"repo":    repoProp(),
			"account": accountProp(),
			"args":    arrProp("full git command line, starting with \"git\""),
		}, "repo", "account", "args"),
		Run: func(ctx context.Context, c *callCtx, a map[string]any) (string, error) {
			repo, err := strArg(a, "repo")
			if err != nil {
				return "", err
			}
			account, err := strArg(a, "account")
			if err != nil {
				return "", err
			}
			raw, _ := a["args"].([]any)
			args := make([]string, 0, len(raw))
			for _, v := range raw {
				sv, _ := v.(string)
				args = append(args, sv)
			}
			if err := gittools.CheckRunArgs(args); err != nil {
				return "", err
			}
			return c.runGit(ctx, repo, account, func() ([]string, error) {
				return args, nil
			})
		},
	})
}
