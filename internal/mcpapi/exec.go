package mcpapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/local/git-mcp-gateway/internal/audit"
	"github.com/local/git-mcp-gateway/internal/config"
	"github.com/local/git-mcp-gateway/internal/creds"
	"github.com/local/git-mcp-gateway/internal/gittools"
	"github.com/local/git-mcp-gateway/internal/repo"
)

// execGit runs a git command directly on the host inside the repository's
// workspace directory. The account's SSH key is handed to git through an
// in-memory ssh-agent socket (never a file the AI can read) and the account's
// git identity is injected for commit attribution. repoID is the
// workspace-relative path of the repository.
func (s *Server) execGit(ctx context.Context, repoID, account string, acct config.Account, cmd []string) (string, int, error) {
	cfg := s.Store.Get()
	ctx, cancel := context.WithTimeout(ctx, cfg.Server.ExecTimeout)
	defer cancel()

	abs, err := s.Repos.Resolve(repoID)
	if err != nil {
		return "", -1, err
	}
	e := exec.CommandContext(ctx, cmd[0], cmd[1:]...)
	e.Dir = abs
	// Hand the child only what it needs: the master key (which unlocks every
	// account's private key) must never reach a git subprocess, and git's own
	// global/system config is cut off so leftover host files cannot influence
	// behaviour (credential helpers, hooks, aliases).
	env := slices.DeleteFunc(os.Environ(), func(v string) bool {
		return strings.HasPrefix(v, "GIT_MCP_MASTER_KEY=") ||
			strings.HasPrefix(v, "GIT_CONFIG_GLOBAL=") ||
			strings.HasPrefix(v, "GIT_CONFIG_SYSTEM=")
	})
	env = append(env,
		"GIT_AUTHOR_NAME="+acct.DisplayName,
		"GIT_AUTHOR_EMAIL="+acct.Email,
		"GIT_COMMITTER_NAME="+acct.DisplayName,
		"GIT_COMMITTER_EMAIL="+acct.Email,
		"GIT_SSH_COMMAND=ssh -o StrictHostKeyChecking=yes",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_SYSTEM=/dev/null",
	)
	if acct.KeyFile != "" {
		sock, err := s.ensureAccountAgent(account, acct)
		if err != nil {
			return "", -1, err
		}
		env = append(env, "SSH_AUTH_SOCK="+sock)
	}
	e.Env = env

	buf := &bytes.Buffer{}
	e.Stdout = buf
	e.Stderr = buf
	runErr := e.Run()
	code := 0
	var ee *exec.ExitError
	if runErr != nil {
		if errors.As(runErr, &ee) {
			code = ee.ExitCode()
		} else {
			return buf.String(), -1, fmt.Errorf("run git: %w", runErr)
		}
	}
	out := buf.String()
	if max := cfg.Server.MaxOutputBytes; max > 0 && len(out) > max {
		out = out[:max]
	}
	return out, code, nil
}

// ensureAccountAgent starts (or reuses) the in-memory ssh-agent holding only
// the named account's key, and returns its socket path.
func (s *Server) ensureAccountAgent(name string, acct config.Account) (string, error) {
	if s.Pool == nil {
		return "", errors.New("ssh agent pool is not available")
	}
	id := "acct:" + name
	if ag, ok := s.Pool.Get(id); ok {
		return ag.Socket, nil
	}
	key, err := creds.GlobalMasterKey()
	if err != nil {
		return "", err
	}
	plain, err := creds.LoadPlaintext(key, acct.KeyFile)
	if err != nil {
		return "", fmt.Errorf("account %q: %w", name, err)
	}
	raw, perr := creds.ParseRawPrivateKey(plain)
	creds.Zero(plain)
	if perr != nil {
		return "", fmt.Errorf("account %q: %w", name, perr)
	}
	ag, err := s.Pool.StartSession(id, []creds.NamedKey{{Name: name, Key: raw}})
	if err != nil {
		return "", err
	}
	return ag.Socket, nil
}

// runGit is the orchestration core for tools that operate on an existing
// clone: authorise the account → lock → verify workspace → build → exec.
func (c *callCtx) runGit(ctx context.Context, repoID, account string, build func() ([]string, error)) (string, error) {
	s := c.s
	cfg := s.Store.Get()
	acct, ok := cfg.Accounts[account]
	if !ok {
		s.Audit.Log(audit.Event{Actor: c.user(), ActorType: "user", Event: "authz",
			Repo: repoID, Result: "denied", Detail: fmt.Sprintf("unknown account %q", account)})
		return "", fmt.Errorf("unknown account %q", account)
	}
	if err := s.Repos.TryLock(repoID, c.sid(), c.user()); err != nil {
		s.Audit.Log(audit.Event{Actor: c.user(), ActorType: "user", Event: "authz",
			Repo: repoID, Session: c.sid(), Result: "denied", Detail: err.Error()})
		return "", err
	}
	defer s.Repos.Release(repoID, c.sid())

	if _, err := s.Repos.Precheck(repoID); err != nil {
		s.Audit.Log(audit.Event{Actor: c.user(), ActorType: "user", Event: "tool",
			Repo: repoID, Result: "error", Detail: err.Error()})
		return "", err
	}

	cmd, err := build()
	if err != nil {
		return "", err
	}
	out, code, execErr := s.execGit(ctx, repoID, account, acct, cmd)
	if execErr != nil {
		return "", execErr
	}
	s.Repos.Touch(repoID)
	detail := fmt.Sprintf("exit=%d cmd=%s", code, strings.Join(cmd, " "))
	if len(detail) > 2048 {
		detail = detail[:2048]
	}
	s.Audit.Log(audit.Event{Actor: c.user(), ActorType: "user", Event: "tool",
		Repo: repoID, Tool: cmd[1], Session: c.sid(), Account: account,
		Result: map[bool]string{true: "ok", false: "error"}[code == 0],
		Detail: detail})
	if code != 0 {
		return "", fmt.Errorf("git %s failed (exit %d): %s", cmd[1], code, sanitizeText(out))
	}
	return sanitizeText(out), nil
}

// runClone clones a GitHub repository into its workspace target, or fetches
// it when it is already a valid clone. It is the only tool that downloads.
func (c *callCtx) runClone(ctx context.Context, repoID, url, account string) (string, error) {
	s := c.s
	cfg := s.Store.Get()
	acct, ok := cfg.Accounts[account]
	if !ok {
		s.Audit.Log(audit.Event{Actor: c.user(), ActorType: "user", Event: "authz",
			Repo: repoID, Result: "denied", Detail: fmt.Sprintf("unknown account %q", account)})
		return "", fmt.Errorf("unknown account %q", account)
	}
	host, _, parseOK := gittools.ParseGitURL(url)
	if !parseOK || !strings.EqualFold(host, cfg.Server.GitHubHost) {
		s.Audit.Log(audit.Event{Actor: c.user(), ActorType: "user", Event: "authz",
			Repo: repoID, Result: "denied", Detail: "clone url host is not the configured host"})
		return "", fmt.Errorf("clone url host must be %s", cfg.Server.GitHubHost)
	}
	if err := s.Repos.TryLock(repoID, c.sid(), c.user()); err != nil {
		s.Audit.Log(audit.Event{Actor: c.user(), ActorType: "user", Event: "authz",
			Repo: repoID, Session: c.sid(), Result: "denied", Detail: err.Error()})
		return "", err
	}
	defer s.Repos.Release(repoID, c.sid())

	// Already a valid clone: refresh instead of re-downloading.
	if _, perr := s.Repos.Precheck(repoID); perr == nil {
		out, code, execErr := s.execGit(ctx, repoID, account, acct, []string{"git", "fetch", "--all", "--prune"})
		if execErr != nil {
			return "", execErr
		}
		s.Repos.Touch(repoID)
		if code != 0 {
			return "", fmt.Errorf("git fetch failed (exit %d): %s", code, sanitizeText(out))
		}
		s.Audit.Log(audit.Event{Actor: c.user(), ActorType: "user", Event: "tool",
			Repo: repoID, Session: c.sid(), Account: account, Tool: "clone",
			Result: "ok", Detail: "already cloned; fetched"})
		return sanitizeText(out), nil
	} else if errors.Is(perr, repo.ErrRemoteMismatch) {
		// a clone exists but points at a different host: re-point it instead
		// of re-downloading.
		return "", fmt.Errorf("workspace already cloned with a different origin; use git_set_remote to point it at %s", url)
	}

	if _, err := s.Repos.EnsureDir(repoID); err != nil {
		return "", err
	}
	out, code, execErr := s.execGit(ctx, repoID, account, acct, []string{"git", "clone", url, "."})
	if execErr != nil {
		return "", execErr
	}
	if code != 0 {
		return "", fmt.Errorf("git clone failed (exit %d): %s", code, sanitizeText(out))
	}
	s.Repos.Touch(repoID)
	s.Audit.Log(audit.Event{Actor: c.user(), ActorType: "user", Event: "tool",
		Repo: repoID, Session: c.sid(), Account: account, Tool: "clone",
		Result: "ok", Detail: "workspace cloned"})
	return sanitizeText(out), nil
}

// runSetRemote points a cloned workspace's origin at a new (host-validated)
// URL, adding the remote when it is missing.
func (c *callCtx) runSetRemote(ctx context.Context, repoID, url, account string) (string, error) {
	s := c.s
	cfg := s.Store.Get()
	if _, ok := cfg.Accounts[account]; !ok {
		s.Audit.Log(audit.Event{Actor: c.user(), ActorType: "user", Event: "authz",
			Repo: repoID, Result: "denied", Detail: fmt.Sprintf("unknown account %q", account)})
		return "", fmt.Errorf("unknown account %q", account)
	}
	if err := s.Repos.TryLock(repoID, c.sid(), c.user()); err != nil {
		s.Audit.Log(audit.Event{Actor: c.user(), ActorType: "user", Event: "authz",
			Repo: repoID, Session: c.sid(), Result: "denied", Detail: err.Error()})
		return "", err
	}
	defer s.Repos.Release(repoID, c.sid())

	out, err := s.Repos.SetOrigin(repoID, url)
	if err != nil {
		s.Audit.Log(audit.Event{Actor: c.user(), ActorType: "user", Event: "tool",
			Repo: repoID, Session: c.sid(), Account: account, Tool: "set_remote",
			Result: "error", Detail: err.Error()})
		return "", err
	}
	s.Repos.Touch(repoID)
	s.Audit.Log(audit.Event{Actor: c.user(), ActorType: "user", Event: "tool",
		Repo: repoID, Session: c.sid(), Account: account, Tool: "set_remote",
		Result: "ok", Detail: "origin -> " + repo.SanitizeURL(url)})
	return sanitizeText(out), nil
}
