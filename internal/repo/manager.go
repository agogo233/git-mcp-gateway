// Package repo manages the persistent workspace directories: path resolution
// against a mounted root, remote/host pre-checks, health repair and the
// per-repository session mutex.
package repo

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/local/git-mcp-gateway/internal/config"
	"github.com/local/git-mcp-gateway/internal/gittools"
)

// Sentinel errors surfaced to agents with actionable messages.
var (
	ErrNotCloned      = errors.New("workspace directory is not cloned yet")
	ErrLocked         = errors.New("repository is busy in another session")
	ErrRemoteMismatch = errors.New("workspace git remote does not point at the configured host")
)

// LockState describes who currently holds a repository.
type LockState struct {
	Repo      string    `json:"repo"`
	SessionID string    `json:"session_id"`
	User      string    `json:"user"`
	Acquired  time.Time `json:"acquired"`
	LastUsed  time.Time `json:"last_used"`
}

// Manager guards persistent workspaces and their session locks.
type Manager struct {
	store *config.Store

	mu    sync.Mutex
	locks map[string]*LockState // key: workspace-relative repo path
}

// New builds the manager.
func New(store *config.Store) *Manager {
	return &Manager{store: store, locks: map[string]*LockState{}}
}

// Resolve maps a workspace-relative repository path to its absolute host
// path, refusing absolute paths and any form of directory traversal.
func (m *Manager) Resolve(repo string) (string, error) {
	cfg := m.store.Get()
	if !filepath.IsAbs(cfg.WorkspaceRoot) {
		return "", fmt.Errorf("workspace root %q must be an absolute path", cfg.WorkspaceRoot)
	}
	if repo == "" {
		return "", errors.New("repo path must not be empty")
	}
	if filepath.IsAbs(repo) {
		return "", fmt.Errorf("repo path %q must be relative to the workspace root", repo)
	}
	for _, seg := range strings.Split(repo, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("repo path %q must stay inside the workspace root", repo)
		}
	}
	return filepath.Join(filepath.Clean(cfg.WorkspaceRoot), filepath.FromSlash(repo)), nil
}

// Precheck validates the persistent workspace before a git command runs: the
// directory exists, is a clone, its origin points at the configured host and
// there is no stale git lock. It returns the origin URL for callers that
// need it and never mutates the workspace.
func (m *Manager) Precheck(repo string) (string, error) {
	path, err := m.Resolve(repo)
	if err != nil {
		return "", err
	}
	cfg := m.store.Get()
	if _, err := os.Stat(path); err != nil {
		return "", fmt.Errorf("workspace directory missing: %w", err)
	}
	gitDir := filepath.Join(path, ".git")
	if _, err := os.Stat(gitDir); err != nil {
		return "", ErrNotCloned
	}
	url, ok := readOriginURL(gitDir)
	if !ok {
		return "", fmt.Errorf("no origin remote configured in %s", gitDir)
	}
	host, _, parseOK := gittools.ParseGitURL(url)
	if !parseOK || !strings.EqualFold(host, cfg.Server.GitHubHost) {
		return url, fmt.Errorf("%w: origin=%s want host %s", ErrRemoteMismatch, SanitizeURL(url), cfg.Server.GitHubHost)
	}
	if _, err := os.Stat(filepath.Join(gitDir, "index.lock")); err == nil {
		return url, fmt.Errorf("stale .git/index.lock present; run the workspace repair tool first")
	}
	return url, nil
}

// OriginURL returns the origin remote of a cloned workspace, if any.
func (m *Manager) OriginURL(repo string) (string, bool) {
	path, err := m.Resolve(repo)
	if err != nil {
		return "", false
	}
	url, ok := readOriginURL(filepath.Join(path, ".git"))
	return url, ok
}

// Cloned reports whether the workspace is an initialized git repository
// (directory plus .git present), independent of remote validity.
func (m *Manager) Cloned(repo string) bool {
	path, err := m.Resolve(repo)
	if err != nil {
		return false
	}
	if _, err := os.Stat(path); err != nil {
		return false
	}
	_, err = os.Stat(filepath.Join(path, ".git"))
	return err == nil
}

// EnsureDir creates the clone target directory (the gateway runs with a
// read-write mount of the workspace root).
func (m *Manager) EnsureDir(repo string) (string, error) {
	abs, err := m.Resolve(repo)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return "", fmt.Errorf("workspace directory: %w", err)
	}
	return abs, nil
}

// FixWorkspace removes stale git lock files so the next command can proceed.
func (m *Manager) FixWorkspace(repo string) ([]string, error) {
	path, err := m.Resolve(repo)
	if err != nil {
		return nil, err
	}
	gitDir := filepath.Join(path, ".git")
	var removed []string
	candidates := []string{
		filepath.Join(gitDir, "index.lock"),
		filepath.Join(gitDir, "HEAD.lock"),
		filepath.Join(gitDir, "config.lock"),
	}
	for _, c := range candidates {
		if err := os.Remove(c); err == nil {
			removed = append(removed, filepath.Base(c))
		}
	}
	return removed, nil
}

// ResetWorkspace force-resets the persistent workspace to the last committed
// state, discarding uncommitted changes; with clean it also removes untracked
// files. It is the admin console's only sanctioned big reset: it refuses to
// run while a session holds the repository lock and cleans stale git lock
// files first so the reset cannot fail on a dead process's leftovers.
func (m *Manager) ResetWorkspace(repo string, clean bool) ([]string, error) {
	path, err := m.Resolve(repo)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(path, ".git")); err != nil {
		return nil, ErrNotCloned
	}
	// Occupy the repository lock for the whole reset, so no session can
	// start working in the workspace while it is being reset.
	if err := m.TryLock(repo, "admin-reset", "admin"); err != nil {
		return nil, fmt.Errorf("%w: unlock the session before resetting the workspace", ErrLocked)
	}
	defer m.Release(repo, "admin-reset")
	if _, err := m.FixWorkspace(repo); err != nil {
		return nil, err
	}
	cmds := [][]string{
		{"git", "-C", path, "reset", "--hard"},
	}
	if clean {
		cmds = append(cmds, []string{"git", "-C", path, "clean", "-fd"})
	}
	var out []string
	for _, c := range cmds {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		cmd := exec.CommandContext(ctx, c[0], c[1:]...)
		data, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			return out, fmt.Errorf("git %s failed: %s", strings.Join(c[2:], " "), strings.TrimSpace(string(data)))
		}
		out = append(out, strings.TrimSpace(string(data)))
	}
	return out, nil
}

// TryLock acquires the repository mutex for a session. It fails immediately
// when another live session holds the repository.
func (m *Manager) TryLock(repo, sessionID, user string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.locks[repo]; ok && l.SessionID != sessionID {
		return fmt.Errorf("%w: held by session %s (user %s) since %s",
			ErrLocked, l.SessionID, l.User, l.Acquired.Format(time.RFC3339))
	}
	now := time.Now()
	if l, ok := m.locks[repo]; ok && l.SessionID == sessionID {
		l.LastUsed = now
		return nil
	}
	m.locks[repo] = &LockState{Repo: repo, SessionID: sessionID, User: user, Acquired: now, LastUsed: now}
	return nil
}

// Touch refreshes the last-used timestamp of a held lock.
func (m *Manager) Touch(repo string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.locks[repo]; ok {
		l.LastUsed = time.Now()
	}
}

// Release drops the lock if it belongs to the given session.
func (m *Manager) Release(repo, sessionID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.locks[repo]; ok && l.SessionID == sessionID {
		delete(m.locks, repo)
	}
}

// ReleaseSession drops every lock held by a session.
func (m *Manager) ReleaseSession(sessionID string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var freed []string
	for k, l := range m.locks {
		if l.SessionID == sessionID {
			delete(m.locks, k)
			freed = append(freed, k)
		}
	}
	return freed
}

// Snapshot lists current locks (admin console).
func (m *Manager) Snapshot() []LockState {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]LockState, 0, len(m.locks))
	for _, l := range m.locks {
		out = append(out, *l)
	}
	return out
}

// Expire returns locks idle for longer than ttl (reaper input).
func (m *Manager) Expire(ttl time.Duration) []LockState {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []LockState
	for _, l := range m.locks {
		if time.Since(l.LastUsed) > ttl {
			out = append(out, *l)
		}
	}
	return out
}

// SetOrigin points a cloned workspace's origin at a host-validated URL, adding
// the remote when it is missing. The caller is responsible for holding the
// repository lock.
func (m *Manager) SetOrigin(repo, url string) (string, error) {
	cfg := m.store.Get()
	host, _, ok := gittools.ParseGitURL(url)
	if !ok || !strings.EqualFold(host, cfg.Server.GitHubHost) {
		return "", fmt.Errorf("remote url host must be %s", cfg.Server.GitHubHost)
	}
	abs, err := m.Resolve(repo)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(abs, ".git")); err != nil {
		return "", ErrNotCloned
	}
	var args []string
	if _, has := m.OriginURL(repo); has {
		args = []string{"git", "-C", abs, "remote", "set-url", "origin", url}
	} else {
		args = []string{"git", "-C", abs, "remote", "add", "origin", url}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := runGitOutput(ctx, args...)
	if err != nil {
		return out, err
	}
	return out, nil
}

// runGitOutput runs a git command and returns its trimmed combined output.
func runGitOutput(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	data, err := cmd.CombinedOutput()
	out := strings.TrimSpace(string(data))
	if err != nil {
		return out, fmt.Errorf("git %s failed: %w", strings.Join(args[2:], " "), err)
	}
	return out, nil
}

// readOriginURL extracts the origin URL from a plain .git/config file without
// pulling in an INI dependency.
func readOriginURL(gitDir string) (string, bool) {
	data, err := os.ReadFile(filepath.Join(gitDir, "config"))
	if err != nil {
		return "", false
	}
	section := ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.Trim(line, "[]")
			continue
		}
		if section == `remote "origin"` {
			if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "url" {
				return strings.TrimSpace(v), true
			}
		}
	}
	return "", false
}

// SanitizeURL redacts any embedded credentials before a URL reaches the logs.
func SanitizeURL(url string) string {
	if i := strings.Index(url, "@"); i >= 0 {
		return url[:i] + "@[redacted]"
	}
	return url
}
