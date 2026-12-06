package mcpapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/local/git-mcp-gateway/internal/audit"
	"github.com/local/git-mcp-gateway/internal/auth"
	"github.com/local/git-mcp-gateway/internal/config"
	"github.com/local/git-mcp-gateway/internal/creds"
	"github.com/local/git-mcp-gateway/internal/repo"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

// execTestMaster is the fixed test-only master key. creds.GlobalMasterKey
// caches the first value it sees process-wide (sync.Once), so every test in
// this package must share one identical key.
var execTestMaster = []byte(strings.Repeat("gmcp", 8)) // 32 bytes

// newExecServer builds a server with a live agent pool and a real encrypted
// account key, so execGit can run git end-to-end (against a fake git binary).
// serverExtra is appended to the server: config block, e.g. to cap
// max_output_bytes. The master key is set in the environment before any
// GlobalMasterKey call can cache it.
func newExecServer(t *testing.T, serverExtra string) (*Server, *audit.Logger, string) {
	t.Helper()
	dir, ws := t.TempDir(), t.TempDir()
	sockDir, auditPath := t.TempDir(), filepath.Join(t.TempDir(), "audit.jsonl")

	t.Setenv("GIT_MCP_MASTER_KEY", base64.StdEncoding.EncodeToString(execTestMaster))

	keyPath := filepath.Join(dir, "work.age")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "work")
	if err != nil {
		t.Fatal(err)
	}
	blob, err := creds.Encrypt(execTestMaster, pem.EncodeToMemory(block))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(blob), 0o600); err != nil {
		t.Fatal(err)
	}

	hash := func(s string) string {
		h, err := bcrypt.GenerateFromPassword([]byte(s), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		return string(h)
	}
	files := map[string]string{
		"server.yaml": "server:\n  addr: \":8443\"\n  socket_dir: " + sockDir +
			"\n  audit_file: " + auditPath + serverExtra + "\nworkspace_root: " + ws + "\n",
		"accounts.yaml": "accounts:\n  work:\n    display_name: Alice Work\n    email: work@corp.com\n    key_file: " + keyPath +
			"\n  personal:\n    display_name: Alice\n    email: personal@corp.com\n    key_file: " + keyPath +
			"\nmcp_token_hash: \"" + hash("mcp-tok") + "\"\nadmin_token_hash: \"" + hash("admin-tok") + "\"\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store, err := config.NewStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	auditL, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auditL.Close() })
	pool, err := creds.NewAgentPool(sockDir)
	if err != nil {
		t.Fatal(err)
	}
	return New(store, auth.New(store), auditL, repo.New(store), pool, "test"), auditL, ws
}

// installFakeGit puts a git shim first on PATH that appends its arguments to a
// log file, prints stdout and exits with the given code. No network and no
// real git binary is involved.
func installFakeGit(t *testing.T, stdout string, exit int) (callsLog string) {
	t.Helper()
	bin := t.TempDir()
	callsLog = filepath.Join(bin, "calls.log")
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\nprintf '%%s\\n' %q\nexit %d\n", callsLog, stdout, exit)
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return callsLog
}

// writeFakeClone creates a workspace directory that looks cloned to
// repo.Manager.Precheck (a .git directory plus an origin remote in config);
// no real git repository is created.
func writeFakeClone(t *testing.T, wsRoot, repoID, origin string) {
	t.Helper()
	gitDir := filepath.Join(wsRoot, filepath.FromSlash(repoID), ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := "[remote \"origin\"]\n\turl = " + origin + "\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readCalls(t *testing.T, callsLog string) []string {
	t.Helper()
	data, err := os.ReadFile(callsLog)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	if len(data) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func ctxFor(s *Server, sid, user string) *callCtx {
	return &callCtx{s: s, sess: &mcpSession{ID: sid, User: user}}
}

// --- execGit -------------------------------------------------------------

func TestExecGitInjectsIdentityAndAgentSocket(t *testing.T) {
	srv, _, _ := newExecServer(t, "")
	bin := t.TempDir()
	out := filepath.Join(bin, "out.txt")
	script := fmt.Sprintf("#!/bin/sh\nenv | grep -E '^(GIT_|SSH_AUTH_SOCK)' > %q\n", out)
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	// the master key must be present in the gateway process itself, so the
	// assertion below only passes if execGit really filters it out
	t.Setenv("GIT_MCP_MASTER_KEY", base64.StdEncoding.EncodeToString(execTestMaster))

	if _, err := srv.Repos.EnsureDir("acme/repo"); err != nil {
		t.Fatal(err)
	}
	acct := srv.Store.Get().Accounts["work"]
	_, code, err := srv.execGit(context.Background(), "acme/repo", "work", acct, []string{"git", "status"})
	if err != nil || code != 0 {
		t.Fatalf("execGit: err=%v code=%d", err, code)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	env := string(data)
	var sock string
	for _, line := range strings.Split(env, "\n") {
		if strings.HasPrefix(line, "SSH_AUTH_SOCK=") {
			sock = strings.TrimPrefix(line, "SSH_AUTH_SOCK=")
		}
	}
	for _, want := range []string{
		"GIT_AUTHOR_NAME=Alice Work", "GIT_AUTHOR_EMAIL=work@corp.com",
		"GIT_COMMITTER_NAME=Alice Work", "GIT_COMMITTER_EMAIL=work@corp.com",
		"GIT_SSH_COMMAND=ssh -o StrictHostKeyChecking=yes",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
	} {
		if !strings.Contains(env, want) {
			t.Errorf("env missing %s:\n%s", want, env)
		}
	}
	if strings.Contains(env, "GIT_MCP_MASTER_KEY") {
		t.Errorf("master key leaked into git subprocess env:\n%s", env)
	}
	if sock == "" {
		t.Fatalf("SSH_AUTH_SOCK not set:\n%s", env)
	}
	if _, err := os.Stat(sock); err != nil {
		t.Errorf("agent socket %q does not exist: %v", sock, err)
	}
	if _, ok := srv.Pool.Get("acct:work"); !ok {
		t.Error("agent session for account work was not registered in the pool")
	}
}

func TestExecGitReportsExitCode(t *testing.T) {
	srv, _, _ := newExecServer(t, "")
	installFakeGit(t, "boom", 3)
	if _, err := srv.Repos.EnsureDir("acme/repo"); err != nil {
		t.Fatal(err)
	}
	acct := srv.Store.Get().Accounts["work"]
	out, code, err := srv.execGit(context.Background(), "acme/repo", "work", acct, []string{"git", "status"})
	if err != nil {
		t.Fatalf("expected exit code reporting without error, got %v", err)
	}
	if code != 3 {
		t.Errorf("exit code = %d, want 3", code)
	}
	if !strings.Contains(out, "boom") {
		t.Errorf("output %q missing fake stdout", out)
	}
}

func TestExecGitBinaryMissing(t *testing.T) {
	srv, _, _ := newExecServer(t, "")
	if _, err := srv.Repos.EnsureDir("acme/repo"); err != nil {
		t.Fatal(err)
	}
	acct := srv.Store.Get().Accounts["work"]
	out, code, err := srv.execGit(context.Background(), "acme/repo", "work", acct, []string{"definitely-missing-binary-xyz", "arg"})
	if err == nil || !strings.Contains(err.Error(), "run git") {
		t.Fatalf("expected start error, got err=%v out=%q code=%d", err, out, code)
	}
	if code != -1 {
		t.Errorf("code = %d, want -1", code)
	}
}

func TestExecGitOutputCapped(t *testing.T) {
	srv, _, _ := newExecServer(t, "\n  max_output_bytes: 16")
	installFakeGit(t, "0123456789abcdefGHIJ", 0)
	if _, err := srv.Repos.EnsureDir("acme/repo"); err != nil {
		t.Fatal(err)
	}
	acct := srv.Store.Get().Accounts["work"]
	out, _, err := srv.execGit(context.Background(), "acme/repo", "work", acct, []string{"git", "status"})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 16 {
		t.Errorf("output length = %d, want capped at 16", len(out))
	}
}

func TestEnsureAccountAgentNilPool(t *testing.T) {
	srv, _ := newTestServer(t)
	acct := srv.Store.Get().Accounts["work"]
	if _, err := srv.ensureAccountAgent("work", acct); err == nil || !strings.Contains(err.Error(), "agent pool is not available") {
		t.Fatalf("expected nil-pool error, got %v", err)
	}
}

// --- runGit --------------------------------------------------------------

func TestRunGitUnknownAccount(t *testing.T) {
	srv, _, _ := newExecServer(t, "")
	c := ctxFor(srv, "s1", "owner")
	if _, err := c.runGit(context.Background(), "acme/repo", "nope", func() ([]string, error) {
		return nil, nil
	}); err == nil || !strings.Contains(err.Error(), "unknown account") {
		t.Fatalf("expected unknown-account rejection, got %v", err)
	}
}

func TestRunGitLockedByOtherSession(t *testing.T) {
	srv, auditL, _ := newExecServer(t, "")
	if err := srv.Repos.TryLock("acme/repo", "s2", "other"); err != nil {
		t.Fatal(err)
	}
	c := ctxFor(srv, "s1", "owner")
	_, err := c.runGit(context.Background(), "acme/repo", "work", func() ([]string, error) {
		return []string{"git", "status"}, nil
	})
	if err == nil || !strings.Contains(err.Error(), repo.ErrLocked.Error()) {
		t.Fatalf("expected lock rejection, got %v", err)
	}
	found := false
	for _, e := range auditL.Recent(10) {
		if e.Event == "authz" && e.Result == "denied" && e.Session == "s1" {
			found = true
		}
	}
	if !found {
		t.Error("denied authz audit event not recorded")
	}
}

func TestRunGitNotCloned(t *testing.T) {
	srv, _, ws := newExecServer(t, "")
	if err := os.MkdirAll(filepath.Join(ws, "acme", "repo"), 0o755); err != nil {
		t.Fatal(err)
	}
	c := ctxFor(srv, "s1", "owner")
	_, err := c.runGit(context.Background(), "acme/repo", "work", func() ([]string, error) {
		return []string{"git", "status"}, nil
	})
	if err == nil || !strings.Contains(err.Error(), "not cloned yet") {
		t.Fatalf("expected not-cloned error, got %v", err)
	}
}

func TestRunGitBuildErrorSkipsExec(t *testing.T) {
	srv, _, _ := newExecServer(t, "")
	callsLog := installFakeGit(t, "", 0)
	writeFakeClone(t, srv.Store.Get().WorkspaceRoot, "acme/repo", "git@github.com:acme/repo.git")
	c := ctxFor(srv, "s1", "owner")
	_, err := c.runGit(context.Background(), "acme/repo", "work", func() ([]string, error) {
		return nil, fmt.Errorf("build refused")
	})
	if err == nil || err.Error() != "build refused" {
		t.Fatalf("expected build error, got %v", err)
	}
	if calls := readCalls(t, callsLog); len(calls) != 0 {
		t.Errorf("git was executed despite build error: %v", calls)
	}
}

func TestRunGitSuccessReleasesLockAndAudits(t *testing.T) {
	srv, auditL, ws := newExecServer(t, "")
	installFakeGit(t, "fake-git-out", 0)
	writeFakeClone(t, ws, "acme/repo", "git@github.com:acme/repo.git")
	c := ctxFor(srv, "s1", "owner")
	out, err := c.runGit(context.Background(), "acme/repo", "work", func() ([]string, error) {
		return []string{"git", "status", "--porcelain"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if out != "fake-git-out\n" {
		t.Errorf("output = %q", out)
	}
	if n := len(srv.Repos.Snapshot()); n != 0 {
		t.Errorf("lock not released, %d held", n)
	}
	found := false
	for _, e := range auditL.Recent(10) {
		if e.Event == "tool" && e.Tool == "status" && e.Account == "work" && e.Result == "ok" {
			found = true
		}
	}
	if !found {
		t.Error("tool audit event not recorded")
	}
}

func TestRunGitGitFailure(t *testing.T) {
	srv, _, ws := newExecServer(t, "")
	installFakeGit(t, "boom", 128)
	writeFakeClone(t, ws, "acme/repo", "git@github.com:acme/repo.git")
	c := ctxFor(srv, "s1", "owner")
	_, err := c.runGit(context.Background(), "acme/repo", "work", func() ([]string, error) {
		return []string{"git", "status"}, nil
	})
	if err == nil || !strings.Contains(err.Error(), "failed (exit 128)") {
		t.Fatalf("expected git failure error, got %v", err)
	}
}

// --- runClone ------------------------------------------------------------

func TestRunCloneRejectsForeignURLs(t *testing.T) {
	srv, _, _ := newExecServer(t, "")
	c := ctxFor(srv, "s1", "owner")
	for _, url := range []string{
		"git@evil.com:acme/repo.git",
		"https://github.com.evil.com/acme/repo.git",
		"ext::sh -c touch /tmp/pwned",
		"/etc/passwd",
	} {
		if _, err := c.runClone(context.Background(), "acme/repo", url, "work"); err == nil ||
			!strings.Contains(err.Error(), "clone url host must be github.com") {
			t.Errorf("url %q: expected host rejection, got %v", url, err)
		}
	}
}

func TestRunCloneRefreshesExistingClone(t *testing.T) {
	srv, auditL, ws := newExecServer(t, "")
	callsLog := installFakeGit(t, "fake-fetch-out", 0)
	writeFakeClone(t, ws, "acme/repo", "git@github.com:acme/repo.git")
	c := ctxFor(srv, "s1", "owner")
	out, err := c.runClone(context.Background(), "acme/repo", "git@github.com:acme/repo.git", "work")
	if err != nil {
		t.Fatal(err)
	}
	if out != "fake-fetch-out\n" {
		t.Errorf("output = %q", out)
	}
	calls := readCalls(t, callsLog)
	if len(calls) != 1 || calls[0] != "fetch --all --prune" {
		t.Errorf("git calls = %v, want fetch --all --prune", calls)
	}
	found := false
	for _, e := range auditL.Recent(10) {
		if e.Tool == "clone" && e.Detail == "already cloned; fetched" && e.Result == "ok" {
			found = true
		}
	}
	if !found {
		t.Error("refresh audit event not recorded")
	}
}

func TestRunCloneFetchFailure(t *testing.T) {
	srv, _, ws := newExecServer(t, "")
	installFakeGit(t, "boom", 1)
	writeFakeClone(t, ws, "acme/repo", "git@github.com:acme/repo.git")
	c := ctxFor(srv, "s1", "owner")
	_, err := c.runClone(context.Background(), "acme/repo", "git@github.com:acme/repo.git", "work")
	if err == nil || !strings.Contains(err.Error(), "git fetch failed (exit 1)") {
		t.Fatalf("expected fetch failure, got %v", err)
	}
}

func TestRunCloneRemoteMismatch(t *testing.T) {
	srv, _, ws := newExecServer(t, "")
	installFakeGit(t, "", 0)
	writeFakeClone(t, ws, "acme/repo", "git@evil.com:acme/repo.git")
	c := ctxFor(srv, "s1", "owner")
	_, err := c.runClone(context.Background(), "acme/repo", "git@github.com:acme/repo.git", "work")
	if err == nil || !strings.Contains(err.Error(), "use git_set_remote") {
		t.Fatalf("expected remote-mismatch guidance, got %v", err)
	}
}

func TestRunCloneFresh(t *testing.T) {
	srv, _, ws := newExecServer(t, "")
	callsLog := installFakeGit(t, "fake-clone-out", 0)
	c := ctxFor(srv, "s1", "owner")
	out, err := c.runClone(context.Background(), "acme/repo", "git@github.com:acme/repo.git", "work")
	if err != nil {
		t.Fatal(err)
	}
	if out != "fake-clone-out\n" {
		t.Errorf("output = %q", out)
	}
	calls := readCalls(t, callsLog)
	if len(calls) != 1 || calls[0] != "clone git@github.com:acme/repo.git ." {
		t.Errorf("git calls = %v, want clone into cwd", calls)
	}
	if fi, serr := os.Stat(filepath.Join(ws, "acme", "repo")); serr != nil || !fi.IsDir() {
		t.Errorf("clone target directory not created: %v", serr)
	}
}

func TestRunCloneFreshFailure(t *testing.T) {
	srv, _, _ := newExecServer(t, "")
	installFakeGit(t, "boom", 128)
	c := ctxFor(srv, "s1", "owner")
	_, err := c.runClone(context.Background(), "acme/repo", "git@github.com:acme/repo.git", "work")
	if err == nil || !strings.Contains(err.Error(), "git clone failed (exit 128)") {
		t.Fatalf("expected clone failure, got %v", err)
	}
}

// --- runSetRemote ----------------------------------------------------------

func TestRunSetRemoteUpdatesOrigin(t *testing.T) {
	srv, auditL, ws := newExecServer(t, "")
	callsLog := installFakeGit(t, "fake-url-out", 0)
	writeFakeClone(t, ws, "acme/repo", "git@github.com:acme/repo.git")
	c := ctxFor(srv, "s1", "owner")
	out, err := c.runSetRemote(context.Background(), "acme/repo", "git@github.com:acme/other.git", "work")
	if err != nil {
		t.Fatal(err)
	}
	if out != "fake-url-out" {
		t.Errorf("output = %q", out)
	}
	calls := readCalls(t, callsLog)
	if len(calls) != 1 || !strings.Contains(calls[0], "remote set-url origin git@github.com:acme/other.git") {
		t.Errorf("git calls = %v, want set-url", calls)
	}
	found := false
	for _, e := range auditL.Recent(10) {
		if e.Tool == "set_remote" && e.Result == "ok" && strings.Contains(e.Detail, "git@[redacted]") {
			found = true
		}
	}
	if !found {
		t.Error("set_remote audit event not recorded")
	}
}

func TestRunSetRemoteAddsOrigin(t *testing.T) {
	srv, _, ws := newExecServer(t, "")
	callsLog := installFakeGit(t, "", 0)
	gitDir := filepath.Join(ws, "acme", "repo", ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	c := ctxFor(srv, "s1", "owner")
	if _, err := c.runSetRemote(context.Background(), "acme/repo", "git@github.com:acme/repo.git", "work"); err != nil {
		t.Fatal(err)
	}
	calls := readCalls(t, callsLog)
	if len(calls) != 1 || !strings.Contains(calls[0], "remote add origin git@github.com:acme/repo.git") {
		t.Errorf("git calls = %v, want remote add", calls)
	}
}

func TestRunSetRemoteRejectsForeignURL(t *testing.T) {
	srv, _, _ := newExecServer(t, "")
	c := ctxFor(srv, "s1", "owner")
	if _, err := c.runSetRemote(context.Background(), "acme/repo", "git@evil.com:acme/repo.git", "work"); err == nil ||
		!strings.Contains(err.Error(), "remote url host must be github.com") {
		t.Fatalf("expected host rejection, got %v", err)
	}
	if n := len(srv.Repos.Snapshot()); n != 0 {
		t.Errorf("lock not released after rejection, %d held", n)
	}
}

func TestRunSetRemoteNotCloned(t *testing.T) {
	srv, _, _ := newExecServer(t, "")
	installFakeGit(t, "", 0)
	c := ctxFor(srv, "s1", "owner")
	if _, err := c.runSetRemote(context.Background(), "acme/repo", "git@github.com:acme/repo.git", "work"); err == nil ||
		!strings.Contains(err.Error(), "not cloned yet") {
		t.Fatalf("expected not-cloned error, got %v", err)
	}
}
