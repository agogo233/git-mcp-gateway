package repo

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/local/git-mcp-gateway/internal/config"
)

// setup writes a real configuration directory and returns a hot-reload store,
// exercising the production loading path.
func setup(t *testing.T, workspaceRoot string) *config.Store {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"server.yaml":   "server:\n  addr: \":8443\"\nworkspace_root: " + workspaceRoot + "\n",
		"accounts.yaml": "accounts:\n  work:\n    display_name: Alice\n    email: alice@corp.com\n    key_file: /keys/work.age\nmcp_token_hash: \"$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy\"\nadmin_token_hash: \"$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy\"\n",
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
	return store
}

func TestResolve(t *testing.T) {
	ws := t.TempDir()
	m := New(setup(t, ws))
	abs, err := m.Resolve("acme/repo")
	if err != nil {
		t.Fatalf("resolve valid path: %v", err)
	}
	if abs != filepath.Join(ws, "acme", "repo") {
		t.Fatalf("resolve = %q, want %q", abs, filepath.Join(ws, "acme", "repo"))
	}
	for _, bad := range []string{"", "/abs/path", "../escape", "a/../b"} {
		if _, err := m.Resolve(bad); err == nil {
			t.Fatalf("expected error for repo path %q", bad)
		}
	}
}

func writeOrigin(t *testing.T, repoDir, url string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".git", "config"),
		[]byte("[remote \"origin\"]\n\turl = "+url+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPrecheckAndLocks(t *testing.T) {
	repoRel := "acme/proj1"
	ws := t.TempDir()
	repoDir := filepath.Join(ws, "acme", "proj1")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	m := New(setup(t, ws))

	// not cloned yet
	if _, err := m.Precheck(repoRel); !errors.Is(err, ErrNotCloned) {
		t.Fatalf("expected ErrNotCloned, got %v", err)
	}
	// fake a clone with a matching remote
	writeOrigin(t, repoDir, "git@github.com:acme/proj1.git")
	if _, err := m.Precheck(repoRel); err != nil {
		t.Fatalf("precheck after clone: %v", err)
	}

	// locks: first session acquires, second is refused
	if err := m.TryLock(repoRel, "s1", "owner"); err != nil {
		t.Fatalf("first lock: %v", err)
	}
	if err := m.TryLock(repoRel, "s2", "owner"); err == nil {
		t.Fatal("expected second lock to fail")
	}
	// same session re-locks fine
	if err := m.TryLock(repoRel, "s1", "owner"); err != nil {
		t.Fatalf("re-lock same session: %v", err)
	}
	// release only drops the owner's lock
	m.Release(repoRel, "s2")
	if len(m.Snapshot()) != 1 {
		t.Fatal("lock should still be held by s1")
	}
	m.Release(repoRel, "s1")
	if len(m.Snapshot()) != 0 {
		t.Fatal("lock should be free")
	}
}

func TestExpire(t *testing.T) {
	repoRel := "acme/proj1"
	ws := t.TempDir()
	m := New(setup(t, ws))
	if err := m.TryLock(repoRel, "s1", "owner"); err != nil {
		t.Fatal(err)
	}
	if got := m.Expire(time.Hour); len(got) != 0 {
		t.Fatal("fresh lock must not expire")
	}
	m.mu.Lock()
	m.locks[repoRel].LastUsed = time.Now().Add(-2 * time.Hour)
	m.mu.Unlock()
	if got := m.Expire(time.Hour); len(got) != 1 {
		t.Fatal("expected expired lock")
	}
}

func TestPrecheckRejectsRemoteMismatch(t *testing.T) {
	repoRel := "acme/proj1"
	ws := t.TempDir()
	repoDir := filepath.Join(ws, "acme", "proj1")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// a look-alike host must fail the host check
	writeOrigin(t, repoDir, "git@evil-github.com:acme/proj1.git")
	m := New(setup(t, ws))
	if _, err := m.Precheck(repoRel); !errors.Is(err, ErrRemoteMismatch) {
		t.Fatalf("expected ErrRemoteMismatch, got %v", err)
	}
}

func TestSetOrigin(t *testing.T) {
	repoRel := "acme/proj1"
	ws := t.TempDir()
	repoDir := filepath.Join(ws, "acme", "proj1")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(dir string, args ...string) {
		cmd := exec.CommandContext(context.Background(), args[0], args[1:]...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
	run(repoDir, "git", "init")
	m := New(setup(t, ws))

	// adding a missing origin
	if _, err := m.SetOrigin(repoRel, "git@github.com:acme/proj1.git"); err != nil {
		t.Fatalf("set origin: %v", err)
	}
	if url, _ := m.OriginURL(repoRel); url != "git@github.com:acme/proj1.git" {
		t.Fatalf("origin = %q", url)
	}
	// changing an existing origin
	if _, err := m.SetOrigin(repoRel, "git@github.com:acme/other.git"); err != nil {
		t.Fatalf("set origin (replace): %v", err)
	}
	if url, _ := m.OriginURL(repoRel); url != "git@github.com:acme/other.git" {
		t.Fatalf("origin = %q", url)
	}
	// a non-configured host is refused
	if _, err := m.SetOrigin(repoRel, "git@gitlab.com:acme/proj1.git"); err == nil {
		t.Fatal("expected host mismatch error")
	}
}

func TestResetWorkspace(t *testing.T) {
	repoRel := "acme/proj1"
	ws := t.TempDir()
	repoDir := filepath.Join(ws, "acme", "proj1")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
		cmd := exec.CommandContext(context.Background(), args[0], args[1:]...)
		cmd.Dir = repoDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
	run("git", "init")
	run("git", "config", "user.name", "Tester")
	run("git", "config", "user.email", "tester@test.com")
	if err := os.WriteFile(filepath.Join(repoDir, "file.txt"), []byte("tracked\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("git", "add", "file.txt")
	run("git", "commit", "-m", "init")

	// dirty the workspace: modify a tracked file and add an untracked one
	if err := os.WriteFile(filepath.Join(repoDir, "file.txt"), []byte("changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "junk.txt"), []byte("junk\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	m := New(setup(t, ws))

	// reset --hard restores tracked files but keeps untracked files
	if _, err := m.ResetWorkspace(repoRel, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(repoDir, "file.txt")); string(got) != "tracked\n" {
		t.Fatalf("tracked file not restored: %q", got)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "junk.txt")); err != nil {
		t.Fatal("untracked file must survive a reset without clean")
	}

	// reset with clean removes untracked files
	if _, err := m.ResetWorkspace(repoRel, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "junk.txt")); !os.IsNotExist(err) {
		t.Fatal("clean should remove untracked files")
	}

	// refused while a session holds the lock
	if err := m.TryLock(repoRel, "s1", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ResetWorkspace(repoRel, false); !errors.Is(err, ErrLocked) {
		t.Fatalf("expected ErrLocked, got %v", err)
	}
	m.Release(repoRel, "s1")

	// refused when the workspace is not cloned
	if _, err := New(setup(t, t.TempDir())).ResetWorkspace(repoRel, false); !errors.Is(err, ErrNotCloned) {
		t.Fatalf("expected ErrNotCloned, got %v", err)
	}
}
