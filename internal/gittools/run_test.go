package gittools

import (
	"testing"
)

func TestCheckRunArgs(t *testing.T) {
	allowed := [][]string{
		{"git", "log", "--oneline", "-n", "5"},
		{"git", "status"},
		{"git", "diff", "--staged"},
		{"git", "push", "origin", "feature/x"},
		{"git", "branch", "new-branch"},
		{"git", "remote", "-v"},
		{"git", "remote", "get-url", "origin"},
		{"git", "fetch", "--prune"},
		{"git", "fetch", "origin"},
		{"git", "stash", "list"},
		{"git", "stash", "push", "-m", "wip"},
		{"git", "checkout", "main"},
		{"git", "restore", "--staged", "src/x"},
		{"git", "cherry-pick", "-x", "abc"},
		{"git", "log", "--oneline"},
		{"git", "fetch", "origin"},
		{"git", "fetch", "--all", "--prune"},
		{"git", "pull", "origin", "main"},
		{"git", "push", "origin", "HEAD:main"},
	}
	for _, a := range allowed {
		if err := CheckRunArgs(a); err != nil {
			t.Fatalf("expected %v allowed, got %v", a, err)
		}
	}
	denied := [][]string{
		{"git", "push", "--force", "origin", "main"},
		{"git", "push", "origin", ":main"},
		{"git", "push", "origin", "+main"},
		{"git", "push", "--force-with-lease", "origin", "main"},
		{"git", "push", "--force-with-lease=main:abc", "origin", "main"},
		{"git", "push", "--mirror"},
		{"git", "fetch", "+refs/heads/main:refs/remotes/origin/main"},
		{"git", "remote", "set-url", "origin", "git@evil.com:x/y.git"},
		{"git", "remote", "add", "upstream", "git@github.com:o/r.git"},
		{"git", "remote", "rename", "origin", "upstream"},
		{"git", "reset", "--hard", "HEAD~1"},
		{"git", "commit", "--amend"},
		{"git", "clean", "-fd"},
		{"git", "config", "user.name", "evil"},
		{"git", "submodule", "update", "--init"},
		{"git", "tag", "-d", "v1"},
		{"git", "branch", "-d", "x"},
		{"git", "stash", "clear"},
		{"git", "stash", "drop"},
		{"git", "checkout", "--", "."},
		{"git", "checkout", "."},
		{"git", "restore", "."},
		{"git", "switch", "--discard-changes", "main"},
		{"git", "grep", "-O", "sh"},
		{"git", "grep", "--open-files-in-pager", "sh"},
		{"git", "grep", "--open-files-in-pager=sh"},
		{"git", "rebase", "main", "-x", "sh"},
		{"git", "rebase", "main", "--exec", "sh"},
		{"git", "rebase", "main", "--exec=sh"},
		{"git", "fetch", "--upload-pack=sh", "origin"},
		{"git", "push", "--receive-pack=sh", "origin", "main"},
		{"git", "fetch", "git@github.com:org/other.git"},
		{"git", "fetch", "https://github.com/org/other.git"},
		{"git", "fetch", "github.com:org/other.git"},
		{"git", "pull", "git@github.com:org/other.git"},
		{"git", "push", "git@github.com:org/other.git", "main"},
		{"ls", "-la"},
		{"git"},
	}
	for _, a := range denied {
		if err := CheckRunArgs(a); err == nil {
			t.Fatalf("expected %v denied", a)
		}
	}
}

func TestValidateRefName(t *testing.T) {
	if err := ValidateRefName("feature/x"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "-x", "a b", "a..b", "a:b"} {
		if err := ValidateRefName(bad); err == nil {
			t.Fatalf("expected %q denied", bad)
		}
	}
}

func TestValidateRelPath(t *testing.T) {
	if err := ValidateRelPath("src/main.go"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "/etc/passwd", "../secret"} {
		if err := ValidateRelPath(bad); err == nil {
			t.Fatalf("expected %q denied", bad)
		}
	}
}
