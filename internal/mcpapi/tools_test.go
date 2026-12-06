package mcpapi

import (
	"context"
	"strings"
	"testing"
)

// owner is the single MCP operator identity used by the test server.
func ownerCall(srv *Server, repo, account string, extra map[string]any) map[string]any {
	a := map[string]any{"repo": repo, "account": account}
	for k, v := range extra {
		a[k] = v
	}
	return a
}

func TestUnknownAccountRejected(t *testing.T) {
	srv, _ := newTestServer(t)
	def, ok := srv.toolByName("git_status")
	if !ok {
		t.Fatal("git_status tool not registered")
	}
	c := &callCtx{s: srv, sess: &mcpSession{ID: "s1", User: "owner"}}
	_, err := def.Run(context.Background(), c, ownerCall(srv, "acme/repo", "nope", nil))
	if err == nil || !strings.Contains(err.Error(), "unknown account") {
		t.Fatalf("expected unknown-account rejection, got %v", err)
	}
}

func TestRepoPathTraversalRejected(t *testing.T) {
	srv, _ := newTestServer(t)
	def, ok := srv.toolByName("git_status")
	if !ok {
		t.Fatal("git_status tool not registered")
	}
	c := &callCtx{s: srv, sess: &mcpSession{ID: "s1", User: "owner"}}
	_, err := def.Run(context.Background(), c, ownerCall(srv, "../../etc", "work", nil))
	if err == nil {
		t.Fatal("expected path traversal to be rejected")
	}
}

func TestRunGitDangerousArgsRejected(t *testing.T) {
	srv, _ := newTestServer(t)
	def, ok := srv.toolByName("run_git")
	if !ok {
		t.Fatal("run_git tool not registered")
	}
	c := &callCtx{s: srv, sess: &mcpSession{ID: "s1", User: "owner"}}
	for _, args := range [][]any{
		{"git", "push", "origin", "main", "--force"},
		{"git", "push", "origin", "+main"},
		{"git", "remote", "set-url", "origin", "git@evil.com:x/y.git"},
		{"git", "grep", "x", "-O"},
	} {
		_, err := def.Run(context.Background(), c, ownerCall(srv, "acme/repo", "work", map[string]any{"args": args}))
		if err == nil {
			t.Fatalf("expected rejection for %v", args)
		}
	}
}
