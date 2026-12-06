package config

import (
	"os"
	"path/filepath"
	"testing"
)

func write(dir, name, content string) {
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		panic(err)
	}
}

// baseConfig writes a minimal valid server.yaml + accounts.yaml pair.
func baseConfig(accounts string) (string, func()) {
	dir, err := os.MkdirTemp("", "gmcp-cfg")
	if err != nil {
		panic(err)
	}
	write(dir, "server.yaml", "server:\n  addr: \":8443\"\nworkspace_root: /srv/workspaces\n")
	write(dir, "accounts.yaml", accounts)
	return dir, func() { os.RemoveAll(dir) }
}

const validAccounts = `accounts:
  work:
    display_name: Alice Work
    email: alice@work.com
    key_file: /keys/work.age
mcp_token_hash: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
admin_token_hash: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
`

func TestLoadValid(t *testing.T) {
	dir, clean := baseConfig(validAccounts)
	defer clean()
	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}
	if cfg.Server.Addr != ":8443" {
		t.Fatalf("addr default not applied: %q", cfg.Server.Addr)
	}
	if cfg.WorkspaceRoot != "/srv/workspaces" {
		t.Fatalf("workspace_root = %q", cfg.WorkspaceRoot)
	}
	if _, ok := cfg.Accounts["work"]; !ok {
		t.Fatal("expected account 'work'")
	}
}

func TestLoadRejectsBadAccountName(t *testing.T) {
	dir, clean := baseConfig(`accounts:
  "a/b":
    display_name: X
    email: x@c
    key_file: /keys/k.age
mcp_token_hash: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
admin_token_hash: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
`)
	defer clean()
	if _, err := Load(dir); err == nil {
		t.Fatal("expected validation error for account name with slash")
	}
}

func TestLoadRejectsAccountMissingIdentity(t *testing.T) {
	dir, clean := baseConfig(`accounts:
  work:
    key_file: /keys/work.age
mcp_token_hash: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
admin_token_hash: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
`)
	defer clean()
	if _, err := Load(dir); err == nil {
		t.Fatal("expected validation error for account without display_name/email")
	}
}

func TestLoadRejectsRelativeWorkspaceRoot(t *testing.T) {
	dir, clean := baseConfig(validAccounts)
	defer clean()
	write(dir, "server.yaml", "server:\nworkspace_root: ./relative\n")
	if _, err := Load(dir); err == nil {
		t.Fatal("expected validation error for relative workspace_root")
	}
}

func TestLoadRejectsPlainToken(t *testing.T) {
	dir, clean := baseConfig(`accounts:
  work:
    display_name: A
    email: a@c
    key_file: /keys/work.age
mcp_token_hash: "plain-not-bcrypt"
admin_token_hash: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
`)
	defer clean()
	if _, err := Load(dir); err == nil {
		t.Fatal("expected validation error for non-bcrypt mcp token")
	}
}

func TestLoadRejectsNoAccounts(t *testing.T) {
	dir, clean := baseConfig(`mcp_token_hash: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
admin_token_hash: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
`)
	defer clean()
	if _, err := Load(dir); err == nil {
		t.Fatal("expected validation error when no accounts are defined")
	}
}

func TestServerDefaults(t *testing.T) {
	dir, clean := baseConfig(validAccounts)
	defer clean()
	cfg, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.LockTTL.Seconds() != 30*60 {
		t.Fatalf("LockTTL default = %v, want 30m", cfg.Server.LockTTL)
	}
	if cfg.Server.MaxMCPSessions != 8 {
		t.Fatalf("MaxMCPSessions default = %d, want 8", cfg.Server.MaxMCPSessions)
	}
	if cfg.Server.KeysDir != "/keys" {
		t.Fatalf("KeysDir default = %q, want /keys", cfg.Server.KeysDir)
	}
	if cfg.Server.GitHubHost != "github.com" {
		t.Fatalf("GitHubHost default = %q, want github.com", cfg.Server.GitHubHost)
	}
}

func TestUpdateDeepCopyIsolation(t *testing.T) {
	dir, clean := baseConfig(validAccounts)
	defer clean()
	store, err := NewStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	// mutate on a copy must not leak into what readers see
	if err := store.Update(func(c *Config) error {
		c.Accounts["personal"] = Account{DisplayName: "P", Email: "p@c", KeyFile: "/keys/personal.age"}
		return nil
	}); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if _, ok := store.Get().Accounts["personal"]; !ok {
		t.Fatal("expected update to be visible after successful reload")
	}
	// a failing mutation must not corrupt the live config
	if err := store.Update(func(c *Config) error {
		c.Accounts = nil
		return nil
	}); err == nil {
		t.Fatal("expected validation failure when accounts become empty")
	}
	if len(store.Get().Accounts) == 0 {
		t.Fatal("live config must keep the previous accounts after a rejected change")
	}
}
