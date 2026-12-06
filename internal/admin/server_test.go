package admin

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/local/git-mcp-gateway/internal/audit"
	"github.com/local/git-mcp-gateway/internal/auth"
	"github.com/local/git-mcp-gateway/internal/config"
	"github.com/local/git-mcp-gateway/internal/repo"
	"golang.org/x/crypto/bcrypt"
)

// newTestAdmin builds an admin.Server over a real hot-reload store with one
// account whose key file is a real path.
func newTestAdmin(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	hash := func(s string) string {
		h, err := bcrypt.GenerateFromPassword([]byte(s), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		return string(h)
	}
	keysDir := t.TempDir()
	files := map[string]string{
		"server.yaml": "server:\n  addr: \":8443\"\n  keys_dir: " + keysDir +
			"\nworkspace_root: " + t.TempDir() + "\n",
		"accounts.yaml": "accounts:\n  work:\n    display_name: Alice\n    email: alice@corp.com\n    key_file: " +
			filepath.Join(keysDir, "work.age") +
			"\n  personal:\n    display_name: Alice P\n    email: alice@p.com\n    key_file: " +
			filepath.Join(keysDir, "personal.age") + "\nmcp_token_hash: \"" + hash("tok") + "\"\nadmin_token_hash: \"" + hash("admin") + "\"\n",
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
	auditL, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auditL.Close() })
	return &Server{
		Store: store, Auth: auth.New(store), Audit: auditL,
		Repos: repo.New(store), Version: "test",
	}
}

func TestCreateAccountRejectsBadName(t *testing.T) {
	s := newTestAdmin(t)
	for _, name := range []string{"../evil", "a/b", ".hidden"} {
		body := strings.NewReader(`{"name":"` + name + `","display_name":"X","email":"x@c"}`)
		req := httptest.NewRequest("POST", "/admin/api/accounts", body)
		rec := httptest.NewRecorder()
		s.createAccount(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for name %q, got %d", name, rec.Code)
		}
	}
}

func TestCreateAccountDuplicateRejected(t *testing.T) {
	s := newTestAdmin(t)
	body := strings.NewReader(`{"name":"work","display_name":"X","email":"x@c"}`)
	req := httptest.NewRequest("POST", "/admin/api/accounts", body)
	rec := httptest.NewRecorder()
	s.createAccount(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate account, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestDeleteAccountRemovesKeyFile(t *testing.T) {
	s := newTestAdmin(t)
	keyFile := s.Store.Get().Accounts["work"].KeyFile
	if keyFile == "" {
		t.Fatal("test config must define a key file for work")
	}
	if err := os.WriteFile(keyFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("DELETE", "/admin/api/accounts/work", nil)
	rec := httptest.NewRecorder()
	s.deleteAccount(rec, req, "work")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete failed: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Fatalf("key file should be removed, stat err=%v", err)
	}
	if _, ok := s.Store.Get().Accounts["work"]; ok {
		t.Fatal("account should be gone from config")
	}
}

func TestSetRemoteRejectsForeignHost(t *testing.T) {
	s := newTestAdmin(t)
	// No git repo exists; even before reaching git, host validation rejects a
	// non-configured host with 400.
	body := strings.NewReader(`{"repo":"acme/repo","url":"git@gitlab.com:acme/repo.git"}`)
	req := httptest.NewRequest("POST", "/admin/api/workspace/remote", body)
	rec := httptest.NewRecorder()
	s.setRemote(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for foreign host, got %d: %s", rec.Code, rec.Body.String())
	}
}
