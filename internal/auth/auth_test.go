package auth

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/local/git-mcp-gateway/internal/config"
	"golang.org/x/crypto/bcrypt"
)

// testAuth builds an Authenticator backed by a real hot-reload store with a
// single MCP token (goodTok) and an admin token.
func testAuth(t *testing.T) (*Authenticator, *config.Store) {
	t.Helper()
	dir := t.TempDir()
	userHash, err := bcrypt.GenerateFromPassword([]byte("goodTok"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	adminHash, err := bcrypt.GenerateFromPassword([]byte("adminTok"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"server.yaml":   "server:\n  addr: \":8443\"\nworkspace_root: " + filepath.Join(t.TempDir(), "ws") + "\n",
		"accounts.yaml": "accounts:\n  work:\n    display_name: Alice\n    email: alice@corp.com\n    key_file: /keys/work.age\nmcp_token_hash: \"" + string(userHash) + "\"\nadmin_token_hash: \"" + string(adminHash) + "\"\n",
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
	return New(store), store
}

func TestAuthSuccess(t *testing.T) {
	a, _ := testAuth(t)
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader("{}"))
	r.Header.Set("Authorization", "Bearer goodTok")
	actor, err := a.User(r)
	if err != nil || actor != "owner" {
		t.Fatalf("expected owner, got %q err=%v", actor, err)
	}
	ar := httptest.NewRequest("POST", "/admin", strings.NewReader("{}"))
	ar.Header.Set("Authorization", "Bearer adminTok")
	if err := a.Admin(ar); err != nil {
		t.Fatalf("admin should authenticate, got %v", err)
	}
}

func TestAuthCacheHit(t *testing.T) {
	a, _ := testAuth(t)
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader("{}"))
	r.Header.Set("Authorization", "Bearer goodTok")
	if _, err := a.User(r); err != nil {
		t.Fatalf("first auth should succeed, got %v", err)
	}
	// the second call is served from the cache
	if _, err := a.User(r); err != nil {
		t.Fatalf("cached auth should succeed, got %v", err)
	}
}

func TestAuthCacheInvalidatedOnTokenRotation(t *testing.T) {
	a, store := testAuth(t)
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader("{}"))
	r.Header.Set("Authorization", "Bearer goodTok")
	if _, err := a.User(r); err != nil {
		t.Fatalf("first auth should succeed, got %v", err)
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte("rotated"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(c *config.Config) error {
		c.McpToken = string(newHash)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// the rotation changes the configuration generation, so the stale cache
	// entry must not keep the old token authenticating
	if _, err := a.User(r); err == nil {
		t.Fatal("rotated token must not authenticate via a stale cache entry")
	}
}

func TestAuthRateLimitPerToken(t *testing.T) {
	a, _ := testAuth(t)
	// exhaust the failure budget for one presented token
	for i := 0; i < authFailLimit; i++ {
		r := httptest.NewRequest("POST", "/mcp", strings.NewReader("{}"))
		r.RemoteAddr = "192.0.2.1:1234"
		r.Header.Set("Authorization", "Bearer wrong")
		if _, err := a.User(r); err == nil {
			t.Fatal("bad token must fail")
		}
	}
	// that token is now rate limited
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader("{}"))
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("Authorization", "Bearer wrong")
	if _, err := a.User(r); err == nil {
		t.Fatal("expected rate-limited rejection for the exhausted token")
	}
	// a valid token from the same IP is unaffected
	r2 := httptest.NewRequest("POST", "/mcp", strings.NewReader("{}"))
	r2.RemoteAddr = "192.0.2.1:1234"
	r2.Header.Set("Authorization", "Bearer goodTok")
	if _, err := a.User(r2); err != nil {
		t.Fatalf("valid token from the same IP must not be blocked, got %v", err)
	}
}

func TestAuthRateLimitIPBackstop(t *testing.T) {
	a, _ := testAuth(t)
	// distinct bad tokens exhaust the per-IP backstop
	for i := 0; i < authIPFailLimit; i++ {
		r := httptest.NewRequest("POST", "/mcp", strings.NewReader("{}"))
		r.RemoteAddr = "192.0.2.1:1234"
		r.Header.Set("Authorization", "Bearer wrong-tok-"+strconv.Itoa(i))
		if _, err := a.User(r); err == nil {
			t.Fatal("bad token must fail")
		}
	}
	// the IP backstop now rejects even a valid token from that IP
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader("{}"))
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("Authorization", "Bearer goodTok")
	if _, err := a.User(r); err == nil {
		t.Fatal("expected per-IP backstop rejection after 200 failures")
	}
	// a different IP is unaffected
	r2 := httptest.NewRequest("POST", "/mcp", strings.NewReader("{}"))
	r2.RemoteAddr = "192.0.2.9:9999"
	r2.Header.Set("Authorization", "Bearer goodTok")
	if _, err := a.User(r2); err != nil {
		t.Fatalf("different IP must not be rate limited, got %v", err)
	}
}

func TestAuthRateLimitResetsOnSuccess(t *testing.T) {
	a, _ := testAuth(t)
	// a single failure, then a success from the same IP clears the counter
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader("{}"))
	r.RemoteAddr = "192.0.2.5:1"
	r.Header.Set("Authorization", "Bearer wrong")
	_, _ = a.User(r)
	r2 := httptest.NewRequest("POST", "/mcp", strings.NewReader("{}"))
	r2.RemoteAddr = "192.0.2.5:1"
	r2.Header.Set("Authorization", "Bearer goodTok")
	if _, err := a.User(r2); err != nil {
		t.Fatalf("success should clear the failure counter, got %v", err)
	}
}
