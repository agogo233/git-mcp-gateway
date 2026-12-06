package mcpapi

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/local/git-mcp-gateway/internal/audit"
	"github.com/local/git-mcp-gateway/internal/auth"
	"github.com/local/git-mcp-gateway/internal/config"
	"github.com/local/git-mcp-gateway/internal/repo"
	"golang.org/x/crypto/bcrypt"
)

// testTokens carries the plaintext credentials used by the test store.
type testTokens struct {
	mcp   string
	admin string
}

// newTestServer builds an mcpapi.Server backed by a real hot-reload store with
// two accounts (work, personal) and a mounted workspace. The agent pool is
// intentionally absent: tests that exercise validation never reach git exec.
func newTestServer(t *testing.T) (*Server, testTokens) {
	t.Helper()
	tokens := testTokens{mcp: "mcp-tok", admin: "admin-tok"}
	dir := t.TempDir()
	ws := t.TempDir()

	hash := func(s string) string {
		h, err := bcrypt.GenerateFromPassword([]byte(s), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		return string(h)
	}
	files := map[string]string{
		"server.yaml": "server:\n  addr: \":8443\"\n  socket_dir: " +
			filepath.Join(t.TempDir(), "agents") + "\n  audit_file: " + filepath.Join(t.TempDir(), "audit.jsonl") +
			"\nworkspace_root: " + ws + "\n",
		"accounts.yaml": "accounts:\n  work:\n    display_name: Alice Work\n    email: work@corp.com\n    key_file: /keys/work.age\n  personal:\n    display_name: Alice\n    email: personal@corp.com\n    key_file: /keys/personal.age\nmcp_token_hash: \"" +
			hash(tokens.mcp) + "\"\nadmin_token_hash: \"" + hash(tokens.admin) + "\"\n",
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
	authn := auth.New(store)
	repos := repo.New(store)
	return New(store, authn, auditL, repos, nil, "test"), tokens
}
