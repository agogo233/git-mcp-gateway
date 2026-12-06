// Package admin serves the embedded management console and its JSON API on
// the same port as the MCP endpoint, guarded by the admin token. It manages
// two things: GitHub accounts (key + git identity) and the mounted workspace
// (repository listing, remote management and lock repair).
package admin

import (
	"crypto/ed25519"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/local/git-mcp-gateway/internal/audit"
	"github.com/local/git-mcp-gateway/internal/auth"
	"github.com/local/git-mcp-gateway/internal/config"
	"github.com/local/git-mcp-gateway/internal/creds"
	"github.com/local/git-mcp-gateway/internal/repo"
	"github.com/local/git-mcp-gateway/internal/sanitize"
)

//go:embed all:static
var staticFS embed.FS

// Admin-supplied names must be safe path elements: accounts become
// <keys_dir>/<name>.age files and workspace paths feed the mounted root.
var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// Server is the admin console.
type Server struct {
	Store   *config.Store
	Auth    *auth.Authenticator
	Audit   *audit.Logger
	Repos   *repo.Manager
	Version string
}

// Register wires the console into an http mux under /admin.
func (s *Server) Register(mux *http.ServeMux) {
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/admin/", s.serve)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/admin")
	if strings.HasPrefix(path, "/api/") {
		s.api(w, r, strings.TrimPrefix(path, "/api"))
		return
	}
	if path == "/" || path == "" {
		path = "/index.html"
	}
	data, err := staticFS.ReadFile("static" + path)
	if err != nil {
		// SPA fallback to the page itself
		data, err = staticFS.ReadFile("static/index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
	}
	switch {
	case strings.HasSuffix(path, ".js"):
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	case strings.HasSuffix(path, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
	_, _ = w.Write(data)
}

func (s *Server) api(w http.ResponseWriter, r *http.Request, rest string) {
	if err := s.Auth.Admin(r); err != nil {
		s.Audit.Log(audit.Event{Actor: "-", ActorType: "admin", Event: "authn",
			Result: "denied", Detail: "admin api without valid token: " + r.Method + " " + rest})
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	switch {
	case rest == "overview" && r.Method == http.MethodGet:
		s.overview(w, r)
	case rest == "accounts" && r.Method == http.MethodGet:
		s.listAccounts(w, r)
	case rest == "accounts" && r.Method == http.MethodPost:
		s.createAccount(w, r)
	case strings.HasPrefix(rest, "accounts/") && strings.HasSuffix(rest, "/rotate") && r.Method == http.MethodPost:
		s.rotateAccount(w, r, strings.TrimSuffix(strings.TrimPrefix(rest, "accounts/"), "/rotate"))
	case strings.HasPrefix(rest, "accounts/") && r.Method == http.MethodDelete:
		s.deleteAccount(w, r, strings.TrimPrefix(rest, "accounts/"))
	case rest == "workspace" && r.Method == http.MethodGet:
		s.listWorkspace(w, r)
	case rest == "workspace/remote" && r.Method == http.MethodPost:
		s.setRemote(w, r)
	case rest == "workspace/fix" && r.Method == http.MethodPost:
		s.fixWorkspace(w, r)
	case rest == "workspace/reset" && r.Method == http.MethodPost:
		s.resetWorkspace(w, r)
	case rest == "audit" && r.Method == http.MethodGet:
		s.listAudit(w, r)
	case rest == "locks/unlock" && r.Method == http.MethodPost:
		s.unlock(w, r)
	case rest == "tokens/mcp" && r.Method == http.MethodPost:
		s.rotateMCPToken(w, r)
	case rest == "tokens/admin" && r.Method == http.MethodPost:
		s.rotateAdminToken(w, r)
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

// ---- overview -------------------------------------------------------------

type accountView struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
	KeyFile     string `json:"key_file"`
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	cfg := s.Store.Get()
	accounts := []accountView{}
	for name, a := range cfg.Accounts {
		accounts = append(accounts, accountView{Name: name, DisplayName: a.DisplayName, Email: a.Email, KeyFile: a.KeyFile})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":        s.Version,
		"workspace_root": cfg.WorkspaceRoot,
		"github_host":    cfg.Server.GitHubHost,
		"accounts":       accounts,
		"locks":          s.Repos.Snapshot(),
	})
}

// ---- accounts -------------------------------------------------------------

func (s *Server) listAccounts(w http.ResponseWriter, r *http.Request) {
	cfg := s.Store.Get()
	out := []accountView{}
	for name, a := range cfg.Accounts {
		out = append(out, accountView{Name: name, DisplayName: a.DisplayName, Email: a.Email, KeyFile: a.KeyFile})
	}
	writeJSON(w, http.StatusOK, out)
}

// createAccount adds a GitHub account. With a key it imports the provided
// OpenSSH private key; without one it generates a fresh ed25519 key and
// returns the public key for GitHub registration. Either way the private key
// is sealed with the master key and never stored in plaintext.
func (s *Server) createAccount(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name, DisplayName, Email, Key string
	}
	if err := decode(r, &in); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if err := s.setAccountKey(w, in.Name, in.DisplayName, in.Email, in.Key, true); err != nil {
		return
	}
}

// rotateAccount replaces an account's key (import or, when key is empty,
// generate a new one).
func (s *Server) rotateAccount(w http.ResponseWriter, r *http.Request, name string) {
	var in struct {
		Key string
	}
	if err := decode(r, &in); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	cfg := s.Store.Get()
	acct, ok := cfg.Accounts[name]
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "account not found"})
		return
	}
	if err := s.setAccountKey(w, name, acct.DisplayName, acct.Email, in.Key, false); err != nil {
		return
	}
}

// setAccountKey is the shared create/rotate path: it seals the key material
// and records the account. isNew gates the "already exists" check.
func (s *Server) setAccountKey(w http.ResponseWriter, name, displayName, email, key string, isNew bool) error {
	if !namePattern.MatchString(name) {
		writeJSON(w, 400, map[string]string{"error": "account name must contain only [A-Za-z0-9._-] and start with a letter or digit"})
		return nil
	}
	if displayName == "" || email == "" {
		writeJSON(w, 400, map[string]string{"error": "display_name and email are required"})
		return nil
	}
	cfg := s.Store.Get()
	if isNew {
		if _, exists := cfg.Accounts[name]; exists {
			writeJSON(w, 400, map[string]string{"error": "account already exists"})
			return nil
		}
	}

	master, err := creds.GlobalMasterKey()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return nil
	}
	var keyBytes []byte
	var pubOut, fp string
	if key != "" {
		keyBytes = []byte(key)
		if _, perr := creds.ParseRawPrivateKey(keyBytes); perr != nil {
			writeJSON(w, 400, map[string]string{"error": "key is not a parseable OpenSSH private key"})
			return nil
		}
	} else {
		pub, priv, gerr := ed25519.GenerateKey(rand.Reader)
		if gerr != nil {
			writeJSON(w, 500, map[string]string{"error": gerr.Error()})
			return nil
		}
		block, merr := ssh.MarshalPrivateKey(priv, "git-mcp:"+name)
		if merr != nil {
			writeJSON(w, 500, map[string]string{"error": merr.Error()})
			return nil
		}
		keyBytes = block.Bytes
		sshPub, perr := ssh.NewPublicKey(pub)
		if perr != nil {
			writeJSON(w, 500, map[string]string{"error": perr.Error()})
			return nil
		}
		pubOut = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
		fp = ssh.FingerprintSHA256(sshPub)
	}
	blob, err := creds.Encrypt(master, keyBytes)
	creds.Zero(keyBytes)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return nil
	}

	keyFile := filepath.Join(cfg.Server.KeysDir, name+".age")
	if err := osWriteFile(keyFile, []byte(blob)); err != nil {
		writeJSON(w, 500, map[string]string{"error": "write key file: " + err.Error()})
		return nil
	}
	err = s.Store.Update(func(c *config.Config) error {
		if isNew {
			if _, exists := c.Accounts[name]; exists {
				return fmt.Errorf("account %q already exists", name)
			}
		}
		c.Accounts[name] = config.Account{DisplayName: displayName, Email: email, KeyFile: keyFile}
		return nil
	})
	if err != nil {
		_ = osRemove(keyFile)
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return nil
	}
	if isNew {
		s.audit("account " + name + " created")
	} else {
		s.audit("account " + name + " key rotated")
	}
	resp := map[string]string{"name": name}
	if pubOut != "" {
		resp["public_key"] = pubOut
		resp["fingerprint"] = fp
		resp["note"] = "register this public key as a SSH key on the GitHub account, then the gateway can use it"
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

func (s *Server) deleteAccount(w http.ResponseWriter, r *http.Request, name string) {
	keyFile := ""
	err := s.Store.Update(func(c *config.Config) error {
		acct, ok := c.Accounts[name]
		if !ok {
			return fmt.Errorf("account %q not found", name)
		}
		keyFile = acct.KeyFile
		delete(c.Accounts, name)
		return nil
	})
	if err != nil {
		writeJSON(w, 404, map[string]string{"error": err.Error()})
		return
	}
	// remove the encrypted key blob so no orphaned secret material is left
	// on disk after the account is gone
	if keyFile != "" {
		if rmErr := osRemove(keyFile); rmErr != nil && !os.IsNotExist(rmErr) {
			s.audit("account deleted: " + name + " (key file removal failed: " + rmErr.Error() + ")")
		}
	}
	s.audit("account deleted: " + name)
	writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
}

// ---- workspace ------------------------------------------------------------

type wsView struct {
	Path   string `json:"path"`
	Origin string `json:"origin"`
}

// listWorkspace walks the mounted root and reports every git repository with
// its origin remote.
func (s *Server) listWorkspace(w http.ResponseWriter, r *http.Request) {
	cfg := s.Store.Get()
	root := cfg.WorkspaceRoot
	out := []wsView{}
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil {
			return nil
		}
		if info.Name() == ".git" {
			repoDir := filepath.Dir(path)
			rel, rerr := filepath.Rel(root, repoDir)
			if rerr != nil || rel == "." {
				return nil
			}
			origin, _ := s.Repos.OriginURL(rel)
			out = append(out, wsView{Path: filepath.ToSlash(rel), Origin: repo.SanitizeURL(origin)})
		}
		return nil
	})
	writeJSON(w, http.StatusOK, out)
}

// setRemote points a workspace repository's origin at a host-validated URL.
func (s *Server) setRemote(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Repo, URL string
	}
	if err := decode(r, &in); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if in.Repo == "" || in.URL == "" {
		writeJSON(w, 400, map[string]string{"error": "repo and url are required"})
		return
	}
	if err := s.Repos.TryLock(in.Repo, "admin", "admin"); err != nil {
		writeJSON(w, 409, map[string]string{"error": err.Error()})
		return
	}
	defer s.Repos.Release(in.Repo, "admin")
	out, err := s.Repos.SetOrigin(in.Repo, in.URL)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.auditOp("remote set: " + in.Repo + " -> " + repo.SanitizeURL(in.URL))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

func (s *Server) fixWorkspace(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Repo string
	}
	if err := decode(r, &in); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if !s.Repos.Cloned(in.Repo) {
		writeJSON(w, 404, map[string]string{"error": "workspace is not a cloned repository"})
		return
	}
	removed, err := s.Repos.FixWorkspace(in.Repo)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.auditOp("workspace fix for " + in.Repo + ": removed " + strings.Join(removed, ","))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": removed})
}

// resetWorkspace force-resets a workspace to the last committed state on
// admin request; it is the only sanctioned big reset and is fully audited.
func (s *Server) resetWorkspace(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Repo  string
		Clean bool
	}
	if err := decode(r, &in); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if in.Repo == "" {
		writeJSON(w, 400, map[string]string{"error": "repo is required"})
		return
	}
	out, err := s.Repos.ResetWorkspace(in.Repo, in.Clean)
	if err != nil {
		if errors.Is(err, repo.ErrLocked) {
			writeJSON(w, 409, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.auditOp("workspace reset for " + in.Repo + " (clean=" + fmt.Sprint(in.Clean) + ")")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

// ---- locks / audit ---------------------------------------------------------

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	n := 200
	if v := r.URL.Query().Get("n"); v != "" {
		fmt.Sscanf(v, "%d", &n)
	}
	writeJSON(w, http.StatusOK, s.Audit.Recent(n))
}

// unlock force-releases the locks held on a repository (no containers to
// destroy in the direct-execution model, only the in-memory lock).
func (s *Server) unlock(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Repo string
	}
	if err := decode(r, &in); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	var freed []string
	for _, l := range s.Repos.Snapshot() {
		if l.Repo != in.Repo {
			continue
		}
		s.Repos.Release(l.Repo, l.SessionID)
		freed = append(freed, l.SessionID)
	}
	s.auditOp("forced unlock of " + in.Repo + " (sessions: " + strings.Join(freed, ",") + ")")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "released_sessions": freed})
}

// rotateMCPToken issues a new MCP access token and stores its bcrypt hash.
func (s *Server) rotateMCPToken(w http.ResponseWriter, r *http.Request) {
	s.rotateToken(w, "mcp")
}

// rotateAdminToken issues a new admin console token and stores its bcrypt hash.
func (s *Server) rotateAdminToken(w http.ResponseWriter, r *http.Request) {
	s.rotateToken(w, "admin")
}

func (s *Server) rotateToken(w http.ResponseWriter, which string) {
	token, err := newToken()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	hash, err := auth.HashToken(token)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	err = s.Store.Update(func(c *config.Config) error {
		if which == "mcp" {
			c.McpToken = hash
		} else {
			c.AdminToken = hash
		}
		return nil
	})
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.audit(which + " token rotated")
	writeJSON(w, http.StatusOK, map[string]string{"token": token, "note": "new token shown once"})
}

func (s *Server) audit(detail string) {
	s.Audit.Log(audit.Event{Actor: "admin", ActorType: "admin", Event: "config",
		Result: "ok", Detail: sanitize.Clean(detail), TS: time.Now()})
}

// auditOp records an operational (non-config) admin action such as forced
// unlocks, remote changes or workspace repair.
func (s *Server) auditOp(detail string) {
	s.Audit.Log(audit.Event{Actor: "admin", ActorType: "admin", Event: "admin",
		Result: "ok", Detail: sanitize.Clean(detail), TS: time.Now()})
}

// osWriteFile / osRemove are hooks so the key path stays configurable in tests.
var (
	osWriteFile = func(path string, data []byte) error {
		return os.WriteFile(path, data, 0o600)
	}
	osRemove = os.Remove
)

func decode(r *http.Request, v any) error {
	defer r.Body.Close()
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

func newToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
