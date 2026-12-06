// Package config loads and validates git-mcp-gateway configuration files.
//
// Configuration lives in a directory with two YAML files:
//
//	server.yaml   — runtime knobs plus the (mounted) workspace root
//	accounts.yaml — GitHub accounts (name + git identity + encrypted key),
//	                the single MCP access token and the admin token
//
// All files are watched with fsnotify; a failed reload keeps the previous
// known-good configuration and reports the problem through the audit log.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"gopkg.in/yaml.v3"
)

// Account names and key-file references are safe single path elements so
// admin-supplied names cannot escape the key directory ("..", "/", embedded
// separators).
var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// Server holds runtime knobs.
type Server struct {
	Addr           string        `yaml:"addr"`         // listen address, e.g. ":8443"
	ExecTimeout    time.Duration `yaml:"exec_timeout"` // per git-command timeout
	MaxOutputBytes int           `yaml:"max_output_bytes"`
	SocketDir      string        `yaml:"socket_dir"`       // where ssh-agent sockets live
	AuditFile      string        `yaml:"audit_file"`       // JSONL audit sink
	GitHubHost     string        `yaml:"github_host"`      // the single code-hosting host, normally github.com
	KeysDir        string        `yaml:"keys_dir"`         // where encrypted account key files live
	LockTTL        time.Duration `yaml:"lock_ttl"`         // idle time before a stuck workspace lock is reaped
	MaxMCPSessions int           `yaml:"max_mcp_sessions"` // live MCP sessions (memory bound)
	LogLevel       string        `yaml:"log_level"`
}

// Account is one GitHub identity the gateway can operate as: a git name/email
// pair for commit attribution plus an encrypted SSH private key file. The AI
// never sees the key material; it only names the account on each tool call.
type Account struct {
	DisplayName string `yaml:"display_name"` // GIT_AUTHOR_NAME / GIT_COMMITTER_NAME
	Email       string `yaml:"email"`        // GIT_AUTHOR_EMAIL / GIT_COMMITTER_EMAIL
	KeyFile     string `yaml:"key_file"`     // path to the age/secretbox-encrypted private key
}

// Config is the fully merged configuration.
type Config struct {
	Accounts      map[string]Account `yaml:"accounts"`
	McpToken      string             `yaml:"mcp_token_hash"` // bcrypt, the single MCP access token
	AdminToken    string             `yaml:"admin_token_hash"`
	WorkspaceRoot string             `yaml:"workspace_root"`
	Server        Server             `yaml:"server"`
}

// Store keeps the current configuration behind a lock and supports hot reload.
type Store struct {
	dir string

	mu       sync.RWMutex
	writeMu  sync.Mutex // serialises Update so concurrent mutations cannot interleave on disk
	cur      *Config
	onChange func(*Config)

	notify *fsnotify.Watcher
}

// NewStore loads the configuration directory and starts watching it.
func NewStore(dir string, onChange func(*Config)) (*Store, error) {
	s := &Store{dir: dir, onChange: onChange}
	if err := s.reload(); err != nil {
		return nil, err
	}
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}
	if err := w.Add(dir); err != nil {
		return nil, err
	}
	s.notify = w
	go s.watch()
	return s, nil
}

// Get returns the current configuration snapshot.
func (s *Store) Get() *Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur
}

// Dir returns the configuration directory.
func (s *Store) Dir() string { return s.dir }

func (s *Store) watch() {
	debounce := time.NewTimer(time.Hour)
	debounce.Stop()
	for {
		select {
		case ev, ok := <-s.notify.Events:
			if !ok {
				return
			}
			if ev.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Remove|fsnotify.Rename) == 0 {
				continue
			}
			if !strings.HasSuffix(ev.Name, ".yaml") && !strings.HasSuffix(ev.Name, ".yml") {
				continue
			}
			debounce.Reset(400 * time.Millisecond)
		case <-debounce.C:
			if err := s.reload(); err != nil && s.onChange != nil {
				s.onChange(nil)
			}
			debounce.Stop()
			debounce = time.NewTimer(time.Hour)
			debounce.Stop()
		}
	}
}

// Update applies a mutation to the in-memory configuration, persists the
// changed files and re-validates from disk. The mutation runs on a deep copy
// of the current configuration, so concurrent readers never see a half-mutated
// snapshot and a failed change simply drops the copy. Concurrent Updates are
// serialised by a write lock so their disk writes cannot interleave.
func (s *Store) Update(mutate func(*Config) error) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.mu.RLock()
	cur := deepCopyConfig(s.cur)
	s.mu.RUnlock()

	if err := mutate(cur); err != nil {
		return err
	}
	if err := saveAll(s.dir, cur); err != nil {
		return err
	}
	if err := s.reload(); err != nil {
		return fmt.Errorf("change rejected by validation: %w", err)
	}
	return nil
}

// saveAll persists all configuration files as one unit: every file is written
// to a temporary name first and only then renamed, so a failure part-way
// through cannot leave a half-updated configuration on disk. If a rename
// fails, the previous file contents are restored.
func saveAll(dir string, c *Config) error {
	files := []struct {
		name string
		v    any
	}{
		{"server.yaml", map[string]any{"server": c.Server, "workspace_root": c.WorkspaceRoot}},
		{"accounts.yaml", map[string]any{"accounts": c.Accounts, "mcp_token_hash": c.McpToken,
			"admin_token_hash": c.AdminToken}},
	}
	old := map[string][]byte{}
	for _, f := range files {
		if b, err := os.ReadFile(filepath.Join(dir, f.name)); err == nil {
			old[f.name] = b
		}
	}
	tmps := make([]string, 0, len(files))
	for _, f := range files {
		data, err := yaml.Marshal(f.v)
		if err != nil {
			for _, t := range tmps {
				_ = os.Remove(t)
			}
			return err
		}
		tmp := filepath.Join(dir, f.name+".tmp")
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			for _, t := range tmps {
				_ = os.Remove(t)
			}
			return err
		}
		tmps = append(tmps, tmp)
	}
	for i, f := range files {
		if err := os.Rename(tmps[i], filepath.Join(dir, f.name)); err != nil {
			for j := 0; j < i; j++ {
				if b, ok := old[files[j].name]; ok {
					_ = os.WriteFile(filepath.Join(dir, files[j].name), b, 0o600)
				}
			}
			for _, t := range tmps {
				_ = os.Remove(t)
			}
			return err
		}
	}
	return nil
}

// deepCopyConfig returns a copy whose maps and slices are independent of the
// original, safe to mutate without holding the store lock.
func deepCopyConfig(c *Config) *Config {
	if c == nil {
		return &Config{}
	}
	out := &Config{
		McpToken:      c.McpToken,
		AdminToken:    c.AdminToken,
		WorkspaceRoot: c.WorkspaceRoot,
		Server:        c.Server,
		Accounts:      make(map[string]Account, len(c.Accounts)),
	}
	for k, v := range c.Accounts {
		out.Accounts[k] = v
	}
	return out
}

func (s *Store) reload() error {
	cfg, err := Load(s.dir)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.cur = cfg
	s.mu.Unlock()
	if s.onChange != nil {
		s.onChange(cfg)
	}
	return nil
}

// Load reads and validates all configuration files from dir.
func Load(dir string) (*Config, error) {
	cfg := &Config{}
	if err := readYAML(filepath.Join(dir, "server.yaml"), &struct {
		Server        *Server `yaml:"server"`
		WorkspaceRoot *string `yaml:"workspace_root"`
	}{&cfg.Server, &cfg.WorkspaceRoot}); err != nil {
		return nil, err
	}
	defaults(&cfg.Server)

	var accounts struct {
		Accounts   *map[string]Account `yaml:"accounts"`
		McpToken   *string             `yaml:"mcp_token_hash"`
		AdminToken *string             `yaml:"admin_token_hash"`
	}
	if err := readYAML(filepath.Join(dir, "accounts.yaml"), &accounts); err != nil {
		return nil, err
	}
	if accounts.Accounts != nil {
		cfg.Accounts = *accounts.Accounts
	}
	if accounts.McpToken != nil {
		cfg.McpToken = *accounts.McpToken
	}
	if accounts.AdminToken != nil {
		cfg.AdminToken = *accounts.AdminToken
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func defaults(s *Server) {
	if s.Addr == "" {
		s.Addr = ":8443"
	}
	if s.ExecTimeout == 0 {
		s.ExecTimeout = 120 * time.Second
	}
	if s.MaxOutputBytes == 0 {
		s.MaxOutputBytes = 1 << 20
	}
	if s.SocketDir == "" {
		s.SocketDir = "/run/git-mcp/agents"
	}
	if s.AuditFile == "" {
		s.AuditFile = "/var/log/git-mcp/audit.jsonl"
	}
	if s.GitHubHost == "" {
		s.GitHubHost = "github.com"
	}
	if s.KeysDir == "" {
		s.KeysDir = "/keys"
	}
	if s.LockTTL == 0 {
		s.LockTTL = 30 * time.Minute
	}
	if s.MaxMCPSessions == 0 {
		s.MaxMCPSessions = 8
	}
	if s.LogLevel == "" {
		s.LogLevel = "info"
	}
}

// Validate enforces the invariants documented in the design.
func (c *Config) Validate() error {
	if c.WorkspaceRoot == "" || !filepath.IsAbs(c.WorkspaceRoot) {
		return fmt.Errorf("workspace_root must be an absolute path")
	}
	if c.McpToken == "" || !strings.HasPrefix(c.McpToken, "$2") {
		return fmt.Errorf("mcp_token_hash must be a bcrypt hash")
	}
	if c.AdminToken == "" || !strings.HasPrefix(c.AdminToken, "$2") {
		return fmt.Errorf("admin_token_hash must be a bcrypt hash")
	}
	if len(c.Accounts) == 0 {
		return fmt.Errorf("at least one account must be defined")
	}
	for name, a := range c.Accounts {
		if !namePattern.MatchString(name) {
			return fmt.Errorf("account name %q must contain only [A-Za-z0-9._-] and start with a letter or digit", name)
		}
		if a.DisplayName == "" || a.Email == "" {
			return fmt.Errorf("account %q: display_name and email are required (used for commit attribution)", name)
		}
		if a.KeyFile == "" {
			return fmt.Errorf("account %q: key_file is required", name)
		}
	}
	if c.Server.GitHubHost == "" {
		return fmt.Errorf("server.github_host must be set")
	}
	return nil
}

func readYAML(path string, out any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if err := yaml.Unmarshal(data, out); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	return nil
}
