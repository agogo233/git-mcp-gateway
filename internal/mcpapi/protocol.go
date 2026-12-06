// Package mcpapi implements the MCP Streamable HTTP endpoint (a pragmatic
// JSON-RPC 2.0 subset: initialize, tools/list, tools/call, ping) plus the
// orchestration that turns a tool call into an audited, direct git execution
// inside a mounted workspace.
package mcpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/local/git-mcp-gateway/internal/audit"
	"github.com/local/git-mcp-gateway/internal/auth"
	"github.com/local/git-mcp-gateway/internal/config"
	"github.com/local/git-mcp-gateway/internal/creds"
	"github.com/local/git-mcp-gateway/internal/repo"
)

// Server is the MCP endpoint plus the git orchestrator.
type Server struct {
	Store   *config.Store
	Auth    *auth.Authenticator
	Audit   *audit.Logger
	Repos   *repo.Manager
	Pool    *creds.AgentPool
	Version string

	tools []*toolDef

	sMu      sync.Mutex
	sessions map[string]*mcpSession
}

// New assembles the server and its tool catalogue.
func New(store *config.Store, authn *auth.Authenticator, auditL *audit.Logger,
	repos *repo.Manager, pool *creds.AgentPool, version string) *Server {
	s := &Server{
		Store: store, Auth: authn, Audit: auditL, Repos: repos,
		Pool: pool, Version: version,
		sessions: map[string]*mcpSession{},
	}
	s.initTools()
	return s
}

type mcpSession struct {
	ID       string
	User     string
	Created  time.Time
	LastSeen time.Time
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// Register wires the endpoint into an http mux.
func (s *Server) Register(mux *http.ServeMux) {
	mux.HandleFunc("/mcp", s.handleMCP)
}

// StartReaper releases stuck workspace locks and drops idle MCP sessions.
func (s *Server) StartReaper(ctx context.Context) {
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.reapOnce()
			}
		}
	}()
}

func (s *Server) reapOnce() {
	cfg := s.Store.Get()
	for _, l := range s.Repos.Expire(cfg.Server.LockTTL) {
		s.Repos.Release(l.Repo, l.SessionID)
		s.Audit.Log(audit.Event{Actor: "system", ActorType: "system", Event: "session",
			Repo: l.Repo, Result: "ok",
			Detail: "idle workspace lock reaped"})
	}
	s.sMu.Lock()
	for id, sess := range s.sessions {
		if time.Since(sess.LastSeen) > cfg.Server.LockTTL {
			delete(s.sessions, id)
		}
	}
	s.sMu.Unlock()
}

// countSessions counts live MCP sessions. The caller must hold s.sMu.
func (s *Server) countSessions() int { return len(s.sessions) }

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	actor, authErr := s.Auth.User(r)
	if authErr != nil {
		s.Audit.Log(audit.Event{Actor: "-", ActorType: "user", Event: "authn", Result: "denied",
			Detail: "mcp call without valid token"})
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	switch r.Method {
	case http.MethodPost:
		s.handlePost(w, r, actor)
	case http.MethodDelete:
		s.handleDelete(w, r, actor)
	default:
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request, actor string) {
	sid := r.Header.Get("Mcp-Session-Id")
	s.sMu.Lock()
	sess, ok := s.sessions[sid]
	if ok && sess.User != actor {
		s.sMu.Unlock()
		s.Audit.Log(audit.Event{Actor: actor, ActorType: "user", Event: "authz",
			Session: sid, Result: "denied", Detail: "delete: session belongs to another user"})
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "session belongs to another user"})
		return
	}
	if ok {
		delete(s.sessions, sid)
	}
	s.sMu.Unlock()
	if ok {
		freed := s.Repos.ReleaseSession(sid)
		s.Audit.Log(audit.Event{Actor: actor, ActorType: "user", Event: "session",
			Session: sid, Result: "ok",
			Detail: "session closed (locks released: " + strings.Join(freed, ",") + ")"})
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handlePost(w http.ResponseWriter, r *http.Request, actor string) {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	var req rpcRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeRPC(w, http.StatusBadRequest, rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"),
			Error: &rpcError{Code: -32700, Message: "parse error"}})
		return
	}
	// Notifications carry no id and never get a body back.
	if len(req.ID) == 0 || string(req.ID) == "null" {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	if req.Method == "initialize" {
		s.handleInitialize(w, r, actor, &req)
		return
	}

	sid := r.Header.Get("Mcp-Session-Id")
	sess, ok := s.lookup(sid)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown session"})
		return
	}
	// The MCP session is bound to the authenticated caller: a valid token
	// alone must not grant access to somebody else's session id.
	if sess.User != actor {
		s.Audit.Log(audit.Event{Actor: actor, ActorType: "user", Event: "authz",
			Session: sid, Result: "denied", Detail: "session belongs to another user"})
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "session belongs to another user"})
		return
	}

	switch req.Method {
	case "ping":
		writeRPC(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage("{}")})
	case "tools/list":
		writeRPC(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: mustJSON(map[string]any{"tools": s.toolDefs()})})
	case "tools/call":
		s.handleToolsCall(w, r, sess, &req)
	default:
		writeRPC(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID,
			Error: &rpcError{Code: -32601, Message: fmt.Sprintf("method %q not found", req.Method)}})
	}
}

func (s *Server) handleInitialize(w http.ResponseWriter, r *http.Request, actor string, req *rpcRequest) {
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(req.Params, &params)
	if params.ProtocolVersion == "" {
		params.ProtocolVersion = "2025-06-18"
	}
	sid := r.Header.Get("Mcp-Session-Id")
	s.sMu.Lock()
	existing, ok := s.sessions[sid]
	switch {
	case ok && existing.User != actor:
		s.sMu.Unlock()
		s.Audit.Log(audit.Event{Actor: actor, ActorType: "user", Event: "authz",
			Session: sid, Result: "denied", Detail: "initialize: session belongs to another user"})
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "session belongs to another user"})
		return
	case ok:
		existing.LastSeen = time.Now()
	default:
		// bound the number of live sessions so a valid token cannot exhaust
		// goroutines.
		if limit := s.Store.Get().Server.MaxMCPSessions; limit > 0 && s.countSessions() >= limit {
			s.sMu.Unlock()
			s.Audit.Log(audit.Event{Actor: actor, ActorType: "user", Event: "authz",
				Session: sid, Result: "denied",
				Detail: fmt.Sprintf("initialize rejected: active session limit %d reached", limit)})
			writeJSON(w, http.StatusTooManyRequests,
				map[string]string{"error": fmt.Sprintf("too many active sessions (limit %d)", limit)})
			return
		}
		sid = uuid.NewString()
		s.sessions[sid] = &mcpSession{ID: sid, User: actor, Created: time.Now(), LastSeen: time.Now()}
	}
	sess := s.sessions[sid]
	s.sMu.Unlock()
	s.Audit.Log(audit.Event{Actor: actor, ActorType: "user", Event: "session",
		Session: sid, Result: "ok", Detail: "initialize (protocol " + params.ProtocolVersion + ")"})

	result := map[string]any{
		"protocolVersion": params.ProtocolVersion,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo":      map[string]string{"name": "git-mcp-gateway", "version": s.Version},
	}
	w.Header().Set("Mcp-Session-Id", sid)
	w.Header().Set("User-Identity", sess.User)
	writeRPC(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: mustJSON(result)})
}

func (s *Server) lookup(sid string) (*mcpSession, bool) {
	s.sMu.Lock()
	defer s.sMu.Unlock()
	sess, ok := s.sessions[sid]
	if ok {
		sess.LastSeen = time.Now()
	}
	return sess, ok
}

func (s *Server) handleToolsCall(w http.ResponseWriter, r *http.Request, sess *mcpSession, req *rpcRequest) {
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		writeRPC(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID,
			Error: &rpcError{Code: -32602, Message: "invalid params"}})
		return
	}
	def, ok := s.toolByName(params.Name)
	if !ok {
		writeRPC(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID,
			Error: &rpcError{Code: -32602, Message: fmt.Sprintf("unknown tool %q", params.Name)}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.Store.Get().Server.ExecTimeout+30*time.Second)
	defer cancel()
	text, err := def.Run(ctx, &callCtx{s: s, sess: sess}, params.Arguments)
	result := map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
	}
	if err != nil {
		result["isError"] = true
		result["content"] = []map[string]any{{"type": "text", "text": sanitizeErr(err)}}
	}
	writeRPC(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: mustJSON(result)})
}

// callCtx carries what a tool implementation needs.
type callCtx struct {
	s    *Server
	sess *mcpSession
}

func (c *callCtx) user() string { return c.sess.User }
func (c *callCtx) sid() string  { return c.sess.ID }

func sanitizeErr(err error) string {
	msg := err.Error()
	// keep the sentinel prefix readable for the agent
	for _, want := range []string{repo.ErrLocked.Error()} {
		if strings.HasPrefix(msg, want) {
			return msg
		}
	}
	return strings.TrimSpace(sanitizeText(msg))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeRPC(w http.ResponseWriter, code int, resp rpcResponse) {
	writeJSON(w, code, resp)
}

func mustJSON(v any) json.RawMessage {
	data, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage("{}")
	}
	return data
}
