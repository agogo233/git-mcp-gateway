package mcpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func initReq(sid string) *http.Request {
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`
	return postReq(sid, body)
}

func pingReq(sid string) *http.Request {
	return postReq(sid, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
}

func unknownToolReq(sid string) *http.Request {
	return postReq(sid, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nope","arguments":{}}}`)
}

func postReq(sid, body string) *http.Request {
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	return req
}

func TestInitializeCreatesSession(t *testing.T) {
	srv, tk := newTestServer(t)
	req := initReq("")
	req.Header.Set("Authorization", "Bearer "+tk.mcp)
	rec := httptest.NewRecorder()
	srv.handleMCP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("initialize failed: %d %s", rec.Code, rec.Body.String())
	}
	sid := rec.Header().Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("no session id returned")
	}

	// the owner can ping the same session
	req2 := pingReq(sid)
	req2.Header.Set("Authorization", "Bearer "+tk.mcp)
	rec2 := httptest.NewRecorder()
	srv.handleMCP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("owner ping failed: %d %s", rec2.Code, rec2.Body.String())
	}
}

func TestInitializeUnknownSessionCreatesNew(t *testing.T) {
	srv, tk := newTestServer(t)
	req := initReq("someone-elses-session")
	req.Header.Set("Authorization", "Bearer "+tk.mcp)
	rec := httptest.NewRecorder()
	srv.handleMCP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("initialize with unknown sid should mint a new session, got %d", rec.Code)
	}
	if rec.Header().Get("Mcp-Session-Id") == "someone-elses-session" {
		t.Fatal("must not trust a client-supplied unknown session id")
	}
}

func TestInitializeSessionLimit(t *testing.T) {
	srv, tk := newTestServer(t)
	// the default limit is 8: the ninth initialize is rejected
	for i := 0; i < 8; i++ {
		req := initReq("")
		req.Header.Set("Authorization", "Bearer "+tk.mcp)
		rec := httptest.NewRecorder()
		srv.handleMCP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("initialize %d should succeed: %d %s", i+1, rec.Code, rec.Body.String())
		}
	}
	req := initReq("")
	req.Header.Set("Authorization", "Bearer "+tk.mcp)
	rec := httptest.NewRecorder()
	srv.handleMCP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on the ninth session, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestToolsCallUnknownTool(t *testing.T) {
	srv, tk := newTestServer(t)
	// initialize to get a live session, then call a tool that does not exist
	req := initReq("")
	req.Header.Set("Authorization", "Bearer "+tk.mcp)
	rec := httptest.NewRecorder()
	srv.handleMCP(rec, req)
	sid := rec.Header().Get("Mcp-Session-Id")

	req2 := unknownToolReq(sid)
	req2.Header.Set("Authorization", "Bearer "+tk.mcp)
	rec2 := httptest.NewRecorder()
	srv.handleMCP(rec2, req2)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), "unknown tool") {
		t.Fatalf("expected unknown-tool error, got %d %s", rec2.Code, rec2.Body.String())
	}
}
